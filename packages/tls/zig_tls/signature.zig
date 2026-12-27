//! Checks handshake signatures against the key in a DER certificate.
//!
//! The certificate comes from the peer and may not have been validated yet.
//! `std.crypto.Certificate` follows DER offsets without bounds checks, so it
//! is not used here: a small strict reader finds the public key instead, and
//! std only sees values of a checked length. RSA is done here on top of
//! `std.crypto.ff`, because std's version stops at 4096 bits and does not
//! check all of the PSS padding.

const std = @import("std");
const types = @import("types.zig");

const Error = types.Error;
const Role = types.Role;
const SignatureScheme = types.SignatureScheme;

const sha2 = std.crypto.hash.sha2;
const P256 = std.crypto.ecc.P256;
const P384 = std.crypto.ecc.P384;
const Ed25519 = std.crypto.sign.Ed25519;

const rsa_bits_min = 2048;
const rsa_bits_max = 8192;
const RsaModulus = std.crypto.ff.Modulus(rsa_bits_max);

/// Verifies with TLS 1.3 rules: an ECDSA scheme names its curve (RFC 8446
/// section 4.2.3). `error.DecryptError` means a bad signature and
/// `error.IllegalParameter` a scheme that the key cannot use. A certificate
/// that is malformed is `error.BadCertificate`, and one with a key of a kind or
/// size not supported here `error.UnsupportedCertificate`. PKCS#1 v1.5 is
/// verified too, so the caller refuses it where TLS 1.3 does; see
/// `SignatureScheme.isAllowedInTls13`.
pub fn verify(scheme: SignatureScheme, leaf_der: []const u8, message: []const u8, sig: []const u8) Error!void {
    return verifyWith(scheme, leaf_der, message, sig, true);
}

/// Verifies with TLS 1.2 rules, where an ECDSA scheme names only the hash and
/// any supported curve goes with it (RFC 8446 section 4.2.3, RFC 5246 section
/// 7.4.1.4.1). Servers with a P-384 key do sign with SHA-256.
pub fn verifyTls12(scheme: SignatureScheme, leaf_der: []const u8, message: []const u8, sig: []const u8) Error!void {
    return verifyWith(scheme, leaf_der, message, sig, false);
}

fn verifyWith(scheme: SignatureScheme, leaf_der: []const u8, message: []const u8, sig: []const u8, bound_curve: bool) Error!void {
    const key = try leafKey(leaf_der);
    switch (scheme) {
        .ecdsa_secp256r1_sha256 => switch (key) {
            .p256 => |point| return verifyEcdsa(P256, sha2.Sha256, point, message, sig),
            .p384 => |point| if (!bound_curve) return verifyEcdsa(P384, sha2.Sha256, point, message, sig),
            else => {},
        },
        .ecdsa_secp384r1_sha384 => switch (key) {
            .p384 => |point| return verifyEcdsa(P384, sha2.Sha384, point, message, sig),
            .p256 => |point| if (!bound_curve) return verifyEcdsa(P256, sha2.Sha384, point, message, sig),
            else => {},
        },
        // std has no P-521.
        .ecdsa_secp521r1_sha512 => {},
        .ed25519 => switch (key) {
            .ed25519 => |public| return verifyEd25519(public, message, sig),
            else => {},
        },
        inline .rsa_pkcs1_sha256, .rsa_pkcs1_sha384, .rsa_pkcs1_sha512 => |s| switch (key) {
            .rsa => |rsa| return verifyPkcs1(schemeHash(s), rsa, message, sig),
            else => {},
        },
        inline .rsa_pss_rsae_sha256, .rsa_pss_rsae_sha384, .rsa_pss_rsae_sha512 => |s| switch (key) {
            .rsa => |rsa| return verifyPss(schemeHash(s), rsa, message, sig),
            else => {},
        },
        inline .rsa_pss_pss_sha256, .rsa_pss_pss_sha384, .rsa_pss_pss_sha512 => |s| switch (key) {
            .rsa_pss => |rsa| {
                const Hash = schemeHash(s);
                if (rsa.pss_hash) |bits| if (bits != Hash.digest_length * 8) return error.IllegalParameter;
                return verifyPss(Hash, rsa, message, sig);
            },
            else => {},
        },
        _ => {},
    }
    return error.IllegalParameter;
}

fn schemeHash(comptime scheme: SignatureScheme) type {
    return switch (scheme) {
        .rsa_pkcs1_sha256, .rsa_pss_rsae_sha256, .rsa_pss_pss_sha256 => sha2.Sha256,
        .rsa_pkcs1_sha384, .rsa_pss_rsae_sha384, .rsa_pss_pss_sha384 => sha2.Sha384,
        .rsa_pkcs1_sha512, .rsa_pss_rsae_sha512, .rsa_pss_pss_sha512 => sha2.Sha512,
        else => comptime unreachable,
    };
}

pub const certificate_verify_message_max = 64 + 34 + types.digest_length_max;

/// What a TLS 1.3 CertificateVerify signs: 64 spaces, a context string, a
/// zero byte and the transcript hash (RFC 8446 section 4.4.3).
pub fn certificateVerifyMessage(signer: Role, th: []const u8, out: *[certificate_verify_message_max]u8) []const u8 {
    const prefix = switch (signer) {
        .client => @as([64]u8, @splat(' ')) ++ "TLS 1.3, client CertificateVerify\x00",
        .server => @as([64]u8, @splat(' ')) ++ "TLS 1.3, server CertificateVerify\x00",
    };
    if (th.len > types.digest_length_max) @panic("transcript hash too long");
    out[0..prefix.len].* = prefix.*;
    @memcpy(out[prefix.len..][0..th.len], th);
    return out[0 .. prefix.len + th.len];
}

// ---- Public key ----

const RsaKey = struct {
    /// Big-endian, without leading zeros.
    modulus: []const u8,
    exponent: []const u8,
    /// Hash bits that an id-RSASSA-PSS key is restricted to, if any.
    pss_hash: ?usize = null,
};

const Key = union(enum) {
    /// Uncompressed SEC 1 points, not yet checked against the curve.
    p256: *const [65]u8,
    p384: *const [97]u8,
    ed25519: *const [32]u8,
    rsa: RsaKey,
    rsa_pss: RsaKey,
};

const invalid = error.BadCertificate;

const Element = struct { tag: u8, value: []const u8 };

/// Takes one DER element off the front. Lengths are definite and minimal, and
/// a value never reaches past `rest`, so nested reads stay in their parent.
fn next(rest: *[]const u8) Error!Element {
    const bytes = rest.*;
    if (bytes.len < 2 or bytes[0] & 0x1f == 0x1f) return invalid;
    var header: usize = 2;
    var length: usize = bytes[1];
    if (length >= 0x80) {
        const count = length & 0x7f;
        if (count == 0 or count > 3 or count > bytes.len - header or bytes[header] == 0) return invalid;
        length = 0;
        for (bytes[header..][0..count]) |byte| length = length << 8 | byte;
        if (length < 0x80) return invalid;
        header += count;
    }
    if (length > bytes.len - header) return invalid;
    rest.* = bytes[header + length ..];
    return .{ .tag = bytes[0], .value = bytes[header..][0..length] };
}

const Tag = struct {
    const integer = 0x02;
    const bit_string = 0x03;
    const null_value = 0x05;
    const object_identifier = 0x06;
    const sequence = 0x30;
};

fn take(rest: *[]const u8, tag: u8) Error![]const u8 {
    const element = try next(rest);
    if (element.tag != tag) return invalid;
    return element.value;
}

/// An element that must be the only one.
fn single(bytes: []const u8, tag: u8) Error![]const u8 {
    var rest = bytes;
    const value = try take(&rest, tag);
    if (rest.len != 0) return invalid;
    return value;
}

/// Magnitude of a minimally encoded INTEGER that is not negative.
fn unsigned(rest: *[]const u8) Error![]const u8 {
    const value = try take(rest, Tag.integer);
    if (value.len == 0 or value[0] & 0x80 != 0) return invalid;
    if (value.len == 1 or value[0] != 0) return value;
    if (value[1] & 0x80 == 0) return invalid;
    return value[1..];
}

fn wholeBytes(rest: *[]const u8) Error![]const u8 {
    const value = try take(rest, Tag.bit_string);
    if (value.len == 0 or value[0] != 0) return invalid;
    return value[1..];
}

const oid = struct {
    const rsa_encryption = "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01";
    const mgf1 = "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x08";
    const rsassa_pss = "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0a";
    const ec_public_key = "\x2a\x86\x48\xce\x3d\x02\x01";
    const prime256v1 = "\x2a\x86\x48\xce\x3d\x03\x01\x07";
    const secp384r1 = "\x2b\x81\x04\x00\x22";
    const ed25519 = "\x2b\x65\x70";
    const sha256 = "\x60\x86\x48\x01\x65\x03\x04\x02\x01";
    const sha384 = "\x60\x86\x48\x01\x65\x03\x04\x02\x02";
    const sha512 = "\x60\x86\x48\x01\x65\x03\x04\x02\x03";
};

fn is(value: []const u8, wanted: []const u8) bool {
    return std.mem.eql(u8, value, wanted);
}

/// Finds subjectPublicKeyInfo by position (RFC 5280 section 4.1). Names,
/// dates and extensions are skipped: the chain verifier judges those.
fn leafKey(leaf_der: []const u8) Error!Key {
    var certificate = try single(leaf_der, Tag.sequence);
    var tbs = try take(&certificate, Tag.sequence);
    _ = try take(&certificate, Tag.sequence); // signatureAlgorithm
    _ = try take(&certificate, Tag.bit_string);
    if (certificate.len != 0) return invalid;

    if (tbs.len != 0 and tbs[0] == 0xa0) _ = try next(&tbs); // version
    _ = try take(&tbs, Tag.integer); // serialNumber
    _ = try take(&tbs, Tag.sequence); // signature
    _ = try take(&tbs, Tag.sequence); // issuer
    _ = try take(&tbs, Tag.sequence); // validity
    _ = try take(&tbs, Tag.sequence); // subject
    var info = try take(&tbs, Tag.sequence);
    while (tbs.len != 0) _ = try next(&tbs); // unique IDs, extensions

    var algorithm = try take(&info, Tag.sequence);
    const key = try wholeBytes(&info);
    if (info.len != 0) return invalid;
    const kind = try take(&algorithm, Tag.object_identifier);

    if (is(kind, oid.rsa_encryption)) {
        if ((try single(algorithm, Tag.null_value)).len != 0) return invalid;
        return .{ .rsa = try rsaKey(key) };
    }
    if (is(kind, oid.rsassa_pss)) {
        var rsa = try rsaKey(key);
        if (algorithm.len != 0) rsa.pss_hash = try pssHash(try single(algorithm, Tag.sequence));
        return .{ .rsa_pss = rsa };
    }
    if (is(kind, oid.ec_public_key)) {
        const curve = try single(algorithm, Tag.object_identifier);
        if (is(curve, oid.prime256v1)) return .{ .p256 = try uncompressed(65, key) };
        if (is(curve, oid.secp384r1)) return .{ .p384 = try uncompressed(97, key) };
        return error.UnsupportedCertificate;
    }
    if (is(kind, oid.ed25519)) {
        if (algorithm.len != 0 or key.len != 32) return invalid;
        return .{ .ed25519 = key[0..32] };
    }
    return error.UnsupportedCertificate;
}

fn uncompressed(comptime length: usize, key: []const u8) Error!*const [length]u8 {
    if (key.len != length or key[0] != 4) return invalid;
    return key[0..length];
}

fn rsaKey(bytes: []const u8) Error!RsaKey {
    var fields = try single(bytes, Tag.sequence);
    const modulus = try unsigned(&fields);
    const exponent = try unsigned(&fields);
    if (fields.len != 0) return invalid;
    const bits = modulus.len * 8 - @clz(modulus[0]);
    if (bits < rsa_bits_min or bits > rsa_bits_max) return error.UnsupportedCertificate;
    // Large exponents only cost time.
    if (exponent.len > 4) return error.UnsupportedCertificate;
    if (modulus[modulus.len - 1] & 1 == 0 or exponent[exponent.len - 1] & 1 == 0) return invalid;
    if (exponent.len == 1 and exponent[0] == 1) return invalid;
    return .{ .modulus = modulus, .exponent = exponent };
}

/// RSASSA-PSS-params of a key (RFC 4055 section 3.1). A field left out means
/// SHA-1, which no TLS scheme uses. Returns the hash length in bits.
fn pssHash(params: []const u8) Error!usize {
    var rest = params;
    const hash = try hashIdentifier(try single(try take(&rest, 0xa0), Tag.sequence));
    var mgf = try single(try take(&rest, 0xa1), Tag.sequence);
    if (!is(try take(&mgf, Tag.object_identifier), oid.mgf1)) return error.UnsupportedCertificate;
    if (try hashIdentifier(try single(mgf, Tag.sequence)) != hash) return error.UnsupportedCertificate;
    var salt_field = try take(&rest, 0xa2);
    const salt = try unsigned(&salt_field);
    // The trailer field has only its default value, which DER leaves out.
    if (salt_field.len != 0 or rest.len != 0) return invalid;
    // The length is a minimum, and TLS salts are as long as the hash.
    if (salt.len != 1 or salt[0] > hash / 8) return error.UnsupportedCertificate;
    return hash;
}

fn hashIdentifier(bytes: []const u8) Error!usize {
    var rest = bytes;
    const kind = try take(&rest, Tag.object_identifier);
    // NULL and absent parameters are both in use (RFC 4055 section 2.1).
    if (rest.len != 0 and (try single(rest, Tag.null_value)).len != 0) return invalid;
    if (is(kind, oid.sha256)) return 256;
    if (is(kind, oid.sha384)) return 384;
    if (is(kind, oid.sha512)) return 512;
    return error.UnsupportedCertificate;
}

// ---- Signatures ----

fn verifyEcdsa(comptime C: type, comptime Hash: type, point: []const u8, message: []const u8, sig: []const u8) Error!void {
    const Ecdsa = std.crypto.sign.ecdsa.Ecdsa(C, Hash);
    const public = Ecdsa.PublicKey.fromSec1(point) catch return invalid;
    const parsed = parseEcdsa(C.scalar.encoded_length, sig) catch return error.DecryptError;
    const signature: Ecdsa.Signature = .{ .r = parsed.r, .s = parsed.s };
    signature.verify(message, public) catch return error.DecryptError;
}

/// ECDSA-Sig-Value in DER, which std reads too leniently.
fn parseEcdsa(comptime length: usize, sig: []const u8) Error!struct { r: [length]u8, s: [length]u8 } {
    var fields = try single(sig, Tag.sequence);
    const r = try unsigned(&fields);
    const s = try unsigned(&fields);
    if (fields.len != 0 or r.len > length or s.len > length) return invalid;
    var r_bytes: [length]u8 = @splat(0);
    var s_bytes: [length]u8 = @splat(0);
    @memcpy(r_bytes[length - r.len ..], r);
    @memcpy(s_bytes[length - s.len ..], s);
    return .{ .r = r_bytes, .s = s_bytes };
}

fn verifyEd25519(key: *const [32]u8, message: []const u8, sig: []const u8) Error!void {
    if (sig.len != Ed25519.Signature.encoded_length) return error.DecryptError;
    const public = Ed25519.PublicKey.fromBytes(key.*) catch return invalid;
    const signature: Ed25519.Signature = .fromBytes(sig[0..Ed25519.Signature.encoded_length].*);
    // Without the cofactor, as libcrypto does.
    signature.verifyStrict(message, public) catch return error.DecryptError;
}

/// Raises the signature to the public exponent. The result is as long as the
/// modulus (RFC 8017 sections 5.2.2 and 8.1.2).
fn rsaRecover(key: RsaKey, sig: []const u8, buffer: *[rsa_bits_max / 8]u8) Error![]u8 {
    if (sig.len != key.modulus.len) return error.DecryptError;
    const n = RsaModulus.fromBytes(key.modulus, .big) catch return invalid;
    const s = RsaModulus.Fe.fromBytes(n, sig, .big) catch return error.DecryptError;
    const m = n.powWithEncodedPublicExponent(s, key.exponent, .big) catch return error.DecryptError;
    const out = buffer[0..sig.len];
    m.toBytes(out, .big) catch return error.DecryptError;
    return out;
}

/// The DigestInfo in front of the hash (RFC 8017 section 9.2, note 1).
fn digestInfo(comptime Hash: type) []const u8 {
    return switch (Hash) {
        sha2.Sha256 => "\x30\x31\x30\x0d\x06\x09" ++ oid.sha256 ++ "\x05\x00\x04\x20",
        sha2.Sha384 => "\x30\x41\x30\x0d\x06\x09" ++ oid.sha384 ++ "\x05\x00\x04\x30",
        sha2.Sha512 => "\x30\x51\x30\x0d\x06\x09" ++ oid.sha512 ++ "\x05\x00\x04\x40",
        else => comptime unreachable,
    };
}

/// Builds the one valid encoding and compares, so nothing of the signature is
/// parsed.
fn verifyPkcs1(comptime Hash: type, key: RsaKey, message: []const u8, sig: []const u8) Error!void {
    var buffer: [rsa_bits_max / 8]u8 = undefined;
    const em = try rsaRecover(key, sig, &buffer);
    const info = comptime digestInfo(Hash);
    const tail = info.len + Hash.digest_length;
    if (em.len < tail + 11) return error.DecryptError;

    var expected_buffer: [rsa_bits_max / 8]u8 = undefined;
    const expected = expected_buffer[0..em.len];
    @memset(expected, 0xff);
    expected[0] = 0;
    expected[1] = 1;
    const start = em.len - tail;
    expected[start - 1] = 0;
    @memcpy(expected[start..][0..info.len], info);
    Hash.hash(message, expected[start + info.len ..][0..Hash.digest_length], .{});
    if (!std.mem.eql(u8, expected, em)) return error.DecryptError;
}

/// EMSA-PSS-VERIFY with MGF1 over the same hash and a salt as long as the hash
/// (RFC 8017 section 9.1.2, RFC 8446 section 4.2.3).
fn verifyPss(comptime Hash: type, key: RsaKey, message: []const u8, sig: []const u8) Error!void {
    const digest_length = Hash.digest_length;
    var buffer: [rsa_bits_max / 8]u8 = undefined;
    var em = try rsaRecover(key, sig, &buffer);

    // One bit less than the modulus, which may be a whole byte less.
    const em_bits = key.modulus.len * 8 - @clz(key.modulus[0]) - 1;
    if (em_bits % 8 == 0) {
        if (em[0] != 0) return error.DecryptError;
        em = em[1..];
    }
    if (em.len < 2 * digest_length + 2) return error.DecryptError;
    if (em[em.len - 1] != 0xbc) return error.DecryptError;
    const db = em[0 .. em.len - digest_length - 1];
    const h = em[db.len..][0..digest_length];

    const used_bits: u8 = if (em_bits % 8 == 0) 0xff else (@as(u8, 1) << @intCast(em_bits % 8)) - 1;
    if (db[0] & ~used_bits != 0) return error.DecryptError;

    var counter: u32 = 0;
    var done: usize = 0;
    while (done < db.len) : (counter += 1) {
        var mask: [digest_length]u8 = undefined;
        var hash: Hash = .init(.{});
        hash.update(h);
        hash.update(&std.mem.toBytes(std.mem.nativeToBig(u32, counter)));
        hash.final(&mask);
        const count = @min(mask.len, db.len - done);
        for (db[done..][0..count], mask[0..count]) |*byte, m| byte.* ^= m;
        done += count;
    }
    db[0] &= used_bits;

    const separator = db.len - digest_length - 1;
    if (!std.mem.allEqual(u8, db[0..separator], 0)) return error.DecryptError;
    if (db[separator] != 1) return error.DecryptError;

    var message_hash: [digest_length]u8 = undefined;
    Hash.hash(message, &message_hash, .{});
    var expected: [digest_length]u8 = undefined;
    var hash: Hash = .init(.{});
    hash.update(&@as([8]u8, @splat(0)));
    hash.update(&message_hash);
    hash.update(db[separator + 1 ..]);
    hash.final(&expected);
    if (!std.mem.eql(u8, &expected, h)) return error.DecryptError;
}

fn expectInside(leaf: []const u8, part: []const u8) !void {
    try std.testing.expect(@intFromPtr(part.ptr) >= @intFromPtr(leaf.ptr));
    try std.testing.expect(@intFromPtr(part.ptr) + part.len <= @intFromPtr(leaf.ptr) + leaf.len);
}

/// Parses hostile DER. Safe builds panic on any read out of bounds; fast
/// builds take the same path because nothing here depends on the mode.
fn fuzzLeaf(leaf: []const u8) !void {
    switch (leafKey(leaf) catch return) {
        .p256 => |point| try expectInside(leaf, point),
        .p384 => |point| try expectInside(leaf, point),
        .ed25519 => |key| try expectInside(leaf, key),
        .rsa, .rsa_pss => |rsa| {
            try expectInside(leaf, rsa.modulus);
            try expectInside(leaf, rsa.exponent);
            try std.testing.expect(rsa.modulus.len >= rsa_bits_min / 8 and rsa.modulus.len <= rsa_bits_max / 8);
            try std.testing.expect(rsa.exponent.len >= 1 and rsa.exponent.len <= 4);
        },
    }
}

test "damaged certificates never read out of bounds" {
    const vectors_test = @import("vectors_test.zig");
    var v: vectors_test.Vectors = .init(vectors_test.signatures_text);
    defer v.deinit();
    const gpa = std.testing.allocator;
    for ([_][]const u8{ "p256", "p384", "p521", "ed25519", "rsa1024", "rsa2048", "rsa8192", "pss2048", "pss_sha256" }) |name| {
        const leaf = v.get("cert_{s}", .{name});
        for (0..leaf.len) |length| {
            const copy = try gpa.dupe(u8, leaf[0..length]);
            defer gpa.free(copy);
            try std.testing.expectError(error.BadCertificate, leafKey(copy));
        }
        const copy = try gpa.dupe(u8, leaf);
        defer gpa.free(copy);
        for (copy) |*byte| {
            const original = byte.*;
            // All values for the small certificates, single bits for the rest.
            const small = leaf.len < 600;
            for (0..if (small) 256 else 8) |i| {
                byte.* = if (small) @intCast(i) else original ^ @as(u8, 1) << @intCast(i);
                try fuzzLeaf(copy);
            }
            byte.* = original;
        }
        var prng: std.Random.DefaultPrng = .init(leaf.len);
        for (0..4_000) |_| {
            @memcpy(copy, leaf);
            for (0..prng.random().intRangeAtMost(usize, 2, 6)) |_|
                copy[prng.random().uintLessThan(usize, copy.len)] = prng.random().int(u8);
            try fuzzLeaf(copy);
        }
    }
}

test "RSA keys with odd parameters are refused" {
    const Case = struct { bytes: []const u8, wanted: Error };
    const top = "\x80" ++ @as([254]u8, @splat(0)) ++ "\x01";
    const cases = [_]Case{
        // Even modulus, even exponent, exponent 1, exponent of 33 bits.
        .{ .bytes = "\x30\x82\x01\x0a\x02\x82\x01\x01\x00\x80" ++ @as([255]u8, @splat(0)) ++ "\x02\x03\x01\x00\x01", .wanted = error.BadCertificate },
        .{ .bytes = "\x30\x82\x01\x0a\x02\x82\x01\x01\x00" ++ top ++ "\x02\x03\x01\x00\x02", .wanted = error.BadCertificate },
        .{ .bytes = "\x30\x82\x01\x08\x02\x82\x01\x01\x00" ++ top ++ "\x02\x01\x01", .wanted = error.BadCertificate },
        .{ .bytes = "\x30\x82\x01\x0c\x02\x82\x01\x01\x00" ++ top ++ "\x02\x05\x01\x00\x00\x00\x01", .wanted = error.UnsupportedCertificate },
        // A negative modulus and one with a zero too many.
        .{ .bytes = "\x30\x82\x01\x09\x02\x82\x01\x00" ++ top ++ "\x02\x03\x01\x00\x01", .wanted = error.BadCertificate },
        .{ .bytes = "\x30\x82\x01\x0b\x02\x82\x01\x02\x00\x00" ++ top ++ "\x02\x03\x01\x00\x01", .wanted = error.BadCertificate },
    };
    for (cases) |case| try std.testing.expectError(case.wanted, rsaKey(case.bytes));
    const good = try rsaKey("\x30\x82\x01\x0a\x02\x82\x01\x01\x00" ++ top ++ "\x02\x03\x01\x00\x01");
    try std.testing.expectEqual(256, good.modulus.len);
}
