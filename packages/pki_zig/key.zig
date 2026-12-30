//! SubjectPublicKeyInfo, and private keys as SEC 1 (RFC 5915) or unencrypted
//! PKCS#8 (RFC 5958). Private keys are P-256, P-384 or Ed25519; an RSA key is
//! `UnsupportedKey` and an encrypted one `Encrypted`.

const std = @import("std");
const der = @import("der.zig");
const pem = @import("pem.zig");
const signer = @import("signer.zig");

const Tag = der.Tag;
const KeyPair = signer.KeyPair;

const oid = struct {
    const rsa_encryption = "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01";
    const ec_public_key = "\x2a\x86\x48\xce\x3d\x02\x01";
    const prime256v1 = "\x2a\x86\x48\xce\x3d\x03\x01\x07";
    const secp384r1 = "\x2b\x81\x04\x00\x22";
    const ed25519 = "\x2b\x65\x70";
};

fn is(value: []const u8, wanted: []const u8) bool {
    return std.mem.eql(u8, value, wanted);
}

/// Checked for form only; `check` also looks whether a point is on its curve.
pub const PublicKey = union(enum) {
    p256: *const [65]u8,
    p384: *const [97]u8,
    ed25519: *const [32]u8,
    /// 2048 to 8192 bits, with an odd exponent of 3 to 2^32.
    rsa: struct { modulus: []const u8, exponent: []const u8 },
    /// Any other algorithm or curve, explicit curve parameters, and RSA keys
    /// of another size. Every use of such a key fails.
    unsupported,

    /// `encoded` is a whole SubjectPublicKeyInfo.
    pub fn parse(encoded: []const u8) der.Error!PublicKey {
        var info: der.Reader = .init(try der.single(encoded, Tag.sequence));
        var algorithm = try info.enter(Tag.sequence);
        const kind = try algorithm.oid();
        const bits = try info.take(Tag.bit_string);
        try info.finish();
        if (bits.len == 0 or bits[0] > 7) return error.Malformed;
        const key = bits[1..];
        if (is(kind, oid.rsa_encryption)) {
            if (bits[0] != 0 or (try algorithm.take(Tag.null_value)).len != 0) return error.Malformed;
            try algorithm.finish();
            var fields: der.Reader = .init(try der.single(key, Tag.sequence));
            const modulus = try fields.unsigned(key.len);
            const exponent = try fields.unsigned(key.len);
            try fields.finish();
            const size = modulus.len * 8 - @clz(modulus[0]);
            if (size < 2048 or size > 8192 or exponent.len > 4) return .unsupported;
            if (modulus[modulus.len - 1] & 1 == 0 or exponent[exponent.len - 1] & 1 == 0) return error.Malformed;
            if (exponent.len == 1 and exponent[0] == 1) return error.Malformed;
            return .{ .rsa = .{ .modulus = modulus, .exponent = exponent } };
        }
        if (is(kind, oid.ec_public_key)) {
            if (!algorithm.peek(Tag.object_identifier)) return .unsupported;
            const curve = try algorithm.oid();
            try algorithm.finish();
            const p256 = is(curve, oid.prime256v1);
            if (!p256 and !is(curve, oid.secp384r1)) return .unsupported;
            const length: usize = if (p256) 65 else 97;
            if (bits[0] != 0 or key.len != length or key[0] != 4) return error.Malformed;
            return if (p256) .{ .p256 = key[0..65] } else .{ .p384 = key[0..97] };
        }
        if (is(kind, oid.ed25519)) {
            try algorithm.finish();
            if (bits[0] != 0 or key.len != 32) return error.Malformed;
            return .{ .ed25519 = key[0..32] };
        }
        return .unsupported;
    }

    pub fn check(key: PublicKey) error{UnsupportedKey}!void {
        switch (key) {
            .p256 => |point| _ = std.crypto.ecc.P256.fromSec1(point) catch return error.UnsupportedKey,
            .p384 => |point| _ = std.crypto.ecc.P384.fromSec1(point) catch return error.UnsupportedKey,
            .ed25519 => |point| _ = std.crypto.ecc.Edwards25519.fromBytes(point.*) catch return error.UnsupportedKey,
            .rsa => {},
            .unsupported => return error.UnsupportedKey,
        }
    }
};

/// Writes the SubjectPublicKeyInfo of `key`.
pub fn writePublic(w: *der.Writer, key: *const KeyPair) der.Writer.Error!void {
    var buffer: [signer.public_len_max]u8 = undefined;
    const info = try w.open(Tag.sequence);
    try writeAlgorithm(w, key.*);
    try w.wholeBytes(key.public(&buffer));
    try w.close(info);
}

fn writeAlgorithm(w: *der.Writer, kind: signer.Kind) der.Writer.Error!void {
    const algorithm = try w.open(Tag.sequence);
    switch (kind) {
        .p256, .p384 => {
            try w.element(Tag.object_identifier, oid.ec_public_key);
            try w.element(Tag.object_identifier, curveOid(kind));
        },
        .ed25519 => try w.element(Tag.object_identifier, oid.ed25519),
    }
    try w.close(algorithm);
}

fn curveOid(kind: signer.Kind) []const u8 {
    return switch (kind) {
        .p256 => oid.prime256v1,
        .p384 => oid.secp384r1,
        .ed25519 => unreachable, // has no curve parameter
    };
}

pub const ParseError = error{ Malformed, UnsupportedKey, InvalidKey };

/// No private key takes more than this as PEM text or DER.
pub const private_len_max = 1024;

/// PrivateKeyInfo or OneAsymmetricKey.
pub fn parsePkcs8(encoded: []const u8) ParseError!KeyPair {
    var info: der.Reader = .init(try der.single(encoded, Tag.sequence));
    const version = try info.small();
    if (version > 1) return error.Malformed;
    var algorithm = try info.enter(Tag.sequence);
    const contents = try info.take(Tag.octet_string);
    if (try info.optional(Tag.constructed(0))) |attributes| try checkAttributes(attributes);
    const public: ?[]const u8 = if (version == 1) try info.optional(Tag.primitive(1)) else null;
    try info.finish();

    const kind = try algorithm.oid();
    var key: KeyPair = blk: {
        if (is(kind, oid.ec_public_key)) {
            if (!algorithm.peek(Tag.object_identifier)) return error.UnsupportedKey;
            const curve = try algorithm.oid();
            try algorithm.finish();
            break :blk try parseEc(contents, try curveKind(curve));
        }
        if (is(kind, oid.ed25519)) {
            try algorithm.finish();
            break :blk try .fromSecret(.ed25519, try der.single(contents, Tag.octet_string));
        }
        return error.UnsupportedKey;
    };
    errdefer key.deinit();
    if (public) |bits| try checkPublic(&key, bits);
    return key;
}

/// Attributes of a private key are not used, but have to be well-formed.
fn checkAttributes(contents: []const u8) der.Error!void {
    var list: der.Reader = .init(contents);
    while (!list.isEmpty()) {
        var attribute = try list.enter(Tag.sequence);
        _ = try attribute.oid();
        const values = try attribute.take(Tag.set);
        try attribute.finish();
        if (values.len == 0) return error.Malformed;
        try der.checkAll(values);
    }
}

/// ECPrivateKey, which has to name its curve.
pub fn parseSec1(encoded: []const u8) ParseError!KeyPair {
    return parseEc(encoded, null);
}

fn curveKind(curve: []const u8) error{UnsupportedKey}!signer.Kind {
    if (is(curve, oid.prime256v1)) return .p256;
    if (is(curve, oid.secp384r1)) return .p384;
    return error.UnsupportedKey;
}

fn parseEc(encoded: []const u8, outer: ?signer.Kind) ParseError!KeyPair {
    var fields: der.Reader = .init(try der.single(encoded, Tag.sequence));
    if (try fields.small() != 1) return error.Malformed;
    const scalar = try fields.take(Tag.octet_string);
    var kind = outer;
    if (try fields.optional(Tag.constructed(0))) |parameters| {
        var r: der.Reader = .init(parameters);
        if (!r.peek(Tag.object_identifier)) return error.UnsupportedKey;
        const named = try curveKind(try r.oid());
        try r.finish();
        if (kind != null and kind.? != named) return error.Malformed;
        kind = named;
    }
    const public = try fields.optional(Tag.constructed(1));
    try fields.finish();
    var key: KeyPair = try .fromSecret(kind orelse return error.Malformed, scalar);
    errdefer key.deinit();
    if (public) |contents| try checkPublic(&key, try der.single(contents, Tag.bit_string));
    return key;
}

/// A public key next to the private one has to belong to it.
fn checkPublic(key: *const KeyPair, bits: []const u8) ParseError!void {
    var buffer: [signer.public_len_max]u8 = undefined;
    if (bits.len == 0 or bits[0] != 0) return error.Malformed;
    if (!std.mem.eql(u8, bits[1..], key.public(&buffer))) return error.InvalidKey;
}

/// Reads text that is exactly one `PRIVATE KEY` or `EC PRIVATE KEY` block.
pub fn fromPem(text: []const u8) (ParseError || pem.Error)!KeyPair {
    const block = try pem.only(text, &.{ "PRIVATE KEY", "EC PRIVATE KEY", "RSA PRIVATE KEY" });
    if (is(block.label, "RSA PRIVATE KEY")) return error.UnsupportedKey;
    var buffer: [private_len_max]u8 = undefined;
    defer std.crypto.secureZero(u8, &buffer);
    const contents = block.decode(&buffer) catch |err| switch (err) {
        error.NoSpaceLeft => return error.UnsupportedKey, // an RSA key
        else => |e| return e,
    };
    return if (is(block.label, "EC PRIVATE KEY")) parseSec1(contents) else parsePkcs8(contents);
}

/// Writes PKCS#8 version 1, as libcrypto does. The caller wipes the buffer.
pub fn writePkcs8(w: *der.Writer, key: *const KeyPair) der.Writer.Error!void {
    const info = try w.open(Tag.sequence);
    try w.unsigned("\x00");
    try writeAlgorithm(w, key.*);
    const contents = try w.open(Tag.octet_string);
    switch (key.*) {
        .p256, .p384 => try writeEc(w, key, false),
        .ed25519 => {
            var secret: [signer.secret_len_max]u8 = undefined;
            defer std.crypto.secureZero(u8, &secret);
            try w.element(Tag.octet_string, key.secret(&secret));
        },
    }
    try w.close(contents);
    try w.close(info);
}

/// Writes an ECPrivateKey that names its curve. The caller wipes the buffer.
pub fn writeSec1(w: *der.Writer, key: *const KeyPair) (der.Writer.Error || error{UnsupportedKey})!void {
    if (key.* == .ed25519) return error.UnsupportedKey;
    return writeEc(w, key, true);
}

fn writeEc(w: *der.Writer, key: *const KeyPair, named: bool) der.Writer.Error!void {
    var secret: [signer.secret_len_max]u8 = undefined;
    defer std.crypto.secureZero(u8, &secret);
    var public: [signer.public_len_max]u8 = undefined;
    const fields = try w.open(Tag.sequence);
    try w.unsigned("\x01");
    try w.element(Tag.octet_string, key.secret(&secret));
    if (named) {
        const parameters = try w.open(Tag.constructed(0));
        try w.element(Tag.object_identifier, curveOid(key.*));
        try w.close(parameters);
    }
    const wrapped = try w.open(Tag.constructed(1));
    try w.wholeBytes(key.public(&public));
    try w.close(wrapped);
    try w.close(fields);
}

/// The key as a `PRIVATE KEY` block. The caller wipes `out`.
pub fn toPem(key: *const KeyPair, out: []u8) error{NoSpaceLeft}![]const u8 {
    var buffer: [private_len_max]u8 = undefined;
    defer std.crypto.secureZero(u8, &buffer);
    var w: der.Writer = .init(&buffer);
    try writePkcs8(&w, key);
    errdefer std.crypto.secureZero(u8, out);
    return pem.encode(out, "PRIVATE KEY", w.written());
}

const testing = std.testing;

fn expectSame(a: *const KeyPair, b: *const KeyPair) !void {
    var secrets: [2][signer.secret_len_max]u8 = undefined;
    try testing.expectEqual(std.meta.activeTag(a.*), std.meta.activeTag(b.*));
    try testing.expectEqualSlices(u8, a.secret(&secrets[0]), b.secret(&secrets[1]));
}

test "private keys round trip as PKCS#8, SEC 1 and PEM, and sign" {
    const verify = @import("verify.zig");
    for (std.enums.values(signer.Kind)) |kind| {
        var key: KeyPair = try .generate(testing.io, kind);
        defer key.deinit();
        var text: [1024]u8 = undefined;
        var again = try fromPem(try toPem(&key, &text));
        defer again.deinit();
        try expectSame(&key, &again);

        var buffer: [512]u8 = undefined;
        var w: der.Writer = .init(&buffer);
        if (kind == .ed25519) {
            try testing.expectError(error.UnsupportedKey, writeSec1(&w, &key));
        } else {
            try writeSec1(&w, &key);
            var sec1 = try fromPem(try pem.encode(&text, "EC PRIVATE KEY", w.written()));
            defer sec1.deinit();
            try expectSame(&key, &sec1);
        }

        w = .init(&buffer);
        try writePublic(&w, &key);
        try (try PublicKey.parse(w.written())).check();
        var signature: [signer.signature_len_max]u8 = undefined;
        const sig = try key.sign("message", &signature);
        try verify.verify(key.algorithm(), w.written(), "message", sig);
        try testing.expectError(error.BadSignature, verify.verify(key.algorithm(), w.written(), "massage", sig));
        // Another key's algorithm.
        const other: verify.Algorithm = if (kind == .ed25519) .ecdsa_sha256 else .ed25519;
        try testing.expectError(error.UnsupportedSignature, verify.verify(other, w.written(), "message", sig));
    }
}

test "scalars out of range and public keys of another pair are refused" {
    const zero: [48]u8 = @splat(0);
    const ones: [48]u8 = @splat(0xff);
    try testing.expectError(error.InvalidKey, KeyPair.fromSecret(.p256, zero[0..32]));
    try testing.expectError(error.InvalidKey, KeyPair.fromSecret(.p256, ones[0..32]));
    try testing.expectError(error.InvalidKey, KeyPair.fromSecret(.p256, ones[0..31]));
    try testing.expectError(error.InvalidKey, KeyPair.fromSecret(.p384, &zero));
    try testing.expectError(error.InvalidKey, KeyPair.fromSecret(.p384, &ones));

    var buffer: [512]u8 = undefined;
    for ([_]signer.Kind{ .p256, .p384 }) |kind| {
        const key: KeyPair = try .fromSecret(kind, @as([48]u8, @splat(5))[0..kind.secretLen()]);
        var w: der.Writer = .init(&buffer);
        try writePkcs8(&w, &key);
        // The last byte belongs to the public key.
        buffer[w.len - 1] ^= 1;
        try testing.expectError(error.InvalidKey, parsePkcs8(w.written()));
        buffer[w.len - 1] ^= 1;
        _ = try parsePkcs8(w.written());
        for (0..w.len) |cut| try testing.expectError(error.Malformed, parsePkcs8(buffer[0..cut]));
    }
}

/// An attribute whose value is `depth` sequences inside each other.
fn nested(comptime depth: u8) []const u8 {
    var value: []const u8 = "";
    for (0..depth) |_| value = "\x30" ++ [_]u8{value.len} ++ value;
    return "\x30" ++ [_]u8{value.len + 7} ++ "\x06\x03\x2a\x03\x04\x31" ++ [_]u8{value.len} ++ value;
}

test "attributes of a private key are optional and well-formed" {
    const head = "\x02\x01\x00\x30\x05\x06\x03" ++ oid.ed25519 ++ "\x04\x22\x04\x20" ++ @as([32]u8, @splat(7));
    const good = "\x30\x09\x06\x03\x2a\x03\x04\x31\x02\x05\x00";
    for ([_]struct { []const u8, bool }{
        .{ "", true },                                                  .{ good, true },
        .{ "\xff", false },                                             .{ "\x05\x00", false },
        .{ "\x30\x05\x06\x03\x2a\x03\x04", false },                     .{ "\x30\x07\x06\x03\x2a\x03\x04\x31\x00", false },
        .{ "\x30\x08\x06\x03\x2a\x03\x04\x31\x01\x05", false },
        // A value that holds others, whole and with a damaged one.
                .{ "\x30\x0b\x06\x03\x2a\x03\x04\x31\x04\x30\x02\x05\x00", true },
        .{ "\x30\x0a\x06\x03\x2a\x03\x04\x31\x03\x30\x01\xff", false }, .{ comptime nested(15), true },
        .{ comptime nested(16), false },
    }) |case| {
        var buffer: [128]u8 = undefined;
        var w: der.Writer = .init(&buffer);
        const outer = try w.open(Tag.sequence);
        try w.bytes(head);
        try w.element(Tag.constructed(0), case[0]);
        try w.close(outer);
        if (case[1]) {
            var key = try parsePkcs8(w.written());
            key.deinit();
        } else try testing.expectError(error.Malformed, parsePkcs8(w.written()));
    }
}

test "RSA keys have 2048 to 8192 bits, not only whole bytes" {
    var modulus: [1025]u8 = @splat(0xff);
    for ([_]usize{ 2047, 2048, 2049, 2052, 3071, 8191, 8192, 8193 }) |size| {
        const length = (size + 7) / 8;
        modulus[0] = @as(u8, 0xff) >> @intCast(length * 8 - size);
        var contents: [1100]u8 = undefined;
        var w: der.Writer = .init(&contents);
        const numbers = try w.open(Tag.sequence);
        try w.unsigned(modulus[0..length]);
        try w.unsigned("\x01\x00\x01");
        try w.close(numbers);
        var buffer: [1200]u8 = undefined;
        var info: der.Writer = .init(&buffer);
        const outer = try info.open(Tag.sequence);
        try info.bytes("\x30\x0d\x06\x09" ++ oid.rsa_encryption ++ "\x05\x00");
        try info.wholeBytes(w.written());
        try info.close(outer);
        const key: PublicKey = try .parse(info.written());
        if (size < 2048 or size > 8192) {
            try testing.expectError(error.UnsupportedKey, key.check());
        } else {
            try testing.expectEqual(length, key.rsa.modulus.len);
            try key.check();
        }
    }
}

test "keys that are not supported have their own error" {
    // rsaEncryption and secp521r1 in PKCS#8.
    const rsa = "\x30\x14\x02\x01\x00\x30\x0d\x06\x09" ++ oid.rsa_encryption ++ "\x05\x00\x04\x00";
    try testing.expectError(error.UnsupportedKey, parsePkcs8(rsa));
    const p521 = "\x30\x17\x02\x01\x00\x30\x10\x06\x07" ++ oid.ec_public_key ++ "\x06\x05\x2b\x81\x04\x00\x23\x04\x00";
    try testing.expectError(error.UnsupportedKey, parsePkcs8(p521));
    const block = "-----BEGIN RSA PRIVATE KEY-----\nAAAA\n-----END RSA PRIVATE KEY-----\n";
    try testing.expectError(error.UnsupportedKey, fromPem(block));
    const encrypted = "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n";
    try testing.expectError(error.Encrypted, fromPem(encrypted));
}
