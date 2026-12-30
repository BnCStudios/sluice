//! Compares the Zig PKI with `packages/pki` on AWS-LC: what one makes the other
//! reads, and both decide alike over certificates whose signed part was damaged
//! and then signed again, so that the rules behind the signature are reached.

const std = @import("std");
const pki = @import("pki");
const builder = @import("builder.zig");
const certificate = @import("certificate.zig");
const csr = @import("csr.zig");
const der = @import("der.zig");
const extensions = @import("extensions.zig");
const key = @import("key.zig");
const mutate = @import("mutate.zig");
const names = @import("names.zig");
const path = @import("path.zig");
const pem = @import("pem.zig");
const signer = @import("signer.zig");

const x509 = pki.x509;
const c = x509.c;
const testing = std.testing;
const Certificate = certificate.Certificate;
const KeyUsage = extensions.KeyUsage;

fn i2d(cert: *c.X509, out: []u8) ![]const u8 {
    const length = c.i2d_X509(cert, null);
    if (length <= 0 or length > out.len) return error.EncodeFailed;
    var next: [*c]u8 = out.ptr;
    if (c.i2d_X509(cert, &next) != length) return error.EncodeFailed;
    return out[0..@intCast(length)];
}

/// Null unless `bytes` is exactly one certificate for libcrypto.
fn d2i(bytes: []const u8) ?*c.X509 {
    var next: [*c]const u8 = bytes.ptr;
    const cert = c.d2i_X509(null, &next, @intCast(bytes.len)) orelse {
        c.ERR_clear_error();
        return null;
    };
    if (next == bytes.ptr + bytes.len) return cert;
    c.X509_free(cert);
    return null;
}

/// libcrypto's decision on leaf, intermediate and root: X509_V_OK or the error.
/// -1 is a certificate it cannot read and -2 a name that does not match.
fn libcryptoVerify(chain: *const [3][]const u8, now: i64, host: ?[]const u8, usage: path.Usage) !c_int {
    var certs: [3]*c.X509 = undefined;
    for (chain, 0..) |bytes, i| certs[i] = d2i(bytes) orelse {
        for (certs[0..i]) |cert| c.X509_free(cert);
        return -1;
    };
    defer for (certs) |cert| c.X509_free(cert);
    defer c.ERR_clear_error();
    const untrusted = c.sk_X509_new_null() orelse return error.OutOfMemory;
    defer c.sk_X509_free(untrusted);
    if (c.sk_X509_push(untrusted, certs[1]) == 0) return error.OutOfMemory;
    const store = c.X509_STORE_new() orelse return error.OutOfMemory;
    defer c.X509_STORE_free(store);
    if (c.X509_STORE_add_cert(store, certs[2]) != 1) return error.OutOfMemory;
    _ = c.X509_STORE_set_flags(store, c.X509_V_FLAG_PARTIAL_CHAIN);
    const ctx = c.X509_STORE_CTX_new() orelse return error.OutOfMemory;
    defer c.X509_STORE_CTX_free(ctx);
    if (c.X509_STORE_CTX_init(ctx, store, certs[0], untrusted) != 1) return error.OutOfMemory;
    c.X509_STORE_CTX_set_time_posix(ctx, 0, now);
    if (c.X509_STORE_CTX_set_purpose(ctx, if (usage == .server_auth) c.X509_PURPOSE_SSL_SERVER else c.X509_PURPOSE_SSL_CLIENT) != 1) return error.PurposeFailed;
    if (c.X509_verify_cert(ctx) != 1) return c.X509_STORE_CTX_get_error(ctx);
    if (host) |name| {
        const flags = c.X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS;
        if (c.X509_check_host(certs[0], name.ptr, name.len, flags, null) != 1) return -2;
    }
    return c.X509_V_OK;
}

fn zigVerify(chain: *const [3][]const u8, now: i64, host: ?[]const u8, usage: path.Usage) !path.Verified {
    const leaf: Certificate = try .parse(chain[0]);
    const anchors = [_]Certificate{try .parse(chain[2])};
    return path.verify(testing.allocator, &leaf, chain[1..2], &anchors, &.{
        .profile = .private,
        .usage = usage,
        .now = now,
        .identity = if (host) |name| try .parse(name) else null,
    });
}

test "certificates, keys and requests of libcrypto are read here" {
    const now = std.Io.Clock.real.now(testing.io).toSeconds();
    var root = try x509.generateCa("root", null, 1, 3600);
    defer root.deinit();
    var inter = try x509.generateCa("inter", &root, 2, 3600);
    defer inter.deinit();
    var leaf = try x509.issueLeaf(&inter, "a.example.com", "DNS:a.example.com,IP:10.0.0.1,URI:spiffe://example/a", .both, 0x7fff_ffff_ffff_ffff, 3600);
    defer leaf.deinit();
    var buffers: [3][2048]u8 = undefined;
    const chain = [_][]const u8{ try i2d(leaf.cert, &buffers[0]), try i2d(inter.cert, &buffers[1]), try i2d(root.cert, &buffers[2]) };
    for ([_]path.Usage{ .server_auth, .client_auth }) |usage| _ = try zigVerify(&chain, now, "a.example.com", usage);
    _ = try zigVerify(&chain, now, "10.0.0.1", .server_auth);
    try testing.expectError(error.NameMismatch, zigVerify(&chain, now, "b.example.com", .server_auth));

    const cert: Certificate = try .parse(chain[0]);
    try testing.expectEqual(try x509.extractCertSerial(leaf.cert), try cert.serial64());
    try testing.expectEqual(try x509.extractCertNotAfterEpoch(leaf.cert), cert.not_after);
    try testing.expectEqual(try x509.computeCertSha256(leaf.cert), cert.sha256());
    try testing.expectEqual(try x509.computeSpkiSha256(leaf.cert), cert.spkiSha256());
    try testing.expectEqual(try x509.computeIssuerSha256(leaf.cert), cert.issuer.sha256());

    var text: [4096]u8 = undefined;
    defer std.crypto.secureZero(u8, &text);
    var pair = try key.fromPem(try x509.exportKeyPem(leaf.pkey, &text));
    defer pair.deinit();
    var spki: [128]u8 = undefined;
    var w: der.Writer = .init(&spki);
    try key.writePublic(&w, &pair);
    try testing.expectEqualSlices(u8, cert.spki, w.written());
    const block = try pem.only(try x509.exportCertPem(leaf.cert, &text), &.{"CERTIFICATE"});
    var decoded: [2048]u8 = undefined;
    try testing.expectEqualSlices(u8, chain[0], try block.decode(&decoded));

    for ([_][*:0]const u8{ "a.example.com", "a-name-of-more-than-sixty-four-characters.with.several-labels.example.com" }) |name| {
        var out: [1024]u8 = undefined;
        const made = try x509.generateCsrDer(name, &out);
        defer c.EVP_PKEY_free(made.pkey);
        const request: csr.Request = try .parse(out[0..made.der_len]);
        try request.verify();
        try testing.expect(request.ext.alternative_names.?.list.match(try .parse(std.mem.span(name))));
        try testing.expectEqual(std.mem.span(name).len > 64, request.subject.isEmpty());
    }
}

test "certificates, keys and requests made here are read by libcrypto" {
    const now = std.Io.Clock.real.now(testing.io).toSeconds();
    const root = try builder.generateCa(testing.io, "root", null, 1, now, 3600);
    const inter = try builder.generateCa(testing.io, "inter", &root, 2, now, 3600);
    for ([_]signer.Kind{ .p256, .p384, .ed25519 }) |kind| {
        var pair: signer.KeyPair = try .generate(testing.io, kind);
        defer pair.deinit();
        var spki_buffer: [128]u8 = undefined;
        var spki: der.Writer = .init(&spki_buffer);
        try key.writePublic(&spki, &pair);
        var buffer: [2048]u8 = undefined;
        const leaf = try builder.issue(&buffer, &.{
            .serial = "\xff\x01",
            .common_name = "a.example.com",
            .not_before = now - 60,
            .not_after = 2_600_000_000, // past 2049
            .key_usage = KeyUsage.digital_signature,
            .server_auth = true,
            .alternative_names = &.{ .{ .dns = "a.example.com" }, .{ .ip = "\x0a\x00\x00\x01" } },
        }, spki.written(), &inter.certificate(), &inter.key);
        try testing.expectEqual(c.X509_V_OK, try libcryptoVerify(&.{ leaf, inter.encoded(), root.encoded() }, now, "a.example.com", .server_auth));
        const cert = d2i(leaf) orelse return error.NotRead;
        defer c.X509_free(cert);
        try testing.expectEqual(0xff01, try x509.extractCertSerial(cert));
        try testing.expectEqual(2_600_000_000, try x509.extractCertNotAfterEpoch(cert));

        // The private key, by its public half.
        var secret: [256]u8 = undefined;
        defer std.crypto.secureZero(u8, &secret);
        var w: der.Writer = .init(&secret);
        try key.writePkcs8(&w, &pair);
        var next: [*c]const u8 = w.written().ptr;
        const pkey = c.d2i_AutoPrivateKey(null, &next, @intCast(w.written().len)) orelse return error.NotRead;
        defer c.EVP_PKEY_free(pkey);
        try testing.expectEqual(1, c.X509_check_private_key(cert, pkey));

        var out: [1024]u8 = undefined;
        const request = try builder.request(&out, "a.example.com", &pair);
        next = request.ptr;
        const req = c.d2i_X509_REQ(null, &next, @intCast(request.len)) orelse return error.NotRead;
        defer c.X509_REQ_free(req);
        try testing.expectEqual(1, c.X509_REQ_verify(req, pkey));
    }
}

/// `original` with each `from` in its signed part replaced, and signed again.
fn respell(original: []const u8, comptime from: []const u8, comptime to: *const [from.len]u8, issuer_key: *const signer.KeyPair, out: []u8) ![]const u8 {
    const cert: Certificate = try .parse(original);
    var body: [2048]u8 = undefined;
    try testing.expect(std.mem.replace(u8, cert.signed.body, from, to, &body) != 0);
    const signed = body[0..cert.signed.body.len];
    var signature: [signer.signature_len_max]u8 = undefined;
    var w: der.Writer = .init(out);
    const outer = try w.open(der.Tag.sequence);
    try w.bytes(signed);
    try w.bytes(cert.signed.algorithm);
    try w.wholeBytes(try issuer_key.sign(signed, &signature));
    try w.close(outer);
    return w.written();
}

test "both accept characters that a PrintableString may not have" {
    const now = std.Io.Clock.real.now(testing.io).toSeconds();
    const root = try builder.generateCa(testing.io, "root", null, 1, now, 3600);
    const inter = try builder.generateCa(testing.io, "inter", &root, 2, now, 3600);
    var pair: signer.KeyPair = try .generate(testing.io, .p256);
    defer pair.deinit();
    var spki_buffer: [128]u8 = undefined;
    var spki: der.Writer = .init(&spki_buffer);
    try key.writePublic(&spki, &pair);
    var buffer: [2048]u8 = undefined;
    const leaf = try builder.issue(&buffer, &.{
        .serial = "\x03",
        .common_name = "a.test",
        .not_before = now - 60,
        .not_after = now + 3600,
        .key_usage = KeyUsage.digital_signature,
        .server_auth = true,
        .alternative_names = &.{.{ .dns = "b.test" }},
    }, spki.written(), &inter.certificate(), &inter.key);
    inline for (.{ "\x13\x05in@er", "\x13\x05in*er" }, .{ "\x13\x06a@test", "\x13\x06*.test" }) |ca_name, leaf_name| {
        var ca_out: [2048]u8 = undefined;
        var renamed: [2048]u8 = undefined;
        var leaf_out: [2048]u8 = undefined;
        const ca = try respell(inter.encoded(), "\x0c\x05inter", ca_name, &root.key, &ca_out);
        const under = try respell(leaf, "\x0c\x05inter", ca_name, &inter.key, &renamed);
        const last = try respell(under, "\x0c\x06a.test", leaf_name, &inter.key, &leaf_out);
        const chain = [_][]const u8{ last, ca, root.encoded() };
        try testing.expectEqual(c.X509_V_OK, try libcryptoVerify(&chain, now, "b.test", .server_auth));
        _ = try zigVerify(&chain, now, "b.test", .server_auth);
    }
}

/// `original` with its signed part damaged and signed again.
fn damage(random: std.Random, original: *const Certificate, issuer_key: *const signer.KeyPair, out: []u8) ![]const u8 {
    var body: [2048]u8 = undefined;
    @memcpy(body[0..original.signed.body.len], original.signed.body);
    const n = mutate.bytes(random, &body, original.signed.body.len);
    var signature: [signer.signature_len_max]u8 = undefined;
    var w: der.Writer = .init(out);
    const outer = try w.open(der.Tag.sequence);
    try w.bytes(body[0..n]);
    try w.bytes(original.signed.algorithm);
    try w.wholeBytes(try issuer_key.sign(body[0..n], &signature));
    try w.close(outer);
    return w.written();
}

test "both decide alike on damaged certificates with good signatures" {
    const now = 1_800_000_000;
    const host = "a.example.com";
    var keys: [3]signer.KeyPair = undefined;
    for (&keys, 1..) |*pair, i| pair.* = try .fromSecret(.p256, &@as([32]u8, @splat(@intCast(i))));
    var spki_buffers: [3][128]u8 = undefined;
    var spkis: [3][]const u8 = undefined;
    for (&keys, &spki_buffers, &spkis) |*pair, *buffer, *spki| {
        var w: der.Writer = .init(buffer);
        try key.writePublic(&w, pair);
        spki.* = w.written();
    }
    var template: builder.Template = .{
        .serial = "\x01",
        .common_name = "root",
        .not_before = now - 1000,
        .not_after = now + 1000,
        .ca = .{ .path_len = 1 },
        .key_usage = KeyUsage.key_cert_sign,
        .permitted = &.{ .{ .dns = "example.com" }, .{ .ip = "\x0a\x00\x00\x00\xff\x00\x00\x00" } },
        .excluded = &.{ .{ .dns = "bad.example.com" }, .{ .ip = "\x0a\x09\x00\x00\xff\xff\x00\x00" } },
    };
    var buffers: [4][2048]u8 = undefined;
    const root: Certificate = try .parse(try builder.issue(&buffers[2], &template, spkis[2], null, &keys[2]));
    template.common_name = "inter";
    template.ca = .{ .path_len = 0 };
    template.server_auth = true;
    template.excluded = &.{};
    const inter: Certificate = try .parse(try builder.issue(&buffers[1], &template, spkis[1], &root, &keys[2]));
    const leaf: Certificate = try .parse(try builder.issue(&buffers[0], &.{
        .serial = "\x03",
        .common_name = host,
        .not_before = now - 1000,
        .not_after = now + 1000,
        .key_usage = KeyUsage.digital_signature,
        .server_auth = true,
        .alternative_names = &.{ .{ .dns = host }, .{ .dns = "*.w.example.com" }, .{ .ip = "\x0a\x01\x02\x03" } },
        .extra = .{ .id = "\x2a\x03\x04", .critical = false, .value = "\x05\x00" },
    }, spkis[0], &inter, &keys[1]));
    const whole = [_]*const Certificate{ &leaf, &inter, &root };

    const undamaged = [_][]const u8{ leaf.der, inter.der, root.der };
    try testing.expectEqual(c.X509_V_OK, try libcryptoVerify(&undamaged, now, host, .server_auth));
    _ = try zigVerify(&undamaged, now, host, .server_auth);

    const rounds: usize = if (@import("builtin").mode == .debug) 1_000 else 20_000;
    var prng: std.Random.DefaultPrng = .init(0x5280);
    var both: usize = 0;
    var stricter: usize = 0;
    for (0..rounds) |i| {
        var chain = undamaged;
        const which = i % chain.len;
        chain[which] = try damage(prng.random(), whole[which], &keys[@min(which + 1, 2)], &buffers[3]);
        const theirs = try libcryptoVerify(&chain, now, host, .server_auth);
        if (zigVerify(&chain, now, host, .server_auth)) |_| {
            // Never more than libcrypto accepts.
            try testing.expectEqual(c.X509_V_OK, theirs);
            both += 1;
        } else |err| if (theirs == c.X509_V_OK) switch (err) {
            // What is refused here alone:
            error.Malformed, // DER that is not strict, forms RFC 5280 forbids
            error.UnknownIssuer, // names that differ in case or string type
            error.NameMismatch, // the common name is no substitute for a subjectAltName
            error.NameConstraintViolation, // a DNS entry that is no host name
            // The form of the profile.
            error.KeyIdentifierForm,
            error.NameConstraintForm,
            error.ExtendedKeyUsageMissing,
            error.ExtendedKeyUsageForm,
            error.SerialNumberZero,
            error.AlternativeNameForm,
            error.UnhandledCriticalExtension, // policy mappings and other restrictions that are not applied
            error.PathLengthExceeded, // the path length of the trust anchor itself
            => stricter += 1,
            else => return err,
        };
    }
    // Most damage breaks a chain. Over 20,000 rounds 2.4% are still accepted by
    // both and 1.6% are refused here alone.
    try testing.expect(both > rounds / 100 and stricter < rounds * 3 / 100);
}
