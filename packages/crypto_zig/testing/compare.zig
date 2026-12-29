//! What `-Dcrypto-backend=zig` uses against AWS-LC, on random input. Each test
//! prints its seed when it fails.

const std = @import("std");
const c = @import("openssl_c");
const crypto = @import("crypto_zig");
const zig_tls = @import("zig_tls");
const aws_lc = @import("aws_lc.zig");
const certificate = @import("certificate.zig");

const testing = std.testing;
const Implementation = crypto.gcm.Implementation;
const Scheme = zig_tls.types.SignatureScheme;

const Source = struct {
    prng: std.Random.DefaultPrng,

    fn init() Source {
        return .{ .prng = .init(testing.random_seed) };
    }

    fn array(source: *Source, comptime length: usize) [length]u8 {
        var out: [length]u8 = undefined;
        source.prng.random().bytes(&out);
        return out;
    }

    /// A random piece of `buffer`, often short, filled anew.
    fn slice(source: *Source, buffer: []u8) []u8 {
        const random = source.prng.random();
        const limit = if (random.boolean()) buffer.len else @min(buffer.len, 80);
        const start = random.uintAtMost(usize, @min(15, buffer.len - limit));
        const out = buffer[start..][0..random.uintAtMost(usize, limit)];
        random.bytes(out);
        return out;
    }

    fn below(source: *Source, limit: usize) usize {
        return source.prng.random().uintLessThan(usize, limit);
    }

    fn report(_: *const Source) void {
        std.debug.print("random seed {d}\n", .{testing.random_seed});
    }
};

const Sealer = struct {
    aead: crypto.aead.Aead,

    fn init(sealer: *Sealer, algorithm: crypto.aead.Algorithm, implementation: ?Implementation, key: []const u8) !void {
        if (implementation) |i| {
            sealer.aead = .{ .aes = undefined };
            try sealer.aead.aes.initFor(i, key);
        } else try sealer.aead.init(algorithm, key);
    }
};

fn compareAead(source: *Source, algorithm: crypto.aead.Algorithm, implementation: ?Implementation, rounds: usize) !void {
    var in_buffer: [5000]u8 = undefined;
    var ad_buffer: [600]u8 = undefined;
    var expected: [5000]u8 = undefined;
    var ours: [5000]u8 = undefined;
    for (0..rounds) |_| {
        const key_bytes = source.array(32);
        const key = key_bytes[0..algorithm.keyLength()];
        const nonce = source.array(12);
        const theirs: aws_lc.Aead = try .init(algorithm, key);
        defer theirs.deinit();
        var sealer: Sealer = undefined;
        try sealer.init(algorithm, implementation, key);
        defer sealer.aead.deinit();
        for (0..4) |_| {
            const in = source.slice(&in_buffer);
            const additional = source.slice(&ad_buffer);
            var tag: [16]u8 = undefined;
            var expected_tag: [16]u8 = undefined;
            try theirs.seal(&nonce, additional, in, expected[0..in.len], &expected_tag);
            const apart = ours[0..in.len];
            try sealer.aead.seal(&nonce, additional, in, apart, &tag);
            try testing.expectEqualSlices(u8, expected[0..in.len], apart);
            try testing.expectEqual(expected_tag, tag);
            try sealer.aead.open(&nonce, additional, apart, &tag, apart);
            try testing.expectEqualSlices(u8, in, apart);
            // In place, and then with one bit changed somewhere.
            try sealer.aead.seal(&nonce, additional, apart, apart, &tag);
            try testing.expectEqualSlices(u8, expected[0..in.len], apart);
            try testing.expectEqual(expected_tag, tag);
            const bit = @as(u8, 1) << @intCast(source.below(8));
            if (in.len != 0 and source.below(2) == 0) apart[source.below(in.len)] ^= bit else tag[source.below(16)] ^= bit;
            try testing.expectError(error.AwsLcFailed, theirs.open(&nonce, additional, apart, &tag, expected[0..in.len]));
            try testing.expectError(error.AuthenticationFailed, sealer.aead.open(&nonce, additional, apart, &tag, apart));
            try testing.expect(std.mem.allEqual(u8, apart, 0));
        }
    }
}

test "AWS-LC agrees with every AEAD on every implementation" {
    var source: Source = .init();
    errdefer source.report();
    for (std.enums.values(Implementation)) |implementation| {
        if (!crypto.cpu.supports(implementation)) continue;
        for ([_]crypto.aead.Algorithm{ .aes_128_gcm, .aes_256_gcm }) |algorithm| try compareAead(&source, algorithm, implementation, 500);
    }
    try compareAead(&source, .chacha20_poly1305, null, 500);
}

test "AWS-LC agrees with the header masks" {
    var source: Source = .init();
    errdefer source.report();
    for (0..2000) |i| {
        const key = source.array(32);
        const sample = source.array(16);
        const algorithm: crypto.aead.Algorithm = @fromBackingInt(@as(u2, @intCast(i % 3)));
        var header: crypto.aead.Header = undefined;
        try header.init(algorithm, key[0..algorithm.keyLength()]);
        defer header.deinit();
        var mask: [5]u8 = undefined;
        header.mask(&sample, &mask);
        var expected: [16]u8 = @splat(0);
        if (algorithm == .chacha20_poly1305) {
            c.CRYPTO_chacha_20(&expected, &expected, 5, &key, sample[4..16], std.mem.readInt(u32, sample[0..4], .little));
        } else {
            var schedule: c.AES_KEY = undefined;
            try testing.expectEqual(0, c.AES_set_encrypt_key(&key, @intCast(algorithm.keyLength() * 8), &schedule));
            c.AES_encrypt(&sample, &expected, &schedule);
        }
        try testing.expectEqualSlices(u8, expected[0..5], &mask);
    }
}

test "AWS-LC agrees with SHA-2, HMAC and HKDF" {
    var source: Source = .init();
    errdefer source.report();
    var message_buffer: [2000]u8 = undefined;
    var key_buffer: [300]u8 = undefined;
    inline for (.{ "Sha256", "Sha384", "Sha512" }, .{ c.EVP_sha256, c.EVP_sha384, c.EVP_sha512 }) |name, digest| {
        const Hash = @field(std.crypto.hash.sha2, name);
        const Hmac = std.crypto.auth.hmac.Hmac(Hash);
        const Hkdf = std.crypto.kdf.hkdf.Hkdf(Hmac);
        for (0..500) |_| {
            const message = source.slice(&message_buffer);
            const key = source.slice(&key_buffer);
            var ours: [Hash.digest_length]u8 = undefined;
            var theirs: [Hash.digest_length]u8 = undefined;
            Hash.hash(message, &ours, .{});
            try aws_lc.check(c.EVP_Digest(message.ptr, message.len, &theirs, null, digest(), null));
            try testing.expectEqual(theirs, ours);
            Hmac.create(&ours, message, key);
            try testing.expect(c.HMAC(digest(), key.ptr, key.len, message.ptr, message.len, &theirs, null) != null);
            try testing.expectEqual(theirs, ours);
            var long: [300]u8 = undefined;
            var expected: [300]u8 = undefined;
            const length = source.below(long.len + 1);
            const salt = source.array(32);
            Hkdf.expand(long[0..length], message, Hkdf.extract(&salt, key));
            try aws_lc.check(c.HKDF(&expected, length, digest(), key.ptr, key.len, &salt, salt.len, message.ptr, message.len));
            try testing.expectEqualSlices(u8, expected[0..length], long[0..length]);
        }
    }
}

test "AWS-LC agrees with X25519 and ML-KEM-768" {
    var source: Source = .init();
    errdefer source.report();
    for (0..300) |i| {
        const scalar = source.array(32);
        var peer = source.array(32);
        // Small values reach the points of small order.
        if (i % 4 == 0) @memset(peer[1..], 0);
        if (i % 8 == 0) peer[0] &= 1;
        var ours: [32]u8 = undefined;
        var theirs: [32]u8 = undefined;
        crypto.kx.x25519Public(&scalar, &ours);
        c.X25519_public_from_private(&theirs, &scalar);
        try testing.expectEqual(theirs, ours);
        if (c.X25519(&theirs, &scalar, &peer) == 1) {
            try crypto.kx.x25519(&scalar, &peer, &ours);
            try testing.expectEqual(theirs, ours);
        } else try testing.expectError(error.BadPublicKey, crypto.kx.x25519(&scalar, &peer, &ours));
    }
    for (0..200) |_| {
        const seed = source.array(64);
        const message = source.array(32);
        var public: [crypto.kx.mlkem_public_length]u8 = undefined;
        var expected_public: [crypto.kx.mlkem_public_length]u8 = undefined;
        crypto.kx.mlkemPublic(&seed, &public);
        try aws_lc.mlkemPublic(&seed, &expected_public);
        try testing.expectEqualSlices(u8, &expected_public, &public);
        var ciphertext: [crypto.kx.mlkem_ciphertext_length]u8 = undefined;
        var expected_ciphertext: [crypto.kx.mlkem_ciphertext_length]u8 = undefined;
        var ours: [32]u8 = undefined;
        var theirs: [32]u8 = undefined;
        try crypto.kx.mlkemEncapsulate(&public, &message, &ciphertext, &ours);
        try aws_lc.mlkemEncapsulate(&public, &message, &expected_ciphertext, &theirs);
        try testing.expectEqualSlices(u8, &expected_ciphertext, &ciphertext);
        try testing.expectEqual(theirs, ours);
        for (0..2) |_| {
            crypto.kx.mlkemDecapsulate(&seed, &ciphertext, &ours);
            try aws_lc.mlkemDecapsulate(&seed, &ciphertext, &theirs);
            try testing.expectEqual(theirs, ours);
            // The second time it is a wrong ciphertext.
            ciphertext[source.below(ciphertext.len)] ^= 4;
        }
        // Random bytes are not reduced about once in five numbers.
        source.prng.random().bytes(public[0..1152]);
        try testing.expectError(error.BadPublicKey, crypto.kx.mlkemEncapsulate(&public, &message, &ciphertext, &ours));
        try testing.expectError(error.AwsLcFailed, aws_lc.mlkemEncapsulate(&public, &message, &ciphertext, &theirs));
    }
}

/// Any value but zero and those above the order, which are rare enough.
fn scalarOf(source: *Source, kind: crypto.sign.Kind, buffer: *[48]u8) []const u8 {
    buffer.* = source.array(48);
    return buffer[0..if (kind == .p384) 48 else 32];
}

test "AWS-LC agrees with ECDH on P-256 and P-384" {
    var source: Source = .init();
    errdefer source.report();
    inline for (.{ .p256, .p384 }, .{ .secp256r1, .secp384r1 }, .{ 32, 48 }) |kind, group, length| for (0..60) |_| {
        var scalar_buffer: [48]u8 = undefined;
        var peer_buffer: [48]u8 = undefined;
        const scalar = scalarOf(&source, kind, &scalar_buffer);
        const own = try aws_lc.privateKey(kind, scalar);
        defer c.EVP_PKEY_free(own);
        const peer = try aws_lc.privateKey(kind, scalarOf(&source, kind, &peer_buffer));
        defer c.EVP_PKEY_free(peer);
        const point = c.EC_KEY_get0_public_key(c.EVP_PKEY_get0_EC_KEY(peer));
        var public: [97]u8 = undefined;
        const public_length = c.EC_POINT_point2oct(c.EC_KEY_get0_group(c.EVP_PKEY_get0_EC_KEY(peer)), point, c.POINT_CONVERSION_UNCOMPRESSED, &public, public.len, null);
        var expected: [length]u8 = undefined;
        try testing.expectEqual(length, c.ECDH_compute_key(&expected, length, point, c.EVP_PKEY_get0_EC_KEY(own), null));
        var pair: zig_tls.kx.KeyPair = .{ .group = group, .public = undefined, .public_length = 0, .secret = @splat(0), .provider = null };
        @memcpy(pair.secret[0..length], scalar);
        const shared = try pair.clientFinish(public[0..public_length]);
        try testing.expectEqualSlices(u8, &expected, shared.slice());
        public[1 + source.below(public_length - 1)] ^= 1;
        try testing.expectError(error.BadKeyShare, pair.clientFinish(public[0..public_length]));
    };
}

fn leafOf(key: *c.EVP_PKEY, buffer: *[4096]u8) ![]const u8 {
    var der: [*c]u8 = null;
    const length = c.i2d_PUBKEY(key, &der);
    if (length <= 0) return error.AwsLcFailed;
    defer c.OPENSSL_free(der);
    return certificate.wrap(der[0..@intCast(length)], buffer);
}

fn hashOf(scheme: Scheme) ?crypto.sign.Hash {
    return switch (scheme) {
        .ecdsa_secp256r1_sha256, .rsa_pkcs1_sha256, .rsa_pss_rsae_sha256 => .sha256,
        .ecdsa_secp384r1_sha384, .rsa_pkcs1_sha384, .rsa_pss_rsae_sha384 => .sha384,
        .rsa_pkcs1_sha512, .rsa_pss_rsae_sha512 => .sha512,
        else => null,
    };
}

/// The verifier takes `signature`, and neither changed one nor changed text.
fn expectVerifies(source: *Source, scheme: Scheme, leaf: []const u8, message: []const u8, signature: []u8) !void {
    try zig_tls.signature.verifyTls12(scheme, leaf, message, signature);
    var other: [301]u8 = undefined;
    @memcpy(other[0..message.len], message);
    other[message.len] = 0;
    try testing.expectError(error.DecryptError, zig_tls.signature.verifyTls12(scheme, leaf, other[0 .. message.len + 1], signature));
    signature[source.below(signature.len)] ^= @as(u8, 1) << @intCast(source.below(8));
    try testing.expectError(error.DecryptError, zig_tls.signature.verifyTls12(scheme, leaf, message, signature));
}

test "each side verifies what the other signed" {
    var source: Source = .init();
    errdefer source.report();
    var message_buffer: [300]u8 = undefined;
    var leaf_buffer: [4096]u8 = undefined;
    const Case = struct { kind: crypto.sign.Kind, scheme: Scheme };
    for ([_]Case{
        .{ .kind = .p256, .scheme = .ecdsa_secp256r1_sha256 },
        .{ .kind = .p256, .scheme = .ecdsa_secp384r1_sha384 },
        .{ .kind = .p384, .scheme = .ecdsa_secp384r1_sha384 },
        .{ .kind = .p384, .scheme = .ecdsa_secp256r1_sha256 },
        .{ .kind = .ed25519, .scheme = .ed25519 },
    }) |case| for (0..100) |_| {
        var scalar_buffer: [48]u8 = undefined;
        const scalar = scalarOf(&source, case.kind, &scalar_buffer);
        const theirs = try aws_lc.privateKey(case.kind, scalar);
        defer c.EVP_PKEY_free(theirs);
        var ours: crypto.sign.PrivateKey = try .init(case.kind, scalar);
        defer ours.deinit();
        const message = source.slice(&message_buffer);
        var signature: [crypto.sign.signature_length_max]u8 = undefined;
        const length = try ours.sign(hashOf(case.scheme), message, &signature);
        try aws_lc.verify(theirs, hashOf(case.scheme), message, signature[0..length]);
        const leaf = try leafOf(theirs, &leaf_buffer);
        try expectVerifies(&source, case.scheme, leaf, message, signature[0..length]);
        var second: [128]u8 = undefined;
        const second_length = try aws_lc.sign(theirs, hashOf(case.scheme), message, &second);
        try expectVerifies(&source, case.scheme, leaf, message, second[0..second_length]);
    };
}

test "RSA signatures by AWS-LC verify" {
    var source: Source = .init();
    errdefer source.report();
    var message_buffer: [300]u8 = undefined;
    var leaf_buffer: [4096]u8 = undefined;
    for ([_]c_int{ 2048, 3072 }) |bits| {
        const key = try aws_lc.rsaKey(bits);
        defer c.EVP_PKEY_free(key);
        const leaf = try leafOf(key, &leaf_buffer);
        for ([_]Scheme{
            .rsa_pkcs1_sha256,    .rsa_pkcs1_sha384,    .rsa_pkcs1_sha512,
            .rsa_pss_rsae_sha256, .rsa_pss_rsae_sha384, .rsa_pss_rsae_sha512,
        }) |scheme| for (0..20) |_| {
            const message = source.slice(&message_buffer);
            var signature: [512]u8 = undefined;
            const pss = switch (scheme) {
                .rsa_pss_rsae_sha256, .rsa_pss_rsae_sha384, .rsa_pss_rsae_sha512 => true,
                else => false,
            };
            const length = try aws_lc.signRsa(key, pss, hashOf(scheme).?, message, &signature);
            try expectVerifies(&source, scheme, leaf, message, signature[0..length]);
        };
    }
}
