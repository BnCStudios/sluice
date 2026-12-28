//! X25519 and ML-KEM-768 by libcrypto.

const std = @import("std");
const c = @import("openssl_c");
const zig_tls = @import("zig_tls");

const Error = zig_tls.types.Error;
const X25519 = std.crypto.dh.X25519;
const MlKem768 = std.crypto.kem.ml_kem.MLKem768;
const public_length = MlKem768.PublicKey.encoded_length;
const ciphertext_length = MlKem768.ciphertext_length;

pub const provider: zig_tls.config.KeyExchangeProvider = .{
    .x25519PublicFn = x25519Public,
    .x25519Fn = x25519,
    .mlkemPublicFn = mlkemPublic,
    .encapsulateFn = encapsulate,
    .decapsulateFn = decapsulate,
};

fn x25519Public(secret: *const [32]u8, out: *[32]u8) void {
    c.X25519_public_from_private(out, secret);
}

fn x25519(secret: *const [32]u8, peer: *const [32]u8, out: *[32]u8) bool {
    return c.X25519(out, secret, peer) == 1;
}

/// libcrypto wipes the key when it is freed.
fn keyFromSeed(seed: *const [64]u8) Error!*c.EVP_PKEY {
    const ctx = c.EVP_PKEY_CTX_new_id(c.EVP_PKEY_KEM, null) orelse return error.OutOfMemory;
    defer c.EVP_PKEY_CTX_free(ctx);
    var key: ?*c.EVP_PKEY = null;
    var length: usize = seed.len;
    if (c.EVP_PKEY_CTX_kem_set_params(ctx, c.NID_MLKEM768) != 1 or c.EVP_PKEY_keygen_init(ctx) != 1 or
        c.EVP_PKEY_keygen_deterministic(ctx, &key, seed, &length) != 1) return error.InternalError;
    return key orelse error.InternalError;
}

fn mlkemPublic(seed: *const [64]u8, out: *[public_length]u8) Error!void {
    const key = try keyFromSeed(seed);
    defer c.EVP_PKEY_free(key);
    var length: usize = out.len;
    if (c.EVP_PKEY_get_raw_public_key(key, out, &length) != 1 or length != out.len) return error.InternalError;
}

fn encapsulate(public: *const [public_length]u8, seed: *const [32]u8, ciphertext: *[ciphertext_length]u8, shared: *[32]u8) Error!void {
    const key = c.EVP_PKEY_kem_new_raw_public_key(c.NID_MLKEM768, public, public.len) orelse return error.InternalError;
    defer c.EVP_PKEY_free(key);
    const ctx = c.EVP_PKEY_CTX_new(key, null) orelse return error.OutOfMemory;
    defer c.EVP_PKEY_CTX_free(ctx);
    var lengths: [3]usize = .{ ciphertext.len, shared.len, seed.len };
    if (c.EVP_PKEY_encapsulate_deterministic(ctx, ciphertext, &lengths[0], shared, &lengths[1], seed, &lengths[2]) != 1) {
        // All lengths are right, so it is the key. The engine reports that.
        c.ERR_clear_error();
        return error.BadKeyShare;
    }
}

fn decapsulate(seed: *const [64]u8, ciphertext: *const [ciphertext_length]u8, shared: *[32]u8) Error!void {
    const key = try keyFromSeed(seed);
    defer c.EVP_PKEY_free(key);
    const ctx = c.EVP_PKEY_CTX_new(key, null) orelse return error.OutOfMemory;
    defer c.EVP_PKEY_CTX_free(ctx);
    var length: usize = shared.len;
    if (c.EVP_PKEY_decapsulate(ctx, shared, &length, ciphertext, ciphertext.len) != 1) return error.InternalError;
}

test "libcrypto and std agree on X25519, and refuse the same peers" {
    var secret: [32]u8 = @splat(0);
    var peer: [32]u8 = @splat(9);
    var out: [32]u8 = undefined;
    // Every bit that clamping changes, and peers with the high bit set.
    for (0..200) |i| {
        secret[0] = @truncate(i);
        secret[31] = @truncate(i *% 37);
        provider.x25519PublicFn(&secret, &out);
        try std.testing.expectEqual(X25519.recoverPublicKey(secret), out);
        try std.testing.expect(provider.x25519Fn(&secret, &peer, &out));
        try std.testing.expectEqual(try X25519.scalarmult(secret, peer), out);
        peer = out;
        peer[31] ^= @as(u8, @truncate(i)) << 7;
    }
    for ([_]u8{ 0, 1 }) |low| {
        peer = @splat(0);
        peer[0] = low;
        try std.testing.expect(!provider.x25519Fn(&secret, &peer, &out));
        try std.testing.expectError(error.IdentityElement, X25519.scalarmult(secret, peer));
    }
}

test "libcrypto and std agree on ML-KEM, also for a wrong ciphertext and a key that is not reduced" {
    for (0..20) |i| {
        const seed: [64]u8 = @splat(@truncate(i));
        const more: [32]u8 = @splat(@truncate(i *% 91));
        const keys = try MlKem768.KeyPair.generateDeterministic(seed);
        var public: [public_length]u8 = undefined;
        try provider.mlkemPublicFn(&seed, &public);
        try std.testing.expectEqual(keys.public_key.toBytes(), public);

        const expected = keys.public_key.encapsDeterministic(&more);
        var ciphertext: [ciphertext_length]u8 = undefined;
        var shared: [32]u8 = undefined;
        try provider.encapsulateFn(&public, &more, &ciphertext, &shared);
        try std.testing.expectEqual(expected.ciphertext, ciphertext);
        try std.testing.expectEqual(expected.shared_secret, shared);
        try provider.decapsulateFn(&seed, &ciphertext, &shared);
        try std.testing.expectEqual(expected.shared_secret, shared);

        ciphertext[i * 50] ^= 1;
        try provider.decapsulateFn(&seed, &ciphertext, &shared);
        try std.testing.expectEqual(try keys.secret_key.decaps(&ciphertext), shared);

        // Twelve bits that are all set stand for 4095, above the modulus.
        public[i * 3 ..][0..3].* = @splat(0xff);
        try std.testing.expectError(error.BadKeyShare, provider.encapsulateFn(&public, &more, &ciphertext, &shared));
        try std.testing.expectError(error.NonCanonical, MlKem768.PublicKey.fromBytes(&public));
        try std.testing.expectEqual(0, c.ERR_peek_error());
    }
}
