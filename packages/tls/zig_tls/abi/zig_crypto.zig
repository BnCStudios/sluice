//! Hands `packages/crypto_zig` to the engine. Keys still arrive as libcrypto
//! objects, whose bytes are read out here. A key that the Zig code cannot use
//! is refused; libcrypto never signs or verifies in its place.

const std = @import("std");
const c = @import("openssl_c");
const crypto = @import("crypto_zig");
const zig_tls = @import("zig_tls");

const types = zig_tls.types;
const Error = types.Error;
const SignatureScheme = types.SignatureScheme;
const nonce_length = types.limits.nonce;
const tag_length = types.limits.aead_tag;
const mlkem_public_length = crypto.kx.mlkem_public_length;
const mlkem_ciphertext_length = crypto.kx.mlkem_ciphertext_length;

const gpa = std.heap.c_allocator;

pub const fillRandom = crypto.random.fill;
pub const hasAesHardware = crypto.cpu.hasAesHardware;

pub const aead: zig_tls.config.AeadProvider = .{
    .ptr = @constCast(&{}),
    .createFn = create,
    .destroyFn = destroy,
    .sealFn = seal,
    .openFn = open,
};

fn cast(context: *anyopaque) *crypto.aead.Aead {
    return @ptrCast(@alignCast(context));
}

fn create(_: *anyopaque, algorithm: types.AeadAlgorithm, key: []const u8) Error!*anyopaque {
    const context = try gpa.create(crypto.aead.Aead);
    errdefer gpa.destroy(context);
    context.init(switch (algorithm) {
        .aes_128_gcm => .aes_128_gcm,
        .aes_256_gcm => .aes_256_gcm,
        .chacha20_poly1305 => .chacha20_poly1305,
    }, key) catch return error.InternalError;
    return context;
}

fn destroy(_: *anyopaque, context: *anyopaque) void {
    cast(context).deinit();
    gpa.destroy(cast(context));
}

fn seal(_: *anyopaque, context: *anyopaque, nonce: *const [nonce_length]u8, additional: []const u8, plaintext: []const u8, ciphertext: []u8, tag: *[tag_length]u8) Error!void {
    cast(context).seal(nonce, additional, plaintext, ciphertext, tag) catch return error.InternalError;
}

fn open(_: *anyopaque, context: *anyopaque, nonce: *const [nonce_length]u8, additional: []const u8, ciphertext: []const u8, tag: *const [tag_length]u8, plaintext: []u8) Error!void {
    cast(context).open(nonce, additional, ciphertext, tag, plaintext) catch |err| return switch (err) {
        error.AuthenticationFailed => error.BadRecordMac,
        else => error.InternalError,
    };
}

pub const kx: zig_tls.config.KeyExchangeProvider = .{
    .x25519PublicFn = crypto.kx.x25519Public,
    .x25519Fn = x25519,
    .mlkemPublicFn = mlkemPublic,
    .encapsulateFn = encapsulate,
    .decapsulateFn = decapsulate,
};

fn x25519(secret: *const [32]u8, peer: *const [32]u8, out: *[32]u8) bool {
    crypto.kx.x25519(secret, peer, out) catch return false;
    return true;
}

fn mlkemPublic(seed: *const [64]u8, out: *[mlkem_public_length]u8) Error!void {
    crypto.kx.mlkemPublic(seed, out);
}

fn encapsulate(public: *const [mlkem_public_length]u8, seed: *const [32]u8, ciphertext: *[mlkem_ciphertext_length]u8, shared: *[32]u8) Error!void {
    crypto.kx.mlkemEncapsulate(public, seed, ciphertext, shared) catch return error.BadKeyShare;
}

fn decapsulate(seed: *const [64]u8, ciphertext: *const [mlkem_ciphertext_length]u8, shared: *[32]u8) Error!void {
    crypto.kx.mlkemDecapsulate(seed, ciphertext, shared);
}

/// libcrypto lets a caller wrap an EC key without a curve, or none at all, and
/// then reads through the null pointer.
fn groupOf(key: *const c.EVP_PKEY) error{BadPrivateKey}!*const c.EC_GROUP {
    const ec = c.EVP_PKEY_get0_EC_KEY(key) orelse return error.BadPrivateKey;
    return c.EC_KEY_get0_group(ec) orelse error.BadPrivateKey;
}

/// `error.Unsupported` for RSA, P-521 and anything else without Zig code, and
/// `error.BadPrivateKey` for a key object without a usable private half.
fn load(key: *const c.EVP_PKEY) error{ Unsupported, BadPrivateKey }!crypto.sign.PrivateKey {
    var bytes: [48]u8 = undefined;
    defer std.crypto.secureZero(u8, &bytes);
    const kind: crypto.sign.Kind, const length: usize = switch (c.EVP_PKEY_id(key)) {
        c.EVP_PKEY_ED25519 => .{ .ed25519, 32 },
        c.EVP_PKEY_EC => switch (c.EC_GROUP_get_curve_name(try groupOf(key))) {
            c.NID_X9_62_prime256v1 => .{ .p256, 32 },
            c.NID_secp384r1 => .{ .p384, 48 },
            else => return error.Unsupported,
        },
        else => return error.Unsupported,
    };
    errdefer c.ERR_clear_error();
    if (kind == .ed25519) {
        var written = length;
        if (c.EVP_PKEY_get_raw_private_key(key, &bytes, &written) != 1 or written != length) return error.BadPrivateKey;
    } else {
        const scalar = c.EC_KEY_get0_private_key(c.EVP_PKEY_get0_EC_KEY(key)) orelse return error.BadPrivateKey;
        if (c.BN_bn2bin_padded(&bytes, length, scalar) != 1) return error.BadPrivateKey;
    }
    return crypto.sign.PrivateKey.init(kind, bytes[0..length]) catch error.BadPrivateKey;
}

/// Whether `sign` will take this key, so that a wrong one fails when it is
/// configured and not in the first handshake.
pub fn checkPrivateKey(key: *const c.EVP_PKEY) error{ Unsupported, BadPrivateKey }!void {
    var loaded = try load(key);
    loaded.deinit();
}

/// Reads the key anew each time, which costs little except for Ed25519, where
/// it takes about as long as signing.
pub fn sign(key: *const c.EVP_PKEY, scheme: SignatureScheme, message: []const u8, out: []u8) Error!usize {
    var loaded = load(key) catch return error.InternalError;
    defer loaded.deinit();
    const hash: ?crypto.sign.Hash = switch (scheme) {
        .ecdsa_secp256r1_sha256 => .sha256,
        .ecdsa_secp384r1_sha384 => .sha384,
        // `load` takes no P-521 key, so this is TLS 1.2 with a smaller curve.
        .ecdsa_secp521r1_sha512 => .sha512,
        .ed25519 => null,
        else => return error.InternalError,
    };
    return loaded.sign(hash, message, out) catch error.InternalError;
}

pub fn verify(scheme: SignatureScheme, tls13: bool, leaf: []const u8, message: []const u8, sig: []const u8) Error!void {
    if (tls13) return zig_tls.signature.verify(scheme, leaf, message, sig);
    return zig_tls.signature.verifyTls12(scheme, leaf, message, sig);
}

test "the providers do what std does, and refuse what is changed" {
    const key: [32]u8 = @splat(0x42);
    const nonce: [nonce_length]u8 = @splat(7);
    var plaintext: [300]u8 = undefined;
    for (&plaintext, 0..) |*byte, i| byte.* = @truncate(i *% 31);
    for (std.enums.values(types.AeadAlgorithm)) |algorithm| {
        const context = try aead.createFn(aead.ptr, algorithm, key[0..algorithm.keyLength()]);
        defer aead.destroyFn(aead.ptr, context);
        try std.testing.expectError(error.InternalError, aead.createFn(aead.ptr, algorithm, key[0 .. algorithm.keyLength() - 1]));
        var expected: [300]u8 = undefined;
        var expected_tag: [tag_length]u8 = undefined;
        try zig_tls.aead.seal(algorithm, &key, nonce, "ad", &plaintext, &expected, &expected_tag);
        var buffer = plaintext;
        var tag: [tag_length]u8 = undefined;
        try aead.sealFn(aead.ptr, context, &nonce, "ad", &buffer, &buffer, &tag);
        try std.testing.expectEqualSlices(u8, &expected, &buffer);
        try std.testing.expectEqual(expected_tag, tag);
        try aead.openFn(aead.ptr, context, &nonce, "ad", &buffer, &tag, &buffer);
        try std.testing.expectEqualSlices(u8, &plaintext, &buffer);
        tag[15] ^= 1;
        try std.testing.expectError(error.BadRecordMac, aead.openFn(aead.ptr, context, &nonce, "ad", &expected, &tag, &buffer));
    }
    var out: [32]u8 = undefined;
    try std.testing.expect(!kx.x25519Fn(&key, &@as([32]u8, @splat(0)), &out));
    var public: [mlkem_public_length]u8 = @splat(0xff);
    var ciphertext: [mlkem_ciphertext_length]u8 = undefined;
    try std.testing.expectError(error.BadKeyShare, kx.encapsulateFn(&public, &key, &ciphertext, &out));
}
