//! The same operations by AWS-LC, for the comparison and the benchmark.

const std = @import("std");
const c = @import("openssl_c");
const crypto = @import("crypto_zig");

pub const Failed = error{AwsLcFailed};

pub fn check(result: anytype) Failed!void {
    if (result != 1) return error.AwsLcFailed;
}

pub const Aead = struct {
    context: *c.EVP_AEAD_CTX,

    pub fn init(algorithm: crypto.aead.Algorithm, key: []const u8) Failed!Aead {
        const method = switch (algorithm) {
            .aes_128_gcm => c.EVP_aead_aes_128_gcm(),
            .aes_256_gcm => c.EVP_aead_aes_256_gcm(),
            .chacha20_poly1305 => c.EVP_aead_chacha20_poly1305(),
        };
        return .{ .context = c.EVP_AEAD_CTX_new(method, key.ptr, key.len, 16) orelse return error.AwsLcFailed };
    }

    pub fn deinit(aead: Aead) void {
        c.EVP_AEAD_CTX_free(aead.context);
    }

    pub fn seal(aead: Aead, nonce: *const [12]u8, additional: []const u8, in: []const u8, out: []u8, tag: *[16]u8) Failed!void {
        var written: usize = 0;
        try check(c.EVP_AEAD_CTX_seal_scatter(aead.context, out.ptr, tag, &written, 16, nonce, 12, in.ptr, in.len, null, 0, additional.ptr, additional.len));
    }

    pub fn open(aead: Aead, nonce: *const [12]u8, additional: []const u8, in: []const u8, tag: *const [16]u8, out: []u8) Failed!void {
        if (c.EVP_AEAD_CTX_open_gather(aead.context, out.ptr, nonce, 12, in.ptr, in.len, tag, 16, additional.ptr, additional.len) == 1) return;
        c.ERR_clear_error();
        return error.AwsLcFailed;
    }
};

/// AWS-LC wipes the key when it is freed.
pub fn mlkemKey(seed: *const [64]u8) Failed!*c.EVP_PKEY {
    const context = c.EVP_PKEY_CTX_new_id(c.EVP_PKEY_KEM, null) orelse return error.AwsLcFailed;
    defer c.EVP_PKEY_CTX_free(context);
    var key: ?*c.EVP_PKEY = null;
    var length: usize = seed.len;
    try check(c.EVP_PKEY_CTX_kem_set_params(context, c.NID_MLKEM768));
    try check(c.EVP_PKEY_keygen_init(context));
    try check(c.EVP_PKEY_keygen_deterministic(context, &key, seed, &length));
    return key orelse error.AwsLcFailed;
}

pub fn mlkemPublic(seed: *const [64]u8, out: *[crypto.kx.mlkem_public_length]u8) Failed!void {
    const key = try mlkemKey(seed);
    defer c.EVP_PKEY_free(key);
    var length: usize = out.len;
    try check(c.EVP_PKEY_get_raw_public_key(key, out, &length));
}

pub fn mlkemEncapsulate(public: *const [crypto.kx.mlkem_public_length]u8, seed: *const [32]u8, ciphertext: *[crypto.kx.mlkem_ciphertext_length]u8, shared: *[32]u8) Failed!void {
    const key = c.EVP_PKEY_kem_new_raw_public_key(c.NID_MLKEM768, public, public.len) orelse return error.AwsLcFailed;
    defer c.EVP_PKEY_free(key);
    const context = c.EVP_PKEY_CTX_new(key, null) orelse return error.AwsLcFailed;
    defer c.EVP_PKEY_CTX_free(context);
    var lengths: [3]usize = .{ ciphertext.len, shared.len, seed.len };
    if (c.EVP_PKEY_encapsulate_deterministic(context, ciphertext, &lengths[0], shared, &lengths[1], seed, &lengths[2]) == 1) return;
    c.ERR_clear_error();
    return error.AwsLcFailed;
}

pub fn mlkemDecapsulate(seed: *const [64]u8, ciphertext: *const [crypto.kx.mlkem_ciphertext_length]u8, shared: *[32]u8) Failed!void {
    const key = try mlkemKey(seed);
    defer c.EVP_PKEY_free(key);
    const context = c.EVP_PKEY_CTX_new(key, null) orelse return error.AwsLcFailed;
    defer c.EVP_PKEY_CTX_free(context);
    var length: usize = shared.len;
    try check(c.EVP_PKEY_decapsulate(context, shared, &length, ciphertext, ciphertext.len));
}

/// A private key with its public half.
pub fn privateKey(kind: crypto.sign.Kind, bytes: []const u8) Failed!*c.EVP_PKEY {
    if (kind == .ed25519) return c.EVP_PKEY_new_raw_private_key(c.EVP_PKEY_ED25519, null, bytes.ptr, bytes.len) orelse error.AwsLcFailed;
    const ec = c.EC_KEY_new_by_curve_name(if (kind == .p256) c.NID_X9_62_prime256v1 else c.NID_secp384r1) orelse return error.AwsLcFailed;
    defer c.EC_KEY_free(ec);
    const scalar = c.BN_bin2bn(bytes.ptr, bytes.len, null) orelse return error.AwsLcFailed;
    defer c.BN_clear_free(scalar);
    try check(c.EC_KEY_set_private_key(ec, scalar));
    const group = c.EC_KEY_get0_group(ec);
    const point = c.EC_POINT_new(group) orelse return error.AwsLcFailed;
    defer c.EC_POINT_free(point);
    try check(c.EC_POINT_mul(group, point, scalar, null, null, null));
    try check(c.EC_KEY_set_public_key(ec, point));
    const key = c.EVP_PKEY_new() orelse return error.AwsLcFailed;
    errdefer c.EVP_PKEY_free(key);
    try check(c.EVP_PKEY_set1_EC_KEY(key, ec));
    return key;
}

fn digest(hash: ?crypto.sign.Hash) ?*const c.EVP_MD {
    return switch (hash orelse return null) {
        .sha256 => c.EVP_sha256(),
        .sha384 => c.EVP_sha384(),
        .sha512 => c.EVP_sha512(),
    };
}

pub fn sign(key: *c.EVP_PKEY, hash: ?crypto.sign.Hash, message: []const u8, out: []u8) Failed!usize {
    const context = c.EVP_MD_CTX_new() orelse return error.AwsLcFailed;
    defer c.EVP_MD_CTX_free(context);
    var length: usize = out.len;
    try check(c.EVP_DigestSignInit(context, null, digest(hash), null, key));
    try check(c.EVP_DigestSign(context, out.ptr, &length, message.ptr, message.len));
    return length;
}

pub fn rsaKey(bits: c_int) Failed!*c.EVP_PKEY {
    const context = c.EVP_PKEY_CTX_new_id(c.EVP_PKEY_RSA, null) orelse return error.AwsLcFailed;
    defer c.EVP_PKEY_CTX_free(context);
    try check(c.EVP_PKEY_keygen_init(context));
    try check(c.EVP_PKEY_CTX_set_rsa_keygen_bits(context, bits));
    var key: ?*c.EVP_PKEY = null;
    try check(c.EVP_PKEY_keygen(context, &key));
    return key orelse error.AwsLcFailed;
}

/// PKCS#1 v1.5, or PSS with a salt as long as the hash.
pub fn signRsa(key: *c.EVP_PKEY, pss: bool, hash: crypto.sign.Hash, message: []const u8, out: []u8) Failed!usize {
    const context = c.EVP_MD_CTX_new() orelse return error.AwsLcFailed;
    defer c.EVP_MD_CTX_free(context);
    var key_context: ?*c.EVP_PKEY_CTX = null;
    var length: usize = out.len;
    try check(c.EVP_DigestSignInit(context, &key_context, digest(hash), null, key));
    if (pss) {
        try check(c.EVP_PKEY_CTX_set_rsa_padding(key_context, c.RSA_PKCS1_PSS_PADDING));
        try check(c.EVP_PKEY_CTX_set_rsa_pss_saltlen(key_context, -1));
    }
    try check(c.EVP_DigestSign(context, out.ptr, &length, message.ptr, message.len));
    return length;
}

pub fn verify(key: *c.EVP_PKEY, hash: ?crypto.sign.Hash, message: []const u8, signature: []const u8) Failed!void {
    const context = c.EVP_MD_CTX_new() orelse return error.AwsLcFailed;
    defer c.EVP_MD_CTX_free(context);
    try check(c.EVP_DigestVerifyInit(context, null, digest(hash), null, key));
    if (c.EVP_DigestVerify(context, signature.ptr, signature.len, message.ptr, message.len) == 1) return;
    c.ERR_clear_error();
    return error.AwsLcFailed;
}
