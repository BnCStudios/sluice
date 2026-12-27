//! Record encryption by libcrypto, which picks AES instructions at run time
//! where std picks them when it is compiled.

const std = @import("std");
const c = @import("openssl_c");
const zig_tls = @import("zig_tls");

const types = zig_tls.types;
const Error = types.Error;
const nonce_length = types.limits.nonce;
const tag_length = types.limits.aead_tag;

pub const provider: zig_tls.config.AeadProvider = .{
    .ptr = @constCast(&{}),
    .createFn = create,
    .destroyFn = destroy,
    .sealFn = seal,
    .openFn = open,
};

fn create(_: *anyopaque, algorithm: types.AeadAlgorithm, key: []const u8) Error!*anyopaque {
    const aead = switch (algorithm) {
        .aes_128_gcm => c.EVP_aead_aes_128_gcm(),
        .aes_256_gcm => c.EVP_aead_aes_256_gcm(),
        .chacha20_poly1305 => c.EVP_aead_chacha20_poly1305(),
    } orelse return error.InternalError;
    if (c.EVP_AEAD_key_length(aead) != key.len or c.EVP_AEAD_nonce_length(aead) != nonce_length) return error.InternalError;
    return c.EVP_AEAD_CTX_new(aead, key.ptr, key.len, tag_length) orelse error.OutOfMemory;
}

/// libcrypto wipes everything it frees.
fn destroy(_: *anyopaque, context: *anyopaque) void {
    c.EVP_AEAD_CTX_free(@ptrCast(@alignCast(context)));
}

fn seal(_: *anyopaque, context: *anyopaque, nonce: *const [nonce_length]u8, additional: []const u8, plaintext: []const u8, ciphertext: []u8, tag: *[tag_length]u8) Error!void {
    if (ciphertext.len != plaintext.len) return error.InternalError;
    var written: usize = 0;
    if (c.EVP_AEAD_CTX_seal_scatter(@ptrCast(@alignCast(context)), ciphertext.ptr, tag, &written, tag.len, nonce, nonce.len, plaintext.ptr, plaintext.len, null, 0, additional.ptr, additional.len) != 1 or
        written != tag.len) return error.InternalError;
}

fn open(_: *anyopaque, context: *anyopaque, nonce: *const [nonce_length]u8, additional: []const u8, ciphertext: []const u8, tag: *const [tag_length]u8, plaintext: []u8) Error!void {
    if (ciphertext.len != plaintext.len) return error.InternalError;
    if (c.EVP_AEAD_CTX_open_gather(@ptrCast(@alignCast(context)), plaintext.ptr, nonce, nonce.len, ciphertext.ptr, ciphertext.len, tag, tag.len, additional.ptr, additional.len) == 1) return;
    // The engine reports a bad record; libcrypto's reason would come first.
    c.ERR_clear_error();
    return error.BadRecordMac;
}

test "libcrypto and std agree, and a changed input is refused" {
    const key: [32]u8 = @splat(0x42);
    const nonce: [nonce_length]u8 = @splat(7);
    var plaintext: [300]u8 = undefined;
    for (&plaintext, 0..) |*byte, i| byte.* = @truncate(i *% 31);
    for (std.enums.values(types.AeadAlgorithm)) |algorithm| {
        const context = try provider.createFn(provider.ptr, algorithm, key[0..algorithm.keyLength()]);
        defer provider.destroyFn(provider.ptr, context);
        try std.testing.expectError(error.InternalError, provider.createFn(provider.ptr, algorithm, key[0 .. algorithm.keyLength() - 1]));
        for ([_]usize{ 0, 1, 16, plaintext.len }) |length| {
            var expected = plaintext;
            var expected_tag: [tag_length]u8 = undefined;
            try zig_tls.aead.seal(algorithm, &key, nonce, "ad", plaintext[0..length], expected[0..length], &expected_tag);
            var buffer = plaintext;
            var tag: [tag_length]u8 = undefined;
            try provider.sealFn(provider.ptr, context, &nonce, "ad", buffer[0..length], buffer[0..length], &tag);
            try std.testing.expectEqualSlices(u8, &expected, &buffer);
            try std.testing.expectEqualSlices(u8, &expected_tag, &tag);
            try provider.openFn(provider.ptr, context, &nonce, "ad", buffer[0..length], &tag, buffer[0..length]);
            try std.testing.expectEqualSlices(u8, &plaintext, &buffer);

            tag[15] ^= 1;
            try std.testing.expectError(error.BadRecordMac, provider.openFn(provider.ptr, context, &nonce, "ad", expected[0..length], &tag, buffer[0..length]));
            try std.testing.expectEqual(0, c.ERR_peek_error());
        }
    }
}
