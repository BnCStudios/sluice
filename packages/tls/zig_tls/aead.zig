//! The three AEADs behind one runtime switch. Both operations may work in
//! place: input and output are either the same slice or do not overlap.

const std = @import("std");
const types = @import("types.zig");

const AeadAlgorithm = types.AeadAlgorithm;
const Error = types.Error;

const Aes128Gcm = std.crypto.aead.aes_gcm.Aes128Gcm;
const Aes256Gcm = std.crypto.aead.aes_gcm.Aes256Gcm;
const ChaCha20Poly1305 = std.crypto.aead.chacha_poly.ChaCha20Poly1305;

pub const tag_length = types.limits.aead_tag;
pub const nonce_length = types.limits.nonce;
pub const key_length_max = 32;

comptime {
    for ([_]type{ Aes128Gcm, Aes256Gcm, ChaCha20Poly1305 }) |A| {
        std.debug.assert(A.tag_length == tag_length and A.nonce_length == nonce_length);
        std.debug.assert(A.key_length <= key_length_max);
    }
}

/// A faster or better hardened AEAD than std's, supplied by the caller. It
/// sees keys and nonces but decides neither: those stay with the record layer.
pub const Provider = struct {
    ptr: *anyopaque,
    /// Makes a context for one key and one direction. `key` has exactly
    /// `algorithm.keyLength()` bytes and is wiped after the call.
    createFn: *const fn (ptr: *anyopaque, algorithm: AeadAlgorithm, key: []const u8) Error!*anyopaque,
    /// Wipes and frees a context. Runs exactly once for each one created.
    destroyFn: *const fn (ptr: *anyopaque, context: *anyopaque) void,
    /// `ciphertext` is as long as `plaintext` and either the same memory or
    /// apart from it. Any error ends the connection.
    sealFn: *const fn (ptr: *anyopaque, context: *anyopaque, nonce: *const [nonce_length]u8, additional: []const u8, plaintext: []const u8, ciphertext: []u8, tag: *[tag_length]u8) Error!void,
    /// Any error counts as `BadRecordMac`. Must not hand out `plaintext` that
    /// did not verify.
    openFn: *const fn (ptr: *anyopaque, context: *anyopaque, nonce: *const [nonce_length]u8, additional: []const u8, ciphertext: []const u8, tag: *const [tag_length]u8, plaintext: []u8) Error!void,
};

/// `key` holds the key in its first `algorithm.keyLength()` bytes.
/// Fails only on a length mismatch, which is a caller mistake.
pub fn seal(
    algorithm: AeadAlgorithm,
    key: *const [key_length_max]u8,
    nonce: [nonce_length]u8,
    additional: []const u8,
    plaintext: []const u8,
    ciphertext: []u8,
    tag: *[tag_length]u8,
) Error!void {
    if (ciphertext.len != plaintext.len) return error.InternalError;
    switch (algorithm) {
        inline else => |a| {
            const A = Implementation(a);
            A.encrypt(ciphertext, tag, plaintext, additional, nonce, key[0..A.key_length].*);
        },
    }
}

/// Nothing in `plaintext` may be used after an error.
pub fn open(
    algorithm: AeadAlgorithm,
    key: *const [key_length_max]u8,
    nonce: [nonce_length]u8,
    additional: []const u8,
    ciphertext: []const u8,
    tag: [tag_length]u8,
    plaintext: []u8,
) Error!void {
    if (ciphertext.len != plaintext.len) return error.InternalError;
    switch (algorithm) {
        inline else => |a| {
            const A = Implementation(a);
            A.decrypt(plaintext, ciphertext, tag, additional, nonce, key[0..A.key_length].*) catch
                return error.BadRecordMac;
        },
    }
}

fn Implementation(comptime algorithm: AeadAlgorithm) type {
    return switch (algorithm) {
        .aes_128_gcm => Aes128Gcm,
        .aes_256_gcm => Aes256Gcm,
        .chacha20_poly1305 => ChaCha20Poly1305,
    };
}

test "in-place and out-of-place results agree, and a changed input is refused" {
    const key: [key_length_max]u8 = @splat(0x42);
    const nonce: [nonce_length]u8 = @splat(7);
    var plaintext: [257]u8 = undefined;
    for (&plaintext, 0..) |*byte, i| byte.* = @truncate(i *% 31);
    for (std.enums.values(AeadAlgorithm)) |algorithm| {
        var apart: [plaintext.len]u8 = undefined;
        var apart_tag: [tag_length]u8 = undefined;
        try seal(algorithm, &key, nonce, "ad", &plaintext, &apart, &apart_tag);
        var buffer = plaintext;
        var tag: [tag_length]u8 = undefined;
        try seal(algorithm, &key, nonce, "ad", &buffer, &buffer, &tag);
        try std.testing.expectEqualSlices(u8, &apart, &buffer);
        try std.testing.expectEqualSlices(u8, &apart_tag, &tag);

        try open(algorithm, &key, nonce, "ad", &buffer, tag, &buffer);
        try std.testing.expectEqualSlices(u8, &plaintext, &buffer);
        try std.testing.expectError(error.BadRecordMac, open(algorithm, &key, nonce, "aD", &apart, tag, &buffer));
        try std.testing.expectError(error.InternalError, open(algorithm, &key, nonce, "ad", apart[1..], tag, &buffer));
        try std.testing.expectError(error.InternalError, seal(algorithm, &key, nonce, "ad", plaintext[1..], &buffer, &tag));
    }
}
