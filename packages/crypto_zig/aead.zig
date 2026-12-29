//! The three AEADs of TLS 1.3 and QUIC, and QUIC's header masks. A context
//! holds one key; it is made once and then used for every record or packet.

const std = @import("std");
const gcm = @import("gcm.zig");

const ChaCha20Poly1305 = std.crypto.aead.chacha_poly.ChaCha20Poly1305;
const ChaCha20 = std.crypto.stream.chacha.ChaCha20IETF;

pub const tag_length = gcm.tag_length;
pub const nonce_length = gcm.nonce_length;
pub const sample_length = 16;
pub const mask_length = 5;

pub const Error = gcm.Error;
pub const OpenError = gcm.OpenError;

pub const Algorithm = enum {
    aes_128_gcm,
    aes_256_gcm,
    chacha20_poly1305,

    pub fn keyLength(algorithm: Algorithm) usize {
        return if (algorithm == .aes_128_gcm) 16 else 32;
    }
};

pub const Aead = union(enum) {
    aes: gcm.Key,
    /// std's, which has no data-dependent branch or lookup.
    chacha20: [32]u8,

    /// Writes the key in place, so that no copy of it is left behind.
    pub fn init(aead: *Aead, algorithm: Algorithm, key: []const u8) Error!void {
        if (key.len != algorithm.keyLength()) return error.InvalidLength;
        switch (algorithm) {
            .aes_128_gcm, .aes_256_gcm => {
                aead.* = .{ .aes = undefined };
                try aead.aes.init(key);
            },
            .chacha20_poly1305 => aead.* = .{ .chacha20 = key[0..32].* },
        }
    }

    pub fn deinit(aead: *Aead) void {
        std.crypto.secureZero(u8, std.mem.asBytes(aead));
    }

    /// `ciphertext` is as long as `plaintext` and either the same memory or
    /// apart from it.
    pub fn seal(aead: *const Aead, nonce: *const [nonce_length]u8, additional: []const u8, plaintext: []const u8, ciphertext: []u8, tag: *[tag_length]u8) Error!void {
        if (ciphertext.len != plaintext.len) return error.InvalidLength;
        switch (aead.*) {
            .aes => |*key| try key.seal(nonce, additional, plaintext, ciphertext, tag),
            .chacha20 => |*key| ChaCha20Poly1305.encrypt(ciphertext, tag, plaintext, additional, nonce.*, key.*),
        }
    }

    /// `plaintext` is all zeros after `error.AuthenticationFailed`.
    pub fn open(aead: *const Aead, nonce: *const [nonce_length]u8, additional: []const u8, ciphertext: []const u8, tag: *const [tag_length]u8, plaintext: []u8) OpenError!void {
        if (ciphertext.len != plaintext.len) return error.InvalidLength;
        switch (aead.*) {
            .aes => |*key| try key.open(nonce, additional, ciphertext, tag, plaintext),
            .chacha20 => |*key| ChaCha20Poly1305.decrypt(plaintext, ciphertext, tag.*, additional, nonce.*, key.*) catch {
                std.crypto.secureZero(u8, plaintext);
                return error.AuthenticationFailed;
            },
        }
    }
};

/// Header protection (RFC 9001 sections 5.4.3 and 5.4.4).
pub const Header = union(enum) {
    aes: gcm.HeaderKey,
    chacha20: [32]u8,

    pub fn init(header: *Header, algorithm: Algorithm, key: []const u8) Error!void {
        if (key.len != algorithm.keyLength()) return error.InvalidLength;
        switch (algorithm) {
            .aes_128_gcm, .aes_256_gcm => {
                header.* = .{ .aes = undefined };
                try header.aes.init(key);
            },
            .chacha20_poly1305 => header.* = .{ .chacha20 = key[0..32].* },
        }
    }

    pub fn deinit(header: *Header) void {
        std.crypto.secureZero(u8, std.mem.asBytes(header));
    }

    pub fn mask(header: *const Header, sample: *const [sample_length]u8, out: *[mask_length]u8) void {
        switch (header.*) {
            .aes => |*key| {
                var block: [16]u8 = undefined;
                key.encrypt(sample, &block);
                out.* = block[0..mask_length].*;
            },
            .chacha20 => |*key| ChaCha20.stream(out, std.mem.readInt(u32, sample[0..4], .little), key.*, sample[4..16].*),
        }
    }
};

test "the header masks of RFC 9001 appendix A" {
    const Case = struct { algorithm: Algorithm, key: []const u8, sample: []const u8, mask: []const u8 };
    for ([_]Case{
        .{ .algorithm = .aes_128_gcm, .key = "9f50449e04a0e810283a1e9933adedd2", .sample = "d1b1c98dd7689fb8ec11d242b123dc9b", .mask = "437b9aec36" },
        .{ .algorithm = .chacha20_poly1305, .key = "25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4", .sample = "5e5cd55c41f69080575d7999c25a5bfb", .mask = "aefefe7d03" },
    }) |case| {
        var bytes: [32]u8 = undefined;
        var sample: [sample_length]u8 = undefined;
        _ = try std.fmt.hexToBytes(&sample, case.sample);
        var header: Header = undefined;
        try header.init(case.algorithm, try std.fmt.hexToBytes(&bytes, case.key));
        defer header.deinit();
        var out: [mask_length]u8 = undefined;
        header.mask(&sample, &out);
        try std.testing.expectEqualStrings(case.mask, &std.fmt.bytesToHex(out, .lower));
    }
}

test "each AEAD works in place, and nothing comes out of changed input" {
    const bytes: [32]u8 = @splat(0x42);
    const nonce: [nonce_length]u8 = @splat(7);
    const text = "a message of more than one block, in place";
    for (std.enums.values(Algorithm)) |algorithm| {
        var aead: Aead = undefined;
        try std.testing.expectError(error.InvalidLength, aead.init(algorithm, bytes[0 .. algorithm.keyLength() - 1]));
        try aead.init(algorithm, bytes[0..algorithm.keyLength()]);
        var data = text.*;
        var tag: [tag_length]u8 = undefined;
        try aead.seal(&nonce, "ad", &data, &data, &tag);
        const sealed = data;
        try aead.open(&nonce, "ad", &data, &tag, &data);
        try std.testing.expectEqualStrings(text, &data);
        for (0..tag_length) |i| {
            var wrong = tag;
            wrong[i] ^= 1;
            data = sealed;
            try std.testing.expectError(error.AuthenticationFailed, aead.open(&nonce, "ad", &data, &wrong, &data));
            try std.testing.expect(std.mem.allEqual(u8, &data, 0));
        }
        aead.deinit();
        try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&aead), 0));
    }
}
