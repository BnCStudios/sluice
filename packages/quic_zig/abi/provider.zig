//! Packet protection by libcrypto, which picks AES instructions at run time
//! where std picks them when it is compiled.

const std = @import("std");
const c = @import("ngtcp2_c");
const crypto = @import("quic_zig").crypto;

const Suite = crypto.Suite;
const Error = crypto.Error;
const nonce_length = crypto.nonce_length;
const tag_length = crypto.tag_length;
const sample_length = crypto.sample_length;
const mask_length = crypto.mask_length;

pub const provider: crypto.Provider = .{ .ptr = @constCast(&{}), .vtable = &.{
    .createAead = createAead,
    .destroyAead = destroyAead,
    .seal = seal,
    .open = open,
    .createHeader = createHeader,
    .destroyHeader = destroyHeader,
    .mask = mask,
} };

fn createAead(_: *anyopaque, suite: Suite, key: []const u8) Error!*anyopaque {
    const aead = switch (suite) {
        .aes_128_gcm_sha256 => c.EVP_aead_aes_128_gcm(),
        .aes_256_gcm_sha384 => c.EVP_aead_aes_256_gcm(),
        .chacha20_poly1305_sha256 => c.EVP_aead_chacha20_poly1305(),
    };
    return c.EVP_AEAD_CTX_new(aead, key.ptr, key.len, tag_length) orelse {
        c.ERR_clear_error();
        return error.OutOfMemory;
    };
}

/// libcrypto wipes everything it frees.
fn destroyAead(_: *anyopaque, context: *anyopaque) void {
    c.EVP_AEAD_CTX_free(@ptrCast(@alignCast(context)));
}

fn seal(_: *anyopaque, context: *anyopaque, nonce: *const [nonce_length]u8, additional: []const u8, data: []u8, tag: *[tag_length]u8) Error!void {
    var written: usize = 0;
    if (c.EVP_AEAD_CTX_seal_scatter(@ptrCast(@alignCast(context)), data.ptr, tag, &written, tag.len, nonce, nonce.len, data.ptr, data.len, null, 0, additional.ptr, additional.len) != 1 or
        written != tag.len)
    {
        c.ERR_clear_error();
        return error.CryptoFailed;
    }
}

fn open(_: *anyopaque, context: *anyopaque, nonce: *const [nonce_length]u8, additional: []const u8, data: []u8, tag: *const [tag_length]u8) bool {
    if (c.EVP_AEAD_CTX_open_gather(@ptrCast(@alignCast(context)), data.ptr, nonce, nonce.len, data.ptr, data.len, tag, tag.len, additional.ptr, additional.len) == 1) return true;
    // Later TLS errors must not be mistaken for this one.
    c.ERR_clear_error();
    return false;
}

const Header = union(enum) { aes: c.AES_KEY, chacha20: [32]u8 };

fn createHeader(_: *anyopaque, suite: Suite, key: []const u8) Error!*anyopaque {
    const header = std.heap.c_allocator.create(Header) catch return error.OutOfMemory;
    if (suite == .chacha20_poly1305_sha256) {
        header.* = .{ .chacha20 = key[0..32].* };
        return header;
    }
    header.* = .{ .aes = undefined };
    if (c.AES_set_encrypt_key(key.ptr, @intCast(key.len * 8), &header.aes) != 0) {
        destroyHeader(undefined, header);
        return error.CryptoFailed;
    }
    return header;
}

fn destroyHeader(_: *anyopaque, context: *anyopaque) void {
    const header: *Header = @ptrCast(@alignCast(context));
    c.OPENSSL_cleanse(header, @sizeOf(Header));
    std.heap.c_allocator.destroy(header);
}

fn mask(_: *anyopaque, context: *anyopaque, sample: *const [sample_length]u8, out: *[mask_length]u8) Error!void {
    const header: *Header = @ptrCast(@alignCast(context));
    switch (header.*) {
        .aes => |*key| {
            var block: [sample_length]u8 = undefined;
            c.AES_encrypt(sample, &block, key);
            out.* = block[0..mask_length].*;
        },
        .chacha20 => |*key| {
            const zeros: [mask_length]u8 = @splat(0);
            c.CRYPTO_chacha_20(out, &zeros, zeros.len, key, sample[4..16], std.mem.readInt(u32, sample[0..4], .little));
        },
    }
}

test "libcrypto and std agree, and a changed packet is refused" {
    const key: [32]u8 = @splat(0x42);
    const nonce: [nonce_length]u8 = @splat(7);
    var sample: [sample_length]u8 = undefined;
    for (&sample, 0..) |*byte, i| byte.* = @truncate(i * 17);
    var plaintext: [300]u8 = undefined;
    for (&plaintext, 0..) |*byte, i| byte.* = @truncate(i *% 31);
    for (std.enums.values(Suite)) |suite| {
        const k = key[0..suite.keyLength()];
        var ours: crypto.Aead = try .init(provider, suite, k);
        defer ours.deinit();
        var theirs: crypto.Aead = try .init(null, suite, k);
        defer theirs.deinit();
        for ([_]usize{ 0, 1, 16, plaintext.len }) |length| {
            var a = plaintext;
            var b = plaintext;
            var tag_a: [tag_length]u8 = undefined;
            var tag_b: [tag_length]u8 = undefined;
            try ours.seal(&nonce, "header", a[0..length], &tag_a);
            try theirs.seal(&nonce, "header", b[0..length], &tag_b);
            try std.testing.expectEqualSlices(u8, &b, &a);
            try std.testing.expectEqualSlices(u8, &tag_b, &tag_a);
            try std.testing.expect(ours.open(&nonce, "header", a[0..length], &tag_a));
            try std.testing.expectEqualSlices(u8, &plaintext, &a);
            try std.testing.expect(!ours.open(&nonce, "Header", b[0..length], &tag_b));
            try std.testing.expectEqual(0, c.ERR_peek_error());
        }
        var header: crypto.HeaderCipher = try .init(provider, suite, k);
        defer header.deinit();
        var expected: crypto.HeaderCipher = try .init(null, suite, k);
        defer expected.deinit();
        try std.testing.expectEqual(try expected.mask(&sample), try header.mask(&sample));
    }
}
