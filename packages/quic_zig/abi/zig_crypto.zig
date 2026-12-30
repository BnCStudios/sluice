//! Packet protection by `packages/crypto_zig`.

const std = @import("std");
const zig = @import("crypto_zig");
const crypto = @import("quic_zig").crypto;

const Suite = crypto.Suite;
const Error = crypto.Error;
const nonce_length = crypto.nonce_length;
const tag_length = crypto.tag_length;
const Aead = zig.aead.Aead;
const Header = zig.aead.Header;

const gpa = std.heap.c_allocator;

pub const fillRandom = zig.random.fill;

pub const provider: crypto.Provider = .{ .ptr = @constCast(&{}), .vtable = &.{
    .createAead = Context(Aead).create,
    .destroyAead = Context(Aead).destroy,
    .seal = seal,
    .open = open,
    .createHeader = Context(Header).create,
    .destroyHeader = Context(Header).destroy,
    .mask = mask,
} };

fn Context(comptime T: type) type {
    return struct {
        fn of(context: *anyopaque) *T {
            return @ptrCast(@alignCast(context));
        }

        fn create(_: *anyopaque, suite: Suite, key: []const u8) Error!*anyopaque {
            const context = try gpa.create(T);
            errdefer gpa.destroy(context);
            context.init(switch (suite) {
                .aes_128_gcm_sha256 => .aes_128_gcm,
                .aes_256_gcm_sha384 => .aes_256_gcm,
                .chacha20_poly1305_sha256 => .chacha20_poly1305,
            }, key) catch return error.CryptoFailed;
            return context;
        }

        fn destroy(_: *anyopaque, context: *anyopaque) void {
            of(context).deinit();
            gpa.destroy(of(context));
        }
    };
}

fn seal(_: *anyopaque, context: *anyopaque, nonce: *const [nonce_length]u8, additional: []const u8, data: []u8, tag: *[tag_length]u8) Error!void {
    Context(Aead).of(context).seal(nonce, additional, data, data, tag) catch return error.CryptoFailed;
}

fn open(_: *anyopaque, context: *anyopaque, nonce: *const [nonce_length]u8, additional: []const u8, data: []u8, tag: *const [tag_length]u8) bool {
    Context(Aead).of(context).open(nonce, additional, data, tag, data) catch return false;
    return true;
}

fn mask(_: *anyopaque, context: *anyopaque, sample: *const [crypto.sample_length]u8, out: *[crypto.mask_length]u8) Error!void {
    Context(Header).of(context).mask(sample, out);
}
