//! What the hardware kernels and the code that calls them agree on. The kernels
//! are separate objects built for a newer CPU, so everything passes by pointer:
//! vectors would travel in registers that the baseline side does not know.

const std = @import("std");
const builtin = @import("builtin");

pub const nonce_length = 12;
pub const tag_length = 16;
/// Blocks that one reduction in GHASH covers at most.
pub const power_count = 16;

pub const RoundKeys = extern struct {
    bytes: [15][16]u8 align(16),
    /// 10 for AES-128 and 14 for AES-256.
    rounds: u32,
};

pub const Key = extern struct {
    aes: RoundKeys,
    /// H^16 down to H^1, in the form that the kernel multiplies with.
    powers: [power_count][16]u8 align(16),
    /// Both halves of each power added up, for Karatsuba multiplication.
    folded: [power_count][16]u8 align(16),
};

pub const ExpandFn = fn (key: *Key, bytes: [*]const u8, length: usize) callconv(.c) void;
pub const BlockFn = fn (keys: *const RoundKeys, in: *const [16]u8, out: *[16]u8) callconv(.c) void;
/// `in` and `out` are the same memory or do not overlap. Decryption writes the
/// tag that the input should have had, which the caller compares.
pub const CryptFn = fn (
    key: *const Key,
    nonce: *const [nonce_length]u8,
    additional: [*]const u8,
    additional_length: usize,
    in: [*]const u8,
    out: [*]u8,
    length: usize,
    tag: *[tag_length]u8,
) callconv(.c) void;

pub const Name = enum { aesni, vaes, armv8 };

pub fn symbol(comptime name: Name, comptime function: []const u8) []const u8 {
    return "sluice_crypto_" ++ @tagName(name) ++ "_" ++ function;
}

pub fn Kernel(comptime name: Name) type {
    return struct {
        pub const expand = @extern(*const ExpandFn, .{ .name = symbol(name, "expand") });
        pub const block = @extern(*const BlockFn, .{ .name = symbol(name, "block") });
        pub const seal = @extern(*const CryptFn, .{ .name = symbol(name, "seal") });
        pub const open = @extern(*const CryptFn, .{ .name = symbol(name, "open") });
    };
}

/// The kernels that build.zig compiles for a target. Both sides use this list.
pub fn kernelsFor(arch: std.Target.Cpu.Arch) []const Name {
    return switch (arch) {
        .x86_64 => &.{ .aesni, .vaes },
        .aarch64 => &.{.armv8},
        else => &.{},
    };
}
