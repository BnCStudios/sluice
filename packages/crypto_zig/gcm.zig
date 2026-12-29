//! AES-128-GCM and AES-256-GCM, and the single AES block that masks QUIC
//! headers, on the implementation that `cpu.zig` picks. A key is expanded once
//! and then used for any number of messages.

const std = @import("std");
const builtin = @import("builtin");
const abi = @import("abi.zig");
const cpu = @import("cpu.zig");
const aes_soft = @import("aes_soft.zig");

const Ghash = std.crypto.onetimeauth.Ghash;

pub const Implementation = cpu.Implementation;
pub const nonce_length = abi.nonce_length;
pub const tag_length = abi.tag_length;

/// The 32-bit block counter starts at 2 (NIST SP 800-38D section 5.2.1.1).
const text_max = 16 * ((1 << 32) - 2);

pub const Error = error{InvalidLength};
pub const OpenError = error{ InvalidLength, AuthenticationFailed };

/// The hardware kernel of an implementation, or null if this build has none.
fn KernelOf(comptime implementation: Implementation) ?type {
    if (implementation == .software) return null;
    const name = @field(abi.Name, @tagName(implementation));
    const built = std.mem.findScalar(abi.Name, abi.kernelsFor(builtin.cpu.arch), name) != null;
    return if (built) abi.Kernel(name) else null;
}

/// Holds a key, so `init` writes it in place and `deinit` wipes it.
pub const Key = struct {
    implementation: Implementation,
    state: union {
        software: Software,
        hardware: abi.Key,
    },

    /// `bytes` has 16 or 32 bytes.
    pub fn init(key: *Key, bytes: []const u8) Error!void {
        return key.initFor(cpu.best(), bytes) catch |err| switch (err) {
            error.Unsupported => unreachable,
            else => |e| e,
        };
    }

    /// For tests, which compare the implementations that this CPU can run.
    pub fn initFor(key: *Key, implementation: Implementation, bytes: []const u8) (Error || error{Unsupported})!void {
        if (bytes.len != 16 and bytes.len != 32) return error.InvalidLength;
        if (!cpu.supports(implementation)) return error.Unsupported;
        key.implementation = implementation;
        switch (implementation) {
            .software => {
                key.state = .{ .software = undefined };
                key.state.software.init(bytes);
            },
            inline else => |i| if (comptime KernelOf(i)) |kernel| {
                key.state = .{ .hardware = undefined };
                kernel.expand(&key.state.hardware, bytes.ptr, bytes.len);
            } else unreachable,
        }
    }

    pub fn deinit(key: *Key) void {
        std.crypto.secureZero(u8, std.mem.asBytes(key));
    }

    /// `ciphertext` is as long as `plaintext` and either the same memory or
    /// apart from it.
    pub fn seal(key: *const Key, nonce: *const [nonce_length]u8, additional: []const u8, plaintext: []const u8, ciphertext: []u8, tag: *[tag_length]u8) Error!void {
        try checkLengths(plaintext, ciphertext);
        switch (key.implementation) {
            .software => key.state.software.crypt(.seal, nonce, additional, plaintext, ciphertext, tag),
            inline else => |i| if (comptime KernelOf(i)) |kernel|
                kernel.seal(&key.state.hardware, nonce, additional.ptr, additional.len, plaintext.ptr, ciphertext.ptr, plaintext.len, tag)
            else
                unreachable,
        }
    }

    /// If the tag is wrong, `plaintext` is all zeros. The kernels decrypt
    /// while they authenticate, so until this returns the memory may hold text
    /// that did not verify, as with AWS-LC.
    pub fn open(key: *const Key, nonce: *const [nonce_length]u8, additional: []const u8, ciphertext: []const u8, tag: *const [tag_length]u8, plaintext: []u8) OpenError!void {
        try checkLengths(ciphertext, plaintext);
        var expected: [tag_length]u8 = undefined;
        defer std.crypto.secureZero(u8, &expected);
        switch (key.implementation) {
            .software => key.state.software.crypt(.open, nonce, additional, ciphertext, plaintext, &expected),
            inline else => |i| if (comptime KernelOf(i)) |kernel|
                kernel.open(&key.state.hardware, nonce, additional.ptr, additional.len, ciphertext.ptr, plaintext.ptr, ciphertext.len, &expected)
            else
                unreachable,
        }
        if (tagsMatch(&expected, tag)) return;
        std.crypto.secureZero(u8, plaintext);
        return error.AuthenticationFailed;
    }
};

fn checkLengths(in: []const u8, out: []const u8) Error!void {
    if (in.len != out.len or in.len > text_max) return error.InvalidLength;
}

/// In constant time: how many bytes match would help to forge a tag.
pub fn tagsMatch(a: *const [tag_length]u8, b: *const [tag_length]u8) bool {
    return std.crypto.timing_safe.eql([tag_length]u8, a.*, b.*);
}

/// AES without a mode, for QUIC header protection (RFC 9001 section 5.4.3).
pub const HeaderKey = struct {
    implementation: Implementation,
    state: union {
        software: aes_soft.Schedule,
        hardware: abi.RoundKeys,
    },

    /// `bytes` has 16 or 32 bytes.
    pub fn init(key: *HeaderKey, bytes: []const u8) Error!void {
        return key.initFor(cpu.best(), bytes) catch |err| switch (err) {
            error.Unsupported => unreachable,
            else => |e| e,
        };
    }

    /// For tests, like `Key.initFor`.
    pub fn initFor(key: *HeaderKey, implementation: Implementation, bytes: []const u8) (Error || error{Unsupported})!void {
        if (bytes.len != 16 and bytes.len != 32) return error.InvalidLength;
        if (!cpu.supports(implementation)) return error.Unsupported;
        key.implementation = implementation;
        switch (implementation) {
            .software => {
                key.state = .{ .software = undefined };
                key.state.software.init(bytes);
            },
            inline else => |i| if (comptime KernelOf(i)) |kernel| {
                var full: abi.Key = undefined;
                defer std.crypto.secureZero(u8, std.mem.asBytes(&full));
                kernel.expand(&full, bytes.ptr, bytes.len);
                key.state = .{ .hardware = full.aes };
            } else unreachable,
        }
    }

    pub fn deinit(key: *HeaderKey) void {
        std.crypto.secureZero(u8, std.mem.asBytes(key));
    }

    pub fn encrypt(key: *const HeaderKey, in: *const [16]u8, out: *[16]u8) void {
        switch (key.implementation) {
            .software => key.state.software.encryptBlock(in, out),
            inline else => |i| if (comptime KernelOf(i)) |kernel|
                kernel.block(&key.state.hardware, in, out)
            else
                unreachable,
        }
    }
};

const Software = struct {
    aes: aes_soft.Schedule,
    /// std's GHASH, which multiplies integers with holes between the bits:
    /// constant time wherever the CPU's 64-bit multiplication is.
    hash: Ghash,

    fn init(key: *Software, bytes: []const u8) void {
        key.aes.init(bytes);
        var h: [16]u8 = @splat(0);
        defer std.crypto.secureZero(u8, &h);
        key.aes.encryptBlock(&h, &h);
        key.hash = .init(&h);
    }

    fn crypt(key: *const Software, comptime direction: enum { seal, open }, nonce: *const [nonce_length]u8, additional: []const u8, in: []const u8, out: []u8, tag: *[tag_length]u8) void {
        // `final` wipes this copy.
        var hash = key.hash;
        hash.update(additional);
        hash.pad();
        if (direction == .open) hash.update(in);

        var counters: [aes_soft.batch_length]u8 = undefined;
        defer std.crypto.secureZero(u8, &counters);
        var mask: [16]u8 = undefined;
        // The first block of the first batch masks the tag.
        var used: usize = 16;
        var counter: u32 = 1;
        fillCounters(&counters, nonce, &counter);
        key.aes.encrypt(&counters);
        mask = counters[0..16].*;
        var done: usize = 0;
        while (done < in.len) {
            if (used == counters.len) {
                fillCounters(&counters, nonce, &counter);
                key.aes.encrypt(&counters);
                used = 0;
            }
            const count = @min(in.len - done, counters.len - used);
            for (out[done..][0..count], in[done..][0..count], counters[used..][0..count]) |*o, i, k| o.* = i ^ k;
            done += count;
            used += count;
        }

        if (direction == .seal) hash.update(out);
        hash.pad();
        var lengths: [16]u8 = undefined;
        std.mem.writeInt(u64, lengths[0..8], @as(u64, additional.len) * 8, .big);
        std.mem.writeInt(u64, lengths[8..16], @as(u64, in.len) * 8, .big);
        hash.update(&lengths);
        hash.final(tag);
        for (tag, mask) |*t, m| t.* ^= m;
    }

    fn fillCounters(blocks: *[aes_soft.batch_length]u8, nonce: *const [nonce_length]u8, counter: *u32) void {
        for (0..aes_soft.batch) |i| {
            blocks[16 * i ..][0..12].* = nonce.*;
            std.mem.writeInt(u32, blocks[16 * i + 12 ..][0..4], counter.*, .big);
            counter.* +%= 1;
        }
    }
};
