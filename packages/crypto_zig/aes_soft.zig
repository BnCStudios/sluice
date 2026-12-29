//! AES in constant time without AES instructions: bitsliced, so there is no
//! table and no branch that depends on a key or on data.
//!
//! std's software AES is bitsliced too, but only for the blocks. Its key
//! schedule indexes S-box tables, and `std.options.side_channels_mitigations`
//! (`medium` by default) only blurs which cache lines that touches. It also
//! expands the key again for every message.
//!
//! The data layout is that of BearSSL's aes_ct64 (Thomas Pornin), the S-box is
//! the circuit by Boyar and Peralta (eprint 2011/332).

const std = @import("std");
const builtin = @import("builtin");
const key_schedule = @import("key_schedule.zig");

/// Four blocks fill eight 64-bit words, so a vector of N words holds 4 N blocks.
const lanes = std.simd.suggestVectorLength(u64) orelse 1;
pub const batch = 4 * lanes;
pub const batch_length = 16 * batch;

fn Slices(comptime n: usize) type {
    return [8]@Vector(n, u64);
}

pub const Schedule = struct {
    keys: [15]Slices(1),
    rounds: u32,

    /// `key` has 16 or 32 bytes.
    pub fn init(schedule: *Schedule, key: []const u8) void {
        var words: [key_schedule.words_max]u32 = @splat(0);
        defer std.crypto.secureZero(u32, &words);
        schedule.* = .{ .keys = @splat(@splat(.{0})), .rounds = key_schedule.expand(key, &words, subWord) };
        for (schedule.keys[0 .. schedule.rounds + 1], 0..) |*slices, i| {
            const q = interleave(1, .{ .{words[4 * i]}, .{words[4 * i + 1]}, .{words[4 * i + 2]}, .{words[4 * i + 3]} });
            // The same round key for all four blocks.
            slices.* = .{ q[0], q[0], q[0], q[0], q[1], q[1], q[1], q[1] };
            transpose(1, slices);
        }
    }

    /// Encrypts a whole batch in place.
    pub fn encrypt(schedule: *const Schedule, blocks: *[batch_length]u8) void {
        schedule.encryptLanes(lanes, blocks);
    }

    pub fn encryptBlock(schedule: *const Schedule, in: *const [16]u8, out: *[16]u8) void {
        var blocks: [64]u8 = @splat(0);
        blocks[0..16].* = in.*;
        schedule.encryptLanes(1, &blocks);
        out.* = blocks[0..16].*;
    }

    fn encryptLanes(schedule: *const Schedule, comptime n: usize, blocks: *[64 * n]u8) void {
        // The loops over the lanes are unrolled, and AVX2 and AVX-512 have more.
        @setEvalBranchQuota(1000 + 1000 * n);
        var q = load(n, blocks);
        transpose(n, &q);
        addKey(n, &q, &schedule.keys[0]);
        for (schedule.keys[1..schedule.rounds]) |*key| {
            substitute(n, &q);
            shiftRows(n, &q);
            mixColumns(n, &q);
            addKey(n, &q, key);
        }
        substitute(n, &q);
        shiftRows(n, &q);
        addKey(n, &q, &schedule.keys[schedule.rounds]);
        transpose(n, &q);
        store(n, &q, blocks);
    }
};

inline fn subWord(word: u32) u32 {
    var q: Slices(1) = @splat(.{0});
    q[0] = .{word};
    transpose(1, &q);
    substitute(1, &q);
    transpose(1, &q);
    return @truncate(q[0][0]);
}

inline fn repeat(comptime n: usize, comptime value: u64) @Vector(n, u64) {
    return @splat(value);
}

inline fn left(comptime n: usize, v: @Vector(n, u64), comptime count: u6) @Vector(n, u64) {
    return v << @splat(count);
}

inline fn right(comptime n: usize, v: @Vector(n, u64), comptime count: u6) @Vector(n, u64) {
    return v >> @splat(count);
}

/// Spreads the bytes of one block's four words over two words, leaving room
/// for three more blocks.
inline fn interleave(comptime n: usize, words: [4]@Vector(n, u64)) [2]@Vector(n, u64) {
    var x = words;
    inline for (&x) |*v| {
        v.* = (v.* | left(n, v.*, 16)) & repeat(n, 0x0000ffff0000ffff);
        v.* = (v.* | left(n, v.*, 8)) & repeat(n, 0x00ff00ff00ff00ff);
    }
    return .{ x[0] | left(n, x[2], 8), x[1] | left(n, x[3], 8) };
}

inline fn deinterleave(comptime n: usize, q: [2]@Vector(n, u64)) [4]@Vector(n, u64) {
    const mask = repeat(n, 0x00ff00ff00ff00ff);
    var x: [4]@Vector(n, u64) = .{ q[0] & mask, q[1] & mask, right(n, q[0], 8) & mask, right(n, q[1], 8) & mask };
    inline for (&x) |*v| {
        v.* = (v.* | right(n, v.*, 8)) & repeat(n, 0x0000ffff0000ffff);
        v.* = (v.* | right(n, v.*, 16)) & repeat(n, 0x00000000ffffffff);
    }
    return x;
}

inline fn load(comptime n: usize, blocks: *const [64 * n]u8) Slices(n) {
    var q: Slices(n) = undefined;
    inline for (0..4) |i| {
        var words: [4][n]u64 = undefined;
        inline for (0..4) |w| {
            inline for (0..n) |lane| words[w][lane] = std.mem.readInt(u32, blocks[64 * lane + 16 * i + 4 * w ..][0..4], .little);
        }
        const pair = interleave(n, .{ words[0], words[1], words[2], words[3] });
        q[i] = pair[0];
        q[i + 4] = pair[1];
    }
    return q;
}

inline fn store(comptime n: usize, q: *const Slices(n), blocks: *[64 * n]u8) void {
    inline for (0..4) |i| {
        const words = deinterleave(n, .{ q[i], q[i + 4] });
        inline for (0..4) |w| {
            const values: [n]u64 = words[w];
            inline for (0..n) |lane| std.mem.writeInt(u32, blocks[64 * lane + 16 * i + 4 * w ..][0..4], @truncate(values[lane]), .little);
        }
    }
}

/// Swaps the bits of eight words with their positions. Its own inverse.
inline fn transpose(comptime n: usize, q: *Slices(n)) void {
    inline for ([_]struct { u6, u64 }{ .{ 1, 0x5555555555555555 }, .{ 2, 0x3333333333333333 }, .{ 4, 0x0f0f0f0f0f0f0f0f } }) |step| {
        const distance, const mask = step;
        inline for (0..8) |i| {
            if (i & distance == 0) {
                const a = q[i];
                const b = q[i + distance];
                q[i] = (a & repeat(n, mask)) | left(n, b & repeat(n, mask), distance);
                q[i + distance] = right(n, a & repeat(n, ~mask), distance) | (b & repeat(n, ~mask));
            }
        }
    }
}

inline fn addKey(comptime n: usize, q: *Slices(n), key: *const Slices(1)) void {
    inline for (q, key) |*word, k| word.* ^= @splat(k[0]);
}

inline fn shiftRows(comptime n: usize, q: *Slices(n)) void {
    inline for (q) |*word| {
        const x = word.*;
        word.* = (x & repeat(n, 0x000000000000ffff)) |
            right(n, x & repeat(n, 0x00000000fff00000), 4) | left(n, x & repeat(n, 0x00000000000f0000), 12) |
            right(n, x & repeat(n, 0x0000ff0000000000), 8) | left(n, x & repeat(n, 0x000000ff00000000), 8) |
            right(n, x & repeat(n, 0xf000000000000000), 12) | left(n, x & repeat(n, 0x0fff000000000000), 4);
    }
}

inline fn mixColumns(comptime n: usize, q: *Slices(n)) void {
    // Each byte plus the next one in its column.
    var sums: Slices(n) = undefined;
    var next: Slices(n) = undefined;
    inline for (q, &sums, &next) |x, *sum, *r| {
        r.* = right(n, x, 16) | left(n, x, 48);
        sum.* = x ^ r.*;
    }
    inline for (q, 0..) |*word, i| {
        const doubled = switch (i) {
            0 => sums[7],
            1, 3, 4 => sums[i - 1] ^ sums[7],
            else => sums[i - 1],
        };
        word.* = doubled ^ next[i] ^ right(n, sums[i], 32) ^ left(n, sums[i], 32);
    }
}

inline fn substitute(comptime n: usize, q: *Slices(n)) void {
    const x0, const x1, const x2, const x3, const x4, const x5, const x6, const x7 =
        .{ q[7], q[6], q[5], q[4], q[3], q[2], q[1], q[0] };

    const y14 = x3 ^ x5;
    const y13 = x0 ^ x6;
    const y9 = x0 ^ x3;
    const y8 = x0 ^ x5;
    const t0 = x1 ^ x2;
    const y1 = t0 ^ x7;
    const y4 = y1 ^ x3;
    const y12 = y13 ^ y14;
    const y2 = y1 ^ x0;
    const y5 = y1 ^ x6;
    const y3 = y5 ^ y8;
    const t1 = x4 ^ y12;
    const y15 = t1 ^ x5;
    const y20 = t1 ^ x1;
    const y6 = y15 ^ x7;
    const y10 = y15 ^ t0;
    const y11 = y20 ^ y9;
    const y7 = x7 ^ y11;
    const y17 = y10 ^ y11;
    const y19 = y10 ^ y8;
    const y16 = t0 ^ y11;
    const y21 = y13 ^ y16;
    const y18 = x0 ^ y16;

    const t2 = y12 & y15;
    const t4 = (y3 & y6) ^ t2;
    const t6 = (y4 & x7) ^ t2;
    const t7 = y13 & y16;
    const t9 = (y5 & y1) ^ t7;
    const t11 = (y2 & y7) ^ t7;
    const t12 = y9 & y11;
    const t14 = (y14 & y17) ^ t12;
    const t16 = (y8 & y10) ^ t12;
    const t21 = t4 ^ t14 ^ y20;
    const t22 = t6 ^ t16 ^ y19;
    const t23 = t9 ^ t14 ^ y21;
    const t24 = t11 ^ t16 ^ y18;

    const t25 = t21 ^ t22;
    const t26 = t21 & t23;
    const t27 = t24 ^ t26;
    const t29 = (t25 & t27) ^ t22;
    const t30 = t23 ^ t24;
    const t31 = t22 ^ t26;
    const t33 = (t31 & t30) ^ t24;
    const t34 = t23 ^ t33;
    const t35 = t27 ^ t33;
    const t36 = t24 & t35;
    const t37 = t36 ^ t34;
    const t38 = t27 ^ t36;
    const t40 = t25 ^ (t29 & t38);

    const t41 = t40 ^ t37;
    const t42 = t29 ^ t33;
    const t43 = t29 ^ t40;
    const t44 = t33 ^ t37;
    const t45 = t42 ^ t41;
    const z0 = t44 & y15;
    const z1 = t37 & y6;
    const z2 = t33 & x7;
    const z3 = t43 & y16;
    const z4 = t40 & y1;
    const z5 = t29 & y7;
    const z6 = t42 & y11;
    const z7 = t45 & y17;
    const z8 = t41 & y10;
    const z9 = t44 & y12;
    const z10 = t37 & y3;
    const z11 = t33 & y4;
    const z12 = t43 & y13;
    const z13 = t40 & y5;
    const z14 = t29 & y2;
    const z15 = t42 & y9;
    const z16 = t45 & y14;
    const z17 = t41 & y8;

    const t46 = z15 ^ z16;
    const t47 = z10 ^ z11;
    const t48 = z5 ^ z13;
    const t49 = z9 ^ z10;
    const t50 = z2 ^ z12;
    const t51 = z2 ^ z5;
    const t52 = z7 ^ z8;
    const t53 = z0 ^ z3;
    const t54 = z6 ^ z7;
    const t55 = z16 ^ z17;
    const t56 = z12 ^ t48;
    const t57 = t50 ^ t53;
    const t58 = z4 ^ t46;
    const t59 = z3 ^ t54;
    const t60 = t46 ^ t57;
    const t61 = z14 ^ t57;
    const t62 = t52 ^ t58;
    const t63 = t49 ^ t58;
    const t64 = z4 ^ t59;
    const t65 = t61 ^ t62;
    const t66 = z1 ^ t63;
    const t67 = t64 ^ t65;
    const s3 = t53 ^ t66;

    q.* = .{ t48 ^ ~t60, t56 ^ ~t62, t47 ^ t65, t51 ^ t66, s3, t55 ^ ~t67, t64 ^ ~s3, t59 ^ t63 };
}

test "AES-128 and AES-256 encrypt the blocks of FIPS 197" {
    var key: [32]u8 = undefined;
    for (&key, 0..) |*byte, i| byte.* = @intCast(i);
    var plain: [16]u8 = undefined;
    for (&plain, 0..) |*byte, i| byte.* = @intCast(i * 0x11);
    var schedule: Schedule = undefined;
    var out: [16]u8 = undefined;
    for ([_]usize{ 16, 32 }, [_][]const u8{ "69c4e0d86a7b0430d8cdb78070b4c55a", "8ea2b7ca516745bfeafc49904b496089" }) |length, expected| {
        schedule.init(key[0..length]);
        schedule.encryptBlock(&plain, &out);
        try std.testing.expectEqualStrings(expected, &std.fmt.bytesToHex(out, .lower));
    }
}

test "the S-box circuit and every position in a batch agree with std" {
    const aes = std.crypto.core.aes;
    var prng: std.Random.DefaultPrng = .init(1);
    for (0..300) |i| {
        var key: [32]u8 = undefined;
        prng.random().bytes(&key);
        // Every byte value goes through the key schedule too.
        key[31] = @truncate(i);
        inline for (.{ aes.Aes128, aes.Aes256 }) |Aes| {
            const length = Aes.key_bits / 8;
            var schedule: Schedule = undefined;
            schedule.init(key[32 - length ..]);
            const reference = Aes.initEnc(key[32 - length ..].*);
            var blocks: [batch_length]u8 = undefined;
            prng.random().bytes(&blocks);
            var expected: [batch_length]u8 = undefined;
            for (0..batch) |b| reference.encrypt(expected[16 * b ..][0..16], blocks[16 * b ..][0..16]);
            schedule.encrypt(&blocks);
            try std.testing.expectEqualSlices(u8, &expected, &blocks);
        }
    }
}
