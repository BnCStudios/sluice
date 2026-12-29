//! AES-GCM on AES and carry-less multiplication instructions. build.zig
//! compiles this file once per kernel, each time as an object of its own with
//! the CPU features the kernel needs, and always with LLVM. Nothing here may
//! run before `cpu.zig` has seen those features. The object exports only its
//! four functions; see `abi.zig`.
//!
//! GHASH uses the reflected representation with H times x, eight or sixteen
//! blocks per reduction (Gueron and Kounavis, "Intel Carry-Less Multiplication
//! Instruction and its Usage for Computing the GCM Mode").

const std = @import("std");
const builtin = @import("builtin");
const abi = @import("abi.zig");
const key_schedule = @import("key_schedule.zig");

const Key = abi.Key;
const RoundKeys = abi.RoundKeys;

/// A failed safety check stops the process without pulling in std's printing.
pub const panic = std.debug.no_panic;

const x86 = builtin.cpu.arch == .x86_64;
const vex = x86 and builtin.cpu.has(.x86, .avx);
const name: abi.Name = if (!x86) .armv8 else if (vex) .vaes else .aesni;
/// Blocks per vector register.
const wide = if (name == .vaes) 2 else 1;
/// Three multiplications instead of four pay off where they are slow, which
/// they are on the CPUs that lack VAES.
const karatsuba = name == .aesni;

comptime {
    if (x86) {
        for ([_]std.Target.x86.Feature{ .aes, .pclmul, .ssse3, .sse4_1 }) |feature| std.debug.assert(builtin.cpu.has(.x86, feature));
        if (vex) for ([_]std.Target.x86.Feature{ .avx2, .vaes, .vpclmulqdq }) |feature| std.debug.assert(builtin.cpu.has(.x86, feature));
    } else {
        std.debug.assert(builtin.cpu.arch == .aarch64 and builtin.cpu.has(.aarch64, .aes));
    }
    @export(&expand, .{ .name = abi.symbol(name, "expand") });
    @export(&block, .{ .name = abi.symbol(name, "block") });
    @export(&seal, .{ .name = abi.symbol(name, "seal") });
    @export(&open, .{ .name = abi.symbol(name, "open") });
}

const Block = Ops(1).V;

/// The operations on `lanes` blocks in one register.
fn Ops(comptime lanes: usize) type {
    return struct {
        const V = @Vector(2 * lanes, u64);
        const Bytes = @Vector(16 * lanes, u8);
        const Words = @Vector(4 * lanes, u32);

        inline fn load(from: [*]const u8) V {
            return @bitCast(@as(Bytes, from[0 .. 16 * lanes].*));
        }

        inline fn store(to: [*]u8, v: V) void {
            to[0 .. 16 * lanes].* = @as(Bytes, @bitCast(v));
        }

        inline fn repeat(v: Block) V {
            return if (lanes == 1) v else @shuffle(u64, v, undefined, [4]i32{ 0, 1, 0, 1 });
        }

        inline fn reverse(v: V) V {
            comptime var order: [16 * lanes]i32 = undefined;
            comptime for (&order, 0..) |*from, i| {
                from.* = @intCast(i / 16 * 16 + 15 - i % 16);
            };
            return @bitCast(@shuffle(u8, @as(Bytes, @bitCast(v)), undefined, order));
        }

        inline fn swapHalves(v: V) V {
            return @shuffle(u64, v, undefined, if (lanes == 1) [2]i32{ 1, 0 } else [4]i32{ 1, 0, 3, 2 });
        }

        inline fn addKey(state: V, keys: *const RoundKeys) V {
            return if (x86) state ^ repeat(Ops(1).load(&keys.bytes[0])) else state;
        }

        /// Round `r` of 1 to `rounds - 1`. ARM adds the round key before the
        /// substitution, so it is one key behind.
        inline fn roundKey(keys: *const RoundKeys, r: usize) V {
            return repeat(Ops(1).load(&keys.bytes[if (x86) r else r - 1]));
        }

        inline fn round(state: V, key: V) V {
            if (vex) return asm ("vaesenc %[key], %[state], %[out]"
                : [out] "=x" (-> V),
                : [state] "x" (state),
                  [key] "x" (key),
            );
            if (x86) return asm ("aesenc %[key], %[out]"
                : [out] "=x" (-> V),
                : [state] "0" (state),
                  [key] "x" (key),
            );
            return asm (
                \\ aese %[out].16b, %[key].16b
                \\ aesmc %[out].16b, %[out].16b
                : [out] "=&w" (-> V),
                : [state] "0" (state),
                  [key] "w" (key),
            );
        }

        inline fn lastRound(state: V, keys: *const RoundKeys, comptime rounds: usize) V {
            const last = repeat(Ops(1).load(&keys.bytes[rounds]));
            if (vex) return asm ("vaesenclast %[key], %[state], %[out]"
                : [out] "=x" (-> V),
                : [state] "x" (state),
                  [key] "x" (last),
            );
            if (x86) return asm ("aesenclast %[key], %[out]"
                : [out] "=x" (-> V),
                : [state] "0" (state),
                  [key] "x" (last),
            );
            return last ^ asm ("aese %[out].16b, %[key].16b"
                : [out] "=&w" (-> V),
                : [state] "0" (state),
                  [key] "w" (roundKey(keys, rounds)),
            );
        }

        const Half = enum { low, high };

        /// Multiplies the same half of `a` and `b`.
        inline fn multiply(a: V, b: V, comptime half: Half) V {
            if (vex) return switch (half) {
                inline else => |h| asm ("vpclmulqdq $" ++ (if (h == .low) "0x00" else "0x11") ++ ", %[b], %[a], %[out]"
                    : [out] "=x" (-> V),
                    : [a] "x" (a),
                      [b] "x" (b),
                ),
            };
            if (x86) return switch (half) {
                inline else => |h| asm ("pclmulqdq $" ++ (if (h == .low) "0x00" else "0x11") ++ ", %[b], %[out]"
                    : [out] "=x" (-> V),
                    : [a] "0" (a),
                      [b] "x" (b),
                ),
            };
            return switch (half) {
                .low => asm ("pmull %[out].1q, %[a].1d, %[b].1d"
                    : [out] "=w" (-> V),
                    : [a] "w" (a),
                      [b] "w" (b),
                ),
                .high => asm ("pmull2 %[out].1q, %[a].2d, %[b].2d"
                    : [out] "=w" (-> V),
                    : [a] "w" (a),
                      [b] "w" (b),
                ),
            };
        }

        /// A sum of products that is not reduced yet.
        const Sum = struct {
            low: V = @splat(0),
            middle: V = @splat(0),
            high: V = @splat(0),

            /// Adds `x` times the powers that start at `index` of the table.
            inline fn add(sum: *Sum, x: V, key: *const Key, index: usize) void {
                const power = load(&key.powers[index]);
                sum.low ^= multiply(x, power, .low);
                sum.high ^= multiply(x, power, .high);
                const crossed = swapHalves(x);
                if (karatsuba) {
                    sum.middle ^= multiply(x ^ crossed, load(&key.folded[index]), .low);
                } else {
                    sum.middle ^= multiply(crossed, power, .low) ^ multiply(crossed, power, .high);
                }
            }

            inline fn reduce(sum: Sum) Block {
                const middle = lowLane(if (karatsuba) sum.middle ^ sum.low ^ sum.high else sum.middle);
                const zero: Block = @splat(0);
                const low = lowLane(sum.low) ^ @shuffle(u64, middle, zero, [2]i32{ -1, 0 });
                const high = lowLane(sum.high) ^ @shuffle(u64, middle, zero, [2]i32{ 1, -1 });
                // x^128 + x^127 + x^126 + x^121 + 1, half a block at a time.
                const polynomial: Block = .{ 0xc200000000000000, 0 };
                const one = Ops(1);
                const a = one.swapHalves(low) ^ one.multiply(low, polynomial, .low);
                const b = one.swapHalves(a) ^ one.multiply(a, polynomial, .low);
                return b ^ high;
            }

            /// Both lanes added up.
            inline fn lowLane(v: V) Block {
                if (lanes == 1) return v;
                return @shuffle(u64, v, undefined, [2]i32{ 0, 1 }) ^ @shuffle(u64, v, undefined, [2]i32{ 2, 3 });
            }
        };

        const batch = 8 * lanes;
        const batch_length = 16 * batch;

        /// Encrypts or decrypts eight registers of blocks. Meanwhile adds
        /// `batch_length` bytes at `hashed`, if any, to `hash`: the two kinds
        /// of instructions run side by side in the CPU. All of `hashed` is
        /// read before `out` is written.
        inline fn crypt(comptime rounds: usize, key: *const Key, counter: *Counter, in: [*]const u8, out: [*]u8, hashed: ?[*]const u8, hash: *Block) void {
            comptime std.debug.assert(rounds > 8);
            var states: [8]V = undefined;
            inline for (&states, 0..) |*state, i| state.* = addKey(counter.blocks(lanes, i * lanes), &key.aes);
            counter.advance(batch);
            if (hashed) |bytes| {
                var sum: Sum = .{};
                inline for (1..rounds) |r| {
                    const round_key = roundKey(&key.aes, r);
                    inline for (&states) |*state| state.* = round(state.*, round_key);
                    if (r <= 8) {
                        var x = reverse(load(bytes + (r - 1) * 16 * lanes));
                        if (r == 1) x ^= if (lanes == 1) hash.* else @shuffle(u64, hash.*, @as(Block, @splat(0)), [4]i32{ 0, 1, -1, -2 });
                        sum.add(x, key, abi.power_count - batch + (r - 1) * lanes);
                    }
                }
                hash.* = sum.reduce();
            } else {
                inline for (1..rounds) |r| {
                    const round_key = roundKey(&key.aes, r);
                    inline for (&states) |*state| state.* = round(state.*, round_key);
                }
            }
            inline for (&states) |*state| state.* = lastRound(state.*, &key.aes, rounds);
            inline for (&states, 0..) |*state, i| state.* ^= load(in + i * 16 * lanes);
            inline for (states, 0..) |state, i| store(out + i * 16 * lanes, state);
        }
    };
}

/// The next counter block, byte-reversed so that the 32-bit counter is a word.
const Counter = struct {
    value: Ops(1).Words,

    inline fn init(nonce: *const [abi.nonce_length]u8) Counter {
        const first: [16]u8 = nonce.* ++ .{ 0, 0, 0, 1 };
        return .{ .value = @bitCast(Ops(1).reverse(Ops(1).load(&first))) };
    }

    inline fn blocks(counter: Counter, comptime lanes: usize, comptime offset: u32) Ops(lanes).V {
        const O = Ops(lanes);
        comptime var offsets: [4 * lanes]u32 = @splat(0);
        comptime for (0..lanes) |lane| {
            offsets[4 * lane] = offset + lane;
        };
        const repeated: O.Words = @bitCast(O.repeat(@bitCast(counter.value)));
        return O.reverse(@bitCast(repeated +% @as(O.Words, offsets)));
    }

    inline fn advance(counter: *Counter, comptime count: u32) void {
        counter.value +%= .{ count, 0, 0, 0 };
    }
};

/// Adds `count` blocks, 16 at most, to `hash` with one reduction.
inline fn absorb(key: *const Key, hash: *Block, bytes: [*]const u8, count: usize) void {
    const O = Ops(1);
    var sum: O.Sum = .{};
    for (0..count) |i| {
        var x = O.reverse(O.load(bytes + 16 * i));
        if (i == 0) x ^= hash.*;
        sum.add(x, key, abi.power_count - count + i);
    }
    hash.* = sum.reduce();
}

fn absorbPadded(key: *const Key, hash: *Block, bytes: []const u8) void {
    var rest = bytes;
    while (rest.len >= 16) {
        const count: usize = @min(rest.len / 16, abi.power_count);
        absorb(key, hash, rest.ptr, count);
        rest = rest[16 * count ..];
    }
    if (rest.len == 0) return;
    var last: [16]u8 = @splat(0);
    @memcpy(last[0..rest.len], rest);
    absorb(key, hash, &last, 1);
}

inline fn encryptBlock(comptime rounds: usize, keys: *const RoundKeys, in: Block) Block {
    const O = Ops(1);
    var state = O.addKey(in, keys);
    inline for (1..rounds) |r| state = O.round(state, O.roundKey(keys, r));
    return O.lastRound(state, keys, rounds);
}

const Direction = enum { seal, open };

fn crypt(
    comptime direction: Direction,
    comptime rounds: usize,
    key: *const Key,
    nonce: *const [abi.nonce_length]u8,
    additional: []const u8,
    in: []const u8,
    out: []u8,
    tag: *[abi.tag_length]u8,
) void {
    @setEvalBranchQuota(20_000);
    const W = Ops(wide);
    const O = Ops(1);
    std.debug.assert(in.len == out.len);
    var hash: Block = @splat(0);
    absorbPadded(key, &hash, additional);

    const mask_counter: Counter = .init(nonce);
    var counter = mask_counter;
    counter.advance(1);

    var done: usize = 0;
    // Encryption hashes its own output, so there it runs one batch behind.
    var hashed: usize = 0;
    while (in.len - done >= W.batch_length) : (done += W.batch_length) {
        const next_in = in[done..][0..W.batch_length];
        const next_out = out[done..][0..W.batch_length];
        if (direction == .open) {
            W.crypt(rounds, key, &counter, next_in, next_out, next_in, &hash);
        } else if (done == 0) {
            W.crypt(rounds, key, &counter, next_in, next_out, null, &hash);
        } else {
            W.crypt(rounds, key, &counter, next_in, next_out, out[hashed..][0..W.batch_length], &hash);
            hashed += W.batch_length;
        }
    }
    if (direction == .seal and hashed != done) absorb(key, &hash, out[hashed..][0..W.batch_length], W.batch);
    if (wide != 1 and in.len - done >= O.batch_length) {
        const next_in = in[done..][0..O.batch_length];
        const next_out = out[done..][0..O.batch_length];
        if (direction == .open) absorb(key, &hash, next_in, O.batch);
        O.crypt(rounds, key, &counter, next_in, next_out, null, &hash);
        if (direction == .seal) absorb(key, &hash, next_out, O.batch);
        done += O.batch_length;
    }

    // Up to eight blocks are left. They are padded in `text`, hashed together
    // with the block of lengths, and encrypted together with the tag's mask.
    const rest = in.len - done;
    const rest_blocks = std.math.divCeil(usize, rest, 16) catch unreachable;
    var text: [O.batch_length + 16]u8 = @splat(0);
    @memcpy(text[0..rest], in[done..]);
    const lengths = text[16 * rest_blocks ..][0..16];
    std.mem.writeInt(u64, lengths[0..8], @as(u64, additional.len) * 8, .big);
    std.mem.writeInt(u64, lengths[8..16], @as(u64, in.len) * 8, .big);
    if (direction == .open) absorb(key, &hash, &text, rest_blocks + 1);

    var states: [8]Block = undefined;
    inline for (&states, 0..) |*state, i| state.* = counter.blocks(1, i);
    if (rest_blocks < 8) states[7] = mask_counter.blocks(1, 0);
    inline for (&states) |*state| state.* = O.addKey(state.*, &key.aes);
    inline for (1..rounds) |r| {
        const round_key = O.roundKey(&key.aes, r);
        inline for (&states) |*state| state.* = O.round(state.*, round_key);
    }
    inline for (&states) |*state| state.* = O.lastRound(state.*, &key.aes, rounds);
    const mask = if (rest_blocks < 8) states[7] else encryptBlock(rounds, &key.aes, mask_counter.blocks(1, 0));
    for (0..rest_blocks) |i| O.store(text[16 * i ..].ptr, O.load(text[16 * i ..].ptr) ^ states[i]);
    @memcpy(out[done..], text[0..rest]);
    if (direction == .seal) {
        @memset(text[rest .. 16 * rest_blocks], 0);
        absorb(key, &hash, &text, rest_blocks + 1);
    }
    O.store(tag, O.reverse(hash) ^ mask);
}

fn seal(key: *const Key, nonce: *const [12]u8, additional: [*]const u8, additional_length: usize, in: [*]const u8, out: [*]u8, length: usize, tag: *[16]u8) callconv(.c) void {
    @setEvalBranchQuota(20_000);
    switch (key.aes.rounds) {
        inline 10, 14 => |rounds| crypt(.seal, rounds, key, nonce, additional[0..additional_length], in[0..length], out[0..length], tag),
        else => unreachable,
    }
}

fn open(key: *const Key, nonce: *const [12]u8, additional: [*]const u8, additional_length: usize, in: [*]const u8, out: [*]u8, length: usize, tag: *[16]u8) callconv(.c) void {
    @setEvalBranchQuota(20_000);
    switch (key.aes.rounds) {
        inline 10, 14 => |rounds| crypt(.open, rounds, key, nonce, additional[0..additional_length], in[0..length], out[0..length], tag),
        else => unreachable,
    }
}

fn block(keys: *const RoundKeys, in: *const [16]u8, out: *[16]u8) callconv(.c) void {
    @setEvalBranchQuota(20_000);
    switch (keys.rounds) {
        inline 10, 14 => |rounds| Ops(1).store(out, encryptBlock(rounds, keys, Ops(1).load(in))),
        else => unreachable,
    }
}

/// With four equal columns the last round only substitutes the bytes.
inline fn subWord(word: u32) u32 {
    const columns: Ops(1).Words = @splat(word);
    const zero: RoundKeys = .{ .bytes = @splat(@splat(0)), .rounds = 0 };
    return @as(Ops(1).Words, @bitCast(Ops(1).lastRound(@bitCast(columns), &zero, 10)))[0];
}

fn expand(key: *Key, bytes: [*]const u8, length: usize) callconv(.c) void {
    @setEvalBranchQuota(20_000);
    const O = Ops(1);
    var words: [key_schedule.words_max]u32 = @splat(0);
    defer std.crypto.secureZero(u32, &words);
    key.aes.rounds = key_schedule.expand(bytes[0..length], &words, subWord);
    key.aes.bytes = @bitCast(words);

    // H times x, reduced. The mask depends on the key, a branch must not.
    var zero: [16]u8 = @splat(0);
    var hashed: [16]u8 = undefined;
    defer std.crypto.secureZero(u8, &hashed);
    block(&key.aes, &zero, &hashed);
    const h = std.mem.readInt(u128, &hashed, .big);
    const first: Block = @bitCast(h << 1 ^ (((0xc2 << 120) | 1) & (0 -% (h >> 127))));
    var power = first;
    for (0..abi.power_count) |i| {
        const index = abi.power_count - 1 - i;
        O.store(&key.powers[index], power);
        O.store(&key.folded[index], power ^ O.swapHalves(power));
        var sum: O.Sum = .{};
        // The table entry just written is H^(i + 1).
        sum.add(first, key, index);
        power = sum.reduce();
    }
}
