//! A t-test on running times, after dudect (Reparaz, Balasch, Verbauwhede,
//! "Dude, is my code constant time?"). Each operation runs on two classes of
//! secret input in random order; |t| above 4.5 says that the classes take
//! different time. It cannot prove the opposite: it sees one CPU, two classes
//! and what stands out of the noise, and no cache or power side channel that
//! leaves the time alone. The first operation leaks on purpose. The program
//! fails if that goes unnoticed, or if any other stands out.
//! usage: crypto-timing [seconds per operation [text in the name]]

const std = @import("std");
const builtin = @import("builtin");
const crypto = @import("crypto_zig");

const threshold = 4.5;
const batch = 500;

fn ticks() u64 {
    switch (builtin.cpu.arch) {
        .x86_64 => {
            var low: u32 = undefined;
            var high: u32 = undefined;
            asm volatile ("lfence\nrdtsc\nlfence"
                : [low] "={eax}" (low),
                  [high] "={edx}" (high),
            );
            return @as(u64, high) << 32 | low;
        },
        .aarch64 => return asm volatile ("isb\nmrs %[out], cntvct_el0\nisb"
            : [out] "=r" (-> u64),
        ),
        else => @compileError("no cycle counter for this CPU"),
    }
}

/// Mean and variance of both classes, updated one sample at a time.
const Welch = struct {
    count: [2]f64 = @splat(0),
    mean: [2]f64 = @splat(0),
    squares: [2]f64 = @splat(0),

    fn add(w: *Welch, class: u1, value: f64) void {
        w.count[class] += 1;
        const delta = value - w.mean[class];
        w.mean[class] += delta / w.count[class];
        w.squares[class] += delta * (value - w.mean[class]);
    }

    fn t(w: *const Welch) f64 {
        if (@min(w.count[0], w.count[1]) < 2) return 0;
        const a = w.squares[0] / (w.count[0] - 1) / w.count[0];
        const b = w.squares[1] / (w.count[1] - 1) / w.count[1];
        const deviation = @sqrt(a + b);
        return if (deviation == 0) 0 else (w.mean[0] - w.mean[1]) / deviation;
    }
};

/// Interrupts give long outliers, so the test also runs on only the samples
/// below some percentiles of the first batch.
const percentiles = [_]usize{ 50, 75, 90, 99, 100 };

const Result = struct { t: [percentiles.len]f64, samples: usize, ticks: f64 };

/// `Op` has an `Input`, `prepare(random, class, *Input)` and `run(*Input)`.
fn measure(io: std.Io, gpa: std.mem.Allocator, comptime Op: type, seconds: usize) !Result {
    const inputs = try gpa.alloc(Op.Input, batch);
    defer gpa.free(inputs);
    var prng: std.Random.DefaultPrng = .init(std.mem.readInt(u64, &crypto.random.array(8), .little));
    const random = prng.random();
    var tests: [percentiles.len]Welch = @splat(.{});
    var limits: [percentiles.len]f64 = undefined;
    var classes: [batch]u1 = undefined;
    var times: [batch]f64 = undefined;
    const start = std.Io.Clock.awake.now(io).nanoseconds;
    var warm = false;
    while (true) {
        for (inputs, &classes) |*input, *class| {
            class.* = random.int(u1);
            Op.prepare(random, class.*, input);
        }
        for (inputs, &times) |*input, *time| {
            const before = ticks();
            Op.run(input);
            time.* = @floatFromInt(ticks() -% before);
        }
        if (warm) {
            for (times, classes) |time, class| for (&tests, limits) |*one, limit| if (time <= limit) one.add(class, time);
        } else {
            var sorted = times;
            std.mem.sort(f64, &sorted, {}, std.sort.asc(f64));
            for (&limits, percentiles) |*limit, percent| limit.* = if (percent == 100) std.math.inf(f64) else sorted[batch * percent / 100];
            warm = true;
        }
        if (std.Io.Clock.awake.now(io).nanoseconds - start > @as(i96, seconds) * std.time.ns_per_s) break;
    }
    var result: Result = .{ .t = undefined, .samples = @trunc(tests[percentiles.len - 1].count[0] + tests[percentiles.len - 1].count[1]), .ticks = tests[0].mean[0] };
    for (&result.t, &tests) |*t, *one| t.* = one.t();
    return result;
}

const Bytes32 = struct {
    fn prepare(random: std.Random, class: u1, input: *[32]u8) void {
        // Both classes do the same work, so that caches and stores match.
        random.bytes(input);
        const same: [32]u8 = @splat(0x5b);
        const mask = @as(u8, 0) -% class;
        for (input, same) |*byte, s| byte.* = (byte.* & mask) | (s & ~mask);
    }
};

/// Stops at the first byte that differs, as a naive comparison does.
const Leaky = struct {
    const Input = [32]u8;
    const prepare = Bytes32.prepare;
    fn run(input: *const Input) void {
        for (input) |byte| {
            if (byte != 0x5b) break;
            std.mem.doNotOptimizeAway(byte);
        }
    }
};

/// Equal tags, or tags that differ in one random byte.
const Tags = struct {
    const Input = [2][16]u8;
    fn prepare(random: std.Random, class: u1, input: *Input) void {
        random.bytes(&input[0]);
        input[1] = input[0];
        input[1][random.uintLessThan(usize, 16)] ^= @as(u8, class) * 0x11;
    }
    fn run(input: *const Input) void {
        // One comparison is shorter than the counter's resolution.
        for (0..256) |_| {
            // As far as the compiler knows, this changes the tags each time.
            var tags = input;
            asm volatile (""
                : [tags] "+r" (tags),
                :
                : .{ .memory = true });
            std.mem.doNotOptimizeAway(crypto.gcm.tagsMatch(&tags[0], &tags[1]));
        }
    }
};

const X25519 = struct {
    const Input = [32]u8;
    const prepare = Bytes32.prepare;
    fn run(input: *const Input) void {
        const peer: [32]u8 = @splat(9);
        var out: [32]u8 = undefined;
        crypto.kx.x25519(input, &peer, &out) catch {};
        std.mem.doNotOptimizeAway(&out);
    }
};

fn ScalarBytes(comptime length: usize) type {
    return struct {
        fn prepare(random: std.Random, class: u1, input: *[length]u8) void {
            random.bytes(input);
            const mask = @as(u8, 0) -% class;
            for (input, 0..) |*byte, i| byte.* = (byte.* & mask) | (@as(u8, if (i == length - 1) 3 else 0) & ~mask);
            // Below the order of either curve.
            input[0] &= 0x7f;
        }
    };
}

/// The scalar 3 against random ones, with a peer's point.
fn Multiply(comptime C: type) type {
    return struct {
        const Input = [C.scalar.encoded_length]u8;
        const prepare = ScalarBytes(C.scalar.encoded_length).prepare;
        fn run(input: *const Input) void {
            const point = comptime blk: {
                @setEvalBranchQuota(100_000);
                break :blk C.basePoint.dbl();
            };
            const out = point.mul(input.*, .big) catch return;
            std.mem.doNotOptimizeAway(&out);
        }
    };
}

/// A fixed key against random ones. The nonce is always random, so this does
/// not say how the time depends on the nonce; `Multiply` covers that part.
fn Sign(comptime kind: crypto.sign.Kind) type {
    return struct {
        const Input = crypto.sign.PrivateKey;
        const length = if (kind == .p384) 48 else 32;
        fn prepare(random: std.Random, class: u1, input: *Input) void {
            var bytes: [length]u8 = undefined;
            if (kind == .ed25519) Bytes32.prepare(random, class, &bytes) else ScalarBytes(length).prepare(random, class, &bytes);
            input.* = crypto.sign.PrivateKey.init(kind, &bytes) catch unreachable;
        }
        fn run(input: *const Input) void {
            var out: [crypto.sign.signature_length_max]u8 = undefined;
            const hash: ?crypto.sign.Hash = switch (kind) {
                .p256 => .sha256,
                .p384 => .sha384,
                .ed25519 => null,
            };
            std.mem.doNotOptimizeAway(input.sign(hash, "message", &out) catch unreachable);
        }
    };
}

/// A valid ciphertext against one with a changed bit, which must not show
/// (FIPS 203 section 7.3). The key stays: making the matrix from the public
/// part of the seed takes a different time for each key, and may.
const Decapsulate = struct {
    const Input = [crypto.kx.mlkem_ciphertext_length]u8;
    const seed: [64]u8 = @splat(0x5b);
    fn prepare(random: std.Random, class: u1, input: *Input) void {
        const Fixed = struct {
            var public: ?[crypto.kx.mlkem_public_length]u8 = null;
        };
        if (Fixed.public == null) {
            Fixed.public = @as([crypto.kx.mlkem_public_length]u8, undefined);
            crypto.kx.mlkemPublic(&seed, &Fixed.public.?);
        }
        var message: [32]u8 = undefined;
        random.bytes(&message);
        var shared: [32]u8 = undefined;
        crypto.kx.mlkemEncapsulate(&Fixed.public.?, &message, input, &shared) catch unreachable;
        input[random.uintLessThan(usize, input.len)] ^= class;
    }
    fn run(input: *const Input) void {
        var shared: [32]u8 = undefined;
        crypto.kx.mlkemDecapsulate(&seed, input, &shared);
        std.mem.doNotOptimizeAway(&shared);
    }
};

/// Key schedule and one short record, with a fixed or random key and text.
fn AesGcm(comptime std_aes: bool) type {
    return struct {
        const Input = [2][32]u8;
        fn prepare(random: std.Random, class: u1, input: *Input) void {
            for (input) |*half| Bytes32.prepare(random, class, half);
        }
        fn run(input: *const Input) void {
            const nonce: [12]u8 = @splat(1);
            var out: [32]u8 = undefined;
            var tag: [16]u8 = undefined;
            if (std_aes) {
                std.crypto.aead.aes_gcm.Aes256Gcm.encrypt(&out, &tag, &input[1], "", nonce, input[0]);
            } else {
                var key: crypto.gcm.Key = undefined;
                key.initFor(.software, &input[0]) catch unreachable;
                key.seal(&nonce, "", &input[1], &out, &tag) catch unreachable;
            }
            std.mem.doNotOptimizeAway(&tag);
        }
    };
}

const Kind = enum {
    leaks_on_purpose,
    must_not_leak,
    /// Not used by the backend.
    for_comparison,
};

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    const seconds = if (args.len > 1) try std.fmt.parseInt(usize, args[1], 10) else 10;
    const filter = if (args.len > 2) args[2] else "";
    std.debug.print("{t} {t}, {t}, {d} s each. t for the samples below each percentile:\n", .{ builtin.cpu.arch, builtin.os.tag, builtin.mode, seconds });
    std.debug.print("{s: <28} {s: >9} {s: >9}", .{ "", "samples", "ticks" });
    for (percentiles) |percent| std.debug.print("  {d: >6}%", .{percent});
    std.debug.print("\n", .{});
    var failed = false;
    inline for (.{
        .{ "leaky comparison (control)", Leaky, Kind.leaks_on_purpose },
        .{ "tag comparison", Tags, Kind.must_not_leak },
        .{ "software AES-256-GCM", AesGcm(false), Kind.must_not_leak },
        .{ "std software AES-256-GCM", AesGcm(true), Kind.for_comparison },
        .{ "X25519", X25519, Kind.must_not_leak },
        .{ "P-256 multiplication", Multiply(std.crypto.ecc.P256), Kind.must_not_leak },
        .{ "P-384 multiplication", Multiply(std.crypto.ecc.P384), Kind.must_not_leak },
        .{ "ECDSA P-256 sign", Sign(.p256), Kind.must_not_leak },
        .{ "ECDSA P-384 sign", Sign(.p384), Kind.must_not_leak },
        .{ "Ed25519 sign", Sign(.ed25519), Kind.must_not_leak },
        .{ "ML-KEM-768 decapsulation", Decapsulate, Kind.must_not_leak },
    }) |entry| {
        const name, const Op, const kind = entry;
        // The control always runs: without it the rest says nothing.
        if (kind == .leaks_on_purpose or std.mem.find(u8, name, filter) != null) {
            const result = try measure(init.io, init.gpa, Op, seconds);
            var worst: f64 = 0;
            std.debug.print("{s: <28} {d: >9} {d: >9.0}", .{ name, result.samples, result.ticks });
            for (result.t) |t| {
                worst = @max(worst, @abs(t));
                std.debug.print(" {d: >8.2}", .{t});
            }
            const stands_out = worst > threshold;
            std.debug.print("{s}\n", .{if (!stands_out) "" else if (kind == .must_not_leak) "  stands out" else "  (differs)"});
            switch (kind) {
                .leaks_on_purpose => if (!stands_out) {
                    std.debug.print("The control was not noticed, so this run says nothing.\n", .{});
                    std.process.exit(2);
                },
                .must_not_leak => failed = failed or stands_out,
                .for_comparison => {},
            }
        }
    }
    if (failed) std.process.exit(1);
}
