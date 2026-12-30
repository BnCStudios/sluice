//! Seeded runs of recovery, congestion control and pacing over a faulty network.
//!
//! Every run has to finish: all bytes arrive intact, every packet in flight is
//! accounted for, the window and the amplification limit hold for each
//! datagram, and neither side waits for ever. The digest covers the time and
//! the bytes of every datagram sent and delivered, so the same seed must give
//! the same digest in every build mode.

const std = @import("std");
const sim_net = @import("sim_net.zig");
const model = @import("sim_model.zig");
const Link = sim_net.Link;

const ms = std.time.ns_per_ms;
const second = std.time.ns_per_s;

pub const Scenario = enum {
    /// No faults and short of any limit. Nothing may be reported lost.
    clean,
    loss,
    /// Up to eight datagrams at once.
    burst_loss,
    reorder,
    duplicate,
    damage,
    /// Outages of up to eight seconds, during the handshake or later.
    outage,
    /// A slow link with a queue of about one bandwidth-delay product.
    bottleneck,
    /// The same with congestion marks instead of a full queue.
    marked_bottleneck,
    /// A certificate flight of up to 20 kB with loss in the handshake.
    amplification,
    /// All of it at once.
    chaos,
};

pub const Run = struct {
    work: model.Work,
    links: [2]Link,
    outages: [2]sim_net.Outage = @splat(.{ .from = 0, .until = 0 }),
    fates: []const sim_net.Fate = &.{},
    limit: u64 = 120 * second,

    /// The parameters of a run come from their own stream of random numbers.
    pub fn fromSeed(scenario: Scenario, seed: u64) Run {
        var prng = std.Random.Xoshiro256.init(seed ^ 0x6c62_272e_07bb_0142);
        const r = prng.random();
        const delay = r.intRangeAtMost(u64, 200 * std.time.ns_per_us, 80 * ms);
        var run: Run = .{
            .work = .{
                .chain = r.intRangeAtMost(u32, 600, 4000),
                .bytes = .{ r.uintAtMost(u32, 20_000), r.uintAtMost(u32, 200_000) },
            },
            .links = @splat(.{ .delay = delay }),
        };
        switch (scenario) {
            .clean => {},
            .loss => for (&run.links) |*link| {
                link.loss = r.uintAtMost(u16, 150);
            },
            .burst_loss => for (&run.links) |*link| {
                link.loss = r.uintAtMost(u16, 30);
                link.loss_burst = r.intRangeAtMost(u8, 1, 7);
            },
            .reorder => for (&run.links) |*link| {
                link.reorder = r.uintAtMost(u16, 300);
                link.reorder_delay = r.uintAtMost(u64, 2 * delay);
                link.jitter = r.uintAtMost(u64, delay);
            },
            .duplicate => for (&run.links) |*link| {
                link.duplicate = r.uintAtMost(u16, 1000);
            },
            .damage => for (&run.links) |*link| {
                link.damage = r.uintAtMost(u16, 150);
            },
            .outage => for (&run.outages) |*outage| {
                outage.from = r.uintAtMost(u64, 3 * second);
                outage.until = outage.from + r.uintAtMost(u64, 8 * second);
            },
            .bottleneck, .marked_bottleneck => {
                const marked = scenario == .marked_bottleneck;
                run.work.ecn = marked;
                run.work.bytes = .{ 1000, 3_000_000 };
                const rate = r.intRangeAtMost(u64, 2_000_000, 50_000_000);
                const product = rate / 8 * (2 * delay / 1000) / 1_000_000;
                for (&run.links) |*link| {
                    link.rate = rate;
                    link.queue_bytes = @max(product, 30_000);
                    if (marked) {
                        link.mark_above = link.queue_bytes / 2;
                        link.queue_bytes = 1 << 30;
                    }
                }
            },
            .amplification => {
                run.work.chain = r.intRangeAtMost(u32, 4000, 20_000);
                for (&run.links) |*link| link.loss = r.uintAtMost(u16, 200);
            },
            .chaos => {
                run.work.chain = r.intRangeAtMost(u32, 600, 20_000);
                run.work.ecn = r.boolean();
                for (&run.links) |*link| link.* = .{
                    .loss = r.uintAtMost(u16, 60),
                    .loss_burst = r.uintAtMost(u8, 3),
                    .damage = r.uintAtMost(u16, 30),
                    .duplicate = r.uintAtMost(u16, 100),
                    .reorder = r.uintAtMost(u16, 100),
                    .reorder_delay = r.uintAtMost(u64, delay),
                    .delay = delay,
                    .jitter = r.uintAtMost(u64, delay / 2),
                    .rate = r.intRangeAtMost(u64, 1_000_000, 100_000_000),
                    .mark_above = if (r.boolean()) 20_000 else null,
                };
                run.outages[0].from = r.uintAtMost(u64, 2 * second);
                run.outages[0].until = run.outages[0].from + r.uintAtMost(u64, 2 * second);
            },
        }
        return run;
    }

    /// For a link that only has a rate: 14 round trips for the handshake and
    /// to find the rate, then the data at 85% of it, headers included.
    fn reasonableTime(self: *const Run) u64 {
        const link = &self.links[1];
        return 28 * link.delay + @as(u64, self.work.bytes[1]) * 8 * second / link.rate * 100 / 85;
    }
};

/// Every way to choose the fates of the first `length` datagrams.
pub fn Combinations(comptime length: usize) type {
    return struct {
        fates: []const sim_net.Fate,
        /// Of the next combination.
        index: usize = 0,
        chosen: [length]sim_net.Fate = undefined,

        /// Valid until the next call.
        pub fn next(self: *@This()) ?[]const sim_net.Fate {
            var rest = self.index;
            for (&self.chosen) |*fate| {
                fate.* = self.fates[rest % self.fates.len];
                rest /= self.fates.len;
            }
            if (rest > 0) return null;
            self.index += 1;
            return &self.chosen;
        }
    };
}

test "every combination of fates comes once" {
    var it: Combinations(3) = .{ .fates = &.{ .deliver, .drop, .delay } };
    var seen: std.StaticBitSet(64) = .empty;
    while (it.next()) |chosen| {
        var key: usize = 0;
        for (chosen) |fate| key = key * 4 + @backingInt(fate);
        try std.testing.expect(!seen.isSet(key));
        seen.set(key);
    }
    try std.testing.expectEqual(27, seen.count());
}

pub const Result = struct {
    digest: u64,
    finished_at: u64,
    /// By sender: data packets that recovery gave up on.
    lost: [2]u64,
    stats: [2]sim_net.Stats,
    /// Bits per second of the server's data, handshake included.
    goodput: u64,
};

pub fn execute(gpa: std.mem.Allocator, seed: u64, run: *const Run) !Result {
    var net = sim_net.Network.init(gpa, .{
        .seed = seed,
        .links = run.links,
        .outages = &run.outages,
        .fates = run.fates,
        .proves_address = model.provesAddress,
    });
    defer net.deinit();
    var client = model.Endpoint.init(gpa, .client, run.work);
    defer client.deinit();
    var server = model.Endpoint.init(gpa, .server, run.work);
    defer server.deinit();
    const end = try sim_net.drive(&net, &client, &server, run.limit);
    return .{
        .digest = net.digest(),
        .finished_at = end,
        .lost = .{ client.lost_packets, server.lost_packets },
        .stats = net.stats,
        .goodput = @as(u64, run.work.bytes[1]) * 8 * second / @max(end, 1),
    };
}

/// Runs one seed and checks what only this scenario promises.
pub fn check(gpa: std.mem.Allocator, scenario: Scenario, seed: u64) !Result {
    const run = Run.fromSeed(scenario, seed);
    const result = try execute(gpa, seed, &run);
    switch (scenario) {
        .clean, .duplicate => {
            if (result.lost[0] + result.lost[1] != 0) return error.SpuriousLoss;
            // Ten round trips and one delayed acknowledgment. Anything that
            // still goes by the guessed round trip time takes longer.
            if (scenario == .clean and result.finished_at > 20 * run.links[0].delay + 25 * ms) return error.PoorGoodput;
        },
        .bottleneck => {
            if (result.finished_at > run.reasonableTime()) return error.PoorGoodput;
        },
        .marked_bottleneck => {
            if (result.stats[1].lost_in_queue != 0 or result.lost[1] != 0) return error.LostDespiteMarks;
            if (result.stats[1].marked == 0) return error.NothingMarked;
            if (result.finished_at > run.reasonableTime()) return error.PoorGoodput;
        },
        else => {},
    }
    return result;
}

/// The digests of `count` seeds from `first`, folded into one.
pub fn sweep(gpa: std.mem.Allocator, scenario: Scenario, first: u64, count: u64, failed: *u64) !u64 {
    var all = std.hash.Wyhash.init(first);
    for (first..first + count) |seed| {
        failed.* = seed;
        const result = try check(gpa, scenario, seed);
        all.update(std.mem.asBytes(&std.mem.nativeToLittle(u64, result.digest)));
    }
    return all.final();
}

test "every scenario completes for a range of seeds" {
    for (std.enums.values(Scenario)) |scenario| {
        var seed: u64 = 0;
        _ = sweep(std.testing.allocator, scenario, 0, 8, &seed) catch |err| {
            std.debug.print("replay: zig build quic-sim -Dprofile=core -- --scenario {t} --seed {d}\n", .{ scenario, seed });
            return err;
        };
    }
}

test "the same seeds give the same traces in every build mode" {
    // A change to recovery, congestion control or the simulation changes this
    // value. A difference between build modes or machines is a bug.
    var seed: u64 = 0;
    try std.testing.expectEqual(9595857376746273574, try sweep(std.testing.allocator, .chaos, 1000, 16, &seed));
}

test "one seed gives one trace, another seed another" {
    const first = try check(std.testing.allocator, .chaos, 7);
    try std.testing.expectEqualDeep(first, try check(std.testing.allocator, .chaos, 7));
    try std.testing.expect(first.digest != (try check(std.testing.allocator, .chaos, 8)).digest);
}
