//! Every combination of fates for the first datagrams of a connection, instead
//! of a random sample. This is where a handshake can lock up: the server may be
//! waiting for the amplification limit while the client has nothing to repeat.
//!
//! The model of `sim.zig` has nothing but loss recovery. Two complete
//! connections show whether the engine that ships does the same.
//!
//! zig build audit-sinebar -Denable-sinebar=true [-Daudit-profile=deep]

const std = @import("std");
const sinebar = @import("sinebar");
const sim = @import("sim.zig");
const sim_conn = @import("sim_conn.zig");
const Fate = @import("sim_net.zig").Fate;

const ms = std.time.ns_per_ms;

/// A run that skipped its combinations must not pass, so each test says how
/// many it ran. The scheduled job in CI looks for these lines.
fn ran(what: []const u8, cases: usize, smoke: usize, deep: usize) !void {
    const profile = sinebar.activeAuditProfile();
    std.debug.print("{t} audit, {s}: {d} cases\n", .{ profile, what, cases });
    try std.testing.expectEqual(switch (profile) {
        .smoke => smoke,
        .deep => deep,
    }, cases);
}

/// Runs all `fates.len ^ length` combinations on the model of loss recovery and
/// returns how many those were. `limit` is in simulated time; null keeps that
/// of `sim.Run`.
fn exhaust(comptime length: usize, fates: []const Fate, chain: u32, limit: ?u64) !usize {
    var it: sim.Combinations(length) = .{ .fates = fates };
    while (it.next()) |chosen| {
        var run: sim.Run = .{
            .work = .{ .chain = chain, .bytes = .{ 1500, 6000 } },
            .links = @splat(.{ .delay = 10 * ms, .reorder_delay = 35 * ms }),
            .fates = chosen,
        };
        if (limit) |at| run.limit = at;
        _ = sim.execute(std.testing.allocator, 0, &run) catch |err| {
            std.debug.print("certificate chain of {d} bytes, fates {any}\n", .{ chain, chosen });
            return err;
        };
    }
    return it.index;
}

test "any of the first datagrams lost" {
    // Fourteen lost datagrams can be seven probe timeouts in a row, each twice
    // the one before: 1 + 2 + 4 + 8 + 16 + 32 + 64 = 127 s. An eighth would end
    // at 255 s, so this limit still catches one timeout too many.
    const limit = 150 * std.time.ns_per_s;
    var cases: usize = 0;
    // Within the first flight's allowance, just above it, and far above.
    for ([_]u32{ 1000, 3000, 12_000 }) |chain| cases += switch (sinebar.activeAuditProfile()) {
        .smoke => try exhaust(10, &.{ .deliver, .drop }, chain, limit),
        .deep => try exhaust(14, &.{ .deliver, .drop }, chain, limit),
    };
    try ran("recovery model, loss", cases, 3072, 49152);
}

test "any of the first datagrams lost, duplicated or late" {
    var cases: usize = 0;
    for ([_]u32{ 1000, 3000 }) |chain| cases += switch (sinebar.activeAuditProfile()) {
        .smoke => try exhaust(5, std.enums.values(Fate), chain, null),
        .deep => try exhaust(7, std.enums.values(Fate), chain, null),
    };
    try ran("recovery model, four fates", cases, 2048, 32768);
}

test "any of the first datagrams of two complete connections lost" {
    const gpa = std.testing.allocator;
    var cases: usize = 0;
    for ([_]u32{ 1000, 3000, 12_000 }) |chain| cases += switch (sinebar.activeAuditProfile()) {
        .smoke => try sim_conn.exhaust(gpa, .clean, 8, &.{ .deliver, .drop }, chain),
        .deep => try sim_conn.exhaust(gpa, .clean, 14, &.{ .deliver, .drop }, chain),
    };
    // A Retry is one more round trip that can get lost.
    cases += switch (sinebar.activeAuditProfile()) {
        .smoke => try sim_conn.exhaust(gpa, .retry, 8, &.{ .deliver, .drop }, 3000),
        .deep => try sim_conn.exhaust(gpa, .retry, 14, &.{ .deliver, .drop }, 3000),
    };
    try ran("two connections, loss", cases, 1024, 65536);
}

test "any of the first datagrams of two complete connections lost, duplicated or late" {
    var cases: usize = 0;
    for ([_]sim_conn.Scenario{ .clean, .retry }) |scenario| cases += switch (sinebar.activeAuditProfile()) {
        .smoke => try sim_conn.exhaust(std.testing.allocator, scenario, 5, std.enums.values(Fate), 3000),
        .deep => try sim_conn.exhaust(std.testing.allocator, scenario, 7, std.enums.values(Fate), 3000),
    };
    try ran("two connections, four fates", cases, 2048, 32768);
}

test "a range of seeds in every scenario" {
    const count: u64 = switch (sinebar.activeAuditProfile()) {
        .smoke => 40,
        .deep => 1000,
    };
    for (std.enums.values(sim.Scenario)) |scenario| {
        var seed: u64 = 0;
        _ = sim.sweep(std.testing.allocator, scenario, 100_000, count, &seed) catch |err| {
            std.debug.print("replay: zig build quic-sim -Dprofile=core -- --scenario {t} --seed {d}\n", .{ scenario, seed });
            return err;
        };
    }
}

test "a range of seeds in every scenario of two complete connections" {
    const count: u64 = switch (sinebar.activeAuditProfile()) {
        .smoke => 40,
        .deep => 1000,
    };
    for (std.enums.values(sim_conn.Scenario)) |scenario| {
        var seed: u64 = 0;
        _ = sim_conn.sweep(std.testing.allocator, scenario, 100_000, count, &seed) catch |err| {
            std.debug.print("replay: zig build quic-sim -Dprofile=core -- --connections --scenario {t} --seed {d}\n", .{ scenario, seed });
            return err;
        };
    }
}
