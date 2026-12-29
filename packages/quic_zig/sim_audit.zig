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

/// Runs all `fates.len ^ length` combinations on the model of loss recovery.
fn exhaust(comptime length: usize, fates: []const Fate, chain: u32) !void {
    var it: sim.Combinations(length) = .{ .fates = fates };
    while (it.next()) |chosen| {
        const run: sim.Run = .{
            .work = .{ .chain = chain, .bytes = .{ 1500, 6000 } },
            .links = @splat(.{ .delay = 10 * ms, .reorder_delay = 35 * ms }),
            .fates = chosen,
        };
        _ = sim.execute(std.testing.allocator, 0, &run) catch |err| {
            std.debug.print("certificate chain of {d} bytes, fates {any}\n", .{ chain, chosen });
            return err;
        };
    }
}

test "any of the first datagrams lost" {
    // Within the first flight's allowance, just above it, and far above.
    for ([_]u32{ 1000, 3000, 12_000 }) |chain| switch (sinebar.activeAuditProfile()) {
        .smoke => try exhaust(10, &.{ .deliver, .drop }, chain),
        .deep => try exhaust(14, &.{ .deliver, .drop }, chain),
    };
}

test "any of the first datagrams lost, duplicated or late" {
    for ([_]u32{ 1000, 3000 }) |chain| switch (sinebar.activeAuditProfile()) {
        .smoke => try exhaust(5, std.enums.values(Fate), chain),
        .deep => try exhaust(7, std.enums.values(Fate), chain),
    };
}

test "any of the first datagrams of two complete connections lost" {
    const gpa = std.testing.allocator;
    for ([_]u32{ 1000, 3000, 12_000 }) |chain| switch (sinebar.activeAuditProfile()) {
        .smoke => try sim_conn.exhaust(gpa, .clean, 8, &.{ .deliver, .drop }, chain),
        .deep => try sim_conn.exhaust(gpa, .clean, 14, &.{ .deliver, .drop }, chain),
    };
    // A Retry is one more round trip that can get lost.
    switch (sinebar.activeAuditProfile()) {
        .smoke => try sim_conn.exhaust(gpa, .retry, 8, &.{ .deliver, .drop }, 3000),
        .deep => try sim_conn.exhaust(gpa, .retry, 14, &.{ .deliver, .drop }, 3000),
    }
}

test "any of the first datagrams of two complete connections lost, duplicated or late" {
    for ([_]sim_conn.Scenario{ .clean, .retry }) |scenario| switch (sinebar.activeAuditProfile()) {
        .smoke => try sim_conn.exhaust(std.testing.allocator, scenario, 5, std.enums.values(Fate), 3000),
        .deep => try sim_conn.exhaust(std.testing.allocator, scenario, 7, std.enums.values(Fate), 3000),
    };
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
