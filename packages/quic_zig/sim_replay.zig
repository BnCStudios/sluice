//! Runs seeded simulations of QUIC loss recovery, or with --connections of two
//! complete connections, and prints their digests.
//!
//! zig build quic-sim -Dprofile=core -- [--connections] [--scenario NAME] [--seed N] [--count N] [--trace]
const std = @import("std");
const sim = @import("sim.zig");
const sim_conn = @import("sim_conn.zig");

const usage = "zig build quic-sim -Dprofile=core -- [--connections] [--scenario NAME] [--seed N] [--count N] [--trace]\n";

// Failed assertions do not return an error. Say which seed it was all the same.
threadlocal var active: ?Replay = null;
pub const panic = std.debug.FullPanic(panicWithSeed);

const Replay = struct {
    flag: []const u8,
    scenario: []const u8,
    seed: u64,

    fn print(self: Replay) void {
        std.debug.print("replay: zig build quic-sim -Dprofile=core -- {s}--scenario {s} --seed {d}\n", .{ self.flag, self.scenario, self.seed });
    }
};

fn panicWithSeed(msg: []const u8, address: ?usize) noreturn {
    if (active) |run| {
        active = null;
        run.print();
    }
    std.debug.defaultPanic(msg, address);
}

const Arguments = struct {
    connections: bool = false,
    scenario: ?[]const u8 = null,
    first: u64 = 0,
    count: u64 = 64,
    trace: bool = false,

    fn parse(args: []const []const u8) !Arguments {
        var self: Arguments = .{};
        var count: ?u64 = null;
        var seed: ?u64 = null;
        var i: usize = 0;
        while (i < args.len) : (i += 1) {
            if (std.mem.eql(u8, args[i], "--trace")) {
                self.trace = true;
                continue;
            }
            if (std.mem.eql(u8, args[i], "--connections")) {
                self.connections = true;
                continue;
            }
            const name = args[i];
            i += 1;
            if (i == args.len) return error.MissingValue;
            if (std.mem.eql(u8, name, "--scenario")) {
                self.scenario = args[i];
            } else if (std.mem.eql(u8, name, "--seed")) {
                seed = try std.fmt.parseInt(u64, args[i], 0);
            } else if (std.mem.eql(u8, name, "--count")) {
                count = try std.fmt.parseInt(u64, args[i], 10);
            } else return error.UnexpectedArgument;
        }
        if (self.scenario) |name| {
            const known = if (self.connections) std.meta.stringToEnum(sim_conn.Scenario, name) != null else std.meta.stringToEnum(sim.Scenario, name) != null;
            if (!known) return error.UnknownScenario;
        }
        self.first = seed orelse 0;
        self.count = count orelse if (seed == null) 64 else 1;
        if (self.count == 0 or self.first > std.math.maxInt(u64) - self.count) return error.InvalidRange;
        return self;
    }
};

pub fn main(init: std.process.Init) !void {
    var iterator = try init.minimal.args.iterateAllocator(init.gpa);
    defer iterator.deinit();
    _ = iterator.next();
    var list: std.ArrayList([]const u8) = .empty;
    defer list.deinit(init.gpa);
    while (iterator.next()) |arg| try list.append(init.gpa, arg);
    const args = Arguments.parse(list.items) catch |err| {
        std.debug.print(usage, .{});
        return err;
    };
    if (args.connections) try runAll(sim_conn, init.gpa, &args) else try runAll(sim, init.gpa, &args);
}

/// `simulation` is `sim.zig` or `sim_conn.zig`.
fn runAll(comptime simulation: type, gpa: std.mem.Allocator, args: *const Arguments) !void {
    for (std.enums.values(simulation.Scenario)) |scenario| {
        const name = @tagName(scenario);
        if (args.scenario) |wanted| if (!std.mem.eql(u8, wanted, name)) continue;
        var digest = std.hash.Wyhash.init(args.first);
        var slowest: u64 = 0;
        for (args.first..args.first + args.count) |seed| {
            const replay: Replay = .{ .flag = if (simulation == sim_conn) "--connections " else "", .scenario = name, .seed = seed };
            active = replay;
            defer active = null;
            const result = simulation.check(gpa, scenario, seed) catch |err| {
                std.debug.print("{s} seed={d} failed with {t}\n", .{ name, seed, err });
                replay.print();
                return err;
            };
            if (args.trace) std.debug.print("{s} seed={d} {any}\n", .{ name, seed, result });
            var bytes: [8]u8 = undefined;
            std.mem.writeInt(u64, &bytes, result.digest, .little);
            digest.update(&bytes);
            slowest = @max(slowest, result.finished_at);
        }
        std.debug.print("{s} first={d} count={d} digest={x:0>16} slowest={d}ms\n", .{ name, args.first, args.count, digest.final(), slowest / std.time.ns_per_ms });
    }
}

test "arguments" {
    const t = std.testing;
    try t.expectEqual(Arguments{}, try Arguments.parse(&.{}));
    try t.expectEqualDeep(Arguments{ .scenario = "chaos", .first = 16, .count = 1, .trace = true }, try Arguments.parse(&.{ "--seed", "0x10", "--trace", "--scenario", "chaos" }));
    try t.expectEqualDeep(Arguments{ .connections = true, .scenario = "retry" }, try Arguments.parse(&.{ "--connections", "--scenario", "retry" }));
    try t.expectError(error.UnknownScenario, Arguments.parse(&.{ "--scenario", "retry" }));
    try t.expectError(error.MissingValue, Arguments.parse(&.{"--seed"}));
    try t.expectError(error.UnknownScenario, Arguments.parse(&.{ "--scenario", "x" }));
    try t.expectError(error.UnexpectedArgument, Arguments.parse(&.{ "--sed", "1" }));
    try t.expectError(error.InvalidRange, Arguments.parse(&.{ "--count", "0" }));
}

test {
    _ = @import("recovery.zig");
    _ = @import("amplification.zig");
    _ = @import("sim_net.zig");
    _ = @import("sim_model.zig");
    _ = sim;
}
