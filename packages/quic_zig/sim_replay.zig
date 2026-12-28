//! Runs seeded simulations of QUIC loss recovery and prints their digests.
//!
//! zig build quic-sim -Dprofile=core -- [--scenario NAME] [--seed N] [--count N] [--trace]
const std = @import("std");
const sim = @import("sim.zig");

const usage = "zig build quic-sim -Dprofile=core -- [--scenario NAME] [--seed N] [--count N] [--trace]\n";

// Failed assertions do not return an error. Say which seed it was all the same.
threadlocal var active: ?struct { sim.Scenario, u64 } = null;
pub const panic = std.debug.FullPanic(panicWithSeed);

fn panicWithSeed(msg: []const u8, address: ?usize) noreturn {
    if (active) |run| {
        active = null;
        printReplay(run[0], run[1]);
    }
    std.debug.defaultPanic(msg, address);
}

fn printReplay(scenario: sim.Scenario, seed: u64) void {
    std.debug.print("replay: zig build quic-sim -Dprofile=core -- --scenario {t} --seed {d}\n", .{ scenario, seed });
}

const Arguments = struct {
    scenario: ?sim.Scenario = null,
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
            const name = args[i];
            i += 1;
            if (i == args.len) return error.MissingValue;
            if (std.mem.eql(u8, name, "--scenario")) {
                self.scenario = std.meta.stringToEnum(sim.Scenario, args[i]) orelse return error.UnknownScenario;
            } else if (std.mem.eql(u8, name, "--seed")) {
                seed = try std.fmt.parseInt(u64, args[i], 0);
            } else if (std.mem.eql(u8, name, "--count")) {
                count = try std.fmt.parseInt(u64, args[i], 10);
            } else return error.UnexpectedArgument;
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
    for (std.enums.values(sim.Scenario)) |scenario| {
        if (args.scenario != null and args.scenario != scenario) continue;
        var digest = std.hash.Wyhash.init(args.first);
        var lost: u64 = 0;
        var slowest: u64 = 0;
        for (args.first..args.first + args.count) |seed| {
            active = .{ scenario, seed };
            defer active = null;
            const result = sim.check(init.gpa, scenario, seed) catch |err| {
                std.debug.print("{t} seed={d} failed with {t}\n", .{ scenario, seed, err });
                printReplay(scenario, seed);
                return err;
            };
            if (args.trace) std.debug.print(
                "{t} seed={d} digest={x:0>16} time={d}ms goodput={d}kbit/s lost={d}/{d} marked={d} queue_drops={d}\n",
                .{ scenario, seed, result.digest, result.finished_at / std.time.ns_per_ms, result.goodput / 1000, result.lost[0], result.lost[1], result.stats[1].marked, result.stats[1].lost_in_queue },
            );
            var bytes: [8]u8 = undefined;
            std.mem.writeInt(u64, &bytes, result.digest, .little);
            digest.update(&bytes);
            lost += result.lost[0] + result.lost[1];
            slowest = @max(slowest, result.finished_at);
        }
        std.debug.print("{t} first={d} count={d} digest={x:0>16} lost={d} slowest={d}ms\n", .{ scenario, args.first, args.count, digest.final(), lost, slowest / std.time.ns_per_ms });
    }
}

test "arguments" {
    const t = std.testing;
    try t.expectEqual(Arguments{}, try Arguments.parse(&.{}));
    try t.expectEqual(Arguments{ .scenario = .chaos, .first = 16, .count = 1, .trace = true }, try Arguments.parse(&.{ "--seed", "0x10", "--trace", "--scenario", "chaos" }));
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
