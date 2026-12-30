//! Goodput of one download over a simulated network, on either QUIC backend.
//! Time is virtual, so what counts is loss recovery, congestion control and
//! packet sizes, and not the speed of the machine.
//!
//! usage: quic-goodput SEEDS [small]
//! With "small" no datagram is above 1200 octets.

const std = @import("std");
const c = @import("ngtcp2_c");
const quic = @import("quic_zig");
const peer = @import("sim_peer");
const sim_net = quic.sim_net;

const gpa = std.heap.c_allocator;
const ms = std.time.ns_per_ms;
const bytes = 10_000_000;

const Path = struct {
    name: []const u8,
    rate: u64,
    /// One way.
    delay: u64,
    /// What the queue holds, in thousandths of the bandwidth-delay product.
    queue: u64 = 1000,
    /// Per thousand.
    loss: u16 = 0,
};

const paths = [_]Path{
    .{ .name = "10 Mbit/s, 30 ms", .rate = 10_000_000, .delay = 15 * ms },
    .{ .name = "50 Mbit/s, 100 ms", .rate = 50_000_000, .delay = 50 * ms },
    .{ .name = "50 Mbit/s, 100 ms, queue 1/4", .rate = 50_000_000, .delay = 50 * ms, .queue = 250 },
    .{ .name = "50 Mbit/s, 30 ms, 0.1 % loss", .rate = 50_000_000, .delay = 15 * ms, .loss = 1 },
    .{ .name = "50 Mbit/s, 30 ms, 1 % loss", .rate = 50_000_000, .delay = 15 * ms, .loss = 10 },
    .{ .name = "10 Mbit/s, 1500 ms", .rate = 10_000_000, .delay = 750 * ms },
};

fn download(identity: peer.Identity, path: *const Path, seed: u64, small: bool) !struct { time: u64, datagrams: u64 } {
    const body = try gpa.alloc(u8, bytes);
    defer gpa.free(body);
    @memset(body, 'x');
    var client: peer.Side = .{ .server = false, .ctx = try peer.context(null), .prng = .init(seed), .local = .init(40_000), .remote = .init(4433), .sends = "GET", .expects = body, .window = 6 << 20 };
    defer client.deinit();
    var server: peer.Side = .{ .server = true, .ctx = try peer.context(identity), .prng = .init(~seed), .local = .init(4433), .remote = .init(40_000), .sends = body, .expects = "GET", .window = 6 << 20, .small = small };
    defer server.deinit();
    try client.start(0, null, null);
    const link: sim_net.Link = .{
        .delay = path.delay,
        .rate = path.rate,
        .loss = path.loss,
        .queue_bytes = @max(path.rate / 8 * (2 * path.delay / ms) / 1000 * path.queue / 1000, 15_000),
    };
    var net = sim_net.Network.init(gpa, .{ .seed = seed, .links = @splat(link), .proves_address = quic.sim_conn.provesAddress, .trace_content = false });
    defer net.deinit();
    const time = try sim_net.drive(&net, &client, &server, 600 * std.time.ns_per_s);
    return .{ .time = time, .datagrams = net.stats[1].sent };
}

pub fn main(init: std.process.Init) !void {
    const arguments = init.minimal.args.vector;
    const count = if (arguments.len >= 2) try std.fmt.parseInt(usize, std.mem.span(arguments[1]), 10) else 7;
    if (count == 0) return error.NoSeeds;
    const small = arguments.len == 3 and std.mem.eql(u8, std.mem.span(arguments[2]), "small");
    const identity = try peer.Identity.init();
    defer identity.deinit();
    const rates = try gpa.alloc(f64, count);
    defer gpa.free(rates);
    std.debug.print("backend: {s}\n", .{c.ngtcp2_version(0).*.version_str});
    for (&paths) |*path| {
        var datagrams: u64 = 0;
        for (rates, 0..) |*rate, seed| {
            const result = try download(identity, path, seed, small);
            rate.* = bytes * 8000.0 / @as(f64, @floatFromInt(result.time));
            datagrams += result.datagrams;
        }
        std.mem.sort(f64, rates, {}, std.sort.asc(f64));
        std.debug.print("{s}: median {d:.2} Mbit/s, {d:.2} to {d:.2}, {d} datagrams\n", .{ path.name, rates[count / 2], rates[0], rates[count - 1], datagrams / count });
    }
}
