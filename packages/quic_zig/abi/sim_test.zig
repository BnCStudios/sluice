//! Two connections through the C interface, with real TLS and libcrypto, over
//! the seeded faulty network. The trace covers times and lengths, since the
//! keys differ from run to run.

const std = @import("std");
const quic = @import("quic_zig");
const peer = @import("sim_peer.zig");
const sim_net = quic.sim_net;
const testing = std.testing;

fn run(identity: peer.Identity, scenario: quic.sim_conn.Scenario, seed: u64) !u64 {
    const plan = quic.sim.Run.fromSeed(scenario.faults(), seed);
    const data = try testing.allocator.alloc(u8, @max(plan.work.bytes[0], plan.work.bytes[1]));
    defer testing.allocator.free(data);
    for (data, 0..) |*byte, i| byte.* = @truncate(i ^ i >> 8 ^ i >> 16);
    const request = data[0..plan.work.bytes[0]];
    const response = data[0..plan.work.bytes[1]];
    var client: peer.Side = .{ .server = false, .ctx = try peer.context(null), .prng = .init(seed), .local = .init(40_000), .remote = .init(4433), .validates = false, .sends = request, .expects = response };
    defer client.deinit();
    var server: peer.Side = .{ .server = true, .ctx = try peer.context(identity), .prng = .init(~seed), .local = .init(4433), .remote = .init(40_000), .validates = scenario == .retry, .sends = response, .expects = request };
    defer server.deinit();
    try client.start(0, null, null);
    var net = sim_net.Network.init(testing.allocator, .{
        .seed = seed,
        .links = plan.links,
        .outages = &plan.outages,
        .proves_address = quic.sim_conn.provesAddress,
        .trace_content = false,
    });
    defer net.deinit();
    _ = try sim_net.drive(&net, &client, &server, plan.limit);
    return net.digest();
}

test "real TLS handshakes and transfers survive every scenario, the same way each time" {
    const identity = try peer.Identity.init();
    defer identity.deinit();
    // Key updates are the engine's own business, and `sim_conn` covers them.
    for ([_]quic.sim_conn.Scenario{ .clean, .loss, .burst_loss, .reorder, .duplicate, .damage, .outage, .amplification, .chaos, .retry }) |scenario| {
        for (0..20) |seed| {
            errdefer std.debug.print("{t} seed {d}\n", .{ scenario, seed });
            const digest = try run(identity, scenario, seed);
            if (seed < 3) try testing.expectEqual(digest, try run(identity, scenario, seed));
        }
    }
}
