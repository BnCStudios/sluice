//! Multi-seed simulation with packet loss and jitter: ACME certificate rotation
//! and key wiping, lease failover, STEK rotation, mTLS revocation in mid-run and
//! Prometheus output. A run that misses the revocation or any loss fails.

const std = @import("std");
const core_io = @import("core_io");
const tls = @import("tls");
const acme = @import("acme");
const cluster = @import("cluster");
const telemetry = @import("telemetry");
const http_server = @import("root.zig");

fn simHandler(ctx: *const http_server.RequestContext) http_server.Response {
    const id = ctx.param("id") orelse return .{ .status = 400 };
    return .{ .status = 200, .body = .{ .slice = id } };
}

const revoke_at = 5;

fn simulate(seed: u64, packets: u32, drop_pct: u8) !void {
    const SimServer = http_server.Server(.{
        .limits = .{ .connections_max = 100, .pool_shed_watermark_pct = 90 },
        .routes = &.{
            .{
                .method = .POST,
                .path = "/api/jobs/:id",
                .handler = simHandler,
                .require_client_cert_prefix = "spiffe://prod/",
            },
        },
    });

    var sim = core_io.SimNet(64).init(seed, .{
        .drop_pct = drop_pct,
        .min_delay_ns = 1_000_000,
        .max_jitter_ns = 4_000_000,
    });
    const cli_addr = core_io.Address{ .ip_v4 = .{ 10, 0, 1, 5 }, .port = 50_000 };
    const srv_addr = core_io.Address{ .ip_v4 = .{ 10, 0, 1, 1 }, .port = 443 };

    var srv = SimServer{};
    var hist = telemetry.LatencyHistogram{};
    var rev_list = tls.RevocationList{};
    var rev_sync = cluster.RevocationSync{};
    var lease_coord = cluster.AcmeLeaseCoordinator{};
    var stek_ring = cluster.StekRing{};

    stek_ring.rotate(1, @splat(0x10));
    stek_ring.rotate(2, @splat(0x20));
    stek_ring.rotate(3, @splat(0x30));
    stek_ring.rotate(4, @splat(0x40));
    try std.testing.expect(stek_ring.lookupDecryptKey(1) == null);
    try std.testing.expectEqual(@as(u64, 4), stek_ring.currentEncryptKey().?.epoch);

    try std.testing.expect(try lease_coord.tryAcquire(0xABCD, 1, 1000, 30));
    try std.testing.expect(!try lease_coord.tryAcquire(0xABCD, 2, 1015, 30));
    try std.testing.expect(try lease_coord.tryAcquire(0xABCD, 2, 1035, 30));

    var key1 = [_]u8{ 0xDE, 0xAD, 0xBE, 0xEF };
    var key2 = [_]u8{ 0xCA, 0xFE, 0xBA, 0xBE };
    var b1 = tls.CertBundle{
        .leaf_der = "sim-cert-v1",
        .intermediates_der = &.{},
        .private_key = .{ .der_bytes = &key1 },
        .not_after_epoch = 2000,
    };
    const b2 = tls.CertBundle{
        .leaf_der = "sim-cert-v2",
        .intermediates_der = &.{},
        .private_key = .{ .der_bytes = &key2 },
        .not_after_epoch = 4000,
    };
    var policy = tls.HostTlsPolicy.init("edge.sluice.dev", &b1, .required);
    try std.testing.expectEqual(&b1, policy.rotateCert(&b2).?);
    try std.testing.expectEqual(&b2, policy.activeCert().?);
    b1.private_key.wipe();
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0, 0, 0, 0 }, &key1);
    const renew_ts = acme.nextRenewalEpoch(1000, 4000, null, seed);
    try std.testing.expect(renew_ts > 1000 and renew_ts < 4000);

    for (0..packets) |_| {
        try sim.send(cli_addr, srv_addr, "POST /api/jobs/77 HTTP/1.1\r\nHost: edge\r\ntraceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\n\r\n");
    }
    sim.advanceClock(10_000_000);

    const peer = tls.PeerCert{
        .subject_cn = "worker-a",
        .san_uri = "spiffe://prod/worker-a",
        .serial = 555,
        .sha256 = @splat(0),
        .not_after_epoch = 999999,
    };

    var rx_buf: [512]u8 = undefined;
    var delivered: u32 = 0;
    var served: u32 = 0;
    while (sim.recvFor(srv_addr, &rx_buf)) |pkt| {
        delivered += 1;
        if (delivered == revoke_at) {
            try std.testing.expectEqual(1, try rev_sync.applyCheckedDelta(.{ .version = 1, .serials = &.{peer.serial} }, &rev_list));
        }
        if (rev_list.isPeerRevoked(&peer)) continue;
        const res = srv.dispatchRaw(rx_buf[0..pkt.len], &peer, sim.now_ns);
        try std.testing.expectEqual(@as(u16, 200), res.status);
        hist.record(2_000_000);
        served += 1;
    }

    try std.testing.expectEqual(sim.packets_sent, sim.packets_dropped + sim.packets_delivered);
    if (delivered < revoke_at) return error.RevocationUnreached;
    if (sim.packets_dropped == 0) return error.LossUnreached;
    try std.testing.expectEqual(revoke_at - 1, served);

    var prom_buf: [2048]u8 = undefined;
    const prom = try telemetry.formatPrometheus(&hist, srv.spans.dropped, &prom_buf);
    try std.testing.expect(std.mem.indexOf(u8, prom, "sluice_http_request_duration_seconds_count 4\n") != null);

    stek_ring.wipeAll();
}

test "revocation, rotation, failover and telemetry hold under packet loss for every seed" {
    for ([_]u64{ 101, 2026, 99991 }) |seed| try simulate(seed, 20, 15);
}

test "a simulation that never reaches the revocation or a lost packet fails" {
    for ([_]u64{ 101, 2026, 99991 }) |seed| {
        try std.testing.expectError(error.RevocationUnreached, simulate(seed, revoke_at - 1, 15));
    }
    try std.testing.expectError(error.RevocationUnreached, simulate(101, revoke_at - 1, 0));
    try std.testing.expectError(error.LossUnreached, simulate(101, revoke_at, 0));
}
