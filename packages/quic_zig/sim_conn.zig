//! Seeded runs of two complete connections over the faulty network of
//! `sim_net.zig`. Packets are protected for real; only TLS follows a script, so
//! that every octet depends on the seed and the digest is the same everywhere.
//!
//! `sim.zig` drives loss recovery alone with the same scenarios. This adds what
//! only a connection has: key availability, frames sent again, stream state,
//! Retry and key updates.

const std = @import("std");
const connection = @import("connection.zig");
const packet = @import("packet.zig");
const protection = @import("protection.zig");
const sim = @import("sim.zig");
const sim_net = @import("sim_net.zig");
const test_peer = @import("test_peer.zig");
const token = @import("token.zig");
const Instant = @import("types.zig").Instant;

const ConnectionId = packet.ConnectionId;
const Endpoint = test_peer.Endpoint;
const ms = std.time.ns_per_ms;
const second = std.time.ns_per_s;
/// The client's address does not change, so any will do for the token.
const address = "192.0.2.1:4433";
/// Longer than any run. When everything is lost for a while the client's
/// probes come minutes apart.
const token_lifetime = 3600 * second;

pub const Scenario = enum {
    clean,
    loss,
    burst_loss,
    reorder,
    duplicate,
    damage,
    outage,
    bottleneck,
    amplification,
    chaos,
    /// The server answers the first Initial with a Retry, over a lossy link.
    retry,
    /// Both sides update keys as often as they may, over a lossy link.
    key_update,

    pub fn faults(scenario: Scenario) sim.Scenario {
        return switch (scenario) {
            .retry, .key_update => .chaos,
            inline else => |tag| @field(sim.Scenario, @tagName(tag)),
        };
    }
};

/// One endpoint as `sim_net.drive` wants it.
const Side = struct {
    peer: *Endpoint,
    /// What this side sends and what it should get.
    sends: []const u8,
    expects: []const u8,
    updates_keys: bool,
    key_updates: usize = 0,
    /// A server that validates addresses first.
    retry: ?token.Sealer,
    retries: usize = 0,
    /// A Retry packet that is due.
    pending: [256]u8 = undefined,
    pending_len: usize = 0,
    checks: u32 = 0,

    const Out = struct { len: usize, ect0: bool };

    pub fn poll(s: *Side, now: Instant, buffer: []u8) !?Out {
        if (s.pending_len > 0) {
            const len = s.pending_len;
            s.pending_len = 0;
            @memcpy(buffer[0..len], s.pending[0..len]);
            return .{ .len = len, .ect0 = false };
        }
        if (!s.peer.live) return null;
        if (s.updates_keys and !s.isDone()) {
            if (s.peer.conn.initiateKeyUpdate()) |_| {
                s.key_updates += 1;
            } else |err| if (err != error.NotAllowed) return err;
        }
        const len = try s.peer.next(buffer, now);
        return if (len == 0) null else .{ .len = len, .ect0 = false };
    }

    pub fn receive(s: *Side, now: Instant, arrival: sim_net.Arrival) !void {
        var bytes: [sim_net.datagram_max]u8 = undefined;
        const datagram = bytes[0..arrival.datagram.len];
        @memcpy(datagram, arrival.datagram);
        const e = s.peer;
        const waiting = !e.live;
        if (waiting and !try s.accept(now, datagram)) return;
        // Whatever the network does, no datagram may end a connection.
        try e.conn.readPacket(datagram, .{ .ecn = if (arrival.ce) .ce else if (arrival.ect0) .ect0 else .not_ect }, now);
        if (e.role == .server and !e.conn.received_packet) {
            // Nothing in it was authentic. A server keeps no state for that.
            e.conn.deinit();
            e.live = false;
        }
        // The client asks as soon as it can.
        if (e.role == .client and e.outgoing.items.len == 0 and e.conn.handshakeCompleted()) {
            try e.send(try e.conn.openStream(.bidi), s.sends, true);
        }
    }

    /// Returns whether there is a connection for the datagram now.
    fn accept(s: *Side, now: Instant, datagram: []const u8) !bool {
        const e = s.peer;
        const parsed = packet.parse(datagram, 0) catch return false;
        if (parsed != .protected or parsed.protected.type != .initial or datagram.len < packet.initial_datagram_min) return false;
        const head = parsed.protected;
        if (head.dcid.len < packet.initial_dcid_length_min and head.token.len == 0) return false;
        const client_id = try ConnectionId.init(head.scid);
        const initial_dcid = try ConnectionId.init(head.dcid);
        var original: ?ConnectionId = null;
        if (s.retry) |*sealer| {
            if (head.token.len == 0) {
                var nonce: [token.nonce_length]u8 = undefined;
                e.prng.random().bytes(&nonce);
                const chosen = e.randomId(8);
                const sealed = sealer.retry(nonce, packet.version_1, address, chosen.slice(), initial_dcid, now);
                s.pending_len = (try protection.writeRetry(&s.pending, client_id.slice(), chosen.slice(), initial_dcid.slice(), &sealed, 0)).len;
                s.retries += 1;
                return false;
            }
            original = sealer.verifyRetry(head.token, packet.version_1, address, head.dcid, now, token_lifetime) catch return false;
        }
        var config = e.config(now, client_id, e.randomId(8));
        config.initial_dcid = initial_dcid;
        config.retried_from = original;
        config.address_validated = original != null;
        config.reset_token = @splat(0x77);
        try e.start(config);
        return true;
    }

    pub fn deadline(s: *const Side, _: Instant) ?Instant {
        if (!s.peer.live) return null;
        const at = s.peer.conn.deadline();
        return if (at == connection.never) null else at;
    }

    pub fn onDeadline(s: *Side, now: Instant) !void {
        try s.peer.conn.onTimeout(now);
    }

    pub fn isDone(s: *const Side) bool {
        const e = s.peer;
        if (!e.live or !e.conn.handshakeConfirmed()) return false;
        const received = e.streams.getPtr(0) orelse return false;
        return received.fin and e.isSent() and e.conn.streams.count() == 0;
    }

    /// A complete recount takes long.
    pub fn check(s: *Side) !void {
        s.checks += 1;
        if (!s.peer.live or !(s.checks % 16 == 0 or s.isDone())) return;
        s.peer.conn.recovery.checkInvariants();
    }

    /// The other side's data arrived once, in order and unchanged.
    fn checkData(s: *const Side) !void {
        const received = s.peer.streams.getPtr(0) orelse return error.NoData;
        if (!std.mem.eql(u8, received.data.items, s.expects)) return error.WrongData;
        if (!received.closed or received.reset != null) return error.WrongEnd;
    }
};

/// Each packet is protected by itself, so one can be intact in a datagram that
/// is not.
pub fn provesAddress(datagram: []const u8, damaged_at: ?usize) bool {
    var it: packet.Datagram = .init(datagram, 8);
    while (it.next()) |entry| switch (entry.packet) {
        // A Handshake packet, or the token of a Retry.
        .protected => |p| {
            const intact = if (damaged_at) |at| at < entry.start or at >= entry.start + p.len else true;
            if (intact and (p.type == .handshake or p.token.len > 0)) return true;
        },
        else => {},
    };
    return false;
}

pub const Result = struct {
    digest: u64,
    finished_at: u64,
    datagrams: [2]u64,
    retries: usize,
    key_updates: usize,
    goodput: u64,
};

pub fn execute(gpa: std.mem.Allocator, scenario: Scenario, seed: u64) !Result {
    var run = sim.Run.fromSeed(scenario.faults(), seed);
    // A short exchange is over before an update is allowed.
    if (scenario == .key_update) run.work.bytes[1] = @max(run.work.bytes[1], 100_000);
    return executeRun(gpa, scenario, seed, &run);
}

/// The network and the work come from `run`. The scenario only decides about
/// Retry and key updates, and the seed about octets and random faults.
pub fn executeRun(gpa: std.mem.Allocator, scenario: Scenario, seed: u64, run: *const sim.Run) !Result {
    var params = test_peer.default_params;
    // When every datagram up to the last fate is lost, the probes take longer
    // than an idle timeout. A handshake that locks up must not end by one.
    if (run.fates.len > 0) params.max_idle_timeout = 0;
    // Data that shows where it belongs.
    const data = try gpa.alloc(u8, @max(run.work.bytes[0], run.work.bytes[1], 1));
    defer gpa.free(data);
    for (data, 0..) |*byte, i| byte.* = @truncate(i ^ i >> 8 ^ i >> 16);
    const request = data[0..run.work.bytes[0]];
    const response = data[0..@max(run.work.bytes[1], 1)];

    var client: Side = .{
        .peer = try Endpoint.create(gpa, .client, seed *% 3 +% 1, .{ .params = params, .suite = suiteFor(seed) }),
        .sends = request,
        .expects = response,
        .updates_keys = scenario == .key_update,
        .retry = null,
    };
    defer client.peer.destroy();
    var server: Side = .{
        .peer = try Endpoint.create(gpa, .server, seed *% 5 +% 2, .{ .params = params, .suite = suiteFor(seed), .certificate = run.work.chain, .response = response }),
        .sends = response,
        .expects = request,
        .updates_keys = scenario == .key_update,
        .retry = if (scenario == .retry) .init("a secret of the server") else null,
    };
    defer server.peer.destroy();
    const e = client.peer;
    try e.start(e.config(0, e.randomId(8), e.randomId(8)));

    var net = sim_net.Network.init(gpa, .{
        .seed = seed,
        .links = run.links,
        .outages = &run.outages,
        .fates = run.fates,
        .proves_address = provesAddress,
    });
    defer net.deinit();
    const end = try sim_net.drive(&net, &client, &server, run.limit);
    try client.checkData();
    try server.checkData();
    return .{
        .digest = net.digest(),
        .finished_at = end,
        .datagrams = .{ net.stats[0].sent, net.stats[1].sent },
        .retries = server.retries,
        .key_updates = client.key_updates + server.key_updates,
        .goodput = @as(u64, response.len) * 8 * second / @max(end, 1),
    };
}

fn suiteFor(seed: u64) @FieldType(test_peer.Options, "suite") {
    return switch (seed % 3) {
        0 => .aes_128_gcm_sha256,
        1 => .aes_256_gcm_sha384,
        else => .chacha20_poly1305_sha256,
    };
}

/// Runs one seed and checks what only this scenario promises.
pub fn check(gpa: std.mem.Allocator, scenario: Scenario, seed: u64) !Result {
    const result = try execute(gpa, scenario, seed);
    const run = sim.Run.fromSeed(scenario.faults(), seed);
    switch (scenario) {
        .clean => if (result.finished_at > 22 * run.links[0].delay + 50 * ms) return error.PoorGoodput,
        .retry => if (result.retries == 0) return error.NoRetry,
        .key_update => if (result.key_updates == 0) return error.NoKeyUpdate,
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

/// Runs all `fates.len ^ length` combinations of fates for the first datagrams
/// of two connections, on a network without any other fault. Returns how many
/// those were.
pub fn exhaust(gpa: std.mem.Allocator, scenario: Scenario, comptime length: usize, fates: []const sim_net.Fate, chain: u32) !usize {
    var it: sim.Combinations(length) = .{ .fates = fates };
    while (it.next()) |chosen| {
        const run: sim.Run = .{
            .work = .{ .chain = chain, .bytes = .{ 1500, 6000 } },
            .links = @splat(.{ .delay = 10 * ms, .reorder_delay = 35 * ms }),
            .fates = chosen,
            .limit = 600 * second,
        };
        const result = executeRun(gpa, scenario, it.index, &run) catch |err| {
            std.debug.print("{t}, certificate message of {d} bytes, fates {any}\n", .{ scenario, chain, chosen });
            return err;
        };
        if (scenario == .retry and result.retries == 0) return error.NoRetry;
    }
    return it.index;
}

test "two connections complete whichever of their first datagrams are lost" {
    // `sim_audit.zig` goes further.
    for ([_]Scenario{ .clean, .retry }) |scenario| {
        for ([_]u32{ 1000, 12_000 }) |chain| _ = try exhaust(std.testing.allocator, scenario, 6, &.{ .deliver, .drop }, chain);
    }
}

test "the fates apply to the datagrams of two connections in order" {
    const run: sim.Run = .{
        .work = .{ .chain = 1000, .bytes = .{ 1500, 6000 } },
        .links = @splat(.{ .delay = 10 * ms }),
        .fates = &.{ .drop, .drop, .drop },
        .limit = 600 * second,
    };
    const late = try executeRun(std.testing.allocator, .clean, 1, &run);
    // The ClientHello and both probes a second later are lost, so the next two
    // follow after two more seconds.
    try std.testing.expect(late.finished_at > 2900 * ms);
    var clean = run;
    clean.fates = &.{};
    try std.testing.expect((try executeRun(std.testing.allocator, .clean, 1, &clean)).finished_at < 300 * ms);
}

test "two connections complete in every scenario for a range of seeds" {
    for (std.enums.values(Scenario)) |scenario| {
        var seed: u64 = 0;
        _ = sweep(std.testing.allocator, scenario, 0, 8, &seed) catch |err| {
            std.debug.print("replay: zig build quic-sim -Dprofile=core -- --connections --scenario {t} --seed {d}\n", .{ scenario, seed });
            return err;
        };
    }
}

test "the same seeds give the same connections in every build mode" {
    var seed: u64 = 0;
    try std.testing.expectEqual(15397854745253015195, try sweep(std.testing.allocator, .chaos, 1000, 16, &seed));
}
