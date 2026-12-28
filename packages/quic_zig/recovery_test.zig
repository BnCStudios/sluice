const std = @import("std");
const recovery = @import("recovery.zig");
const types = @import("types.zig");
const t = std.testing;
const ms = std.time.ns_per_ms;
const Space = types.Space;
const PacketRange = types.PacketRange;
const Recovery = recovery.Recovery(u32);

/// Collects what the connection would be told.
const Log = struct {
    acked: std.ArrayList(u64) = .empty,
    lost: std.ArrayList(u64) = .empty,
    discarded: std.ArrayList(u64) = .empty,

    const Sink = struct {
        log: *Log,
        pub fn acked(self: Sink, _: Space, pn: u64, meta: u32) void {
            add(&self.log.acked, pn, meta);
        }
        pub fn lost(self: Sink, _: Space, pn: u64, meta: u32) void {
            add(&self.log.lost, pn, meta);
        }
        pub fn discarded(self: Sink, _: Space, pn: u64, meta: u32) void {
            add(&self.log.discarded, pn, meta);
        }
        fn add(list: *std.ArrayList(u64), pn: u64, meta: u32) void {
            std.debug.assert(meta == @as(u32, @truncate(pn)) +% 7);
            list.append(t.allocator, pn) catch @panic("OOM");
        }
    };

    fn deinit(self: *Log) void {
        self.acked.deinit(t.allocator);
        self.lost.deinit(t.allocator);
        self.discarded.deinit(t.allocator);
    }

    fn clear(self: *Log) void {
        self.acked.clearRetainingCapacity();
        self.lost.clearRetainingCapacity();
        self.discarded.clearRetainingCapacity();
    }
};

const Harness = struct {
    r: Recovery,
    log: Log = .{},

    fn init(options: struct {
        is_server: bool = true,
        confirmed: bool = true,
        ecn: bool = false,
        pacing: bool = false,
        max_packets: u32 = 1024,
        allocator: std.mem.Allocator = t.allocator,
    }) Harness {
        var self: Harness = .{ .r = .init(.{
            .allocator = options.allocator,
            .is_server = options.is_server,
            .ecn = options.ecn,
            .pacing = options.pacing,
            .max_packets = options.max_packets,
        }) };
        if (options.confirmed) self.r.setHandshakeConfirmed();
        return self;
    }

    fn deinit(self: *Harness) void {
        self.r.checkInvariants();
        self.r.deinit();
        self.log.deinit();
    }

    fn packet(pn: u64, at: u64) Recovery.Packet {
        return .{ .pn = pn, .sent_at = at, .size = 1200, .ack_eliciting = true, .in_flight = true, .meta = @as(u32, @truncate(pn)) +% 7 };
    }

    fn send(self: *Harness, space: Space, pn: u64, at: u64) !void {
        try self.r.onPacketSent(space, packet(pn, at));
        self.r.onElicitingDatagramSent();
        self.r.checkInvariants();
    }

    fn sendAckOnly(self: *Harness, pn: u64, at: u64) !void {
        var p = packet(pn, at);
        p.ack_eliciting = false;
        p.in_flight = false;
        try self.r.onPacketSent(.application, p);
    }

    fn ackWith(self: *Harness, space: Space, ranges: []const PacketRange, delay: u64, ecn: ?recovery.EcnCounts, now: u64) !void {
        try self.r.onAck(space, ranges, delay, ecn, now, Log.Sink{ .log = &self.log });
        self.r.checkInvariants();
    }

    fn ack(self: *Harness, space: Space, smallest: u64, largest: u64, now: u64) !void {
        try self.ackWith(space, &.{.{ .smallest = smallest, .largest = largest }}, 0, null, now);
    }

    fn timeout(self: *Harness, now: u64) recovery.Action {
        defer self.r.checkInvariants();
        return self.r.onTimeout(now, Log.Sink{ .log = &self.log });
    }

    fn discard(self: *Harness, space: Space) void {
        self.r.discardSpace(space, Log.Sink{ .log = &self.log });
        self.r.checkInvariants();
    }
};

test "round trip estimate of section 5.3, with the delay limited once confirmed" {
    var h = Harness.init(.{ .confirmed = false });
    defer h.deinit();
    try t.expectEqual(333 * ms, h.r.rtt.smoothed);
    // The first sample ignores the reported delay.
    try h.send(.application, 0, 0);
    try h.ackWith(.application, &.{.{ .smallest = 0, .largest = 0 }}, 50 * ms, null, 100 * ms);
    try t.expectEqual(100 * ms, h.r.rtt.smoothed);
    try t.expectEqual(50 * ms, h.r.rtt.variation);
    try t.expectEqual(100 * ms, h.r.rtt.min);
    // 180 ms with a delay of 40 ms: adjusted 140 ms.
    try h.send(.application, 1, 200 * ms);
    try h.ackWith(.application, &.{.{ .smallest = 1, .largest = 1 }}, 40 * ms, null, 380 * ms);
    try t.expectEqual(180 * ms, h.r.rtt.latest);
    try t.expectEqual(105 * ms, h.r.rtt.smoothed);
    try t.expectEqual(47_500_000, h.r.rtt.variation);
    // Confirmed: of 80 ms only max_ack_delay (25 ms) counts, so 155 ms.
    h.r.setHandshakeConfirmed();
    try h.send(.application, 2, 400 * ms);
    try h.ackWith(.application, &.{.{ .smallest = 2, .largest = 2 }}, 80 * ms, null, 580 * ms);
    try t.expectEqual((7 * 105 * ms + 155 * ms) / 8, h.r.rtt.smoothed);
    // Subtracting 25 ms would go below the minimum, so nothing is subtracted.
    const before = h.r.rtt.smoothed;
    try h.send(.application, 3, 600 * ms);
    try h.ackWith(.application, &.{.{ .smallest = 3, .largest = 3 }}, 25 * ms, null, 720 * ms);
    try t.expectEqual((7 * before + 120 * ms) / 8, h.r.rtt.smoothed);
    try t.expectEqual(100 * ms, h.r.rtt.min);
}

test "Initial packets are acknowledged without delay, whatever the peer says" {
    var h = Harness.init(.{ .confirmed = false });
    defer h.deinit();
    try h.send(.initial, 0, 0);
    try h.ack(.initial, 0, 0, 100 * ms);
    try h.send(.initial, 1, 100 * ms);
    try h.ackWith(.initial, &.{.{ .smallest = 1, .largest = 1 }}, 90 * ms, null, 300 * ms);
    try t.expectEqual((7 * 100 * ms + 200 * ms) / 8, h.r.rtt.smoothed);
}

test "no sample without the largest packet or without an ack-eliciting one" {
    var h = Harness.init(.{});
    defer h.deinit();
    try h.send(.application, 0, 0);
    try h.sendAckOnly(1, 10 * ms);
    try h.ack(.application, 1, 1, 500 * ms);
    try t.expectEqual(null, h.r.rtt.first_sample_at);
    // The largest is not new.
    try h.ack(.application, 0, 1, 600 * ms);
    try t.expectEqual(null, h.r.rtt.first_sample_at);
    // An ACK-only packet as the largest counts if another one was ack-eliciting.
    try h.send(.application, 2, 700 * ms);
    try h.sendAckOnly(3, 710 * ms);
    try h.ack(.application, 2, 3, 760 * ms);
    try t.expectEqual(50 * ms, h.r.rtt.latest);
}

test "a burst sent at one instant still gives a sample when some of it is missing" {
    var h = Harness.init(.{});
    defer h.deinit();
    for (0..6) |pn| try h.send(.application, pn, 0);
    try h.ackWith(.application, &.{ .{ .smallest = 5, .largest = 5 }, .{ .smallest = 2, .largest = 3 } }, 0, null, 70 * ms);
    try t.expectEqual(70 * ms, h.r.rtt.latest);
}

test "a packet is lost three packets behind, or after 9/8 of a round trip" {
    var h = Harness.init(.{});
    defer h.deinit();
    for (0..6) |pn| try h.send(.application, pn, pn * ms);
    try h.ack(.application, 4, 4, 104 * ms);
    try t.expectEqualSlices(u64, &.{4}, h.log.acked.items);
    try t.expectEqualSlices(u64, &.{ 0, 1 }, h.log.lost.items);
    // 2 was sent at 2 ms; the delay is 112.5 ms.
    try t.expectEqual(114_500_000, h.r.deadline());
    try t.expectEqual(.none, h.timeout(114_499_999));
    try t.expectEqual(2, h.log.lost.items.len);
    try t.expectEqual(.none, h.timeout(114_500_000));
    try t.expectEqualSlices(u64, &.{ 0, 1, 2 }, h.log.lost.items);
    try t.expectEqual(115_500_000, h.r.deadline());
    // A late acknowledgment of 3 in time; those of lost packets change nothing.
    try h.ack(.application, 0, 4, 115 * ms);
    try t.expectEqualSlices(u64, &.{ 4, 3 }, h.log.acked.items);
    try t.expectEqual(1200, h.r.bytes_in_flight);
    // 5 is newer than anything acknowledged: only a probe can help.
    try t.expect(h.r.deadline().? > 200 * ms);
}

test "skipped packet numbers do not count as packets behind" {
    var h = Harness.init(.{});
    defer h.deinit();
    try h.send(.application, 0, 0);
    try h.send(.application, 4, 0);
    try h.send(.application, 5, 0);
    try h.send(.application, 6, 0);
    try h.ack(.application, 5, 5, 10 * ms);
    try t.expectEqual(0, h.log.lost.items.len);
    try h.ack(.application, 6, 6, 10 * ms);
    try t.expectEqualSlices(u64, &.{0}, h.log.lost.items);
}

test "acknowledging what was never sent is a protocol violation and changes nothing" {
    var h = Harness.init(.{});
    defer h.deinit();
    try t.expectError(error.ProtocolViolation, h.ack(.application, 0, 0, 1));
    for ([_]u64{ 3, 4, 5, 9, 10 }) |pn| try h.send(.application, pn, 0);
    const bad = [_][]const PacketRange{
        &.{},
        &.{.{ .smallest = 10, .largest = 11 }},
        &.{.{ .smallest = 9, .largest = types.packet_number_max }},
        &.{.{ .smallest = 6, .largest = 6 }},
        &.{.{ .smallest = 8, .largest = 10 }},
        &.{ .{ .smallest = 10, .largest = 10 }, .{ .smallest = 2, .largest = 5 } },
        &.{.{ .smallest = 10, .largest = 9 }},
        &.{ .{ .smallest = 4, .largest = 5 }, .{ .smallest = 9, .largest = 9 } },
        &.{ .{ .smallest = 9, .largest = 10 }, .{ .smallest = 5, .largest = 9 } },
        &.{ .{ .smallest = 0, .largest = 0 }, .{ .smallest = 0, .largest = 0 } },
    };
    for (bad) |ranges| {
        try t.expectError(error.ProtocolViolation, h.ackWith(.application, ranges, 0, null, 5 * ms));
        try t.expectEqual(6000, h.r.bytes_in_flight);
        try t.expectEqual(0, h.log.acked.items.len);
    }
    try h.ackWith(.application, &.{ .{ .smallest = 9, .largest = 10 }, .{ .smallest = 3, .largest = 5 } }, 0, null, 5 * ms);
    try t.expectEqual(0, h.r.bytes_in_flight);
}

test "the probe timeout doubles, spans spaces and starts again on progress" {
    var h = Harness.init(.{ .confirmed = false });
    defer h.deinit();
    try h.send(.initial, 0, 0);
    // 333 + 4 * 166.5 ms.
    try t.expectEqual(999 * ms, h.r.deadline());
    try h.send(.handshake, 0, 10 * ms);
    try t.expectEqual(999 * ms, h.r.deadline());
    try t.expectEqual(.none, h.timeout(998 * ms));
    try t.expectEqual(Space.initial, h.timeout(999 * ms).probe);
    try t.expectEqual(0, h.log.lost.items.len);
    try t.expectEqual(2 * 999 * ms, h.r.deadline());
    // A probe restarts the timer of its space; Handshake is now the earlier one.
    try h.send(.initial, 1, 999 * ms);
    try t.expectEqual((10 + 2 * 999) * ms, h.r.deadline());
    try t.expectEqual(Space.handshake, h.timeout((10 + 2 * 999) * ms).probe);
    h.discard(.initial);
    try t.expectEqualSlices(u64, &.{ 0, 1 }, h.log.discarded.items);
    try t.expectEqual((10 + 999) * ms, h.r.deadline());
    try h.ack(.handshake, 0, 0, 2100 * ms);
    try t.expectEqual(null, h.r.deadline());
}

test "application data is probed only when confirmed, with max_ack_delay" {
    var h = Harness.init(.{ .confirmed = false });
    defer h.deinit();
    try h.send(.application, 0, 0);
    try t.expectEqual(null, h.r.deadline());
    h.r.setHandshakeConfirmed();
    h.r.setMaxAckDelay(40 * ms);
    try t.expectEqual((999 + 40) * ms, h.r.deadline());
    try t.expectEqual(Space.application, h.timeout(1039 * ms).probe);
    try t.expectEqual(2 * 1039 * ms, h.r.deadline());
    try t.expectEqual(1039 * ms, h.r.probeTimeoutDuration(.application));
    try t.expectEqual(999 * ms, h.r.probeTimeoutDuration(.handshake));
}

test "a full window of data that the peer cannot read yet ends in a handshake probe" {
    var h = Harness.init(.{ .is_server = false, .confirmed = false });
    defer h.deinit();
    h.r.setHandshakeKeys();
    try h.send(.handshake, 0, 0);
    try h.send(.handshake, 1, 0);
    for (0..9) |pn| try h.send(.application, pn, 0);
    // The packet with the last handshake message is lost. The message cannot
    // go out again, because the application data fills what is left of the window.
    try h.ack(.handshake, 1, 1, 100 * ms);
    try t.expectEqual(.none, h.timeout(h.r.deadline().?));
    try t.expectEqualSlices(u64, &.{0}, h.log.lost.items);
    h.r.exempt_datagrams = 0;
    try t.expectEqual(0, h.r.sendAllowance(200 * ms).bytes);
    const at = h.r.deadline().?;
    try t.expectEqual(300 * ms, at);
    try t.expectEqual(Space.handshake, h.timeout(at).probe);
    try t.expect(h.r.sendAllowance(at).bytes > 0);
    h.r.setHandshakeConfirmed();
    try t.expectEqual(Space.application, h.timeout(h.r.deadline().?).probe);
}

test "a client keeps probing until the server must know its address" {
    var h = Harness.init(.{ .is_server = false, .confirmed = false });
    defer h.deinit();
    try t.expectEqual(null, h.r.deadline());
    try h.send(.initial, 0, 0);
    // Only 0-RTT data is in flight besides; that is no reason to go quiet.
    try h.send(.application, 0, 1 * ms);
    try h.ack(.initial, 0, 0, 100 * ms);
    // 100 + 4 * 50 ms after the acknowledgment, although nothing is outstanding.
    try t.expectEqual(400 * ms, h.r.deadline());
    try t.expectEqual(Space.initial, h.timeout(400 * ms).probe);
    try t.expectEqual((400 + 600) * ms, h.r.deadline());
    // Acknowledged Initial packets do not end the backoff.
    try h.send(.initial, 1, 400 * ms);
    try h.ack(.initial, 1, 1, 500 * ms);
    try t.expectEqual(1, h.r.pto_count);
    h.r.setHandshakeKeys();
    try t.expectEqual(Space.handshake, h.timeout(h.r.deadline().?).probe);
    try h.send(.handshake, 0, 2000 * ms);
    try h.ack(.handshake, 0, 0, 2100 * ms);
    try t.expectEqual(0, h.r.pto_count);
    // The 0-RTT data still waits for the handshake to be confirmed.
    try t.expectEqual(Space.handshake, h.timeout(h.r.deadline().?).probe);
    h.discard(.application);
    try t.expectEqual(null, h.r.deadline());
}

test "a server at the amplification limit has no probe timeout, but still finds losses" {
    var h = Harness.init(.{ .confirmed = false });
    defer h.deinit();
    for (0..3) |pn| try h.send(.handshake, pn, pn * ms);
    h.r.setAmplificationLimited(true);
    try t.expectEqual(null, h.r.deadline());
    try t.expectEqual(.none, h.timeout(5000 * ms));
    h.r.setAmplificationLimited(false);
    // The timeout has passed meanwhile and is due at once.
    try t.expect(h.r.deadline().? < 5000 * ms);
    try t.expectEqual(Space.handshake, h.timeout(5000 * ms).probe);
    h.r.setAmplificationLimited(true);
    try h.ack(.handshake, 2, 2, 5000 * ms);
    try t.expect(h.r.deadline() != null);
}

/// The events of section 7.6.3 up to the last acknowledgment. The estimate is
/// set so that it gives the example's probe timeout of two seconds once the
/// final sample of 200 ms is included.
const Example = struct {
    first_sample_at: u64 = 0,
    also_acked: ?u64 = null,
    handshake_acked_at: ?u64 = null,

    fn run(self: Example, h: *Harness) !void {
        const s = std.time.ns_per_s;
        h.r.congestion.window = 100 * 1200;
        try h.send(.application, 1, 0);
        try h.send(.application, 2, 1 * s);
        try h.ack(.application, 1, 1, 1_200 * ms);
        for (3..8, 2..) |pn, at| {
            if (self.handshake_acked_at == at) {
                try h.send(.handshake, 0, at * s);
                try h.ack(.handshake, 0, 0, at * s + 1);
            }
            try h.send(.application, pn, at * s);
        }
        try h.send(.application, 8, 8 * s);
        try h.send(.application, 9, 12 * s);
        h.r.rtt = .{ .latest = s, .smoothed = s, .variation = 91_666_667, .min = 200 * ms, .first_sample_at = self.first_sample_at };
        h.log.clear();
        const last: PacketRange = .{ .smallest = 9, .largest = 9 };
        if (self.also_acked) |pn| {
            try h.ackWith(.application, &.{ last, .{ .smallest = pn, .largest = pn } }, 0, null, 12_200 * ms);
        } else {
            try h.ackWith(.application, &.{last}, 0, null, 12_200 * ms);
            try t.expectEqualSlices(u64, &.{ 2, 3, 4, 5, 6, 7, 8 }, h.log.lost.items);
        }
        try t.expectEqual(2 * s, h.r.probeTimeoutDuration(.application));
    }
};

test "persistent congestion: the example of section 7.6.3" {
    var h = Harness.init(.{});
    defer h.deinit();
    try (Example{}).run(&h);
    try t.expectEqual(2400, h.r.congestion.window);
    try t.expectEqual(200 * ms, h.r.rtt.min);
}

test "no persistent congestion if a packet in between arrived, or before the first sample" {
    for ([_]Example{
        .{ .also_acked = 5 },
        .{ .handshake_acked_at = 4 },
        .{ .first_sample_at = 1_200 * ms },
    }) |example| {
        var h = Harness.init(.{});
        defer h.deinit();
        try example.run(&h);
        try t.expectEqual(70 * 1200, h.r.congestion.window);
    }
}

test "losses found one after the other add up to persistent congestion" {
    var h = Harness.init(.{});
    defer h.deinit();
    try h.send(.application, 0, 0);
    try h.ack(.application, 0, 0, 10 * ms);
    h.r.congestion.window = 100 * 1200;
    try h.send(.application, 1, 20 * ms);
    try h.send(.application, 2, 200 * ms);
    try h.send(.application, 3, 201 * ms);
    // 2 is too young to be lost yet.
    try h.ack(.application, 3, 3, 211 * ms);
    try t.expectEqualSlices(u64, &.{1}, h.log.lost.items);
    try t.expectEqual(70 * 1200, h.r.congestion.window);
    // (10 + 4 * 3.75 + 25) * 3 = 150 ms, and they are 180 ms apart.
    _ = h.timeout(h.r.deadline().?);
    try t.expectEqualSlices(u64, &.{ 1, 2 }, h.log.lost.items);
    try t.expectEqual(2400, h.r.congestion.window);
}

test "the window opens in slow start, not in recovery and not without use" {
    var h = Harness.init(.{});
    defer h.deinit();
    try t.expectEqual(12_000, h.r.sendAllowance(0).bytes);
    for (0..10) |pn| try h.send(.application, pn, 0);
    try t.expectEqual(recovery.Allowance{ .bytes = 0, .at = recovery.never }, h.r.sendAllowance(0));
    try h.ack(.application, 0, 9, 50 * ms);
    try t.expectEqual(24_000, h.r.congestion.window);
    // Two packets per round trip do not use 20.
    var pn: u64 = 10;
    for (1..6) |round| {
        try h.send(.application, pn, round * 50 * ms);
        try h.send(.application, pn + 1, round * 50 * ms);
        try h.ack(.application, pn, pn + 1, (round + 1) * 50 * ms);
        pn += 2;
    }
    try t.expectEqual(24_000, h.r.congestion.window);
    // A loss: 0.7 of the window, and one datagram may go although it is full.
    for (0..20) |i| try h.send(.application, pn + i, 400 * ms);
    try h.ack(.application, pn + 3, pn + 3, 450 * ms);
    try t.expectEqual(16_800, h.r.congestion.window);
    try t.expectEqual(1200, h.r.sendAllowance(450 * ms).bytes);
    try h.send(.application, pn + 20, 450 * ms);
    try t.expectEqual(0, h.r.sendAllowance(450 * ms).bytes);
    // Packets sent before the loss neither shrink nor grow it.
    try h.ack(.application, pn + 8, pn + 19, 460 * ms);
    try t.expectEqual(16_800, h.r.congestion.window);
}

test "a probe passes a full window and an exhausted pacer" {
    var h = Harness.init(.{ .pacing = true });
    defer h.deinit();
    for (0..10) |pn| try h.send(.application, pn, 0);
    try t.expectEqual(0, h.r.sendAllowance(0).bytes);
    const at = h.r.deadline().?;
    try t.expectEqual(Space.application, h.timeout(at).probe);
    try t.expectEqual(2400, h.r.sendAllowance(at).bytes);
    try h.send(.application, 10, at);
    try t.expectEqual(1200, h.r.sendAllowance(at).bytes);
    try h.send(.application, 11, at);
    try t.expectEqual(0, h.r.sendAllowance(at).bytes);
    try t.expectEqual(14_400, h.r.bytes_in_flight);
}

test "a probe of several packets in one datagram uses up one of two" {
    var h = Harness.init(.{ .confirmed = false });
    defer h.deinit();
    for (0..5) |pn| {
        try h.send(.initial, pn, 0);
        try h.send(.handshake, pn, 0);
    }
    const at = h.r.deadline().?;
    try t.expectEqual(Space.initial, h.timeout(at).probe);
    for ([_]u64{ 1200, 0 }, 5..) |left, pn| {
        for ([_]Space{ .initial, .handshake }) |space| {
            var half = Harness.packet(pn, at);
            half.size = 600;
            try h.r.onPacketSent(space, half);
        }
        h.r.onElicitingDatagramSent();
        try t.expectEqual(left, h.r.sendAllowance(at).bytes);
    }
    try t.expectEqual(14_400, h.r.bytes_in_flight);
}

test "pacing says when to come back" {
    var h = Harness.init(.{ .pacing = true });
    defer h.deinit();
    try h.send(.application, 0, 0);
    try h.ack(.application, 0, 0, 100 * ms);
    h.r.congestion.window = 120_000;
    var pn: u64 = 1;
    while (h.r.sendAllowance(100 * ms).bytes > 0) : (pn += 1) try h.send(.application, pn, 100 * ms);
    try t.expectEqual(11, pn);
    const next = h.r.sendAllowance(100 * ms);
    // Slow start: two windows of 100 datagrams in 100 ms.
    try t.expectEqual(100 * ms + 500 * std.time.ns_per_us, next.at);
    try t.expectEqual(1200, h.r.sendAllowance(next.at).bytes);
}

test "a lost MTU probe does not shrink the window" {
    var h = Harness.init(.{});
    defer h.deinit();
    var probe = Harness.packet(0, 0);
    probe.mtu_probe = true;
    probe.size = 1452;
    try h.r.onPacketSent(.application, probe);
    for (1..4) |pn| try h.send(.application, pn, 0);
    try h.ack(.application, 1, 3, 50 * ms);
    try t.expectEqualSlices(u64, &.{0}, h.log.lost.items);
    try t.expect(h.r.congestion.window >= 12_000);
    h.r.setMaxDatagramSize(1452);
    try t.expectEqual(1452, h.r.congestion.max_datagram_size);
}

fn sendEct0(h: *Harness, first: u64, count: u64, at: u64) !void {
    for (first..first + count) |pn| {
        var p = Harness.packet(pn, at);
        p.ect0 = h.r.shouldMarkEct0();
        try h.r.onPacketSent(.application, p);
    }
}

test "ECN is used once ten marked packets were counted, and marks shrink the window" {
    var h = Harness.init(.{ .ecn = true });
    defer h.deinit();
    try sendEct0(&h, 0, 12, 0);
    // Ten were marked; wait for the peer now.
    try t.expect(!h.r.shouldMarkEct0());
    try h.ackWith(.application, &.{.{ .smallest = 0, .largest = 1 }}, 0, .{ .ect0 = 2 }, 10 * ms);
    try t.expect(h.r.shouldMarkEct0());
    const before = h.r.congestion.window;
    try h.ackWith(.application, &.{.{ .smallest = 0, .largest = 3 }}, 0, .{ .ect0 = 3, .ce = 1 }, 11 * ms);
    try t.expectEqual(before * 7 / 10, h.r.congestion.window);
    // One reduction per round trip.
    try h.ackWith(.application, &.{.{ .smallest = 0, .largest = 5 }}, 0, .{ .ect0 = 4, .ce = 2 }, 12 * ms);
    try t.expectEqual(before * 7 / 10, h.r.congestion.window);
}

test "ECN is given up when counts are missing or impossible" {
    const cases = [_]struct { counts: ?recovery.EcnCounts, works: bool }{
        .{ .counts = null, .works = false },
        .{ .counts = .{ .ect0 = 1 }, .works = false },
        .{ .counts = .{ .ect0 = 1, .ce = 1 }, .works = true },
        .{ .counts = .{ .ect0 = 11 }, .works = false },
        .{ .counts = .{ .ect0 = 2, .ect1 = 1 }, .works = false },
        .{ .counts = .{ .ect0 = 2, .ce = std.math.maxInt(u64) }, .works = true },
        .{ .counts = .{ .ect0 = 2 }, .works = true },
    };
    for (cases) |case| {
        var h = Harness.init(.{ .ecn = true });
        defer h.deinit();
        try sendEct0(&h, 0, 10, 0);
        try h.ackWith(.application, &.{.{ .smallest = 0, .largest = 1 }}, 0, case.counts, 10 * ms);
        try t.expectEqual(case.works, h.r.shouldMarkEct0());
        // An older acknowledgment proves nothing.
        try h.ackWith(.application, &.{.{ .smallest = 0, .largest = 0 }}, 0, null, 11 * ms);
        try t.expectEqual(case.works, h.r.shouldMarkEct0());
        // Counts must not fall.
        try h.ackWith(.application, &.{.{ .smallest = 2, .largest = 2 }}, 0, .{ .ect0 = 1 }, 12 * ms);
        try t.expect(!h.r.shouldMarkEct0());
    }
}

test "ECN is given up when every marked packet is lost" {
    var h = Harness.init(.{ .ecn = true });
    defer h.deinit();
    try sendEct0(&h, 0, 14, 0);
    try h.ackWith(.application, &.{.{ .smallest = 13, .largest = 13 }}, 0, null, 10 * ms);
    try t.expectEqual(10, h.log.lost.items.len - 1);
    try t.expectEqual(.failed, h.r.ecn_state);
}

test "ACK-only packets cost no window, no timer and bounded memory" {
    var h = Harness.init(.{ .max_packets = 128 });
    defer h.deinit();
    for (0..10_000) |pn| try h.sendAckOnly(pn, pn);
    try t.expectEqual(0, h.r.bytes_in_flight);
    try t.expectEqual(null, h.r.deadline());
    try t.expect(h.r.spaces[2].queue.items.len <= 128);
    // The last ones are still known, for the receiver's sake.
    try h.ack(.application, 9_990, 9_999, 20_000);
    try t.expectEqual(10, h.log.acked.items.len);
    // Outstanding data stays, whatever comes after it.
    try h.send(.application, 10_000, 20_001);
    for (10_001..20_000) |pn| try h.sendAckOnly(pn, 20_001 + pn);
    h.log.clear();
    try h.ack(.application, 10_000, 10_000, 100_000);
    try t.expectEqualSlices(u64, &.{10_000}, h.log.acked.items);
}

test "the packet limit is an error before anything changes" {
    var h = Harness.init(.{ .max_packets = 100 });
    defer h.deinit();
    for (0..100) |pn| try h.send(.application, pn, 0);
    try t.expectError(error.TooManyPackets, h.r.reserve(.application));
    try t.expectError(error.TooManyPackets, h.send(.application, 100, 0));
    try t.expectEqual(120_000, h.r.bytes_in_flight);
    try h.r.reserve(.handshake);
    try h.ack(.application, 0, 9, 1 * ms);
    try h.r.reserve(.application);
    try h.send(.application, 100, 1 * ms);
}

test "running out of memory is reported by reserve" {
    var failing = t.FailingAllocator.init(t.allocator, .{ .fail_index = 1 });
    var h = Harness.init(.{ .allocator = failing.allocator() });
    defer h.deinit();
    for (0..64) |pn| {
        try h.r.reserve(.application);
        try h.send(.application, pn, 0);
    }
    try t.expectError(error.TooManyPackets, h.r.reserve(.application));
    try h.ack(.application, 0, 63, 1 * ms);
    try t.expectEqual(64, h.log.acked.items.len);
}

test "a discarded space ignores late acknowledgments and frees its bytes" {
    var h = Harness.init(.{ .confirmed = false });
    defer h.deinit();
    for (0..4) |pn| try h.send(.initial, pn, 0);
    try h.send(.handshake, 0, 0);
    try h.ack(.initial, 2, 2, 10 * ms);
    h.discard(.initial);
    h.discard(.initial);
    try t.expectEqualSlices(u64, &.{ 0, 1, 3 }, h.log.discarded.items);
    try t.expectEqual(1200, h.r.bytes_in_flight);
    try h.ack(.initial, 0, 3, 11 * ms);
    try t.expectEqual(1, h.log.acked.items.len);
}

test "Retry returns everything as lost and starts the path over" {
    var h = Harness.init(.{ .is_server = false, .confirmed = false });
    defer h.deinit();
    try h.send(.initial, 0, 0);
    try h.send(.application, 0, 0);
    _ = h.timeout(999 * ms);
    h.r.onRetry(Log.Sink{ .log = &h.log });
    try t.expectEqualSlices(u64, &.{ 0, 0 }, h.log.lost.items);
    try t.expectEqual(0, h.r.bytes_in_flight);
    try t.expectEqual(12_000, h.r.congestion.window);
    try t.expectEqual(null, h.r.deadline());
    try h.send(.initial, 1, 1000 * ms);
    try t.expectEqual(1999 * ms, h.r.deadline());
    try h.ack(.initial, 1, 1, 1100 * ms);
    try t.expectEqual(100 * ms, h.r.rtt.smoothed);
}

/// Against a plain list: random sends, acknowledgments, timeouts and time.
fn fuzzOne(seed: u64) !void {
    var prng = std.Random.Xoshiro256.init(seed);
    const random = prng.random();
    var h = Harness.init(.{ .max_packets = 256, .pacing = random.boolean(), .ecn = random.boolean() });
    defer h.deinit();
    var outstanding: std.AutoArrayHashMapUnmanaged(u64, void) = .empty;
    defer outstanding.deinit(t.allocator);
    var pn: u64 = random.uintLessThan(u64, 5);
    var now: u64 = 0;
    for (0..400) |_| {
        now += random.uintLessThan(u64, 20 * ms);
        h.log.clear();
        switch (random.uintLessThan(u8, 10)) {
            0...5 => {
                var p = Harness.packet(pn, now);
                p.in_flight = random.uintLessThan(u8, 4) != 0;
                p.ack_eliciting = p.in_flight and random.uintLessThan(u8, 8) != 0;
                p.ect0 = h.r.shouldMarkEct0();
                p.size = random.intRangeAtMost(u16, 1, 1500);
                h.r.onPacketSent(.application, p) catch {
                    try t.expect(outstanding.count() >= 224);
                    continue;
                };
                if (p.in_flight) try outstanding.put(t.allocator, pn, {});
                pn += if (random.uintLessThan(u8, 16) == 0) 2 else 1;
            },
            6...8 => {
                var ranges: [8]PacketRange = undefined;
                var len: usize = 0;
                var top = pn + 1;
                while (len < random.intRangeAtMost(usize, 1, ranges.len) and top > 0) : (len += 1) {
                    const largest = top - 1 -| random.uintLessThan(u64, 12);
                    const smallest = largest -| random.uintLessThan(u64, 12);
                    ranges[len] = .{ .smallest = smallest, .largest = largest };
                    top = smallest;
                }
                const bytes = h.r.bytes_in_flight;
                h.ackWith(.application, ranges[0..len], random.uintLessThan(u64, 100 * ms), null, now) catch {
                    try t.expectEqual(bytes, h.r.bytes_in_flight);
                    try t.expectEqual(0, h.log.acked.items.len);
                    continue;
                };
                for (h.log.acked.items) |acked| {
                    _ = outstanding.swapRemove(acked);
                    for (ranges[0..len]) |range| {
                        if (acked >= range.smallest and acked <= range.largest) break;
                    } else return error.AckedOutsideRanges;
                }
                // Everything three packets behind is accounted for.
                for (outstanding.keys()) |key| {
                    for (h.log.lost.items) |lost| {
                        if (lost == key) break;
                    } else for (ranges[0..len]) |range| {
                        try t.expect(key < range.smallest or key > range.largest);
                    }
                }
            },
            else => _ = h.timeout(now),
        }
        for (h.log.lost.items) |lost| _ = outstanding.swapRemove(lost);
        var in_flight: usize = 0;
        for (&h.r.spaces) |*s| in_flight += s.in_flight_packets;
        try t.expectEqual(outstanding.count(), in_flight);
        if (h.r.deadline() == null) try t.expectEqual(0, h.r.spaces[2].ack_eliciting_packets);
    }
}

test "random operations agree with a plain list" {
    for (0..300) |seed| {
        fuzzOne(seed) catch |err| {
            std.debug.print("recovery fuzz seed {d}\n", .{seed});
            return err;
        };
    }
}
