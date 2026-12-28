//! A small QUIC-like endpoint without cryptography. It drives `recovery.zig`
//! the way a connection does: three packet number spaces with keys that come and
//! go, a handshake whose server flight may exceed the amplification limit,
//! delayed acknowledgments, and data in both directions.
//!
//! Packets carry a checksum in place of an AEAD tag, so damage is noticed, and
//! the content of every byte sent depends on its offset, so mistakes in
//! retransmission are noticed too.

const std = @import("std");
const types = @import("types.zig");
const recovery = @import("recovery.zig");
const Amplification = @import("amplification.zig").Amplification;
const sim = @import("sim_net.zig");
const Instant = types.Instant;
const Space = types.Space;
const PacketRange = types.PacketRange;

const ms = std.time.ns_per_ms;
const datagram_size = 1200;
const max_ack_delay = 25 * ms;

pub const Work = struct {
    /// Size of the server's certificate flight.
    chain: u32 = 2500,
    /// Application bytes from the client and from the server.
    bytes: [2]u32 = .{ 1000, 100_000 },
    ecn: bool = false,
};

/// Disjoint, sorted half-open intervals.
const Intervals = struct {
    const Interval = struct { start: u64, end: u64 };

    list: std.ArrayList(Interval) = .empty,

    fn add(self: *Intervals, gpa: std.mem.Allocator, start: u64, end: u64) !void {
        if (start >= end) return;
        var merged: Interval = .{ .start = start, .end = end };
        var first: usize = 0;
        while (first < self.list.items.len and self.list.items[first].end < start) first += 1;
        var last = first;
        while (last < self.list.items.len and self.list.items[last].start <= end) : (last += 1) {
            merged.start = @min(merged.start, self.list.items[last].start);
            merged.end = @max(merged.end, self.list.items[last].end);
        }
        try self.list.replaceRange(gpa, first, last - first, &.{merged});
    }

    fn remove(self: *Intervals, gpa: std.mem.Allocator, start: u64, end: u64) !void {
        var i: usize = 0;
        while (i < self.list.items.len) {
            const it = self.list.items[i];
            if (it.end <= start or it.start >= end) {
                i += 1;
                continue;
            }
            _ = self.list.orderedRemove(i);
            if (it.end > end) try self.list.insert(gpa, i, .{ .start = end, .end = it.end });
            if (it.start < start) {
                try self.list.insert(gpa, i, .{ .start = it.start, .end = start });
                i += 1;
            }
        }
    }

    fn contains(self: *const Intervals, value: u64) bool {
        for (self.list.items) |it| if (value >= it.start and value < it.end) return true;
        return false;
    }

    fn covers(self: *const Intervals, len: u64) bool {
        if (len == 0) return true;
        return self.list.items.len > 0 and self.list.items[0].start == 0 and self.list.items[0].end >= len;
    }
};

/// What a packet carried.
const Meta = struct {
    start: u64 = 0,
    end: u64 = 0,
    done: bool = false,
    eliciting: bool = false,
    /// Its ACK frame started here.
    acked_up_to: ?u64 = null,
};

const Recovery = recovery.Recovery(Meta);

const frame = struct {
    const ack = 1;
    const data = 2;
    const ping = 3;
    const done = 4;
    const padding = 5;
};

const header_size = 1 + 2 + 8;
const checksum_size = 8;
const data_overhead = 1 + 8 + 4 + 2;
const ack_ranges_max = 32;

fn content(space: Space, from: sim.Side, offset: u64) u8 {
    return @truncate((offset *% 0x9e37_79b9_7f4a_7c15) >> 56 ^ @as(u64, @backingInt(space)) * 85 ^ @as(u64, @backingInt(from)) * 170);
}

/// For the observer of the network: whether the datagram has a Handshake
/// packet. Its checksum covers all of it, so any damage makes it worthless.
pub fn provesAddress(datagram: []const u8, damaged_at: ?usize) bool {
    if (damaged_at != null) return false;
    var rest = datagram;
    while (rest.len >= header_size) {
        if (rest[0] == @backingInt(Space.handshake)) return true;
        const len = std.mem.readInt(u16, rest[1..3], .little);
        if (len > rest.len or len < header_size) return false;
        rest = rest[len..];
    }
    return false;
}

const SpaceState = struct {
    keys: bool = false,
    next_pn: u64 = 0,
    /// Bytes to send here, once it is known.
    send_len: u32 = 0,
    sent: u64 = 0,
    lost: Intervals = .{},
    acked: Intervals = .{},
    received: Intervals = .{},
    receive_len: ?u32 = null,
    /// Packet numbers received, and the smallest that still counts as new.
    packets: Intervals = .{},
    floor: u64 = 0,
    largest_received_at: Instant = 0,
    unacknowledged: u32 = 0,
    ack_at: ?Instant = null,
    counts: recovery.EcnCounts = .{},
    /// Datagrams to send for a probe timeout.
    probes: u8 = 0,
};

pub const Endpoint = struct {
    gpa: std.mem.Allocator,
    side: sim.Side,
    work: Work,
    recovery: Recovery,
    amplification: Amplification,
    spaces: [3]SpaceState = .{ .{ .keys = true }, .{}, .{} },
    confirmed: bool = false,
    done_pending: bool = false,
    in_flight_sent: u64 = 0,
    in_flight_returned: u64 = 0,
    lost_packets: u64 = 0,
    failure: ?anyerror = null,
    steps: u32 = 0,

    pub fn init(gpa: std.mem.Allocator, side: sim.Side, work: Work) Endpoint {
        var self: Endpoint = .{
            .gpa = gpa,
            .side = side,
            .work = work,
            .recovery = .init(.{ .allocator = gpa, .is_server = side == .server, .ecn = work.ecn }),
            .amplification = .init(side == .server),
        };
        if (side == .client) self.spaces[0].send_len = 300;
        return self;
    }

    pub fn deinit(self: *Endpoint) void {
        self.recovery.deinit();
        for (&self.spaces) |*s| {
            inline for (.{ &s.lost, &s.acked, &s.received, &s.packets }) |intervals| intervals.list.deinit(self.gpa);
        }
    }

    pub fn isDone(self: *const Endpoint) bool {
        const app = &self.spaces[2];
        return self.confirmed and app.received.covers(app.receive_len orelse return false) and
            app.acked.covers(app.send_len) and !self.done_pending and self.recovery.bytes_in_flight == 0;
    }

    pub fn check(self: *Endpoint) !void {
        if (self.failure) |err| return err;
        // A full count after every step would dominate long transfers.
        self.steps +%= 1;
        if (self.steps % 16 != 0 and !self.isDone()) return;
        self.recovery.checkInvariants();
        var outstanding: u64 = 0;
        for (&self.recovery.spaces) |*s| outstanding += s.in_flight_packets;
        if (self.in_flight_sent != self.in_flight_returned + outstanding) return error.PacketNotReturned;
    }

    // Sink.

    pub fn acked(self: *Endpoint, space: Space, _: u64, meta: Meta) void {
        const s = &self.spaces[@backingInt(space)];
        s.acked.add(self.gpa, meta.start, meta.end) catch |err| self.fail(err);
        s.lost.remove(self.gpa, meta.start, meta.end) catch |err| self.fail(err);
        if (meta.done) self.done_pending = false;
        if (meta.acked_up_to) |largest| {
            // The peer has this acknowledgment; repeat only what came later.
            s.packets.remove(self.gpa, 0, largest) catch |err| self.fail(err);
            s.floor = @max(s.floor, largest);
        }
        self.returned(meta);
    }

    pub fn lost(self: *Endpoint, space: Space, _: u64, meta: Meta) void {
        const s = &self.spaces[@backingInt(space)];
        s.lost.add(self.gpa, meta.start, meta.end) catch |err| self.fail(err);
        for (s.acked.list.items) |it| s.lost.remove(self.gpa, it.start, it.end) catch |err| self.fail(err);
        if (meta.done) self.done_pending = true;
        self.lost_packets += @intFromBool(meta.eliciting);
        self.returned(meta);
    }

    pub fn discarded(self: *Endpoint, _: Space, _: u64, meta: Meta) void {
        self.returned(meta);
    }

    fn returned(self: *Endpoint, meta: Meta) void {
        self.in_flight_returned += @intFromBool(meta.eliciting);
    }

    fn fail(self: *Endpoint, err: anyerror) void {
        self.failure = self.failure orelse err;
    }

    // Sending.

    pub const Out = struct { len: usize, ect0: bool };

    pub fn poll(self: *Endpoint, now: Instant, buffer: []u8) !?Out {
        const limited = self.amplification.allowance() < datagram_size;
        self.recovery.setAmplificationLimited(limited);
        if (limited) return null;
        const ect0 = self.recovery.shouldMarkEct0();
        const allowed = self.recovery.sendAllowance(now).bytes >= datagram_size;
        var len: usize = 0;
        for ([_]Space{ .initial, .handshake, .application }) |space| {
            if (!self.spaces[@backingInt(space)].keys) continue;
            // One packet for each datagram.
            len = try self.writePacket(space, now, buffer[0..datagram_size], allowed, ect0);
            if (len == 0) continue;
            // RFC 9001, section 4.9.1.
            if (space == .handshake and self.side == .client) self.discard(.initial);
            break;
        }
        if (len == 0) return null;
        self.amplification.onDatagramSent(len);
        return .{ .len = len, .ect0 = ect0 };
    }

    fn writePacket(self: *Endpoint, space: Space, now: Instant, out: []u8, allowed: bool, ect0: bool) !usize {
        const s = &self.spaces[@backingInt(space)];
        const ack_due = s.ack_at != null and s.ack_at.? <= now;
        const has_data = s.lost.list.items.len > 0 or s.sent < s.send_len;
        const has_done = self.done_pending and space == .application;
        const eliciting = allowed and (has_data or has_done or s.probes > 0);
        if (!eliciting and !ack_due) return 0;
        try self.recovery.reserve(space);

        var meta: Meta = .{ .eliciting = eliciting };
        var w: std.Io.Writer = .fixed(out[0 .. out.len - checksum_size]);
        const pn = s.next_pn;
        try w.writeByte(@backingInt(space));
        try w.writeInt(u16, 0, .little);
        try w.writeInt(u64, pn, .little);
        if (s.ack_at != null) {
            const list = s.packets.list.items;
            const count = @min(list.len, ack_ranges_max);
            meta.acked_up_to = list[list.len - 1].end - 1;
            try w.writeByte(frame.ack);
            try w.writeByte(@intCast(count));
            try w.writeInt(u64, now - s.largest_received_at, .little);
            inline for (.{ s.counts.ect0, s.counts.ect1, s.counts.ce }) |n| try w.writeInt(u64, n, .little);
            for (0..count) |i| {
                const it = list[list.len - 1 - i];
                try w.writeInt(u64, it.start, .little);
                try w.writeInt(u64, it.end - 1, .little);
            }
            s.ack_at = null;
            s.unacknowledged = 0;
        }
        if (eliciting) {
            if (has_done) {
                try w.writeByte(frame.done);
                meta.done = true;
                self.done_pending = false;
            }
            const room = w.buffer.len - w.end - data_overhead;
            if (s.lost.list.items.len > 0) {
                const it = s.lost.list.items[0];
                meta.start = it.start;
                meta.end = @min(it.end, it.start + room);
                try s.lost.remove(self.gpa, meta.start, meta.end);
            } else if (s.sent < s.send_len) {
                meta.start = s.sent;
                meta.end = @min(s.send_len, s.sent + room);
                s.sent = meta.end;
            } else if (s.probes > 0) {
                // The oldest data that is not acknowledged, or nothing but a ping.
                meta.start = if (s.acked.list.items.len > 0 and s.acked.list.items[0].start == 0) s.acked.list.items[0].end else 0;
                meta.end = @min(s.sent, meta.start + room);
                if (s.acked.list.items.len > 1) meta.end = @min(meta.end, s.acked.list.items[1].start);
            }
            if (meta.end > meta.start) {
                try w.writeByte(frame.data);
                try w.writeInt(u64, meta.start, .little);
                try w.writeInt(u32, s.send_len, .little);
                try w.writeInt(u16, @intCast(meta.end - meta.start), .little);
                for (meta.start..meta.end) |offset| try w.writeByte(content(space, self.side, offset));
            } else {
                meta.start = 0;
                meta.end = 0;
                try w.writeByte(frame.ping);
            }
            s.probes -|= 1;
            if (space == .initial) {
                while (w.end < w.buffer.len) try w.writeByte(frame.padding);
            }
        }
        const len = w.end + checksum_size;
        std.mem.writeInt(u16, out[1..3], @intCast(len), .little);
        std.mem.writeInt(u64, out[w.end..][0..8], std.hash.Wyhash.hash(0, out[0..w.end]), .little);

        s.next_pn += 1;
        const exempt = self.recovery.exempt_datagrams > 0;
        try self.recovery.onPacketSent(space, .{
            .pn = pn,
            .sent_at = now,
            .size = @intCast(len),
            .ack_eliciting = eliciting,
            .in_flight = eliciting,
            .ect0 = ect0,
            .meta = meta,
        });
        if (eliciting) {
            self.recovery.onElicitingDatagramSent();
            self.in_flight_sent += 1;
            if (!exempt and self.recovery.bytes_in_flight > self.recovery.congestion.window) return error.WindowExceeded;
        }
        return len;
    }

    // Receiving.

    pub fn receive(self: *Endpoint, now: Instant, arrival: sim.Arrival) !void {
        const was_limited = self.amplification.allowance() < datagram_size;
        self.amplification.onDatagramReceived(arrival.datagram.len);
        var rest = arrival.datagram;
        while (rest.len >= header_size + checksum_size) {
            const len = std.mem.readInt(u16, rest[1..3], .little);
            if (len > rest.len or len < header_size + checksum_size) break;
            const packet = rest[0..len];
            rest = rest[len..];
            const body = packet[0 .. len - checksum_size];
            if (std.mem.readInt(u64, packet[len - checksum_size ..][0..8], .little) != std.hash.Wyhash.hash(0, body)) continue;
            const space: Space = @fromBackingInt(@intCast(body[0]));
            if (!self.spaces[@backingInt(space)].keys) continue;
            try self.receivePacket(space, now, body, arrival);
        }
        if (was_limited and self.amplification.allowance() >= datagram_size) {
            self.recovery.setAmplificationLimited(false);
            try self.onRecoveryTimeout(now);
        }
    }

    fn receivePacket(self: *Endpoint, space: Space, now: Instant, body: []const u8, arrival: sim.Arrival) !void {
        const s = &self.spaces[@backingInt(space)];
        const pn = std.mem.readInt(u64, body[3..11], .little);
        if (pn < s.floor or s.packets.contains(pn)) return;
        const in_order = s.packets.list.items.len == 0 or pn == s.packets.list.items[s.packets.list.items.len - 1].end;
        const newest = s.packets.list.items.len == 0 or pn >= s.packets.list.items[s.packets.list.items.len - 1].end;
        if (newest) s.largest_received_at = now;
        try s.packets.add(self.gpa, pn, pn + 1);
        if (s.packets.list.items.len > ack_ranges_max) {
            const oldest = s.packets.list.orderedRemove(0);
            s.floor = @max(s.floor, oldest.end);
        }
        s.counts.ect0 += @intFromBool(arrival.ect0);
        s.counts.ce += @intFromBool(arrival.ce);

        // RFC 9001, section 4.9.1, and RFC 9000, section 8.1.
        if (self.side == .server and space == .handshake) {
            self.amplification.validate();
            self.discard(.initial);
        }

        var r: std.Io.Reader = .fixed(body[header_size..]);
        var eliciting = false;
        while (r.seek < r.end) switch (try r.takeByte()) {
            frame.ack => {
                const count = try r.takeByte();
                const delay = try r.takeInt(u64, .little);
                const counts: recovery.EcnCounts = .{
                    .ect0 = try r.takeInt(u64, .little),
                    .ect1 = try r.takeInt(u64, .little),
                    .ce = try r.takeInt(u64, .little),
                };
                var ranges: [ack_ranges_max]PacketRange = undefined;
                for (ranges[0..count]) |*range| {
                    range.smallest = try r.takeInt(u64, .little);
                    range.largest = try r.takeInt(u64, .little);
                }
                try self.recovery.onAck(space, ranges[0..count], delay, counts, now, self);
            },
            frame.data => {
                eliciting = true;
                const offset = try r.takeInt(u64, .little);
                const total = try r.takeInt(u32, .little);
                const bytes = try r.take(try r.takeInt(u16, .little));
                for (bytes, offset..) |byte, at| {
                    if (byte != content(space, self.side.other(), at)) return error.WrongContent;
                }
                s.receive_len = total;
                try s.received.add(self.gpa, offset, offset + bytes.len);
            },
            frame.done => {
                eliciting = true;
                self.confirm();
            },
            frame.ping => eliciting = true,
            frame.padding => {},
            else => return error.UnknownFrame,
        };
        if (eliciting) {
            s.unacknowledged += 1;
            const at = if (space != .application or !in_order or arrival.ce or s.unacknowledged >= 2) now else now + max_ack_delay;
            s.ack_at = @min(s.ack_at orelse at, at);
        }
        self.advanceHandshake();
    }

    fn complete(self: *const Endpoint, space: Space) bool {
        const s = &self.spaces[@backingInt(space)];
        return s.received.covers(s.receive_len orelse return false);
    }

    fn advanceHandshake(self: *Endpoint) void {
        const handshake = &self.spaces[1];
        const app = &self.spaces[2];
        if (!handshake.keys and !app.keys and self.complete(.initial)) {
            handshake.keys = true;
            self.recovery.setHandshakeKeys();
            if (self.side == .server) {
                self.spaces[0].send_len = 100;
                handshake.send_len = self.work.chain;
            }
        }
        if (!app.keys and self.complete(.handshake)) {
            app.keys = true;
            app.send_len = self.work.bytes[@backingInt(self.side)];
            // Even an empty transfer has a length to agree on.
            app.receive_len = self.work.bytes[@backingInt(self.side.other())];
            if (self.side == .client) {
                handshake.send_len = 52;
            } else {
                self.done_pending = true;
                self.confirm();
            }
        }
    }

    fn confirm(self: *Endpoint) void {
        if (self.confirmed) return;
        self.confirmed = true;
        self.recovery.setHandshakeConfirmed();
        self.discard(.handshake);
    }

    fn discard(self: *Endpoint, space: Space) void {
        const s = &self.spaces[@backingInt(space)];
        if (!s.keys) return;
        s.keys = false;
        s.ack_at = null;
        self.recovery.discardSpace(space, self);
    }

    // Time.

    pub fn deadline(self: *const Endpoint, now: Instant) ?Instant {
        var at = self.recovery.deadline() orelse recovery.never;
        const limited = self.amplification.allowance() < datagram_size;
        for (&self.spaces) |*s| {
            if (!s.keys or limited) continue;
            at = @min(at, s.ack_at orelse recovery.never);
            if (s.lost.list.items.len > 0 or s.sent < s.send_len) at = @min(at, self.recovery.sendAllowance(now).at);
        }
        return if (at == recovery.never) null else at;
    }

    pub fn onDeadline(self: *Endpoint, now: Instant) !void {
        try self.onRecoveryTimeout(now);
    }

    fn onRecoveryTimeout(self: *Endpoint, now: Instant) !void {
        switch (self.recovery.onTimeout(now, self)) {
            .none => {},
            .probe => |space| {
                const s = &self.spaces[@backingInt(space)];
                if (!s.keys) return error.ProbeWithoutKeys;
                s.probes = 2;
            },
        }
    }
};

test "intervals merge, split and cover" {
    const t = std.testing;
    var set: Intervals = .{};
    defer set.list.deinit(t.allocator);
    try set.add(t.allocator, 10, 20);
    try set.add(t.allocator, 30, 40);
    try set.add(t.allocator, 0, 5);
    try t.expectEqual(3, set.list.items.len);
    try set.add(t.allocator, 5, 10);
    try t.expect(set.covers(20) and !set.covers(21));
    try set.add(t.allocator, 15, 35);
    try t.expect(set.covers(40));
    try set.remove(t.allocator, 5, 30);
    try t.expect(set.contains(4) and !set.contains(5) and !set.contains(29) and set.contains(30));
    try set.remove(t.allocator, 0, 100);
    try t.expectEqual(0, set.list.items.len);
}
