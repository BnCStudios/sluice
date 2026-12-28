//! Which packets have arrived in one packet number space, and when and how to
//! acknowledge them (RFC 9000 Section 13.2).

const std = @import("std");
const frame = @import("frame.zig");
const packet = @import("packet.zig");
const types = @import("types.zig");
const varint = @import("varint.zig");
const RangeSet = @import("range_set.zig").RangeSet;

const Instant = types.Instant;

/// Ranges that are remembered. A packet below the lowest one counts as a
/// duplicate once more have come.
pub const range_capacity = 64;

pub const Ecn = enum(u2) { not_ect = 0, ect1 = 1, ect0 = 2, ce = 3 };

pub const Received = struct {
    ranges: RangeSet(range_capacity) = .{},
    /// Packets below this number are refused without a record of each.
    floor: u64 = 0,
    /// The peer knows that packets below this number have arrived.
    settled: u64 = 0,
    largest_at: Instant = 0,
    /// The largest number of an ack-eliciting packet.
    largest_eliciting: ?u64 = null,
    /// Ack-eliciting packets since the last ACK frame.
    pending: u32 = 0,
    /// When the next ACK frame has to leave, unless other frames leave before.
    due: ?Instant = null,
    ecn: frame.EcnCounts = .{},

    pub fn largest(r: *const Received) ?u64 {
        if (r.ranges.len == 0) return null;
        return r.ranges.items[r.ranges.len - 1].largest;
    }

    pub fn isDuplicate(r: *const Received, pn: u64) bool {
        return pn < r.floor or r.ranges.contains(pn);
    }

    /// Records a packet whose frames were all processed, and that is not a
    /// duplicate. `delay` is how long an acknowledgment may wait: zero in the
    /// Initial and Handshake spaces.
    pub fn onPacket(r: *Received, pn: u64, now: Instant, ack_eliciting: bool, ecn: Ecn, delay: u64) void {
        std.debug.assert(!r.isDuplicate(pn));
        const newest = r.largest();
        r.ranges.insert(pn, pn) catch {
            // Forget the lowest range, or refuse to track a packet below it.
            const lowest = r.ranges.items[0];
            if (pn < lowest.smallest) {
                r.floor = @max(r.floor, pn + 1);
            } else {
                r.floor = lowest.largest + 1;
                _ = r.ranges.removeFirst();
                r.ranges.insert(pn, pn) catch unreachable;
            }
        };
        if (newest == null or pn > newest.?) r.largest_at = now;
        // A late packet has to appear in the next frame.
        r.settled = @min(r.settled, pn);
        switch (ecn) {
            .not_ect => {},
            .ect0 => r.ecn.ect0 += 1,
            .ect1 => r.ecn.ect1 += 1,
            .ce => r.ecn.ce += 1,
        }
        if (!ack_eliciting) return;
        r.pending += 1;
        const in_order = if (r.largest_eliciting) |l| pn > l and !r.missingBetween(l, pn) else r.ranges.len == 1;
        r.largest_eliciting = @max(r.largest_eliciting orelse pn, pn);
        // Every second packet, and at once when something is out of order.
        const at = if (r.pending >= 2 or !in_order or ecn == .ce) now else now +| delay;
        r.due = @min(r.due orelse at, at);
    }

    fn missingBetween(r: *const Received, low: u64, high: u64) bool {
        for (r.ranges.slice()) |range| {
            if (range.largest >= high) return range.smallest > low;
        }
        return false;
    }

    /// Whether an ACK frame would tell the peer about ack-eliciting packets.
    pub fn hasNews(r: *const Received) bool {
        return r.pending > 0;
    }

    pub fn isDue(r: *const Received, now: Instant) bool {
        return if (r.due) |due| due <= now else false;
    }

    /// Writes an ACK frame with as many of the newest ranges as fit in `w`.
    /// Returns the largest number in it, or null without a change if there is
    /// nothing to acknowledge or not even one range fits.
    pub fn write(r: *Received, w: *varint.Writer, now: Instant, delay_exponent: u6) ?u64 {
        const ranges = r.ranges.slice();
        if (ranges.len == 0) return null;
        const top = ranges[ranges.len - 1];
        const delay = @min((now -| r.largest_at) / std.time.ns_per_us >> delay_exponent, varint.max);
        const with_ecn = r.ecn.ect0 | r.ecn.ect1 | r.ecn.ce != 0;
        const ecn_length = if (with_ecn) varint.length(r.ecn.ect0) + varint.length(r.ecn.ect1) + varint.length(r.ecn.ce) else 0;
        const first_range = top.largest - top.smallest;

        var length = 1 + varint.length(top.largest) + varint.length(delay) + 1 + varint.length(first_range) + ecn_length;
        if (length > w.remaining()) return null;
        // Range counts up to 63 take one octet.
        comptime std.debug.assert(range_capacity <= 64);
        var count: usize = 0;
        var above = top;
        while (count + 1 < ranges.len) {
            const range = ranges[ranges.len - 2 - count];
            if (range.largest < r.settled) break;
            const more = varint.length(above.smallest - range.largest - 2) + varint.length(range.largest - range.smallest);
            if (length + more > w.remaining()) break;
            length += more;
            count += 1;
            above = range;
        }

        w.varint(@backingInt(if (with_ecn) frame.FrameType.ack_ecn else frame.FrameType.ack)) catch unreachable;
        w.varint(top.largest) catch unreachable;
        w.varint(delay) catch unreachable;
        w.varint(count) catch unreachable;
        w.varint(first_range) catch unreachable;
        above = top;
        for (0..count) |i| {
            const range = ranges[ranges.len - 2 - i];
            w.varint(above.smallest - range.largest - 2) catch unreachable;
            w.varint(range.largest - range.smallest) catch unreachable;
            above = range;
        }
        if (with_ecn) {
            w.varint(r.ecn.ect0) catch unreachable;
            w.varint(r.ecn.ect1) catch unreachable;
            w.varint(r.ecn.ce) catch unreachable;
        }
        return top.largest;
    }

    /// A packet with an ACK frame was sent.
    pub fn onAckSent(r: *Received) void {
        r.pending = 0;
        r.due = null;
    }

    /// The peer acknowledged a packet whose ACK frame went up to `acked`, so
    /// later frames leave out what is below (RFC 9000 Section 13.2.4).
    pub fn onAckAcked(r: *Received, acked: u64) void {
        r.settled = @max(r.settled, acked);
    }
};

const testing = std.testing;
const PacketRange = types.PacketRange;

fn written(r: *Received, out: []u8, now: Instant) !frame.Ack {
    var w: varint.Writer = .init(out);
    _ = r.write(&w, now, 3) orelse return error.TestUnexpectedResult;
    var it: frame.Iterator = try .init(w.written(), .one_rtt, .client);
    const ack = (try it.next()).?.ack;
    try testing.expect(try it.next() == null);
    return ack;
}

test "acknowledgments wait for a second packet or the delay" {
    var r: Received = .{};
    r.onPacket(0, 1000, true, .not_ect, 25);
    try testing.expectEqual(1025, r.due);
    try testing.expect(!r.isDue(1024) and r.isDue(1025));
    r.onPacket(1, 1010, true, .not_ect, 25);
    try testing.expect(r.isDue(1010));
    r.onAckSent();
    try testing.expect(!r.hasNews() and r.due == null);
    // A packet that elicits nothing never starts the timer.
    r.onPacket(2, 1020, false, .not_ect, 25);
    try testing.expect(r.due == null and !r.hasNews());
    r.onPacket(3, 1030, true, .not_ect, 25);
    try testing.expectEqual(1055, r.due);
    r.onAckSent();
    // A gap, a late packet and a congestion mark are reported at once.
    r.onPacket(5, 1040, true, .not_ect, 25);
    try testing.expect(r.isDue(1040));
    r.onAckSent();
    r.onPacket(4, 1050, true, .not_ect, 25);
    try testing.expect(r.isDue(1050));
    r.onAckSent();
    r.onPacket(6, 1060, true, .ce, 25);
    try testing.expect(r.isDue(1060));
    // Handshake packets have no delay.
    var h: Received = .{};
    h.onPacket(0, 5, true, .not_ect, 0);
    try testing.expect(h.isDue(5));
}

test "ACK frames list the received packets, newest first, as far as they fit" {
    var r: Received = .{};
    for ([_]u64{ 1, 2, 3, 7, 8, 200 }) |pn| r.onPacket(pn, 1_000_000, true, .not_ect, 0);
    var out: [64]u8 = undefined;
    const ack = try written(&r, &out, 1_800_000);
    try testing.expectEqual(100, ack.delay);
    var ranges: [8]PacketRange = undefined;
    try testing.expectEqualSlices(PacketRange, &.{
        .{ .smallest = 200, .largest = 200 },
        .{ .smallest = 7, .largest = 8 },
        .{ .smallest = 1, .largest = 3 },
    }, ack.collect(&ranges));
    var before: usize = 0;
    for (0..64) |room| {
        var w: varint.Writer = .init(out[0..room]);
        if (r.write(&w, 1_800_000, 3) == null) {
            try testing.expectEqual(0, w.pos);
            continue;
        }
        var it: frame.Iterator = try .init(w.written(), .one_rtt, .client);
        const n = (try it.next()).?.ack.collect(&ranges).len;
        try testing.expect(n >= before);
        before = n;
    }
    try testing.expectEqual(3, before);

    // What the peer knows is left out, unless a late packet arrives.
    r.onAckAcked(200);
    try testing.expectEqual(1, (try written(&r, &out, 0)).collect(&ranges).len);
    r.onPacket(5, 1_000_000, true, .ect0, 0);
    const late = try written(&r, &out, 0);
    try testing.expectEqual(3, late.collect(&ranges).len);
    try testing.expectEqual(1, late.ecn.?.ect0);
}

test "tracking stays bounded and never accepts a packet twice" {
    var r: Received = .{};
    // Every second number, so that no two join.
    for (0..range_capacity * 3) |i| r.onPacket(i * 2, i, true, .not_ect, 0);
    try testing.expectEqual(range_capacity, r.ranges.len);
    for (0..range_capacity * 3) |i| try testing.expect(r.isDuplicate(i * 2));
    // Numbers that were skipped are lost below the floor and open above it.
    try testing.expect(r.isDuplicate(1));
    const open = range_capacity * 3 * 2 - 3;
    try testing.expect(!r.isDuplicate(open));
    r.onPacket(open, 0, true, .not_ect, 0);
    try testing.expect(r.isDuplicate(open));

    // Below the lowest range when all ranges are in use.
    var s: Received = .{};
    for (0..range_capacity) |i| s.onPacket(100 + i * 2, 0, true, .not_ect, 0);
    try testing.expect(!s.isDuplicate(50));
    s.onPacket(50, 0, true, .not_ect, 0);
    try testing.expect(s.isDuplicate(50) and !s.isDuplicate(51));
    var out: [512]u8 = undefined;
    var ranges: [range_capacity]PacketRange = undefined;
    try testing.expectEqual(range_capacity, (try written(&s, &out, 0)).collect(&ranges).len);
}
