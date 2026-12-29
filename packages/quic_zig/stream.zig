//! The state of one stream (RFC 9000 Sections 2 to 4). `connection.zig` drives
//! it and owns connection-wide flow control.

const std = @import("std");
const cid = @import("cid.zig");
const frame = @import("frame.zig");
const packet = @import("packet.zig");
const reassembly = @import("reassembly.zig");
const varint = @import("varint.zig");
const SendBuffer = @import("send_buffer.zig").SendBuffer;

const Allocator = std.mem.Allocator;
const Role = frame.Role;
const Directionality = frame.Directionality;

/// Stream IDs carry who opened the stream and whether it has one direction
/// (RFC 9000 Section 2.1).
pub fn initiator(id: u64) Role {
    return if (id & 1 == 0) .client else .server;
}

pub fn directionality(id: u64) Directionality {
    return if (id & 2 == 0) .bidi else .uni;
}

/// The position among the streams of the same kind.
pub fn index(id: u64) u64 {
    return id >> 2;
}

pub fn idOf(role: Role, kind: Directionality, i: u64) u64 {
    return i << 2 | @as(u64, @intFromBool(kind == .uni)) << 1 | @intFromBool(role == .server);
}

/// A limit that this endpoint gives to its peer and raises from time to time.
pub const Credit = struct {
    /// What the peer has been told.
    max: u64,
    /// What it may be told next.
    next: u64,
    window: u64,
    /// The last frame with `max` was lost.
    again: bool = false,
    /// The largest limit that the peer acknowledged.
    acked: u64 = 0,

    pub fn init(window: u64) Credit {
        return .{ .max = window, .next = window, .window = window };
    }

    pub fn extend(c: *Credit, n: u64) void {
        c.next = @min(c.next +| n, varint.max);
    }

    /// Small steps are saved up, so that not every read costs a frame.
    pub fn isDue(c: *const Credit) bool {
        return c.again or (c.next > c.max and (c.next - c.max) *| 2 >= c.window);
    }

    pub fn onSent(c: *Credit) u64 {
        c.max = c.next;
        c.again = false;
        return c.max;
    }

    pub fn onAcked(c: *Credit, max: u64) void {
        c.acked = @max(c.acked, max);
        if (max == c.max) c.again = false;
    }

    /// Returns whether a frame is due that was not before.
    pub fn onLost(c: *Credit, max: u64) bool {
        // Another copy of the frame may have arrived.
        if (max != c.max or max <= c.acked) return false;
        const due = c.isDue();
        c.again = true;
        return !due;
    }
};

/// Tells the peer, once for each limit, that the limit holds data back.
pub const Blocked = struct {
    at: ?u64 = null,
    pending: bool = false,

    pub fn set(b: *Blocked, limit: u64) void {
        if (b.at == limit) return;
        b.* = .{ .at = limit, .pending = true };
    }

    /// Returns whether a frame is due that was not before.
    pub fn onLost(b: *Blocked, limit: u64, current: u64) bool {
        if (b.at != limit or current != limit or b.pending) return false;
        b.pending = true;
        return true;
    }
};

pub const Stream = struct {
    id: u64,
    /// Entries of the connection's lists.
    work: std.DoublyLinkedList.Node = .{},
    has_work: bool = false,
    ended: std.DoublyLinkedList.Node = .{},
    has_ended: bool = false,

    sending: Sending,
    out: SendBuffer = .{},
    /// The peer's limit.
    out_max: u64,
    fin: enum { none, waiting, sent, acknowledged } = .none,
    blocked: Blocked = .{},
    reset: struct { code: u64 = 0, final_size: u64 = 0, delivery: cid.Delivery = .acknowledged } = .{},

    receiving: Receiving,
    in: reassembly.Reassembler = .init(varint.max),
    extent: reassembly.Extent = .{},
    credit: Credit,
    stop: struct { code: u64 = 0, delivery: cid.Delivery = .acknowledged } = .{},

    /// What either side reset the stream with.
    code: ?u64 = null,

    pub const Sending = enum { open, finished, reset, done };
    /// `stopped`: the application wants no more, and the end is not known yet.
    pub const Receiving = enum { open, stopped, done };

    /// `window` is what the peer may send, `out_max` what it lets us send.
    pub fn init(id: u64, local: Role, window: u64, out_max: u64) Stream {
        const one_way = directionality(id) == .uni;
        const ours = initiator(id) == local;
        return .{
            .id = id,
            .sending = if (one_way and !ours) .done else .open,
            .out_max = out_max,
            .receiving = if (one_way and ours) .done else .open,
            .credit = .init(window),
        };
    }

    pub fn deinit(s: *Stream, gpa: Allocator) void {
        s.out.deinit(gpa);
        s.in.deinit(gpa);
        s.* = undefined;
    }

    pub fn isClosed(s: *const Stream) bool {
        return s.sending == .done and s.receiving == .done;
    }

    /// Whether `write` has something to say.
    pub fn hasWork(s: *const Stream) bool {
        return s.reset.delivery == .waiting or s.stop.delivery == .waiting or
            (s.receiving == .open and s.extent.final == null and s.credit.isDue()) or
            s.blocked.pending or s.fin == .waiting or s.out.lost.len > 0;
    }

    pub fn onAcked(s: *Stream, gpa: Allocator, offset: u64, len: usize, fin: bool) u64 {
        if (s.sending == .reset or s.sending == .done) return 0;
        if (fin) s.fin = .acknowledged;
        const released = s.out.onAcked(gpa, offset, len);
        if (s.fin == .acknowledged and s.out.base == s.out.end) s.sending = .done;
        return released;
    }

    /// Returns whether something waits to be sent that did not before.
    pub fn onLost(s: *Stream, offset: u64, len: usize, fin: bool) bool {
        if (s.sending == .reset or s.sending == .done) return false;
        var queued = s.out.onLost(offset, len);
        if (fin and s.fin == .sent) {
            s.fin = .waiting;
            queued = true;
        }
        return queued;
    }
};

const testing = std.testing;

test "stream IDs name the initiator, the direction and the position" {
    try testing.expectEqual(0, idOf(.client, .bidi, 0));
    try testing.expectEqual(1, idOf(.server, .bidi, 0));
    try testing.expectEqual(6, idOf(.client, .uni, 1));
    try testing.expectEqual(7, idOf(.server, .uni, 1));
    for (0..64) |id| {
        try testing.expectEqual(id, idOf(initiator(id), directionality(id), index(id)));
    }
}

test "credit is given in steps and again after a loss" {
    var c: Credit = .init(1000);
    c.extend(499);
    try testing.expect(!c.isDue());
    c.extend(1);
    try testing.expect(c.isDue());
    try testing.expectEqual(1500, c.onSent());
    try testing.expect(!c.isDue());
    try testing.expect(!c.onLost(1000));
    try testing.expect(!c.isDue());
    try testing.expect(c.onLost(1500));
    try testing.expect(c.isDue());
    // Once a copy has arrived, the loss of another does not matter.
    c.onAcked(1500);
    try testing.expect(!c.isDue() and !c.onLost(1500));
    c.extend(std.math.maxInt(u64));
    try testing.expectEqual(varint.max, c.onSent());

    var b: Blocked = .{};
    b.set(5);
    try testing.expect(b.pending);
    b.pending = false;
    b.set(5);
    try testing.expect(!b.pending);
    try testing.expect(!b.onLost(5, 6));
    try testing.expect(!b.pending);
    try testing.expect(b.onLost(5, 5));
    try testing.expect(b.pending);
}
