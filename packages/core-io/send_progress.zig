//! send_progress: Tells a slow peer that is still taking bytes from one that
//! has stopped. The kernel can hold megabytes of output after the last write,
//! so on a slow link a connection delivers data long after its owner last had
//! anything to do. Closing it then loses the rest if the peer sends anything.

const std = @import("std");
const poller = @import("poller.zig");

/// Follows deliveries on one TCP socket. Where the kernel does not report
/// them, only writes count as progress.
pub const SendProgress = struct {
    delivered: u32 = 0,
    /// Bytes the socket has accepted, and how many of them the peer has
    /// acknowledged. The latter exceeds any count where it is unknown.
    written: u64 = 0,
    acked: u64 = std.math.maxInt(u64),
    /// Output may still be undelivered.
    pending: bool = false,
    /// When the socket last accepted bytes or was seen to have delivered some.
    moved_ns: i64 = 0,
    sampled_ns: i64 = 0,

    /// Samples per idle interval. A stalled peer is noticed at most this fraction
    /// of the interval late.
    pub const samples_per_idle = 8;

    pub fn wrote(self: *SendProgress, bytes: usize, now_ns: i64) void {
        self.written += bytes;
        self.pending = true;
        self.moved_ns = now_ns;
    }

    /// Asks the kernel unless it was asked within `min_gap_ns`. Recent writes do not
    /// replace a sample, because they say nothing about `acked`.
    /// Returns true if the peer received something since the previous sample.
    pub fn sample(self: *SendProgress, sock: poller.SocketHandle, now_ns: i64, min_gap_ns: i64) bool {
        if (!self.pending) return false;
        if (now_ns -| self.sampled_ns < min_gap_ns) return false;
        self.sampled_ns = now_ns;
        return self.record(poller.tcpDelivery(sock) orelse return false, now_ns);
    }

    fn record(self: *SendProgress, now: poller.Delivery, now_ns: i64) bool {
        const advanced = now.delivered != self.delivered;
        self.delivered = now.delivered;
        self.acked = now.acked;
        self.pending = now.pending;
        if (advanced) self.moved_ns = now_ns;
        return advanced;
    }
};

test "SendProgress follows deliveries across writes and counter wrap" {
    const t = std.testing;
    var p = SendProgress{ .delivered = std.math.maxInt(u32) };
    p.wrote(5, 10);
    try t.expect(p.pending);
    try t.expect(!p.record(.{ .delivered = std.math.maxInt(u32), .acked = 0, .pending = true }, 20));
    try t.expectEqual(10, p.moved_ns);
    try t.expect(p.record(.{ .delivered = 3, .acked = 5, .pending = true }, 30));
    try t.expectEqual(30, p.moved_ns);
    p.wrote(5, 40);
    try t.expectEqual(10, p.written);
    try t.expect(!p.record(.{ .delivered = 3, .acked = 5, .pending = true }, 50));
    try t.expectEqual(40, p.moved_ns);
    try t.expect(p.record(.{ .delivered = 4, .acked = 10, .pending = false }, 60));
    try t.expectEqual(p.written, p.acked);
    try t.expect(!p.pending);
}

test "SendProgress learns what the peer acknowledged even while writes continue" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    const t = std.testing;
    const os_driver = @import("os_driver.zig");
    var listener = try os_driver.TcpListener.bind(t.io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 1);
    defer listener.close(t.io);
    var peer = try os_driver.TcpStream.connect(t.io, listener.bound_addr);
    defer peer.close(t.io);
    var stream = try listener.accept(t.io);
    defer stream.close(t.io);
    _ = poller.tcpDelivery(stream.handle()) orelse return error.SkipZigTest;

    var p = SendProgress{};
    try t.expect(!p.sample(stream.handle(), 100, 0));
    try stream.writeAll(t.io, "hello");
    p.wrote(5, 100);
    p.sampled_ns = 95;
    try t.expect(!p.sample(stream.handle(), 104, 10));
    try t.expectEqual(std.math.maxInt(u64), p.acked);
    var now_ns: i64 = 105;
    for (0..1000) |_| {
        p.wrote(0, now_ns);
        _ = p.sample(stream.handle(), now_ns, 10);
        if (p.acked == p.written) break;
        now_ns += 10;
        try t.io.sleep(.fromMilliseconds(1), .awake);
    } else return error.NotAcknowledged;
    try t.expect(!p.pending);
}
