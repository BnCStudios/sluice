//! Pacing (RFC 9002, section 7.7): a leaky bucket that drains at a little more
//! than one congestion window per round trip.

const std = @import("std");
const Instant = @import("types.zig").Instant;

pub const Pacer = struct {
    /// What the rate depends on at the moment of a call.
    pub const Path = struct {
        window: u64,
        smoothed_rtt: u64,
        slow_start: bool,
        max_datagram_size: u64,

        /// Slow start doubles the window every round trip, so the rate has to
        /// lead it by as much. Otherwise 1.25, as the RFC suggests.
        fn gainPercent(self: Path) u128 {
            return if (self.slow_start) 200 else 125;
        }

        /// Rounded up, so that the bytes are due when the time has passed.
        fn nanos(self: Path, bytes: u64) u64 {
            const scaled = @as(u128, bytes) * @max(self.smoothed_rtt, 1) *| 100;
            const rate = @max(self.window, 1) * self.gainPercent();
            return std.math.lossyCast(u64, scaled / rate + @intFromBool(scaled % rate != 0));
        }

        fn bytesIn(self: Path, ns: u64) u64 {
            const scaled = @as(u128, ns) * @max(self.window, 1) *| self.gainPercent();
            return std.math.lossyCast(u64, scaled / (@as(u128, @max(self.smoothed_rtt, 1)) * 100));
        }

        /// Ten datagrams, or what falls due in one tick of a 1 ms timer if that
        /// is more: a fast path would stay idle between ticks otherwise.
        fn burst(self: Path) u64 {
            return @max(10 * self.max_datagram_size, @min(self.window, self.bytesIn(std.time.ns_per_ms)));
        }
    };

    /// Bytes in the bucket at `filled_at`. They drain at the rate of the moment
    /// of asking: the first packets are sent with a guessed round trip time,
    /// and what they owe must not outlive the first real sample.
    debt: u64 = 0,
    filled_at: Instant = 0,

    fn owed(self: *const Pacer, now: Instant, path: Path) u64 {
        return self.debt -| path.bytesIn(now -| self.filled_at);
    }

    pub fn available(self: *const Pacer, now: Instant, path: Path) u64 {
        return path.burst() -| self.owed(now, path);
    }

    /// The earliest time at which `bytes` (at most a burst) may be sent.
    pub fn readyAt(self: *const Pacer, now: Instant, bytes: u64, path: Path) Instant {
        const excess = self.debt -| (path.burst() -| bytes);
        return @max(now, self.filled_at +| path.nanos(excess));
    }

    pub fn onSent(self: *Pacer, now: Instant, bytes: u64, path: Path) void {
        self.debt = self.owed(now, path) +| bytes;
        self.filled_at = @max(self.filled_at, now);
    }
};

test "a burst of ten datagrams, then the rate" {
    const t = std.testing;
    const path: Pacer.Path = .{ .window = 120_000, .smoothed_rtt = 100 * std.time.ns_per_ms, .slow_start = false, .max_datagram_size = 1200 };
    var pacer: Pacer = .{};
    const start = 5 * std.time.ns_per_s;
    for (0..10) |_| {
        try t.expect(pacer.available(start, path) >= 1200);
        pacer.onSent(start, 1200, path);
    }
    try t.expectEqual(0, pacer.available(start, path));
    // 1.25 windows per round trip is one datagram every 0.8 ms.
    const ready = pacer.readyAt(start, 1200, path);
    try t.expectEqual(start + 800 * std.time.ns_per_us, ready);
    try t.expect(pacer.available(ready - 1000, path) < 1200);
    try t.expect(pacer.available(ready, path) >= 1200);
    // Idle time does not add up to more than one burst.
    try t.expectEqual(12_000, pacer.available(start + std.time.ns_per_s, path));
}

test "one round trip carries 1.25 windows, or 2 in slow start, however often the pacer is asked" {
    const t = std.testing;
    for ([_]bool{ false, true }, [_]u64{ 125, 200 }) |slow_start, percent| {
        const path: Pacer.Path = .{ .window = 1_200_000, .smoothed_rtt = 50 * std.time.ns_per_ms, .slow_start = slow_start, .max_datagram_size = 1200 };
        var pacer: Pacer = .{};
        var sent: u64 = 0;
        var now: Instant = 1000;
        const end = now + path.smoothed_rtt;
        while (now < end) : (now += 333) {
            while (pacer.available(now, path) >= 1200) {
                pacer.onSent(now, 1200, path);
                sent += 1200;
            }
        }
        const expected = path.window * percent / 100;
        try t.expect(sent >= expected);
        try t.expect(sent <= expected + path.burst() + 1200);
    }
}

test "what was sent before the first round trip sample drains at the measured rate" {
    const t = std.testing;
    var path: Pacer.Path = .{ .window = 12_000, .smoothed_rtt = 333 * std.time.ns_per_ms, .slow_start = true, .max_datagram_size = 1200 };
    var pacer: Pacer = .{};
    const now = std.time.ns_per_s;
    for (0..10) |_| pacer.onSent(now, 1200, path);
    try t.expectEqual(now + 16_650 * std.time.ns_per_us, pacer.readyAt(now, 1200, path));
    path.smoothed_rtt = 100 * std.time.ns_per_us;
    try t.expectEqual(now + 5 * std.time.ns_per_us, pacer.readyAt(now, 1200, path));
    try t.expect(pacer.available(now + 5 * std.time.ns_per_us, path) >= 1200);
}

test "extreme inputs do not overflow" {
    var pacer: Pacer = .{};
    const max = std.math.maxInt(u64);
    for ([_]Pacer.Path{
        .{ .window = max, .smoothed_rtt = 0, .slow_start = true, .max_datagram_size = 65527 },
        .{ .window = 0, .smoothed_rtt = max, .slow_start = false, .max_datagram_size = 1200 },
        .{ .window = max, .smoothed_rtt = max, .slow_start = true, .max_datagram_size = 1200 },
    }) |path| {
        _ = pacer.available(0, path);
        _ = pacer.readyAt(max, 1200, path);
        pacer.onSent(max, max, path);
        _ = pacer.available(max, path);
        pacer = .{};
    }
}
