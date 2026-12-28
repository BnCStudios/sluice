//! CUBIC congestion control (RFC 9438) with HyStart++ (RFC 9406), in bytes.
//!
//! `recovery.zig` decides what was acknowledged, lost or marked and whether the
//! window was used. This file only turns that into a window.

const std = @import("std");
const Instant = @import("types.zig").Instant;

/// Bounds the window so that no sum or product below can overflow.
const window_max: u64 = 1 << 40;

pub const Cubic = struct {
    const beta = 0.7;
    const c = 0.4;
    const alpha = 3.0 * (1.0 - beta) / (1.0 + beta);

    /// A congestion avoidance stage. Windows are in bytes.
    const Epoch = struct {
        start: Instant,
        /// Seconds until the curve is back at `origin`.
        k: f64,
        origin: f64,
        /// What Reno would use.
        reno: f64,
        /// The window with its fraction of a byte.
        window: f64,

        fn at(self: *const Epoch, t: f64, datagram: f64) f64 {
            const x = t - self.k;
            return c * x * x * x * datagram + self.origin;
        }
    };

    max_datagram_size: u64,
    window: u64,
    ssthresh: u64 = std.math.maxInt(u64),
    /// Losses of packets sent up to this time belong to a congestion event that
    /// the window already reflects.
    recovery_start: ?Instant = null,
    w_max: f64 = 0,
    /// The window before the last reduction.
    prior: f64 = 0,
    epoch: ?Epoch = null,
    /// The last time the window grew, or was held back for want of data.
    updated_at: Instant = 0,
    hystart: HyStart = .{},

    pub fn init(max_datagram_size: u64) Cubic {
        return .{ .max_datagram_size = max_datagram_size, .window = initialWindow(max_datagram_size) };
    }

    /// RFC 9002, section 7.2.
    pub fn initialWindow(max_datagram_size: u64) u64 {
        return @min(10 * max_datagram_size, @max(14720, 2 * max_datagram_size));
    }

    pub fn minimumWindow(self: *const Cubic) u64 {
        return 2 * self.max_datagram_size;
    }

    pub fn inSlowStart(self: *const Cubic) bool {
        return self.window < self.ssthresh;
    }

    pub fn inRecovery(self: *const Cubic, sent_at: Instant) bool {
        return sent_at <= self.recovery_start orelse return false;
    }

    pub fn setMaxDatagramSize(self: *Cubic, size: u64) void {
        const untouched = self.window == initialWindow(self.max_datagram_size);
        self.max_datagram_size = size;
        self.window = if (untouched) initialWindow(size) else @max(self.window, self.minimumWindow());
        self.epoch = null;
    }

    /// `bytes` were acknowledged in packets sent after the last reduction.
    pub fn onAck(self: *Cubic, bytes: u64, now: Instant, smoothed_rtt: u64) void {
        self.updated_at = now;
        var rest = bytes;
        if (self.inSlowStart()) {
            const growth = self.hystart.growth(bytes);
            const room = self.ssthresh - self.window;
            if (growth < room) {
                self.window = @min(self.window + growth, window_max);
                return;
            }
            self.window = self.ssthresh;
            rest = growth - room;
        }
        if (rest == 0) return;
        self.avoid(rest, now, smoothed_rtt);
    }

    fn avoid(self: *Cubic, bytes: u64, now: Instant, smoothed_rtt: u64) void {
        const datagram: f64 = @floatFromInt(self.max_datagram_size);
        if (self.epoch == null) {
            const window: f64 = @floatFromInt(self.window);
            // Without a loss that set a goal above the window (HyStart++ ended
            // slow start, or persistent congestion), the curve starts flat here.
            const has_goal = self.w_max > window;
            if (self.prior == 0) self.prior = window;
            self.epoch = .{
                .start = now,
                .k = if (has_goal) std.math.cbrt((self.w_max - window) / datagram / c) else 0,
                .origin = if (has_goal) self.w_max else window,
                .reno = window,
                .window = window,
            };
        }
        const e = &self.epoch.?;
        const t = seconds(now -| e.start);
        const acked: f64 = @floatFromInt(bytes);
        const reno_alpha: f64 = if (e.reno >= self.prior) 1 else alpha;
        e.reno += reno_alpha * datagram * acked / e.window;
        if (e.at(t, datagram) < e.reno) {
            e.window = @max(e.window, e.reno);
        } else {
            const target = std.math.clamp(e.at(t + seconds(smoothed_rtt), datagram), e.window, 1.5 * e.window);
            e.window += (target - e.window) * @min(acked / e.window, 1);
        }
        e.window = @min(e.window, window_max);
        self.window = @intFromFloat(e.window);
    }

    /// The window was not in use, so time stands still for the curve (RFC 9438,
    /// section 5.8). Call when an acknowledgment may not raise the window and
    /// when sending resumes after an idle period.
    pub fn onUnderused(self: *Cubic, now: Instant) void {
        if (self.epoch) |*e| e.start = @min(e.start +| (now -| self.updated_at), now);
        self.updated_at = now;
    }

    /// A packet sent at `sent_at` was lost or marked. Returns whether this
    /// started a new recovery period.
    pub fn onCongestion(self: *Cubic, sent_at: Instant, now: Instant) bool {
        if (self.inRecovery(sent_at)) return false;
        const window: f64 = @floatFromInt(self.window);
        // Fast convergence: a flow whose peak is falling leaves room for others.
        self.w_max = if (window < self.w_max) window * (1.0 + beta) / 2.0 else window;
        self.prior = window;
        self.ssthresh = @max(self.window * 7 / 10, self.minimumWindow());
        self.window = self.ssthresh;
        self.recovery_start = now;
        self.epoch = null;
        self.hystart.phase = .done;
        return true;
    }

    /// RFC 9002, section 7.6.2 and RFC 9438, section 4.8. Follows the loss that
    /// already set `ssthresh`.
    pub fn onPersistentCongestion(self: *Cubic) void {
        self.window = self.minimumWindow();
        self.recovery_start = null;
        self.w_max = 0;
        self.epoch = null;
    }

    /// One RTT sample while in slow start.
    pub fn onRttSample(self: *Cubic, rtt: u64) void {
        if (self.inSlowStart()) self.hystart.onSample(rtt);
    }

    /// Every packet that was outstanding when the round began is accounted for.
    pub fn onRoundEnd(self: *Cubic) void {
        if (!self.inSlowStart()) return;
        if (self.hystart.onRoundEnd() == .leave_slow_start) self.ssthresh = self.window;
    }
};

/// Leaves the first slow start when the round trip grows, before packets are
/// lost. The sender paces, so L of RFC 9406 is infinite.
const HyStart = struct {
    const min_threshold = 4 * std.time.ns_per_ms;
    const max_threshold = 16 * std.time.ns_per_ms;
    const samples_needed = 8;
    const conservative_divisor = 4;
    const conservative_rounds = 5;
    const none = std.math.maxInt(u64);

    phase: enum { slow_start, conservative, done } = .slow_start,
    last_min: u64 = none,
    current_min: u64 = none,
    samples: u32 = 0,
    baseline: u64 = none,
    rounds: u32 = 0,

    fn growth(self: *const HyStart, bytes: u64) u64 {
        return if (self.phase == .conservative) bytes / conservative_divisor else bytes;
    }

    fn onSample(self: *HyStart, rtt: u64) void {
        if (self.phase == .done) return;
        self.current_min = @min(self.current_min, rtt);
        self.samples +|= 1;
        if (self.samples < samples_needed) return;
        if (self.phase == .conservative) {
            if (self.current_min < self.baseline) {
                self.phase = .slow_start;
                self.baseline = none;
            }
        } else if (self.last_min != none) {
            const threshold = std.math.clamp(self.last_min / 8, min_threshold, max_threshold);
            if (self.current_min >= self.last_min +| threshold) {
                self.phase = .conservative;
                self.baseline = self.current_min;
                self.rounds = 0;
            }
        }
    }

    fn onRoundEnd(self: *HyStart) enum { stay, leave_slow_start } {
        self.last_min = self.current_min;
        self.current_min = none;
        self.samples = 0;
        if (self.phase != .conservative) return .stay;
        self.rounds += 1;
        if (self.rounds < conservative_rounds) return .stay;
        self.phase = .done;
        return .leave_slow_start;
    }
};

fn seconds(ns: u64) f64 {
    return @as(f64, @floatFromInt(ns)) / std.time.ns_per_s;
}

const testing = std.testing;
const ms = std.time.ns_per_ms;
const mss = 1200;

fn segments(window: u64) f64 {
    return @as(f64, @floatFromInt(window)) / mss;
}

test "initial window: ten datagrams within 14720 bytes, but at least two" {
    try testing.expectEqual(12_000, Cubic.initialWindow(1200));
    try testing.expectEqual(14_720, Cubic.initialWindow(1500));
    try testing.expectEqual(18_000, Cubic.initialWindow(9000));
}

test "slow start doubles per round trip and stops at ssthresh" {
    var cc = Cubic.init(mss);
    cc.onAck(12_000, 1, 100 * ms);
    try testing.expectEqual(24_000, cc.window);
    cc.ssthresh = 30_000;
    cc.onAck(6_000, 2, 100 * ms);
    try testing.expectEqual(30_000, cc.window);
    try testing.expect(!cc.inSlowStart());
}

test "one reduction to 0.7 per round trip, never under two datagrams" {
    var cc = Cubic.init(mss);
    cc.window = 100 * mss;
    try testing.expect(cc.onCongestion(10, 20));
    try testing.expectEqual(70 * mss, cc.window);
    try testing.expectEqual(70 * mss, cc.ssthresh);
    // Sent before the reduction, so part of the same event.
    try testing.expect(!cc.onCongestion(20, 25));
    try testing.expectEqual(70 * mss, cc.window);
    try testing.expect(cc.onCongestion(21, 30));
    try testing.expectEqual(49 * mss, cc.window);
    for (0..20) |i| _ = cc.onCongestion(100 + i * 10, 105 + i * 10);
    try testing.expectEqual(2 * mss, cc.window);
}

test "fast convergence lowers the goal only when the peak fell" {
    var cc = Cubic.init(mss);
    cc.window = 100 * mss;
    _ = cc.onCongestion(1, 1);
    try testing.expectEqual(100 * mss, cc.w_max);
    // 70 is below the last peak of 100: aim for 70 * 0.85.
    _ = cc.onCongestion(2, 2);
    try testing.expectApproxEqAbs(59.5 * mss, cc.w_max, 1);
    cc.window = 200 * mss;
    _ = cc.onCongestion(3, 3);
    try testing.expectEqual(200 * mss, cc.w_max);
}

test "the curve returns to W_max after K seconds, flat there and steeper behind" {
    // K = cbrt(1000 * 0.3 / 0.4) = 9.086 s for a peak of 1000 segments.
    var cc = Cubic.init(mss);
    cc.window = 1000 * mss;
    const start: Instant = 1000;
    _ = cc.onCongestion(start, start);
    const rtt = 100 * ms;
    var now = start;
    var at_k: f64 = 0;
    var half_way: f64 = 0;
    for (0..150) |round| {
        // One window of data is acknowledged per round trip, in ten parts.
        for (0..10) |_| {
            now += rtt / 10;
            cc.onAck(cc.window / 10, now, rtt);
        }
        if (round == 45) half_way = segments(cc.window);
        if (round == 90) at_k = segments(cc.window);
    }
    try testing.expectApproxEqAbs(9.0856, cc.epoch.?.k, 0.001);
    try testing.expectApproxEqAbs(1000, at_k, 5);
    // W(4.6 s) = 0.4 * (4.6 - 9.086)^3 + 1000 = 964.
    try testing.expectApproxEqAbs(964, half_way, 5);
    // W(15 s) = 0.4 * 5.91^3 + 1000 = 1083.
    try testing.expectApproxEqAbs(1083, segments(cc.window), 8);
}

test "short round trips follow Reno: 0.53 segments per round trip, then one" {
    var cc = Cubic.init(mss);
    cc.window = 20 * mss;
    _ = cc.onCongestion(1, 1);
    try testing.expectEqual(14 * mss, cc.window);
    var now: Instant = 1;
    const rtt = 1 * ms;
    // K is 2.47 s, so the cubic curve hardly moves within 20 ms.
    for (0..10) |_| {
        now += rtt;
        cc.onAck(cc.window, now, rtt);
    }
    try testing.expectApproxEqAbs(14 + 10 * 9.0 / 17.0, segments(cc.window), 0.05);
    while (cc.epoch.?.reno < cc.prior) {
        now += rtt;
        cc.onAck(cc.window, now, rtt);
    }
    const before = segments(cc.window);
    now += rtt;
    cc.onAck(cc.window, now, rtt);
    try testing.expectApproxEqAbs(before + 1, segments(cc.window), 0.01);
}

test "no more than half a window of growth per round trip" {
    var cc = Cubic.init(mss);
    cc.window = 10 * mss;
    _ = cc.onCongestion(1, 1);
    cc.onAck(1, 2, 100 * ms);
    const before = cc.window;
    cc.onAck(before, 1000 * std.time.ns_per_s, 100 * ms);
    try testing.expectApproxEqAbs(1.5 * segments(before), segments(cc.window), 0.01);
}

test "time without use does not move the curve" {
    var used = Cubic.init(mss);
    used.window = 1000 * mss;
    _ = used.onCongestion(1, 1);
    var paused = used;
    const rtt = 100 * ms;
    const pause = 60 * std.time.ns_per_s;
    used.onAck(1200, 2, rtt);
    paused.onAck(1200, 2, rtt);
    paused.onUnderused(2 + pause);
    for (1..20) |i| {
        used.onAck(used.window, 2 + i * rtt, rtt);
        paused.onAck(paused.window, 2 + pause + i * rtt, rtt);
    }
    try testing.expectEqual(used.window, paused.window);
}

test "persistent congestion starts over from two datagrams with the old threshold" {
    var cc = Cubic.init(mss);
    cc.window = 100 * mss;
    _ = cc.onCongestion(1, 2);
    cc.onPersistentCongestion();
    try testing.expectEqual(2 * mss, cc.window);
    try testing.expectEqual(70 * mss, cc.ssthresh);
    try testing.expect(cc.inSlowStart());
    cc.onAck(68 * mss, 3, 50 * ms);
    try testing.expect(!cc.inSlowStart());
    cc.onAck(1200, 4, 50 * ms);
    try testing.expectEqual(0, cc.epoch.?.k);
    try testing.expectEqual(70 * mss, cc.epoch.?.origin);
}

fn hystartRound(cc: *Cubic, rtt: u64) void {
    for (0..HyStart.samples_needed) |_| cc.onRttSample(rtt);
    cc.onRoundEnd();
}

test "HyStart++ leaves slow start after five slower rounds" {
    var cc = Cubic.init(mss);
    hystartRound(&cc, 50 * ms);
    // The threshold is an eighth of 50 ms.
    hystartRound(&cc, 56 * ms);
    try testing.expectEqual(.slow_start, cc.hystart.phase);
    hystartRound(&cc, 63 * ms);
    try testing.expectEqual(.conservative, cc.hystart.phase);
    const before = cc.window;
    cc.onAck(4000, 1, 63 * ms);
    try testing.expectEqual(before + 1000, cc.window);
    for (0..3) |_| hystartRound(&cc, 63 * ms);
    try testing.expect(cc.inSlowStart());
    hystartRound(&cc, 63 * ms);
    try testing.expect(!cc.inSlowStart());
    try testing.expectEqual(cc.window, cc.ssthresh);
}

test "HyStart++ resumes slow start when the round trip falls again" {
    var cc = Cubic.init(mss);
    hystartRound(&cc, 50 * ms);
    hystartRound(&cc, 70 * ms);
    try testing.expectEqual(.conservative, cc.hystart.phase);
    hystartRound(&cc, 51 * ms);
    try testing.expectEqual(.slow_start, cc.hystart.phase);
    // Seven samples are not enough to judge a round.
    for (0..7) |_| cc.onRttSample(90 * ms);
    cc.onRoundEnd();
    try testing.expectEqual(.slow_start, cc.hystart.phase);
}

test "extreme inputs stay within bounds" {
    const max = std.math.maxInt(u64);
    var cc = Cubic.init(65527);
    cc.onAck(max, 1, 1);
    try testing.expectEqual(window_max, cc.window);
    _ = cc.onCongestion(max - 1, max - 1);
    cc.onAck(max, max, max);
    cc.onUnderused(0);
    cc.onUnderused(max);
    cc.onAck(1, max, max);
    try testing.expect(cc.window <= window_max);
}
