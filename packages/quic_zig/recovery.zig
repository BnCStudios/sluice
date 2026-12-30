//! Loss detection and congestion control for one connection (RFC 9002).
//!
//! `Recovery(Meta)` remembers every packet that was sent and decides which ones
//! arrived, which are lost, when to probe, and how much may be sent now. It
//! does no I/O and reads no clock.

const std = @import("std");
const types = @import("types.zig");
const Cubic = @import("cubic.zig").Cubic;
const Pacer = @import("pacer.zig").Pacer;
const Instant = types.Instant;
const Space = types.Space;
const PacketRange = types.PacketRange;
const assert = std.debug.assert;

const ms = std.time.ns_per_ms;

/// kGranularity.
pub const granularity: u64 = 1 * ms;
/// kPacketThreshold.
const packet_threshold = 3;
/// kPersistentCongestionThreshold.
const persistent_congestion_threshold = 3;
/// A time that never comes.
pub const never: Instant = std.math.maxInt(Instant);

pub const Options = struct {
    allocator: std.mem.Allocator,
    is_server: bool,
    max_datagram_size: u16 = 1200,
    /// The peer's `max_ack_delay`; 25 ms until its transport parameters say.
    max_ack_delay: u64 = 25 * ms,
    initial_rtt: u64 = 333 * ms,
    /// Limit of remembered packets in each space. Memory grows as needed.
    max_packets: u32 = 16 * 1024,
    /// Mark packets ECT(0) and react to marks, once the path proves to support it.
    ecn: bool = false,
    /// Without pacing the caller has to limit bursts itself.
    pacing: bool = true,
};

pub const Rtt = struct {
    latest: u64 = 0,
    smoothed: u64,
    variation: u64,
    /// Smallest sample, as measured here, whatever delay the peer reported.
    min: u64 = 0,
    first_sample_at: ?Instant = null,

    pub fn init(initial: u64) Rtt {
        return .{ .smoothed = initial, .variation = initial / 2 };
    }

    /// `ack_delay` is already limited as section 5.3 asks.
    fn update(self: *Rtt, sample: u64, ack_delay: u64, now: Instant) void {
        self.latest = sample;
        if (self.first_sample_at == null) {
            self.min = sample;
            self.smoothed = sample;
            self.variation = sample / 2;
            self.first_sample_at = now;
            return;
        }
        self.min = @min(self.min, sample);
        const adjusted = if (sample >= self.min +| ack_delay) sample - ack_delay else sample;
        // The variation uses the old average, as in appendix A.7.
        const deviation = @max(self.smoothed, adjusted) - @min(self.smoothed, adjusted);
        self.variation = weighted(self.variation, 3, deviation);
        self.smoothed = weighted(self.smoothed, 7, adjusted);
    }

    fn weighted(old: u64, weight: u64, new: u64) u64 {
        return @intCast((@as(u128, old) * weight + new) / (weight + 1));
    }

    /// The probe timeout before backoff and `max_ack_delay`.
    fn base(self: *const Rtt) u64 {
        return self.smoothed +| @max(4 *| self.variation, granularity);
    }
};

/// The ECN section of an ACK frame.
pub const EcnCounts = struct { ect0: u64 = 0, ect1: u64 = 0, ce: u64 = 0 };

/// What `onTimeout` asks the connection to do.
pub const Action = union(enum) {
    none,
    /// Send one or two datagrams with an ack-eliciting packet in this space,
    /// preferably with new data. If other spaces have data in flight, send some
    /// of it too. `sendAllowance` lets two datagrams through.
    probe: Space,
};

pub const Allowance = struct {
    /// Bytes that congestion control and pacing let out now: nothing, or at
    /// least one full datagram.
    bytes: u64,
    /// When to ask again if `bytes` is 0. `never` means after an
    /// acknowledgment or a timeout, not after some time.
    at: Instant,
};

/// `Meta` is what the connection needs to send the content of a packet again.
/// Every entry comes back through the sink exactly once:
///
///     sink.acked(space, pn, meta)      the peer has it
///     sink.lost(space, pn, meta)       send its content again if still needed
///     sink.discarded(space, pn, meta)  the space is gone, forget it
///
/// except packets that were not in flight (only ACK frames). Those may be
/// forgotten without a call when nobody acknowledges them, so their `Meta`
/// must not own anything. A sink must not call back into `Recovery`.
pub fn Recovery(comptime Meta: type) type {
    return struct {
        const Self = @This();

        pub const Packet = struct {
            /// Larger than every earlier one in the space. Numbers may be skipped.
            pn: u64,
            sent_at: Instant,
            /// Bytes of the packet in its datagram, header and tag included.
            size: u16,
            /// Has a frame other than ACK, PADDING and CONNECTION_CLOSE.
            ack_eliciting: bool,
            /// Ack-eliciting, or contains PADDING.
            in_flight: bool,
            /// Sent in a datagram marked ECT(0).
            ect0: bool = false,
            /// A path MTU probe: its loss says nothing about congestion.
            mtu_probe: bool = false,
            meta: Meta,
        };

        const Entry = struct {
            packet: Packet,
            acked: bool = false,
            /// Acknowledged entries just before this one were dropped early.
            follows_acked: bool = false,
        };

        const Queue = PacketQueue(Entry);

        /// Skipped packet numbers that are remembered in each space.
        const gaps_max = 4;

        const SpaceState = struct {
            /// Packets in order of their numbers. The first is outstanding
            /// except within a call: whatever precedes it is dropped.
            queue: Queue = .{},
            in_flight_packets: u32 = 0,
            ack_eliciting_packets: u32 = 0,
            largest_sent: ?u64 = null,
            largest_acked: ?u64 = null,
            last_ack_eliciting_at: Instant = 0,
            loss_time: ?Instant = null,
            discarded: bool = false,
            /// The latest numbers that were never sent, oldest first.
            gaps: [gaps_max]PacketRange = undefined,
            gaps_len: u8 = 0,
            /// Send time of the first of the consecutive losses that end where
            /// the queue begins.
            losses_since: ?Instant = null,
            newest_acked_sent_at: ?Instant = null,
            ecn: EcnCounts = .{},
            ect0_sent: u64 = 0,

            fn addGap(self: *SpaceState, range: PacketRange) void {
                if (self.gaps_len == gaps_max) {
                    std.mem.copyForwards(PacketRange, self.gaps[0 .. gaps_max - 1], self.gaps[1..]);
                    self.gaps_len -= 1;
                }
                self.gaps[self.gaps_len] = range;
                self.gaps_len += 1;
            }

            fn checkRanges(self: *const SpaceState, ranges: []const PacketRange) error{ProtocolViolation}!void {
                const sent = self.largest_sent orelse return error.ProtocolViolation;
                if (ranges.len == 0) return error.ProtocolViolation;
                var limit: u64 = sent;
                for (ranges, 0..) |range, i| {
                    if (range.largest > limit or range.smallest > range.largest) return error.ProtocolViolation;
                    for (self.gaps[0..self.gaps_len]) |gap| {
                        if (range.smallest <= gap.largest and gap.smallest <= range.largest) return error.ProtocolViolation;
                    }
                    if (range.smallest == 0) {
                        if (i + 1 != ranges.len) return error.ProtocolViolation;
                        return;
                    }
                    limit = range.smallest - 1;
                }
            }

            /// How many packets after `pn` were sent up to `largest`.
            fn sentAfter(self: *const SpaceState, pn: u64, largest: u64) u64 {
                var count = largest - pn;
                for (self.gaps[0..self.gaps_len]) |gap| {
                    if (gap.smallest > pn and gap.largest < largest) count -= gap.largest - gap.smallest + 1;
                }
                return count;
            }
        };

        options: Options,
        rtt: Rtt,
        congestion: Cubic,
        pacer: Pacer = .{},
        spaces: [3]SpaceState = @splat(.{}),
        bytes_in_flight: u64 = 0,
        pto_count: u32 = 0,
        /// Datagrams that may leave although the window or the pacer says no:
        /// two for a probe timeout, one on entering recovery.
        exempt_datagrams: u8 = 0,
        handshake_keys: bool = false,
        handshake_confirmed: bool = false,
        /// A Handshake packet was acknowledged, so the server has validated
        /// this client's address.
        handshake_acked: bool = false,
        amplification_limited: bool = false,
        /// The latest time any call has seen.
        clock: Instant = 0,
        /// When the timer was last set. A client that waits for a server which
        /// may be blocked counts from here (section 6.2.2.1).
        timer_set_at: ?Instant = null,
        /// The current round trip ends once a packet sent after this is acknowledged.
        round_start: Instant = 0,
        /// Peak of `bytes_in_flight` in this round and in the one before.
        peak_in_flight: [2]u64 = .{ 0, 0 },
        ecn_state: enum { testing, unknown, capable, failed },
        ecn_tests: u8 = 0,

        pub fn init(options: Options) Self {
            assert(options.max_datagram_size >= 1200);
            assert(options.max_packets >= Queue.initial_capacity);
            return .{
                .options = options,
                .rtt = .init(options.initial_rtt),
                .congestion = .init(options.max_datagram_size),
                .ecn_state = if (options.ecn) .testing else .failed,
            };
        }

        /// Frees memory without calling a sink.
        pub fn deinit(self: *Self) void {
            for (&self.spaces) |*s| s.queue.deinit(self.options.allocator);
            self.* = undefined;
        }

        /// Makes room for one more packet, so that `onPacketSent` cannot fail
        /// after the packet has left.
        pub fn reserve(self: *Self, space: Space) error{TooManyPackets}!void {
            const s = self.state(space);
            if (!s.queue.isFull()) return;
            // A sender of nothing but ACK frames may never see them acknowledged.
            if (s.queue.len - s.in_flight_packets >= s.queue.len / 2) {
                forgetOldAcks(s);
                if (!s.queue.isFull()) return;
            }
            s.queue.grow(self.options.allocator, self.options.max_packets) catch {
                forgetOldAcks(s);
                if (s.queue.isFull()) return error.TooManyPackets;
            };
        }

        /// Drops acknowledged entries and packets that are not in flight,
        /// except among the last few.
        fn forgetOldAcks(s: *SpaceState) void {
            const recent = 32;
            const old = s.queue.len -| recent;
            var kept: usize = 0;
            var follows_acked = false;
            for (0..s.queue.len) |i| {
                var entry = s.queue.at(i).*;
                follows_acked = follows_acked or entry.follows_acked;
                if (i < old and (entry.acked or !entry.packet.in_flight)) {
                    follows_acked = follows_acked or entry.acked;
                    continue;
                }
                entry.follows_acked = follows_acked;
                follows_acked = false;
                s.queue.at(kept).* = entry;
                kept += 1;
            }
            s.queue.len = kept;
        }

        pub fn onPacketSent(self: *Self, space: Space, packet: Packet) error{TooManyPackets}!void {
            const s = self.state(space);
            assert(!s.discarded);
            assert(packet.pn <= types.packet_number_max);
            assert(packet.in_flight or !packet.ack_eliciting);
            const expected = if (s.largest_sent) |largest| largest + 1 else 0;
            assert(packet.pn >= expected);
            try self.reserve(space);

            // Loss detection relies on send times that do not decrease.
            var entry: Entry = .{ .packet = packet };
            self.clock = @max(self.clock, packet.sent_at);
            entry.packet.sent_at = self.clock;
            if (packet.pn > expected) s.addGap(.{ .smallest = expected, .largest = packet.pn - 1 });
            s.largest_sent = packet.pn;
            s.queue.append(entry);

            if (packet.ect0) {
                s.ect0_sent += 1;
                if (self.ecn_state == .testing) {
                    self.ecn_tests += 1;
                    if (self.ecn_tests == 10) self.ecn_state = .unknown;
                }
            }
            if (!packet.in_flight) return;
            if (self.bytes_in_flight == 0) self.congestion.onUnderused(self.clock);
            s.in_flight_packets += 1;
            self.bytes_in_flight += packet.size;
            self.peak_in_flight[0] = @max(self.peak_in_flight[0], self.bytes_in_flight);
            self.pacer.onSent(self.clock, packet.size, self.path());
            if (packet.ack_eliciting) {
                s.ack_eliciting_packets += 1;
                s.last_ack_eliciting_at = self.clock;
            }
            self.timer_set_at = self.clock;
        }

        /// A datagram with an ack-eliciting packet has left. It uses up one
        /// exemption, however many packets were in it, so call this once after
        /// `onPacketSent` for each of them.
        pub fn onElicitingDatagramSent(self: *Self) void {
            self.exempt_datagrams -|= 1;
        }

        /// Processes an ACK frame. `ranges` start with the largest and must not
        /// overlap. `ack_delay` is in nanoseconds, scaled by the
        /// peer's exponent. The error means that the ranges are out of order
        /// or cover a packet that was never sent; nothing has changed then.
        pub fn onAck(
            self: *Self,
            space: Space,
            ranges: []const PacketRange,
            ack_delay: u64,
            ecn: ?EcnCounts,
            now: Instant,
            sink: anytype,
        ) error{ProtocolViolation}!void {
            const s = self.state(space);
            if (s.discarded) return;
            try s.checkRanges(ranges);
            self.clock = @max(self.clock, now);

            const largest = ranges[0].largest;
            const advances = s.largest_acked == null or largest > s.largest_acked.?;
            if (advances) s.largest_acked = largest;

            var packets: u64 = 0;
            var ack_eliciting = false;
            var ect0: u64 = 0;
            var growth: u64 = 0;
            var newest_sent_at: Instant = 0;
            var newest_pn: u64 = 0;
            for (ranges) |range| {
                var i = s.queue.lowerBound(range.smallest);
                while (i < s.queue.len) : (i += 1) {
                    const entry = s.queue.at(i);
                    const packet = &entry.packet;
                    if (packet.pn > range.largest) break;
                    if (entry.acked) continue;
                    entry.acked = true;
                    packets += 1;
                    ack_eliciting = ack_eliciting or packet.ack_eliciting;
                    ect0 += @intFromBool(packet.ect0);
                    if (packets == 1 or packet.pn > newest_pn) {
                        newest_sent_at = packet.sent_at;
                        newest_pn = packet.pn;
                    }
                    self.removeFromFlight(s, packet);
                    if (packet.in_flight and !self.congestion.inRecovery(packet.sent_at)) growth += packet.size;
                    sink.acked(space, packet.pn, packet.meta);
                }
            }
            if (packets == 0) return;
            s.newest_acked_sent_at = @max(s.newest_acked_sent_at orelse 0, newest_sent_at);
            if (space == .handshake) self.handshake_acked = true;

            if (newest_pn == largest and ack_eliciting) {
                const sample = @max(self.clock - newest_sent_at, 1);
                // Initial packets are acknowledged at once. After the handshake
                // the peer has promised a limit.
                const delay = if (space == .initial) 0 else if (self.handshake_confirmed) @min(ack_delay, self.options.max_ack_delay) else ack_delay;
                self.rtt.update(sample, delay, self.clock);
                self.congestion.onRttSample(sample);
            }

            const was_used = self.windowWasUsed();
            var reduced = advances and self.validateEcn(s, ecn, ect0) and self.onCongestion(newest_sent_at);
            reduced = self.detectLost(space, sink) or reduced;

            if (growth > 0 and !reduced) {
                if (was_used) {
                    self.congestion.onAck(growth, self.clock, self.rtt.smoothed);
                } else {
                    self.congestion.onUnderused(self.clock);
                }
            }
            if (newest_sent_at >= self.round_start) {
                self.congestion.onRoundEnd();
                self.round_start = self.clock;
                self.peak_in_flight = .{ self.bytes_in_flight, self.peak_in_flight[0] };
            }

            if (self.peerValidatedAddress()) self.pto_count = 0;
            self.timer_set_at = self.clock;
        }

        /// Whether the sender filled the window lately. Slow start may double
        /// what was in flight; afterwards only a full window counts. The slack
        /// covers what pacing and packet sizes leave unused (section 7.8).
        fn windowWasUsed(self: *const Self) bool {
            const peak = @max(self.peak_in_flight[0], self.peak_in_flight[1]);
            if (self.congestion.inSlowStart()) return self.congestion.window < 2 * peak;
            return peak + 3 * self.congestion.max_datagram_size >= self.congestion.window;
        }

        /// RFC 9000, section 13.4.2.1. Returns whether new congestion marks
        /// were reported.
        fn validateEcn(self: *Self, s: *SpaceState, reported: ?EcnCounts, newly_acked: u64) bool {
            if (self.ecn_state == .failed) return false;
            const counts = reported orelse {
                if (newly_acked > 0) self.ecn_state = .failed;
                return false;
            };
            const old = s.ecn;
            if (counts.ect0 < old.ect0 or counts.ce < old.ce or counts.ect1 != 0 or
                counts.ect0 > s.ect0_sent or
                (counts.ect0 - old.ect0) +| (counts.ce - old.ce) < newly_acked)
            {
                self.ecn_state = .failed;
                return false;
            }
            s.ecn = counts;
            if (newly_acked > 0) self.ecn_state = .capable;
            return counts.ce > old.ce;
        }

        /// Whether the next datagram should be marked ECT(0).
        pub fn shouldMarkEct0(self: *const Self) bool {
            return self.ecn_state == .testing or self.ecn_state == .capable;
        }

        /// Reports what is lost in front of the largest acknowledged packet and
        /// drops everything that is dealt with from the front of the queue.
        ///
        /// Both thresholds grow with age, so losses always form a prefix. That
        /// lets every entry leave the queue in order, which is what persistent
        /// congestion needs to know. Returns whether the window was reduced.
        fn detectLost(self: *Self, space: Space, sink: anytype) bool {
            const s = self.state(space);
            s.loss_time = null;
            const largest_acked = s.largest_acked orelse return false;
            const rtt = @max(self.rtt.latest, self.rtt.smoothed);
            const delay = @max(rtt +| rtt / 8, granularity);

            var congested_at: ?Instant = null;
            var persistent = false;
            while (s.queue.first()) |entry| {
                if (entry.follows_acked) s.losses_since = null;
                const packet = entry.packet;
                if (entry.acked) {
                    s.losses_since = null;
                    s.queue.removeFirst();
                    continue;
                }
                if (packet.pn > largest_acked) break;
                if (self.clock < packet.sent_at +| delay and s.sentAfter(packet.pn, largest_acked) < packet_threshold) break;

                s.queue.removeFirst();
                self.removeFromFlight(s, &packet);
                if (packet.in_flight and !packet.mtu_probe) congested_at = packet.sent_at;
                if (packet.ack_eliciting) persistent = self.extendLosses(space, packet.sent_at) or persistent;
                if (packet.ect0 and self.ecn_state == .unknown and self.allEctLost()) self.ecn_state = .failed;
                sink.lost(space, packet.pn, packet.meta);
            }
            // The front survived. Only packets that matter get a timer.
            for (0..s.queue.len) |i| {
                const entry = s.queue.at(i);
                if (entry.packet.pn > largest_acked) break;
                if (entry.acked or !entry.packet.in_flight) continue;
                s.loss_time = entry.packet.sent_at +| delay;
                break;
            }
            const reduced = if (congested_at) |sent_at| self.onCongestion(sent_at) else false;
            if (persistent) {
                self.congestion.onPersistentCongestion();
                self.rtt.min = self.rtt.latest;
            }
            return reduced or persistent;
        }

        /// Whether no packet marked ECT(0) is outstanding. The state is still
        /// `unknown`, so none was acknowledged either.
        fn allEctLost(self: *const Self) bool {
            for (&self.spaces) |*s| {
                for (0..s.queue.len) |i| {
                    const entry = s.queue.at(i);
                    if (entry.packet.ect0 and !entry.acked) return false;
                }
            }
            return true;
        }

        /// Section 7.6. An ack-eliciting packet was lost and nothing sent in
        /// this space since `losses_since` was acknowledged.
        fn extendLosses(self: *Self, space: Space, sent_at: Instant) bool {
            const s = self.state(space);
            // Before the first sample the timeouts are guesses.
            if (sent_at <= self.rtt.first_sample_at orelse return false) return false;
            const since = s.losses_since orelse {
                s.losses_since = sent_at;
                return false;
            };
            for (&self.spaces) |*other| {
                const acked = other.newest_acked_sent_at orelse continue;
                if (acked > since and acked < sent_at) {
                    s.losses_since = sent_at;
                    return false;
                }
            }
            const duration = (self.rtt.base() +| self.options.max_ack_delay) *| persistent_congestion_threshold;
            return sent_at - since > duration;
        }

        fn onCongestion(self: *Self, sent_at: Instant) bool {
            if (!self.congestion.onCongestion(sent_at, self.clock)) return false;
            self.exempt_datagrams = @max(self.exempt_datagrams, 1);
            return true;
        }

        fn removeFromFlight(self: *Self, s: *SpaceState, packet: *const Packet) void {
            if (!packet.in_flight) return;
            self.bytes_in_flight -= packet.size;
            s.in_flight_packets -= 1;
            if (packet.ack_eliciting) s.ack_eliciting_packets -= 1;
        }

        /// Whether the peer is known to have validated this endpoint's address.
        /// Clients do so implicitly.
        fn peerValidatedAddress(self: *const Self) bool {
            return self.options.is_server or self.handshake_acked or self.handshake_confirmed;
        }

        const Timeout = struct { at: Instant, space: Space };

        fn earliestLossTime(self: *const Self) ?Timeout {
            var earliest: ?Timeout = null;
            for (&self.spaces, 0..) |*s, i| {
                const at = s.loss_time orelse continue;
                if (earliest == null or at < earliest.?.at) earliest = .{ .at = at, .space = @fromBackingInt(@intCast(i)) };
            }
            return earliest;
        }

        fn backoff(self: *const Self, duration: u64) u64 {
            return duration *| (@as(u64, 1) << @intCast(@min(self.pto_count, 63)));
        }

        fn probeTimeout(self: *const Self) ?Timeout {
            if (self.amplification_limited) return null;
            const duration = self.backoff(self.rtt.base());
            var earliest: ?Timeout = null;
            for ([_]Space{ .initial, .handshake }) |space| {
                const s = &self.spaces[@backingInt(space)];
                if (s.ack_eliciting_packets == 0) continue;
                const at = s.last_ack_eliciting_at +| duration;
                if (earliest == null or at < earliest.?.at) earliest = .{ .at = at, .space = space };
            }
            if (earliest != null) return earliest;
            // A server that ran into the amplification limit cannot say so. The
            // client keeps sending until the server must know its address, also
            // while only 0-RTT packets are in flight.
            if (!self.peerValidatedAddress()) {
                const since = self.timer_set_at orelse return null;
                return .{ .at = since +| duration, .space = if (self.handshake_keys) .handshake else .initial };
            }
            const s = &self.spaces[@backingInt(Space.application)];
            if (s.ack_eliciting_packets == 0) return null;
            // The peer may be unable to read these packets for want of a
            // handshake message that was lost and that a full window now holds
            // back. Nothing else would ever end that, so probe the handshake.
            if (!self.handshake_confirmed) return if (self.handshake_keys) .{
                .at = s.last_ack_eliciting_at +| duration,
                .space = .handshake,
            } else null;
            return .{
                .at = s.last_ack_eliciting_at +| duration +| self.backoff(self.options.max_ack_delay),
                .space = .application,
            };
        }

        /// When to call `onTimeout`; possibly in the past. Ask again after
        /// every other call.
        pub fn deadline(self: *const Self) ?Instant {
            const timeout = self.earliestLossTime() orelse self.probeTimeout() orelse return null;
            return timeout.at;
        }

        pub const Unacked = struct {
            queue: *const Queue,
            index: usize = 0,

            pub fn next(it: *Unacked) ?Packet {
                while (it.index < it.queue.len) {
                    const entry = it.queue.at(it.index);
                    it.index += 1;
                    if (!entry.acked) return entry.packet;
                }
                return null;
            }
        };

        /// The packets that wait for an acknowledgment, oldest first.
        pub fn unacked(self: *const Self, space: Space) Unacked {
            return .{ .queue = &self.spaces[@backingInt(space)].queue };
        }

        /// Harmless before the deadline.
        pub fn onTimeout(self: *Self, now: Instant, sink: anytype) Action {
            self.clock = @max(self.clock, now);
            if (self.earliestLossTime()) |timeout| {
                if (now >= timeout.at) _ = self.detectLost(timeout.space, sink);
                self.timer_set_at = self.clock;
                return .none;
            }
            const timeout = self.probeTimeout() orelse return .none;
            if (now < timeout.at) return .none;
            self.pto_count +|= 1;
            self.exempt_datagrams = 2;
            self.timer_set_at = self.clock;
            return .{ .probe = timeout.space };
        }

        /// What congestion control and pacing allow. Packets with nothing but
        /// ACK frames need no allowance.
        pub fn sendAllowance(self: *const Self, now: Instant) Allowance {
            const datagram = self.congestion.max_datagram_size;
            const exempt = self.exempt_datagrams * datagram;
            const room = self.congestion.window -| self.bytes_in_flight;
            if (room < datagram) return .{ .bytes = exempt, .at = if (exempt > 0) now else never };
            if (!self.options.pacing) return .{ .bytes = room, .at = now };
            const paced = self.pacer.available(now, self.path());
            if (paced < datagram and exempt == 0) return .{ .bytes = 0, .at = self.pacer.readyAt(now, datagram, self.path()) };
            return .{ .bytes = @max(@min(room, paced), exempt), .at = now };
        }

        fn path(self: *const Self) Pacer.Path {
            return .{
                .window = self.congestion.window,
                .smoothed_rtt = self.rtt.smoothed,
                .slow_start = self.congestion.inSlowStart(),
                .max_datagram_size = self.congestion.max_datagram_size,
            };
        }

        /// The probe timeout without backoff, for timers that RFC 9000 and
        /// RFC 9001 define as multiples of it.
        pub fn probeTimeoutDuration(self: *const Self, space: Space) u64 {
            return self.rtt.base() +| if (space == .application) self.options.max_ack_delay else 0;
        }

        /// The keys of the space are gone, so its packets cannot be acknowledged.
        pub fn discardSpace(self: *Self, space: Space, sink: anytype) void {
            const s = self.state(space);
            if (s.discarded) return;
            for (0..s.queue.len) |i| {
                const entry = s.queue.at(i);
                if (entry.acked) continue;
                self.removeFromFlight(s, &entry.packet);
                sink.discarded(space, entry.packet.pn, entry.packet.meta);
            }
            s.queue.deinit(self.options.allocator);
            s.* = .{ .discarded = true, .largest_sent = s.largest_sent };
            self.pto_count = 0;
            self.timer_set_at = self.clock;
        }

        /// A client received a Retry packet (section 6.3). Everything sent so
        /// far comes back as lost and the path starts over. Packet numbers go on.
        pub fn onRetry(self: *Self, sink: anytype) void {
            for (&self.spaces, 0..) |*s, i| {
                const space: Space = @fromBackingInt(@intCast(i));
                while (s.queue.first()) |entry| {
                    const packet = entry.packet;
                    s.queue.removeFirst();
                    if (entry.acked) continue;
                    self.removeFromFlight(s, &packet);
                    sink.lost(space, packet.pn, packet.meta);
                }
                s.loss_time = null;
                s.losses_since = null;
            }
            self.rtt = .init(self.options.initial_rtt);
            self.congestion = .init(self.congestion.max_datagram_size);
            self.pacer = .{};
            self.peak_in_flight = .{ 0, 0 };
            self.pto_count = 0;
            self.exempt_datagrams = 0;
            self.timer_set_at = null;
        }

        /// The client may now probe with Handshake packets.
        pub fn setHandshakeKeys(self: *Self) void {
            self.handshake_keys = true;
        }

        /// RFC 9001, section 4.1.2.
        pub fn setHandshakeConfirmed(self: *Self) void {
            self.handshake_confirmed = true;
        }

        pub fn setMaxAckDelay(self: *Self, ns: u64) void {
            self.options.max_ack_delay = ns;
        }

        /// While a server cannot send for the amplification limit, it has no
        /// probe timeout. When this ends the deadline may have passed already;
        /// call `onTimeout` before sending anything else then.
        pub fn setAmplificationLimited(self: *Self, limited: bool) void {
            self.amplification_limited = limited;
        }

        pub fn setMaxDatagramSize(self: *Self, size: u16) void {
            assert(size >= 1200);
            self.congestion.setMaxDatagramSize(size);
        }

        fn state(self: *Self, space: Space) *SpaceState {
            return &self.spaces[@backingInt(space)];
        }

        /// For tests: recounts everything that is otherwise kept up to date.
        pub fn checkInvariants(self: *const Self) void {
            var bytes: u64 = 0;
            for (&self.spaces) |*s| {
                var in_flight: u32 = 0;
                var ack_eliciting: u32 = 0;
                var last: ?Packet = null;
                for (0..s.queue.len) |i| {
                    const entry = s.queue.at(i);
                    const packet = entry.packet;
                    if (last) |previous| assert(previous.pn < packet.pn and previous.sent_at <= packet.sent_at);
                    last = packet;
                    if (entry.acked) {
                        assert(i > 0 and packet.pn <= s.largest_acked.?);
                        continue;
                    }
                    if (!packet.in_flight) continue;
                    bytes += packet.size;
                    in_flight += 1;
                    ack_eliciting += @intFromBool(packet.ack_eliciting);
                }
                if (last) |packet| assert(packet.pn == s.largest_sent.?);
                assert(in_flight == s.in_flight_packets);
                assert(ack_eliciting == s.ack_eliciting_packets);
                if (s.loss_time != null) assert(in_flight > 0);
                if (s.discarded) assert(s.queue.len == 0);
            }
            assert(bytes == self.bytes_in_flight);
            assert(self.congestion.window >= self.congestion.minimumWindow());
            if (self.rtt.first_sample_at != null) assert(self.rtt.min <= self.rtt.latest);
        }
    };
}

/// A ring that grows up to a limit, ordered by packet number.
fn PacketQueue(comptime Entry: type) type {
    return struct {
        const Self = @This();
        const initial_capacity = 64;

        items: []Entry = &.{},
        head: usize = 0,
        len: usize = 0,

        fn deinit(self: *Self, allocator: std.mem.Allocator) void {
            allocator.free(self.items);
            self.* = .{};
        }

        fn isFull(self: *const Self) bool {
            return self.len == self.items.len;
        }

        fn grow(self: *Self, allocator: std.mem.Allocator, max: usize) error{ OutOfMemory, TooManyPackets }!void {
            const capacity = @min(@max(self.items.len * 2, initial_capacity), max);
            if (capacity <= self.items.len) return error.TooManyPackets;
            const items = try allocator.alloc(Entry, capacity);
            for (items[0..self.len], 0..) |*item, i| item.* = self.at(i).*;
            allocator.free(self.items);
            self.items = items;
            self.head = 0;
        }

        fn at(self: *const Self, index: usize) *Entry {
            assert(index < self.len);
            const i = self.head + index;
            return &self.items[if (i >= self.items.len) i - self.items.len else i];
        }

        fn first(self: *const Self) ?*Entry {
            return if (self.len == 0) null else self.at(0);
        }

        fn removeFirst(self: *Self) void {
            assert(self.len > 0);
            self.head = if (self.head + 1 == self.items.len) 0 else self.head + 1;
            self.len -= 1;
        }

        fn append(self: *Self, entry: Entry) void {
            self.len += 1;
            self.at(self.len - 1).* = entry;
        }

        /// The first index whose packet number is at least `pn`.
        fn lowerBound(self: *const Self, pn: u64) usize {
            var low: usize = 0;
            var high = self.len;
            while (low < high) {
                const middle = low + (high - low) / 2;
                if (self.at(middle).packet.pn < pn) low = middle + 1 else high = middle;
            }
            return low;
        }
    };
}

test {
    _ = @import("recovery_test.zig");
}
