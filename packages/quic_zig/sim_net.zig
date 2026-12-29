//! A network between one client and one server, in virtual time, where every
//! fault comes from a seed.
//!
//! `core_io.SimNet` serves many nodes and ordinary packet faults. Congestion
//! control needs what it leaves out: links with a rate and a queue, ECN marks,
//! damaged bytes, and outages with a schedule. The conventions are the same:
//! Xoshiro256++, a fixed order of draws (see `Network.send`), delivery by time
//! and then by order of sending, and counters that must add up.

const std = @import("std");
const Instant = @import("types.zig").Instant;
const assert = std.debug.assert;

pub const Side = enum(u1) {
    client,
    server,

    pub fn other(self: Side) Side {
        return if (self == .client) .server else .client;
    }
};

/// Largest datagram the network carries.
pub const datagram_max = 1500;
const burst_time = 20 * std.time.ns_per_ms;

/// One direction. Rates are per thousand datagrams.
pub const Link = struct {
    loss: u16 = 0,
    /// Datagrams that follow a lost one into the void, if they are sent within
    /// `burst_time`. Lone probes seconds later are not part of a burst.
    loss_burst: u8 = 0,
    damage: u16 = 0,
    duplicate: u16 = 0,
    reorder: u16 = 0,
    /// Extra delay of a reordered datagram.
    reorder_delay: u64 = 0,
    delay: u64 = 10 * std.time.ns_per_ms,
    /// Up to this much more delay for each datagram. Reorders by itself.
    jitter: u64 = 0,
    /// Bits per second; 0 is unlimited.
    rate: u64 = 0,
    /// What waits for its turn on a link with a rate. More is dropped.
    queue_bytes: u64 = 64 * 1024,
    /// Mark ECN-capable datagrams when more than this waits.
    mark_above: ?u64 = null,
    mtu: u16 = datagram_max,
};

/// Nothing gets through in either direction between these times.
pub const Outage = struct { from: Instant, until: Instant };

/// Overrides the fate of the n-th datagram of the whole run.
pub const Fate = enum(u2) { deliver, drop, duplicate, delay };

pub const Options = struct {
    seed: u64,
    /// From the client and from the server.
    links: [2]Link,
    outages: []const Outage = &.{},
    fates: []const Fate = &.{},
    /// Whether a datagram, perhaps with one damaged octet, proves to the server
    /// that the client receives at its address.
    proves_address: *const fn (datagram: []const u8, damaged_at: ?usize) bool,
    /// Off if the octets do not depend on the seed. Times and lengths still do.
    trace_content: bool = true,
};

pub const Stats = struct {
    sent: u64 = 0,
    duplicated: u64 = 0,
    delivered: u64 = 0,
    damaged: u64 = 0,
    marked: u64 = 0,
    lost: u64 = 0,
    lost_in_outage: u64 = 0,
    lost_in_queue: u64 = 0,
    over_mtu: u64 = 0,

    fn dropped(self: Stats) u64 {
        return self.lost + self.lost_in_outage + self.lost_in_queue + self.over_mtu;
    }
};

pub const Arrival = struct { to: Side, datagram: []const u8, ect0: bool, ce: bool };

pub const Network = struct {
    const Slot = struct { bytes: [datagram_max]u8 };
    const Transit = struct {
        at: Instant,
        order: u64,
        slot: u32,
        len: u16,
        to: Side,
        ect0: bool,
        ce: bool,
        damaged_at: ?usize,

        fn compare(_: void, a: Transit, b: Transit) std.math.Order {
            return std.math.order(a.at, b.at).differ() orelse std.math.order(a.order, b.order);
        }
    };

    gpa: std.mem.Allocator,
    options: Options,
    prng: std.Random.Xoshiro256,
    transit: std.PriorityQueue(Transit, void, Transit.compare) = .empty,
    slots: std.ArrayList(*Slot) = .empty,
    free: std.ArrayList(u32) = .empty,
    /// The slot that the last arrival still uses.
    lent: ?u32 = null,
    order: u64 = 0,
    busy_until: [2]Instant = .{ 0, 0 },
    burst_left: [2]u8 = .{ 0, 0 },
    burst_until: [2]Instant = .{ 0, 0 },
    /// By sender.
    stats: [2]Stats = .{ .{}, .{} },
    /// Everything that happened, in order.
    trace: std.hash.Wyhash,
    /// The observer of the anti-amplification limit.
    server_received: u64 = 0,
    server_sent: u64 = 0,
    address_proven: bool = false,

    pub fn init(gpa: std.mem.Allocator, options: Options) Network {
        return .{ .gpa = gpa, .options = options, .prng = .init(options.seed), .trace = .init(options.seed) };
    }

    pub fn deinit(self: *Network) void {
        for (self.slots.items) |slot| self.gpa.destroy(slot);
        self.slots.deinit(self.gpa);
        self.free.deinit(self.gpa);
        self.transit.deinit(self.gpa);
    }

    /// The error means that the server broke the limit of RFC 9000, section 8.
    ///
    /// Draws for each datagram that enters a link, in this order: loss, damage
    /// (and the position and bits if it happens), reordering, jitter, duplication.
    /// A fault with a rate of zero draws nothing. Datagrams that an outage, the
    /// MTU or a forced fate removes draw nothing.
    pub fn send(self: *Network, now: Instant, from: Side, datagram: []const u8, ect0: bool) error{ OutOfMemory, AmplificationLimit }!void {
        assert(datagram.len <= datagram_max);
        if (from == .server) {
            self.server_sent += datagram.len;
            if (!self.address_proven and self.server_sent > 3 * self.server_received) return error.AmplificationLimit;
        }
        const i = @backingInt(from);
        const link = &self.options.links[i];
        const stats = &self.stats[i];
        const index = self.stats[0].sent + self.stats[1].sent;
        stats.sent += 1;
        self.record(now, from, datagram);

        if (datagram.len > link.mtu) {
            stats.over_mtu += 1;
            return;
        }
        for (self.options.outages) |outage| {
            if (now >= outage.from and now < outage.until) {
                stats.lost_in_outage += 1;
                return;
            }
        }
        const forced: ?Fate = if (index < self.options.fates.len) self.options.fates[@intCast(index)] else null;
        if (forced == .drop) {
            stats.lost += 1;
            return;
        }

        var sent_at = now;
        var marked = false;
        if (link.rate > 0) {
            const waiting = (self.busy_until[i] -| now) * link.rate / (8 * std.time.ns_per_s);
            if (waiting + datagram.len > link.queue_bytes) {
                stats.lost_in_queue += 1;
                return;
            }
            if (link.mark_above) |limit| marked = ect0 and waiting > limit;
            sent_at = @max(now, self.busy_until[i]) + datagram.len * 8 * std.time.ns_per_s / link.rate;
            self.busy_until[i] = sent_at;
        }
        if (self.burst_left[i] > 0 and now < self.burst_until[i]) {
            self.burst_left[i] -= 1;
            stats.lost += 1;
            return;
        }
        if (forced == null and self.happens(link.loss)) {
            self.burst_left[i] = link.loss_burst;
            self.burst_until[i] = now + burst_time;
            stats.lost += 1;
            return;
        }

        const slot = try self.takeSlot();
        const bytes = self.slots.items[slot].bytes[0..datagram.len];
        @memcpy(bytes, datagram);
        const random = self.prng.random();
        var damaged_at: ?usize = null;
        if (self.happens(link.damage) and datagram.len > 0) {
            stats.damaged += 1;
            damaged_at = random.uintLessThan(usize, bytes.len);
            bytes[damaged_at.?] ^= random.intRangeAtMost(u8, 1, 255);
        }
        var at = sent_at + link.delay;
        if (self.happens(link.reorder) or forced == .delay) at += link.reorder_delay;
        if (link.jitter > 0) at += random.uintLessThan(u64, link.jitter);
        stats.marked += @intFromBool(marked);
        const transit: Transit = .{
            .at = at,
            .order = self.order,
            .slot = slot,
            .len = @intCast(datagram.len),
            .to = from.other(),
            .ect0 = ect0,
            .ce = marked,
            .damaged_at = damaged_at,
        };
        try self.transit.push(self.gpa, transit);
        self.order += 1;
        if (self.happens(link.duplicate) or forced == .duplicate) {
            var copy = transit;
            copy.slot = try self.takeSlot();
            copy.order = self.order;
            copy.at += link.delay / 4;
            self.slots.items[copy.slot].* = self.slots.items[slot].*;
            try self.transit.push(self.gpa, copy);
            self.order += 1;
            stats.duplicated += 1;
        }
    }

    pub fn nextArrival(self: *const Network) ?Instant {
        return if (self.transit.peek()) |next| next.at else null;
    }

    /// The bytes are valid until the next call.
    pub fn receive(self: *Network, now: Instant) error{OutOfMemory}!?Arrival {
        if (self.lent) |slot| {
            self.lent = null;
            try self.free.append(self.gpa, slot);
        }
        const next = self.transit.peek() orelse return null;
        if (next.at > now) return null;
        _ = self.transit.pop();
        self.lent = next.slot;
        const datagram = self.slots.items[next.slot].bytes[0..next.len];
        self.stats[@backingInt(next.to.other())].delivered += 1;
        self.record(next.at, next.to, datagram);
        if (next.to == .server) {
            self.server_received += datagram.len;
            if (self.options.proves_address(datagram, next.damaged_at)) self.address_proven = true;
        }
        return .{ .to = next.to, .datagram = datagram, .ect0 = next.ect0 and !next.ce, .ce = next.ce };
    }

    pub fn digest(self: *const Network) u64 {
        var trace = self.trace;
        return trace.final();
    }

    pub fn checkAccounting(self: *const Network) void {
        var arriving: u64 = 0;
        for (self.stats) |stats| arriving += stats.sent + stats.duplicated - stats.dropped() - stats.delivered;
        assert(arriving == self.transit.count());
        assert(self.slots.items.len == self.free.items.len + self.transit.count() + @intFromBool(self.lent != null));
    }

    fn record(self: *Network, at: Instant, side: Side, datagram: []const u8) void {
        var head: [11]u8 = undefined;
        std.mem.writeInt(u64, head[0..8], at, .little);
        std.mem.writeInt(u16, head[8..10], @intCast(datagram.len), .little);
        head[10] = @backingInt(side);
        self.trace.update(&head);
        if (self.options.trace_content) self.trace.update(datagram);
    }

    fn happens(self: *Network, per_thousand: u16) bool {
        return per_thousand > 0 and self.prng.random().uintLessThan(u16, 1000) < per_thousand;
    }

    fn takeSlot(self: *Network) error{OutOfMemory}!u32 {
        if (self.free.pop()) |slot| return slot;
        try self.free.ensureTotalCapacity(self.gpa, self.slots.items.len + 1);
        const slot = try self.gpa.create(Slot);
        errdefer self.gpa.destroy(slot);
        try self.slots.append(self.gpa, slot);
        return @intCast(self.slots.items.len - 1);
    }
};

/// Runs both endpoints until both say `isDone()`. An endpoint has
///     poll(now, buffer) !?struct { len, ect0 }   the next datagram to send
///     receive(now, arrival) !void
///     deadline(now) ?Instant                     when to call `onDeadline`
///     onDeadline(now) !void
///     isDone() bool
///     check() !void                              after every step
/// Returns the time at the end.
pub fn drive(net: *Network, client: anytype, server: anytype, limit: Instant) !Instant {
    var now: Instant = 0;
    var buffer: [datagram_max]u8 = undefined;
    var steps_at_once: u32 = 0;
    while (true) {
        inline for (.{ client, server }, .{ Side.client, Side.server }) |endpoint, side| {
            var burst: u32 = 0;
            while (try endpoint.poll(now, &buffer)) |out| {
                try net.send(now, side, buffer[0..out.len], out.ect0);
                burst += 1;
                if (burst > 100_000) return error.EndlessSending;
            }
            try endpoint.check();
        }
        net.checkAccounting();
        if (client.isDone() and server.isDone()) return now;

        var next: ?Instant = net.nextArrival();
        inline for (.{ client, server }) |endpoint| {
            if (endpoint.deadline(now)) |at| next = @min(next orelse at, at);
        }
        const at = @max(next orelse return error.Deadlock, now);
        if (at > limit) return error.TooSlow;
        steps_at_once = if (at == now) steps_at_once + 1 else 0;
        if (steps_at_once > 1000) return error.TimeStandsStill;
        now = at;

        while (try net.receive(now)) |arrival| switch (arrival.to) {
            .client => try client.receive(now, arrival),
            .server => try server.receive(now, arrival),
        };
        inline for (.{ client, server }) |endpoint| {
            if (endpoint.deadline(now)) |due| if (due <= now) try endpoint.onDeadline(now);
        }
    }
}

const testing = std.testing;

fn provesNothing(_: []const u8, _: ?usize) bool {
    return false;
}

fn startsWithH(datagram: []const u8, damaged_at: ?usize) bool {
    return damaged_at == null and datagram[0] == 'H';
}

test "delivery by time, then by order, with a queue behind a slow link" {
    var net = Network.init(testing.allocator, .{
        // 1000 bytes take 1 ms.
        .links = .{ .{ .delay = 5000, .rate = 8_000_000, .queue_bytes = 2500 }, .{ .delay = 100 } },
        .seed = 1,
        .proves_address = provesNothing,
    });
    defer net.deinit();
    const block: [1000]u8 = @splat(1);
    for (0..4) |_| try net.send(0, .client, &block, false);
    try testing.expectEqual(2, net.stats[0].lost_in_queue);
    const ms = std.time.ns_per_ms;
    try testing.expectEqual(1 * ms + 5000, net.nextArrival());
    try testing.expectEqual(null, try net.receive(1 * ms));
    try testing.expectEqual(Side.server, (try net.receive(1 * ms + 5000)).?.to);
    try testing.expectEqual(2 * ms + 5000, net.nextArrival());
    try net.send(0, .server, "ab", false);
    try net.send(0, .server, "cd", false);
    try testing.expectEqualStrings("ab", (try net.receive(100)).?.datagram);
    try testing.expectEqualStrings("cd", (try net.receive(100)).?.datagram);
    net.checkAccounting();
}

test "outages, MTU, forced fates, marks and damage" {
    var net = Network.init(testing.allocator, .{
        .links = .{
            .{ .delay = 10, .mtu = 100, .reorder_delay = 50 },
            .{ .delay = 10, .damage = 1000, .rate = 8000, .mark_above = 0, .duplicate = 1000 },
        },
        .outages = &.{.{ .from = 100, .until = 200 }},
        .fates = &.{ .drop, .duplicate, .delay },
        .seed = 1,
        .proves_address = provesNothing,
    });
    defer net.deinit();
    for ("abcd") |byte| try net.send(0, .client, &.{byte}, true);
    try net.send(0, .client, &@as([101]u8, @splat(0)), false);
    try net.send(100, .client, "x", false);
    try net.send(199, .client, "y", false);
    try net.send(200, .client, "z", false);
    try testing.expectEqual(1, net.stats[0].over_mtu);
    try testing.expectEqual(2, net.stats[0].lost_in_outage);
    var order: [8]u8 = undefined;
    var len: usize = 0;
    while (try net.receive(1000)) |arrival| : (len += 1) {
        try testing.expect(!arrival.ce);
        order[len] = arrival.datagram[0];
    }
    try testing.expectEqualStrings("bdbcz", order[0..len]);

    try net.send(1000, .server, "a", true);
    try net.send(1000, .server, "a", true);
    const second = std.time.ns_per_s;
    const first = (try net.receive(second)).?;
    try testing.expect(first.ect0 and !first.ce and first.datagram[0] != 'a');
    _ = (try net.receive(second)).?;
    const third = (try net.receive(second)).?;
    try testing.expect(third.ce and !third.ect0);
    try testing.expectEqual(1, net.stats[1].marked);
}

test "the observer allows three times what arrived until the address is proven" {
    var net = Network.init(testing.allocator, .{
        .links = .{ .{ .delay = 1 }, .{ .delay = 1 } },
        .seed = 1,
        .proves_address = startsWithH,
    });
    defer net.deinit();
    try net.send(0, .client, "0123456789", false);
    _ = try net.receive(1);
    try net.send(1, .server, &@as([30]u8, @splat(0)), false);
    try testing.expectError(error.AmplificationLimit, net.send(1, .server, "x", false));
    try net.send(1, .client, "H", false);
    while (try net.receive(5)) |_| {}
    try net.send(5, .server, &@as([500]u8, @splat(0)), false);
}
