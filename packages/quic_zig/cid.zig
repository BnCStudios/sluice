//! The connection IDs that this endpoint issued and those that the peer
//! issued (RFC 9000 Section 5.1).

const std = @import("std");
const assert = std.debug.assert;
const frame = @import("frame.zig");
const packet = @import("packet.zig");
const token = @import("token.zig");

const ConnectionId = packet.ConnectionId;
const ResetToken = [frame.reset_token_length]u8;

/// Connection IDs that are active at once in either direction, whatever the
/// peer allows. It is also the highest active_connection_id_limit to declare.
pub const active_max = 8;
/// Peers' connection IDs waiting for RETIRE_CONNECTION_ID to be acknowledged.
/// RFC 9000 asks for at least twice the limit.
pub const retired_max = 2 * active_max;

/// What a frame that has to arrive has gone through.
pub const Delivery = enum { waiting, sent, acknowledged };

/// The IDs that the peer sends to.
pub const Local = struct {
    entries: [active_max]Entry = undefined,
    len: usize = 0,
    next_sequence: u64 = 0,

    pub const Entry = struct {
        sequence: u64,
        cid: ConnectionId,
        reset_token: ResetToken,
        /// Of its NEW_CONNECTION_ID frame.
        delivery: Delivery,
    };

    pub fn slice(l: *Local) []Entry {
        return l.entries[0..l.len];
    }

    /// `cid` is the Source Connection ID of the handshake. Its token goes into
    /// the transport parameters.
    pub fn init(cid: ConnectionId, reset_token: ResetToken) Local {
        var l: Local = .{ .len = 1, .next_sequence = 1 };
        l.entries[0] = .{ .sequence = 0, .cid = cid, .reset_token = reset_token, .delivery = .acknowledged };
        return l;
    }

    /// How many more to issue. `limit` is the peer's
    /// active_connection_id_limit. An endpoint without connection IDs cannot
    /// issue any.
    pub fn wanted(l: *const Local, limit: u64) usize {
        if (l.next_sequence == 1 and l.entries[0].cid.len == 0) return 0;
        return @as(usize, @intCast(@min(limit, active_max))) -| l.len;
    }

    /// Queues a NEW_CONNECTION_ID frame.
    pub fn issue(l: *Local, cid: ConnectionId, reset_token: ResetToken) void {
        assert(l.len < active_max and cid.len > 0);
        l.entries[l.len] = .{ .sequence = l.next_sequence, .cid = cid, .reset_token = reset_token, .delivery = .waiting };
        l.len += 1;
        l.next_sequence += 1;
    }

    pub fn contains(l: *Local, dcid: []const u8) bool {
        for (l.slice()) |*entry| if (entry.cid.is(dcid)) return true;
        return false;
    }

    pub fn find(l: *Local, sequence: u64) ?*Entry {
        for (l.slice()) |*entry| if (entry.sequence == sequence) return entry;
        return null;
    }

    /// The peer retired `sequence` in a packet that it sent to `dcid`. Returns
    /// whether an ID became invalid.
    pub fn onRetire(l: *Local, sequence: u64, dcid: []const u8) error{ProtocolViolation}!bool {
        if (sequence >= l.next_sequence) return error.ProtocolViolation;
        for (l.slice(), 0..) |*entry, i| {
            if (entry.sequence != sequence) continue;
            // This includes an endpoint whose only ID is empty.
            if (entry.cid.is(dcid)) return error.ProtocolViolation;
            l.len -= 1;
            l.entries[i] = l.entries[l.len];
            return true;
        }
        return false;
    }
};

/// The IDs that this endpoint sends to.
pub const Remote = struct {
    active: [active_max]Entry = undefined,
    len: usize = 0,
    /// Index into `active` of the ID in use.
    current: usize = 0,
    retired: [retired_max]Retired = undefined,
    retired_len: usize = 0,
    /// The largest Retire Prior To.
    retire_prior_to: u64 = 0,
    /// The active_connection_id_limit that this endpoint declared.
    limit: usize,

    pub const Entry = struct {
        sequence: u64,
        cid: ConnectionId,
        /// Null for the first one until the server's transport parameters
        /// arrive, and always when the peer is a client.
        reset_token: ?ResetToken,
    };

    pub const Retired = struct { sequence: u64, delivery: Delivery };

    /// `cid` is the one to send Initials to. A client replaces it with
    /// `setHandshakeId`.
    pub fn init(cid: ConnectionId, limit: usize) Remote {
        assert(limit >= 2 and limit <= active_max);
        var r: Remote = .{ .limit = limit, .len = 1 };
        r.active[0] = .{ .sequence = 0, .cid = cid, .reset_token = null };
        return r;
    }

    pub fn destination(r: *const Remote) *const ConnectionId {
        return &r.active[r.current].cid;
    }

    /// The peer chose another ID in a Retry or in its first Initial.
    pub fn setHandshakeId(r: *Remote, cid: ConnectionId) void {
        assert(r.len == 1 and r.active[0].sequence == 0);
        r.active[0].cid = cid;
    }

    /// From the server's transport parameters.
    pub fn setHandshakeToken(r: *Remote, reset_token: ResetToken) void {
        for (r.active[0..r.len]) |*entry| {
            if (entry.sequence == 0) entry.reset_token = reset_token;
        }
    }

    pub const Error = error{ ProtocolViolation, ConnectionIdLimitError };

    /// An error leaves the table as it was. The connection still sends its
    /// close to the ID in use then.
    pub fn onNewConnectionId(r: *Remote, new: frame.NewConnectionId) Error!void {
        if (r.destination().len == 0) return error.ProtocolViolation;
        var known = false;
        for (r.active[0..r.len]) |*entry| {
            const same_sequence = entry.sequence == new.sequence;
            if (same_sequence != entry.cid.eql(new.cid)) return error.ProtocolViolation;
            if (!same_sequence) continue;
            const reset_token = entry.reset_token orelse return error.ProtocolViolation;
            if (!token.resetTokenEql(reset_token, new.reset_token)) return error.ProtocolViolation;
            known = true;
        }
        const retire_prior_to = @max(r.retire_prior_to, new.retire_prior_to);
        const unknown = !known and !r.isRetired(new.sequence);
        // One that arrives after its retirement is retired at once.
        const late = unknown and new.sequence < retire_prior_to;
        const added = unknown and !late;
        var retiring: usize = 0;
        for (r.active[0..r.len]) |*entry| retiring += @intFromBool(entry.sequence < retire_prior_to);
        if (r.retired_len + retiring + @intFromBool(late) > retired_max) return error.ConnectionIdLimitError;
        // Those that go make room, so a peer can replace every ID at once.
        if (r.len - retiring + @intFromBool(added) > r.limit) return error.ConnectionIdLimitError;

        // Nothing fails from here on.
        r.retire_prior_to = retire_prior_to;
        var current: ?usize = null;
        var kept: usize = 0;
        for (r.active[0..r.len], 0..) |entry, i| {
            if (entry.sequence < retire_prior_to) {
                r.retire(entry.sequence);
                continue;
            }
            if (i == r.current) current = kept;
            r.active[kept] = entry;
            kept += 1;
        }
        r.len = kept;
        if (late) r.retire(new.sequence);
        if (added) {
            r.active[r.len] = .{ .sequence = new.sequence, .cid = new.cid, .reset_token = new.reset_token };
            r.len += 1;
        }
        // Retire Prior To only grows with an ID that is not below it, and that
        // one is active now.
        r.current = current orelse r.oldest();
    }

    fn oldest(r: *const Remote) usize {
        assert(r.len > 0);
        var at: usize = 0;
        for (r.active[0..r.len], 0..) |*entry, i| {
            if (entry.sequence < r.active[at].sequence) at = i;
        }
        return at;
    }

    fn isRetired(r: *const Remote, sequence: u64) bool {
        for (r.retired[0..r.retired_len]) |entry| if (entry.sequence == sequence) return true;
        return false;
    }

    fn retire(r: *Remote, sequence: u64) void {
        assert(r.retired_len < retired_max);
        r.retired[r.retired_len] = .{ .sequence = sequence, .delivery = .waiting };
        r.retired_len += 1;
    }

    /// The next RETIRE_CONNECTION_ID frame to send.
    pub fn nextRetired(r: *Remote) ?*Retired {
        for (r.retired[0..r.retired_len]) |*entry| if (entry.delivery == .waiting) return entry;
        return null;
    }

    /// Returns whether a frame is due that was not before.
    pub fn onRetiredLost(r: *Remote, sequence: u64) bool {
        for (r.retired[0..r.retired_len]) |*entry| if (entry.sequence == sequence and entry.delivery != .waiting) {
            entry.delivery = .waiting;
            return true;
        };
        return false;
    }

    pub fn onRetiredAcked(r: *Remote, sequence: u64) void {
        for (r.retired[0..r.retired_len], 0..) |entry, i| if (entry.sequence == sequence) {
            r.retired_len -= 1;
            r.retired[i] = r.retired[r.retired_len];
            return;
        };
    }

    /// Whether a datagram that did not open is a stateless reset. Only the ID
    /// in use counts (RFC 9000 Section 10.3.1).
    pub fn isReset(r: *const Remote, datagram: []const u8) bool {
        if (datagram.len < token.reset_packet_min) return false;
        const reset_token = r.active[r.current].reset_token orelse return false;
        return token.resetTokenEql(reset_token, datagram[datagram.len - reset_token.len ..][0..reset_token.len].*);
    }

    /// For tests. Holds after every call, also after one that failed.
    pub fn checkInvariants(r: *const Remote) void {
        assert(r.len >= 1 and r.len <= r.limit and r.limit <= active_max);
        assert(r.current < r.len);
        assert(r.retired_len <= retired_max);
        for (r.active[0..r.len], 0..) |*a, i| {
            assert(a.sequence >= r.retire_prior_to and !r.isRetired(a.sequence));
            for (r.active[0..i]) |*b| assert(a.sequence != b.sequence and !a.cid.eql(b.cid));
        }
        for (r.retired[0..r.retired_len], 0..) |a, i| {
            assert(a.sequence < r.retire_prior_to);
            for (r.retired[0..i]) |b| assert(a.sequence != b.sequence);
        }
    }
};

const testing = std.testing;

fn numbered(sequence: u64, retire_prior_to: u64) frame.NewConnectionId {
    var cid: ConnectionId = .{ .len = 8 };
    std.mem.writeInt(u64, cid.bytes[0..8], sequence, .big);
    var reset_token: ResetToken = @splat(1);
    std.mem.writeInt(u64, reset_token[0..8], sequence, .big);
    return .{ .sequence = sequence, .retire_prior_to = retire_prior_to, .cid = cid, .reset_token = reset_token };
}

test "issued IDs follow the peer's limit and its retirements" {
    var l: Local = .init(numbered(0, 0).cid, @splat(0));
    try testing.expectEqual(1, l.wanted(2));
    try testing.expectEqual(active_max - 1, l.wanted(1 << 60));
    l.issue(numbered(1, 0).cid, @splat(1));
    try testing.expectEqual(0, l.wanted(2));
    try testing.expect(l.contains(numbered(0, 0).cid.slice()) and l.contains(numbered(1, 0).cid.slice()));

    const zero = numbered(0, 0).cid;
    const one = numbered(1, 0).cid;
    try testing.expectError(error.ProtocolViolation, l.onRetire(2, one.slice()));
    try testing.expectError(error.ProtocolViolation, l.onRetire(0, zero.slice()));
    try testing.expect(try l.onRetire(0, one.slice()));
    try testing.expect(!try l.onRetire(0, one.slice()));
    try testing.expect(!l.contains(zero.slice()));
    try testing.expectEqual(1, l.wanted(2));
    try testing.expectEqual(2, l.next_sequence);

    var none: Local = .init(.empty, @splat(0));
    try testing.expectEqual(0, none.wanted(8));
    try testing.expectError(error.ProtocolViolation, none.onRetire(0, ""));
}

test "IDs of the peer are used, repeated and replaced" {
    var r: Remote = .init(numbered(0, 0).cid, 2);
    try r.onNewConnectionId(numbered(1, 0));
    try r.onNewConnectionId(numbered(1, 0));
    try testing.expectEqual(2, r.len);
    try testing.expectError(error.ConnectionIdLimitError, r.onNewConnectionId(numbered(2, 0)));
    try testing.expect(r.destination().eql(numbered(0, 0).cid));

    // Replacing both at once stays within the limit.
    try r.onNewConnectionId(numbered(3, 2));
    try testing.expectEqual(1, r.len);
    try testing.expect(r.destination().eql(numbered(3, 0).cid));
    try testing.expectEqual(2, r.retired_len);
    // One that arrives late is retired at once, and only once.
    r.onRetiredAcked(0);
    r.onRetiredAcked(1);
    try r.onNewConnectionId(numbered(2, 2));
    try testing.expectEqual(0, r.retired_len);
    try r.onNewConnectionId(numbered(4, 4));
    try testing.expectEqual(2, r.retired_len);
    while (r.nextRetired()) |entry| entry.delivery = .sent;
    try testing.expect(r.onRetiredLost(3));
    try testing.expectEqual(3, r.nextRetired().?.sequence);
    try r.onNewConnectionId(numbered(3, 0));
    try testing.expectEqual(2, r.retired_len);
    try testing.expect(r.destination().eql(numbered(4, 0).cid));
}

test "contradicting connection IDs are refused" {
    var r: Remote = .init(numbered(0, 0).cid, 4);
    try r.onNewConnectionId(numbered(1, 0));
    var new = numbered(1, 0);
    new.reset_token[15] ^= 1;
    try testing.expectError(error.ProtocolViolation, r.onNewConnectionId(new));
    new = numbered(1, 0);
    new.cid = numbered(7, 0).cid;
    try testing.expectError(error.ProtocolViolation, r.onNewConnectionId(new));
    new = numbered(2, 0);
    new.cid = numbered(1, 0).cid;
    try testing.expectError(error.ProtocolViolation, r.onNewConnectionId(new));
    var none: Remote = .init(.empty, 4);
    try testing.expectError(error.ProtocolViolation, none.onNewConnectionId(numbered(1, 0)));
}

test "a peer that never lets retirement finish is cut off" {
    var r: Remote = .init(numbered(0, 0).cid, active_max);
    for (1..retired_max + 1) |i| try r.onNewConnectionId(numbered(i, i));
    try testing.expectEqual(retired_max, r.retired_len);
    try expectRefused(&r, numbered(retired_max + 1, retired_max + 1));
    try testing.expect(r.destination().eql(numbered(retired_max, 0).cid));
}

/// The error is about a limit, and the table stays as it was.
fn expectRefused(r: *Remote, new: frame.NewConnectionId) !void {
    const before = r.*;
    try testing.expectError(error.ConnectionIdLimitError, r.onNewConnectionId(new));
    try expectSame(&before, r);
}

fn expectSame(before: *const Remote, r: *const Remote) !void {
    r.checkInvariants();
    try testing.expectEqualDeep(before.active[0..before.len], r.active[0..r.len]);
    try testing.expectEqualDeep(before.retired[0..before.retired_len], r.retired[0..r.retired_len]);
    try testing.expectEqual(before.current, r.current);
    try testing.expectEqual(before.retire_prior_to, r.retire_prior_to);
}

/// The sequence number and Retire Prior To of 17 frames. The last one retires
/// two IDs, the one in use first, when there is room for one more.
const overflow = overflow: {
    var frames: [retired_max + 1][2]u64 = undefined;
    frames[0] = .{ 1, 1 };
    var i: usize = 1;
    while (i < frames.len) : (i += 2) {
        frames[i] = .{ i + 1, i };
        frames[i + 1] = .{ i + 2, i + 2 };
    }
    break :overflow frames;
};

test "a frame that retires more than there is room for changes nothing" {
    for ([_]usize{ 2, 4, active_max }) |limit| {
        var r: Remote = .init(numbered(0, 0).cid, limit);
        for (overflow[0..retired_max]) |f| {
            try r.onNewConnectionId(numbered(f[0], f[1]));
            r.checkInvariants();
        }
        try testing.expectEqual(retired_max - 1, r.retired_len);
        try testing.expectEqual(2, r.len);
        const last = overflow[retired_max];
        try expectRefused(&r, numbered(last[0], last[1]));
        // The close still finds its way.
        try testing.expect(r.destination().eql(numbered(retired_max - 1, 0).cid));
    }
}

test "an ID that arrives after its retirement counts as well" {
    var r: Remote = .init(numbered(0, 0).cid, active_max);
    for (1..retired_max) |i| try r.onNewConnectionId(numbered(2 * i, 2 * i));
    try testing.expectEqual(retired_max - 1, r.retired_len);
    try r.onNewConnectionId(numbered(1, 0));
    try testing.expectEqual(retired_max, r.retired_len);
    // There is no room for another, but known ones may be repeated.
    try expectRefused(&r, numbered(3, 0));
    try r.onNewConnectionId(numbered(1, 0));
    try r.onNewConnectionId(numbered(2 * (retired_max - 1), 0));
    r.checkInvariants();
}

test "random issue and retirement keep the table consistent" {
    var prng: std.Random.DefaultPrng = .init(0xc1d);
    const random = prng.random();
    // With room for retirements, and with almost none.
    var refused: [2]usize = .{ 0, 0 };
    for (0..500) |_| {
        var r: Remote = .init(numbered(0, 0).cid, random.intRangeAtMost(usize, 2, active_max));
        // Some peers never let a retirement finish.
        const acked = random.uintAtMost(u8, 4);
        for (0..80) |_| {
            // Numbers rise with what came before, so that both limits are met.
            const sequence = r.retire_prior_to -| 4 + random.uintLessThan(u64, 10);
            const before = r;
            if (r.onNewConnectionId(numbered(sequence, random.uintAtMost(u64, sequence)))) |_| {
                r.checkInvariants();
            } else |err| {
                try expectSame(&before, &r);
                // The first ID has no token to compare.
                if (err == error.ProtocolViolation and sequence == 0) continue;
                try testing.expectEqual(error.ConnectionIdLimitError, err);
                refused[@intFromBool(r.retired_len + 2 > retired_max)] += 1;
            }
            if (random.uintLessThan(u8, 4) < acked and r.retired_len > 0) r.onRetiredAcked(r.retired[0].sequence);
        }
    }
    for (refused) |count| try testing.expect(count > 100);
}

test "a stateless reset is recognized by the ID in use only" {
    var r: Remote = .init(numbered(0, 0).cid, 4);
    var datagram: [30]u8 = @splat(0x40);
    datagram[14..].* = numbered(1, 0).reset_token;
    try testing.expect(!r.isReset(&datagram));
    try r.onNewConnectionId(numbered(1, 0));
    try testing.expect(!r.isReset(&datagram));
    try r.onNewConnectionId(numbered(2, 1));
    try testing.expect(r.isReset(&datagram));
    try testing.expect(!r.isReset(datagram[10..]));
    datagram[29] ^= 1;
    try testing.expect(!r.isReset(&datagram));
}
