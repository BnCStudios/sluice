//! The frames of RFC 9000 Section 19. Parsed frames borrow the packet payload.
//!
//! `Iterator` checks everything that a frame states about itself: its encoding,
//! whether its packet type and its sender may carry it, and its limits. What
//! depends on connection state, such as stream states, is up to the caller.

const std = @import("std");
const assert = std.debug.assert;
const packet = @import("packet.zig");
const types = @import("types.zig");
const varint = @import("varint.zig");

const Reader = varint.Reader;
const Writer = varint.Writer;
const PacketRange = types.PacketRange;

/// Streams of one type that can exist, because stream IDs have 62 bits.
pub const stream_count_max: u64 = 1 << 60;
pub const reset_token_length = 16;

pub const FrameType = enum(u64) {
    padding = 0x00,
    ping = 0x01,
    ack = 0x02,
    ack_ecn = 0x03,
    reset_stream = 0x04,
    stop_sending = 0x05,
    crypto = 0x06,
    new_token = 0x07,
    /// Up to 0x0f, with flags in the low three bits.
    stream = 0x08,
    max_data = 0x10,
    max_stream_data = 0x11,
    max_streams_bidi = 0x12,
    max_streams_uni = 0x13,
    data_blocked = 0x14,
    stream_data_blocked = 0x15,
    streams_blocked_bidi = 0x16,
    streams_blocked_uni = 0x17,
    new_connection_id = 0x18,
    retire_connection_id = 0x19,
    path_challenge = 0x1a,
    path_response = 0x1b,
    connection_close = 0x1c,
    connection_close_app = 0x1d,
    handshake_done = 0x1e,
    _,
};

const stream_fin: u64 = 0x01;
const stream_len: u64 = 0x02;
const stream_off: u64 = 0x04;

pub const Directionality = enum { bidi, uni };

pub const EcnCounts = struct { ect0: u64 = 0, ect1: u64 = 0, ce: u64 = 0 };

pub const Ack = struct {
    largest: u64,
    /// Not scaled by the peer's ack_delay_exponent yet.
    delay: u64,
    ecn: ?EcnCounts = null,
    first_range: u64,
    /// Encoded Gap and ACK Range Length pairs, which `Iterator` has checked.
    more: []const u8,

    /// The ranges in descending order.
    pub fn ranges(a: *const Ack) RangeIterator {
        return .{ .first = .{ .smallest = a.largest - a.first_range, .largest = a.largest }, .reader = .init(a.more) };
    }

    pub const RangeIterator = struct {
        first: ?PacketRange,
        smallest: u64 = undefined,
        reader: Reader,

        pub fn next(it: *RangeIterator) ?PacketRange {
            const range = it.first orelse range: {
                if (it.reader.remaining() == 0) return null;
                const gap = it.reader.varint() catch unreachable;
                const length = it.reader.varint() catch unreachable;
                const largest = it.smallest - gap - 2;
                break :range PacketRange{ .smallest = largest - length, .largest = largest };
            };
            it.first = null;
            it.smallest = range.smallest;
            return range;
        }
    };

    /// Fills `out` with the highest ranges. Lower ones that do not fit are left
    /// out, as if this frame did not acknowledge them.
    pub fn collect(a: *const Ack, out: []PacketRange) []PacketRange {
        var it = a.ranges();
        var n: usize = 0;
        while (n < out.len) : (n += 1) out[n] = it.next() orelse break;
        return out[0..n];
    }
};

pub const Stream = struct {
    id: u64,
    offset: u64 = 0,
    data: []const u8,
    fin: bool = false,
};

pub const NewConnectionId = struct {
    sequence: u64,
    retire_prior_to: u64,
    cid: packet.ConnectionId,
    reset_token: [reset_token_length]u8,
};

pub const Close = struct {
    code: u64,
    /// The type of the frame that caused a transport error, or null when the
    /// application closes.
    frame_type: ?u64,
    reason: []const u8 = "",
};

pub const Frame = union(enum) {
    /// Consecutive PADDING frames.
    padding: usize,
    ping,
    ack: Ack,
    reset_stream: struct { id: u64, code: u64, final_size: u64 },
    stop_sending: struct { id: u64, code: u64 },
    crypto: struct { offset: u64, data: []const u8 },
    new_token: []const u8,
    stream: Stream,
    max_data: u64,
    max_stream_data: struct { id: u64, max: u64 },
    max_streams: struct { kind: Directionality, max: u64 },
    data_blocked: u64,
    stream_data_blocked: struct { id: u64, max: u64 },
    streams_blocked: struct { kind: Directionality, max: u64 },
    new_connection_id: NewConnectionId,
    retire_connection_id: u64,
    path_challenge: [8]u8,
    path_response: [8]u8,
    connection_close: Close,
    handshake_done,

    /// Whether the peer has to acknowledge a packet with this frame.
    pub fn isAckEliciting(f: Frame) bool {
        return switch (f) {
            .padding, .ack, .connection_close => false,
            else => true,
        };
    }

    /// Writes the whole frame or nothing. STREAM frames get a Length field.
    pub fn write(f: Frame, w: *Writer) Writer.Error!void {
        const start = w.pos;
        errdefer w.pos = start;
        switch (f) {
            .padding => |n| @memset(try w.reserve(n), 0),
            .ping => try kind(w, .ping),
            .ack => |a| {
                try kind(w, if (a.ecn != null) .ack_ecn else .ack);
                try integers(w, &.{ a.largest, a.delay });
                var it = a.ranges();
                var count: u64 = 0;
                _ = it.next();
                while (it.next()) |_| count += 1;
                try integers(w, &.{ count, a.first_range });
                try w.bytes(a.more);
                if (a.ecn) |ecn| try integers(w, &.{ ecn.ect0, ecn.ect1, ecn.ce });
            },
            .reset_stream => |r| {
                try kind(w, .reset_stream);
                try integers(w, &.{ r.id, r.code, r.final_size });
            },
            .stop_sending => |s| {
                try kind(w, .stop_sending);
                try integers(w, &.{ s.id, s.code });
            },
            .crypto => |c| {
                try writeCryptoHeader(w, c.offset, c.data.len);
                try w.bytes(c.data);
            },
            .new_token => |token| {
                assert(token.len > 0);
                try kind(w, .new_token);
                try w.varint(token.len);
                try w.bytes(token);
            },
            .stream => |s| {
                try writeStreamHeader(w, s.id, s.offset, s.data.len, s.fin);
                try w.bytes(s.data);
            },
            .max_data => |max| {
                try kind(w, .max_data);
                try w.varint(max);
            },
            .max_stream_data => |m| {
                try kind(w, .max_stream_data);
                try integers(w, &.{ m.id, m.max });
            },
            .max_streams => |m| {
                assert(m.max <= stream_count_max);
                try kind(w, if (m.kind == .bidi) .max_streams_bidi else .max_streams_uni);
                try w.varint(m.max);
            },
            .data_blocked => |max| {
                try kind(w, .data_blocked);
                try w.varint(max);
            },
            .stream_data_blocked => |b| {
                try kind(w, .stream_data_blocked);
                try integers(w, &.{ b.id, b.max });
            },
            .streams_blocked => |b| {
                assert(b.max <= stream_count_max);
                try kind(w, if (b.kind == .bidi) .streams_blocked_bidi else .streams_blocked_uni);
                try w.varint(b.max);
            },
            .new_connection_id => |n| {
                assert(n.cid.len > 0 and n.retire_prior_to <= n.sequence);
                try kind(w, .new_connection_id);
                try integers(w, &.{ n.sequence, n.retire_prior_to });
                try w.byte(n.cid.len);
                try w.bytes(n.cid.slice());
                try w.bytes(&n.reset_token);
            },
            .retire_connection_id => |sequence| {
                try kind(w, .retire_connection_id);
                try w.varint(sequence);
            },
            .path_challenge => |data| {
                try kind(w, .path_challenge);
                try w.bytes(&data);
            },
            .path_response => |data| {
                try kind(w, .path_response);
                try w.bytes(&data);
            },
            .connection_close => |c| {
                try kind(w, if (c.frame_type == null) .connection_close_app else .connection_close);
                try w.varint(c.code);
                if (c.frame_type) |frame_type| try w.varint(frame_type);
                try w.varint(c.reason.len);
                try w.bytes(c.reason);
            },
            .handshake_done => try kind(w, .handshake_done),
        }
    }
};

fn kind(w: *Writer, frame_type: FrameType) Writer.Error!void {
    try w.varint(@backingInt(frame_type));
}

fn integers(w: *Writer, values: []const u64) Writer.Error!void {
    for (values) |value| try w.varint(value);
}

pub fn cryptoHeaderLength(offset: u64, length: usize) usize {
    return 1 + varint.length(offset) + varint.length(length);
}

/// The caller writes `length` octets of data after it.
pub fn writeCryptoHeader(w: *Writer, offset: u64, length: usize) Writer.Error!void {
    if (cryptoHeaderLength(offset, length) > w.remaining()) return error.NoSpaceLeft;
    kind(w, .crypto) catch unreachable;
    integers(w, &.{ offset, length }) catch unreachable;
}

pub fn streamHeaderLength(id: u64, offset: u64, length: usize) usize {
    return 1 + varint.length(id) + (if (offset > 0) varint.length(offset) else 0) + varint.length(length);
}

/// The caller writes `length` octets of data after it.
pub fn writeStreamHeader(w: *Writer, id: u64, offset: u64, length: usize, fin: bool) Writer.Error!void {
    if (streamHeaderLength(id, offset, length) > w.remaining()) return error.NoSpaceLeft;
    var frame_type = @backingInt(FrameType.stream) | stream_len;
    if (offset > 0) frame_type |= stream_off;
    if (fin) frame_type |= stream_fin;
    w.varint(frame_type) catch unreachable;
    w.varint(id) catch unreachable;
    if (offset > 0) w.varint(offset) catch unreachable;
    w.varint(length) catch unreachable;
}

pub const Role = enum {
    client,
    server,

    pub fn other(role: Role) Role {
        return if (role == .client) .server else .client;
    }
};

pub const Error = error{ FrameEncodingError, ProtocolViolation };

/// Reads the frames of one authentic packet.
pub const Iterator = struct {
    reader: Reader,
    packet_type: packet.Type,
    /// Who sent the packet.
    sender: Role,
    /// The type of the frame that `next` returned or refused, for
    /// CONNECTION_CLOSE.
    frame_type: u64 = 0,

    /// A packet without frames is an error (RFC 9000 Section 12.4).
    pub fn init(payload: []const u8, packet_type: packet.Type, sender: Role) error{ProtocolViolation}!Iterator {
        assert(packet_type != .retry);
        if (payload.len == 0) return error.ProtocolViolation;
        return .{ .reader = .init(payload), .packet_type = packet_type, .sender = sender };
    }

    /// Do not call it again after an error.
    pub fn next(it: *Iterator) Error!?Frame {
        const r = &it.reader;
        if (r.remaining() == 0) return null;
        const first = r.rest()[0];
        it.frame_type = r.varint() catch return error.FrameEncodingError;
        // The type has to be in its shortest encoding (Section 12.4).
        if (varint.length(it.frame_type) != @as(usize, 1) << @intCast(first >> 6)) return error.ProtocolViolation;
        if (it.frame_type > @backingInt(FrameType.handshake_done)) return error.FrameEncodingError;
        const is_stream = it.frame_type & ~@as(u64, 7) == @backingInt(FrameType.stream);
        const frame_type: FrameType = if (is_stream) .stream else @fromBackingInt(it.frame_type);
        if (!allowed(frame_type, it.packet_type, it.sender)) return error.ProtocolViolation;
        return it.body(frame_type) catch error.FrameEncodingError;
    }

    fn body(it: *Iterator, frame_type: FrameType) (Reader.Error || error{FrameEncodingError})!Frame {
        const r = &it.reader;
        switch (frame_type) {
            .padding => {
                var n: usize = 1;
                for (r.rest()) |b| {
                    if (b != 0) break;
                    n += 1;
                }
                r.pos += n - 1;
                return .{ .padding = n };
            },
            .ping => return .ping,
            .ack, .ack_ecn => return .{ .ack = try readAck(r, frame_type == .ack_ecn) },
            .reset_stream => return .{ .reset_stream = .{ .id = try r.varint(), .code = try r.varint(), .final_size = try r.varint() } },
            .stop_sending => return .{ .stop_sending = .{ .id = try r.varint(), .code = try r.varint() } },
            .crypto => {
                const offset = try r.varint();
                const data = try r.take(try r.varint());
                if (offset + data.len > varint.max) return error.FrameEncodingError;
                return .{ .crypto = .{ .offset = offset, .data = data } };
            },
            .new_token => {
                const token = try r.take(try r.varint());
                if (token.len == 0) return error.FrameEncodingError;
                return .{ .new_token = token };
            },
            .stream => {
                const id = try r.varint();
                const offset = if (it.frame_type & stream_off != 0) try r.varint() else 0;
                const data = try r.take(if (it.frame_type & stream_len != 0) try r.varint() else r.remaining());
                if (offset + data.len > varint.max) return error.FrameEncodingError;
                return .{ .stream = .{ .id = id, .offset = offset, .data = data, .fin = it.frame_type & stream_fin != 0 } };
            },
            .max_data => return .{ .max_data = try r.varint() },
            .max_stream_data => return .{ .max_stream_data = .{ .id = try r.varint(), .max = try r.varint() } },
            .max_streams_bidi, .max_streams_uni => return .{ .max_streams = .{
                .kind = if (frame_type == .max_streams_bidi) .bidi else .uni,
                .max = try streamCount(r),
            } },
            .data_blocked => return .{ .data_blocked = try r.varint() },
            .stream_data_blocked => return .{ .stream_data_blocked = .{ .id = try r.varint(), .max = try r.varint() } },
            .streams_blocked_bidi, .streams_blocked_uni => return .{ .streams_blocked = .{
                .kind = if (frame_type == .streams_blocked_bidi) .bidi else .uni,
                .max = try streamCount(r),
            } },
            .new_connection_id => {
                const sequence = try r.varint();
                const retire_prior_to = try r.varint();
                if (retire_prior_to > sequence) return error.FrameEncodingError;
                const length = try r.byte();
                if (length < 1 or length > packet.cid_length_max) return error.FrameEncodingError;
                return .{ .new_connection_id = .{
                    .sequence = sequence,
                    .retire_prior_to = retire_prior_to,
                    .cid = packet.ConnectionId.init(try r.take(length)) catch unreachable,
                    .reset_token = (try r.array(reset_token_length)).*,
                } };
            },
            .retire_connection_id => return .{ .retire_connection_id = try r.varint() },
            .path_challenge => return .{ .path_challenge = (try r.array(8)).* },
            .path_response => return .{ .path_response = (try r.array(8)).* },
            .connection_close, .connection_close_app => {
                const code = try r.varint();
                const cause = if (frame_type == .connection_close) try r.varint() else null;
                return .{ .connection_close = .{ .code = code, .frame_type = cause, .reason = try r.take(try r.varint()) } };
            },
            .handshake_done => return .handshake_done,
            _ => unreachable,
        }
    }
};

fn streamCount(r: *Reader) (Reader.Error || error{FrameEncodingError})!u64 {
    const count = try r.varint();
    return if (count > stream_count_max) error.FrameEncodingError else count;
}

fn readAck(r: *Reader, with_ecn: bool) (Reader.Error || error{FrameEncodingError})!Ack {
    const largest = try r.varint();
    const delay = try r.varint();
    const count = try r.varint();
    const first_range = try r.varint();
    if (first_range > largest) return error.FrameEncodingError;
    // Every range takes two octets or more, so this bounds the loop.
    if (count > r.remaining() / 2) return error.FrameEncodingError;
    const more = r.pos;
    var smallest = largest - first_range;
    var left = count;
    while (left > 0) : (left -= 1) {
        const gap = try r.varint();
        const length = try r.varint();
        // Neither sum overflows: each number has at most 62 bits.
        if (gap + 2 + length > smallest) return error.FrameEncodingError;
        smallest -= gap + 2 + length;
    }
    return .{
        .largest = largest,
        .delay = delay,
        .first_range = first_range,
        .more = r.bytes[more..r.pos],
        .ecn = if (with_ecn) .{ .ect0 = try r.varint(), .ect1 = try r.varint(), .ce = try r.varint() } else null,
    };
}

/// RFC 9000 Table 3 and Section 12.5, and the frames that only servers send.
pub fn allowed(frame_type: FrameType, packet_type: packet.Type, sender: Role) bool {
    switch (frame_type) {
        .new_token, .handshake_done => if (sender == .client) return false,
        else => {},
    }
    return switch (packet_type) {
        .one_rtt => true,
        .initial, .handshake => switch (frame_type) {
            .padding, .ping, .ack, .ack_ecn, .crypto, .connection_close => true,
            else => false,
        },
        .zero_rtt => switch (frame_type) {
            .ack, .ack_ecn, .crypto, .handshake_done, .new_token, .path_response, .retire_connection_id => false,
            else => true,
        },
        .retry => unreachable,
    };
}

const testing = std.testing;

/// One frame of every type, as a peer could send it in a 1-RTT packet.
pub const samples = [_]Frame{
    .{ .padding = 3 },
    .ping,
    .{ .ack = .{ .largest = 1000, .delay = 77, .first_range = 10, .more = "\x00\x01\x40\x40\x02" } },
    .{ .ack = .{ .largest = 5, .delay = 0, .first_range = 5, .more = "", .ecn = .{ .ect0 = 1, .ect1 = 70, .ce = 20000 } } },
    .{ .reset_stream = .{ .id = 4, .code = 0x10c, .final_size = 1 << 40 } },
    .{ .stop_sending = .{ .id = 7, .code = 0x100 } },
    .{ .crypto = .{ .offset = 300, .data = "hello" } },
    .{ .new_token = "token" },
    .{ .stream = .{ .id = 0, .data = "abc" } },
    .{ .stream = .{ .id = 400, .offset = 70000, .data = "", .fin = true } },
    .{ .max_data = 1 << 20 },
    .{ .max_stream_data = .{ .id = 8, .max = 1 << 18 } },
    .{ .max_streams = .{ .kind = .bidi, .max = stream_count_max } },
    .{ .max_streams = .{ .kind = .uni, .max = 3 } },
    .{ .data_blocked = 9 },
    .{ .stream_data_blocked = .{ .id = 2, .max = 5 } },
    .{ .streams_blocked = .{ .kind = .bidi, .max = 100 } },
    .{ .streams_blocked = .{ .kind = .uni, .max = stream_count_max } },
    .{ .new_connection_id = .{ .sequence = 9, .retire_prior_to = 8, .cid = .{ .len = 20 }, .reset_token = @splat(0xab) } },
    .{ .retire_connection_id = 3 },
    .{ .path_challenge = "12345678".* },
    .{ .path_response = "87654321".* },
    .{ .connection_close = .{ .code = 0x0a, .frame_type = 0x06, .reason = "why" } },
    .{ .connection_close = .{ .code = 0x100, .frame_type = null } },
    .handshake_done,
};

test "every frame round trips, and every truncation is refused" {
    for (samples) |sample| {
        var out: [128]u8 = undefined;
        var w: Writer = .init(&out);
        try sample.write(&w);
        var it: Iterator = try .init(w.written(), .one_rtt, .server);
        const parsed = (try it.next()).?;
        try testing.expectEqualDeep(sample, parsed);
        try testing.expect(try it.next() == null);
        for (0..w.pos) |cut| {
            var small: Writer = .init(out[0..cut]);
            var copy = out;
            small.out = copy[0..cut];
            try testing.expectError(error.NoSpaceLeft, sample.write(&small));
            try testing.expectEqual(0, small.pos);
            if (sample == .padding) continue;
            if (cut == 0) {
                try testing.expectError(error.ProtocolViolation, Iterator.init("", .one_rtt, .server));
                continue;
            }
            it = try .init(out[0..cut], .one_rtt, .server);
            try testing.expectError(error.FrameEncodingError, it.next());
        }
    }
}

test "frames appear only where RFC 9000 Table 3 allows them" {
    // Initial, Handshake, 0-RTT, 1-RTT, as the RFC writes them.
    const table = [_]struct { FrameType, []const u8 }{
        .{ .padding, "IH01" },              .{ .ping, "IH01" },
        .{ .ack, "IH_1" },                  .{ .ack_ecn, "IH_1" },
        .{ .reset_stream, "__01" },         .{ .stop_sending, "__01" },
        .{ .crypto, "IH_1" },               .{ .new_token, "___1" },
        .{ .stream, "__01" },               .{ .max_data, "__01" },
        .{ .max_stream_data, "__01" },      .{ .max_streams_bidi, "__01" },
        .{ .max_streams_uni, "__01" },      .{ .data_blocked, "__01" },
        .{ .stream_data_blocked, "__01" },  .{ .streams_blocked_bidi, "__01" },
        .{ .streams_blocked_uni, "__01" },  .{ .new_connection_id, "__01" },
        // Section 12.5 excludes it from 0-RTT, although Table 3 does not.
        .{ .retire_connection_id, "___1" }, .{ .path_challenge, "__01" },
        .{ .path_response, "___1" },        .{ .connection_close, "IH01" },
        .{ .connection_close_app, "__01" }, .{ .handshake_done, "___1" },
    };
    for (table) |row| for ([_]packet.Type{ .initial, .handshake, .zero_rtt, .one_rtt }, row[1]) |packet_type, mark| {
        for ([_]Role{ .client, .server }) |sender| {
            const servers_only = row[0] == .new_token or row[0] == .handshake_done;
            const expected = mark != '_' and !(servers_only and sender == .client);
            try testing.expectEqual(expected, allowed(row[0], packet_type, sender));
            // The iterator refuses before it reads the content.
            var it: Iterator = try .init(&.{@intCast(@backingInt(row[0]))}, packet_type, sender);
            if (!expected) try testing.expectError(error.ProtocolViolation, it.next());
        }
    };
}

test "malformed frames get the error that the RFC names" {
    const max_varint = "\xff\xff\xff\xff\xff\xff\xff\xff";
    const cases = [_]struct { []const u8, Error }{
        // Types that do not exist, and a type in a longer encoding.
        .{ "\x1f", error.FrameEncodingError },
        .{ "\x40\x52", error.FrameEncodingError },
        .{ max_varint, error.FrameEncodingError },
        .{ "\x40\x01", error.ProtocolViolation },
        // ACK: below zero in the first range, a later one, and too many ranges.
        .{ "\x02\x05\x00\x00\x06", error.FrameEncodingError },
        .{ "\x02\x05\x00\x01\x02\x02\x00", error.FrameEncodingError },
        .{ "\x02\x05\x00\x01\x00\x00\x04", error.FrameEncodingError },
        .{ "\x02\x05\x00" ++ max_varint ++ "\x00\x00\x00", error.FrameEncodingError },
        .{ "\x02\x05\x00\x01\x00" ++ max_varint ++ max_varint, error.FrameEncodingError },
        // CRYPTO and STREAM data past 2^62-1, and lengths past the packet.
        .{ "\x06" ++ max_varint ++ "\x01a", error.FrameEncodingError },
        .{ "\x0e\x00" ++ max_varint ++ "\x01a", error.FrameEncodingError },
        .{ "\x0c\x00" ++ max_varint ++ "a", error.FrameEncodingError },
        .{ "\x06\x00" ++ max_varint ++ "a", error.FrameEncodingError },
        // An empty token.
        .{ "\x07\x00", error.FrameEncodingError },
        // One stream more than 2^60.
        .{ "\x12\xd0\x00\x00\x00\x00\x00\x00\x01", error.FrameEncodingError },
        .{ "\x17\xd0\x00\x00\x00\x00\x00\x00\x01", error.FrameEncodingError },
        // NEW_CONNECTION_ID: Retire Prior To over Sequence Number, lengths 0 and 21.
        .{ "\x18\x01\x02\x01a" ++ "0123456789abcdef", error.FrameEncodingError },
        .{ "\x18\x01\x00\x00" ++ "0123456789abcdef", error.FrameEncodingError },
        .{ "\x18\x01\x00\x15" ++ "0123456789abcdef0123456789abcdef0123456789abcdef", error.FrameEncodingError },
    };
    for (cases) |case| {
        var it: Iterator = try .init(case[0], .one_rtt, .server);
        try testing.expectError(case[1], it.next());
    }
}

test "ACK ranges come out in descending order and stop at the caller's limit" {
    const ack: Ack = .{ .largest = 1000, .delay = 0, .first_range = 10, .more = "\x00\x01\x05\x00" };
    var out: [3]PacketRange = undefined;
    try testing.expectEqualSlices(PacketRange, &.{
        .{ .smallest = 990, .largest = 1000 },
        .{ .smallest = 987, .largest = 988 },
        .{ .smallest = 980, .largest = 980 },
    }, ack.collect(&out));
    try testing.expectEqual(2, ack.collect(out[0..2]).len);
}

test "a STREAM frame without a length takes the rest of the packet" {
    var it: Iterator = try .init("\x0d\x04\x05rest", .zero_rtt, .client);
    const s = (try it.next()).?.stream;
    try testing.expectEqualDeep(Stream{ .id = 4, .offset = 5, .data = "rest", .fin = true }, s);
    try testing.expect(try it.next() == null);
}
