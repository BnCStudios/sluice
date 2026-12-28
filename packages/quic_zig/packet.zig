//! Packet headers (RFC 9000 Section 17) before header protection is removed,
//! packet number encoding, and the walk over coalesced packets.
//!
//! Parsing never fails a connection. A header that is not valid makes the rest
//! of the datagram unusable, and the caller drops it.

const std = @import("std");
const assert = std.debug.assert;
const types = @import("types.zig");
const varint = @import("varint.zig");

const Reader = varint.Reader;
const Writer = varint.Writer;

pub const version_1: u32 = 0x00000001;
pub const cid_length_max = 20;
/// A client chooses at least this much for its first Destination Connection ID
/// (RFC 9000 Section 7.2).
pub const initial_dcid_length_min = 8;
pub const initial_datagram_min = 1200;
pub const packet_number_length_max = 4;
pub const sample_length = 16;
pub const tag_length = 16;

pub const long_form: u8 = 0x80;
pub const fixed_bit: u8 = 0x40;
pub const long_reserved_bits: u8 = 0x0c;
pub const short_reserved_bits: u8 = 0x18;
pub const spin_bit: u8 = 0x20;
pub const key_phase_bit: u8 = 0x04;

pub const Type = enum(u3) {
    initial = 0,
    zero_rtt = 1,
    handshake = 2,
    retry = 3,
    one_rtt = 4,

    pub fn space(t: Type) types.Space {
        return switch (t) {
            .initial => .initial,
            .handshake => .handshake,
            .zero_rtt, .one_rtt => .application,
            .retry => unreachable,
        };
    }
};

pub const ConnectionId = struct {
    bytes: [cid_length_max]u8 = @splat(0),
    len: u8 = 0,

    pub const empty: ConnectionId = .{};

    pub fn init(source: []const u8) error{InvalidLength}!ConnectionId {
        if (source.len > cid_length_max) return error.InvalidLength;
        var cid: ConnectionId = .{ .len = @intCast(source.len) };
        @memcpy(cid.bytes[0..source.len], source);
        return cid;
    }

    pub fn slice(cid: *const ConnectionId) []const u8 {
        return cid.bytes[0..cid.len];
    }

    pub fn eql(a: ConnectionId, b: ConnectionId) bool {
        return a.is(b.slice());
    }

    pub fn is(cid: *const ConnectionId, other: []const u8) bool {
        return std.mem.eql(u8, cid.slice(), other);
    }
};

/// A packet whose payload is still protected.
pub const Protected = struct {
    type: Type,
    dcid: []const u8,
    /// Empty for 1-RTT.
    scid: []const u8 = "",
    /// Only in Initial packets.
    token: []const u8 = "",
    /// Where the packet number starts within the packet.
    pn_offset: usize,
    /// Octets of the packet, including its header.
    len: usize,
};

pub const Retry = struct {
    dcid: []const u8,
    scid: []const u8,
    token: []const u8,
    tag: *const [tag_length]u8,
    /// The packet without its tag, which the tag covers.
    covered: []const u8,
};

/// The version-independent fields (RFC 8999). Connection IDs may be up to 255
/// octets long.
pub const Invariant = struct {
    first: u8,
    /// Zero for Version Negotiation, null for a short header.
    version: ?u32,
    dcid: []const u8,
    scid: []const u8 = "",
    /// What follows the source connection ID.
    rest: []const u8,
};

pub const VersionNegotiation = struct {
    dcid: []const u8,
    scid: []const u8,
    /// Four octets for each version.
    versions: []const u8,

    pub fn offers(vn: VersionNegotiation, version: u32) bool {
        var i: usize = 0;
        while (i < vn.versions.len) : (i += 4) {
            if (std.mem.readInt(u32, vn.versions[i..][0..4], .big) == version) return true;
        }
        return false;
    }
};

pub const Packet = union(enum) {
    protected: Protected,
    retry: Retry,
    version_negotiation: VersionNegotiation,
    /// A long header of another version. It takes up the rest of the datagram.
    unsupported: Invariant,
};

pub const ParseError = error{InvalidPacket};

/// Reads what every QUIC version has in common. For a short header the caller
/// states the length of the connection IDs that it issues.
pub fn parseInvariant(bytes: []const u8, short_dcid_length: usize) ParseError!Invariant {
    var r: Reader = .init(bytes);
    return readInvariant(&r, short_dcid_length) catch error.InvalidPacket;
}

fn readInvariant(r: *Reader, short_dcid_length: usize) Reader.Error!Invariant {
    const first = try r.byte();
    if (first & long_form == 0) return .{
        .first = first,
        .version = null,
        .dcid = try r.take(short_dcid_length),
        .rest = r.rest(),
    };
    const version = try r.int(u32);
    const dcid = try r.take(try r.byte());
    const scid = try r.take(try r.byte());
    return .{ .first = first, .version = version, .dcid = dcid, .scid = scid, .rest = r.rest() };
}

/// Parses the first packet of `bytes`, which is what is left of a datagram.
pub fn parse(bytes: []const u8, short_dcid_length: usize) ParseError!Packet {
    return parseInner(bytes, short_dcid_length) catch error.InvalidPacket;
}

fn parseInner(bytes: []const u8, short_dcid_length: usize) (Reader.Error || ParseError)!Packet {
    const head = try parseInvariant(bytes, short_dcid_length);
    const version = head.version orelse {
        if (head.first & fixed_bit == 0) return error.InvalidPacket;
        return .{ .protected = .{
            .type = .one_rtt,
            .dcid = head.dcid,
            .pn_offset = bytes.len - head.rest.len,
            .len = bytes.len,
        } };
    };
    if (version == 0) {
        if (head.rest.len == 0 or head.rest.len % 4 != 0) return error.InvalidPacket;
        return .{ .version_negotiation = .{ .dcid = head.dcid, .scid = head.scid, .versions = head.rest } };
    }
    if (version != version_1) return .{ .unsupported = head };
    if (head.first & fixed_bit == 0) return error.InvalidPacket;
    if (head.dcid.len > cid_length_max or head.scid.len > cid_length_max) return error.InvalidPacket;

    const packet_type: Type = @fromBackingInt(@as(u3, @intCast(head.first >> 4 & 3)));
    if (packet_type == .retry) {
        // A Retry without a token is not valid (RFC 9000 Section 17.2.5.2).
        if (head.rest.len <= tag_length) return error.InvalidPacket;
        const covered = bytes[0 .. bytes.len - tag_length];
        return .{ .retry = .{
            .dcid = head.dcid,
            .scid = head.scid,
            .token = head.rest[0 .. head.rest.len - tag_length],
            .tag = bytes[covered.len..][0..tag_length],
            .covered = covered,
        } };
    }
    var r: Reader = .init(head.rest);
    const token = if (packet_type == .initial) try r.take(try r.varint()) else "";
    const length = try r.varint();
    if (length > r.remaining()) return error.InvalidPacket;
    const pn_offset = bytes.len - r.remaining();
    return .{ .protected = .{
        .type = packet_type,
        .dcid = head.dcid,
        .scid = head.scid,
        .token = token,
        .pn_offset = pn_offset,
        .len = pn_offset + @as(usize, @intCast(length)),
    } };
}

/// Walks the packets of one datagram.
pub const Datagram = struct {
    bytes: []const u8,
    short_dcid_length: usize,
    pos: usize = 0,

    pub const Entry = struct { packet: Packet, start: usize };

    pub fn init(bytes: []const u8, short_dcid_length: usize) Datagram {
        return .{ .bytes = bytes, .short_dcid_length = short_dcid_length };
    }

    /// Null at the end, and when what is left is not a packet. Packets whose
    /// Destination Connection ID differs from the first one's end the walk too
    /// (RFC 9000 Section 12.2), as do Retry and Version Negotiation packets
    /// after another packet, which nobody sends.
    pub fn next(d: *Datagram) ?Entry {
        if (d.pos == d.bytes.len) return null;
        const start = d.pos;
        d.pos = d.bytes.len;
        const packet = parse(d.bytes[start..], d.short_dcid_length) catch return null;
        switch (packet) {
            .protected => |p| {
                if (start > 0) {
                    const first = parseInvariant(d.bytes, d.short_dcid_length) catch unreachable;
                    if (!std.mem.eql(u8, first.dcid, p.dcid)) return null;
                }
                d.pos = start + p.len;
            },
            else => if (start > 0) return null,
        }
        return .{ .packet = packet, .start = start };
    }
};

/// Octets for `pn`, so that the peer can recover it (RFC 9000 A.2).
pub fn packetNumberLength(pn: u64, largest_acked: ?u64) usize {
    assert(pn <= types.packet_number_max);
    const unacked = if (largest_acked) |acked| pn - acked else pn + 1;
    // At least twice the range has to be representable.
    if (unacked < 1 << 7) return 1;
    if (unacked < 1 << 15) return 2;
    if (unacked < 1 << 23) return 3;
    return 4;
}

pub fn encodePacketNumber(out: []u8, pn: u64) void {
    assert(out.len >= 1 and out.len <= packet_number_length_max);
    for (out, 0..) |*b, i| b.* = @truncate(pn >> @intCast(8 * (out.len - 1 - i)));
}

/// The packet number closest to the next expected one (RFC 9000 A.3).
/// `largest` is null before the first packet of the space.
pub fn decodePacketNumber(largest: ?u64, truncated: u32, len: usize) u64 {
    assert(len >= 1 and len <= packet_number_length_max);
    const expected = if (largest) |l| l + 1 else 0;
    const window = @as(u64, 1) << @intCast(8 * len);
    const half = window / 2;
    const candidate = (expected & ~(window - 1)) | truncated;
    if (candidate + half <= expected and candidate < (1 << 62) - window) return candidate + window;
    if (candidate > expected + half and candidate >= window) return candidate - window;
    // Only after the last possible number, where the sample algorithm runs over.
    if (candidate > types.packet_number_max) return candidate - window;
    return candidate;
}

pub const LongHeader = struct {
    type: Type,
    dcid: []const u8,
    scid: []const u8,
    /// Only for Initial packets.
    token: []const u8 = "",
    pn: u64,
    pn_length: usize,
    version: u32 = version_1,
};

/// The Length field of a packet that this engine writes has two octets, so a
/// packet has room for this much after it.
pub const long_length_max = (1 << 14) - 1;

pub fn longHeaderLength(h: LongHeader) usize {
    const token_part = if (h.type == .initial) varint.length(h.token.len) + h.token.len else 0;
    return 7 + h.dcid.len + h.scid.len + token_part + 2 + h.pn_length;
}

/// Writes a header whose Length is not known yet. The packet number is the last
/// field. `finishLongHeader` sets the length.
pub fn writeLongHeader(w: *Writer, h: LongHeader) Writer.Error!void {
    assert(h.type != .one_rtt and h.type != .retry);
    assert(h.pn_length >= 1 and h.pn_length <= packet_number_length_max);
    if (longHeaderLength(h) > w.remaining()) return error.NoSpaceLeft;
    w.byte(long_form | fixed_bit | @as(u8, @backingInt(h.type)) << 4 | @as(u8, @intCast(h.pn_length - 1))) catch unreachable;
    writeVersionAndCids(w, h.version, h.dcid, h.scid) catch unreachable;
    if (h.type == .initial) {
        w.varint(h.token.len) catch unreachable;
        w.bytes(h.token) catch unreachable;
    }
    _ = w.reserve(2) catch unreachable;
    encodePacketNumber(w.reserve(h.pn_length) catch unreachable, h.pn);
}

/// `length` covers the packet number, the payload and the tag.
pub fn finishLongHeader(packet: []u8, pn_offset: usize, length: usize) void {
    Writer.put(packet[pn_offset - 2 ..][0..2], length);
}

fn writeVersionAndCids(w: *Writer, version: u32, dcid: []const u8, scid: []const u8) Writer.Error!void {
    try w.int(u32, version);
    try w.byte(@intCast(dcid.len));
    try w.bytes(dcid);
    try w.byte(@intCast(scid.len));
    try w.bytes(scid);
}

pub const ShortHeader = struct {
    dcid: []const u8,
    pn: u64,
    pn_length: usize,
    key_phase: u1,
    spin: bool = false,
};

pub fn writeShortHeader(w: *Writer, h: ShortHeader) Writer.Error!void {
    assert(h.pn_length >= 1 and h.pn_length <= packet_number_length_max);
    if (1 + h.dcid.len + h.pn_length > w.remaining()) return error.NoSpaceLeft;
    var first = fixed_bit | @as(u8, @intCast(h.pn_length - 1));
    if (h.key_phase == 1) first |= key_phase_bit;
    if (h.spin) first |= spin_bit;
    w.byte(first) catch unreachable;
    w.bytes(h.dcid) catch unreachable;
    encodePacketNumber(w.reserve(h.pn_length) catch unreachable, h.pn);
}

/// Answers a packet of an unsupported version. `received` is that packet, and
/// `unused` fills the bits that have no meaning. A server sends this only for
/// datagrams that could be an Initial, so at least 1200 octets.
pub fn writeVersionNegotiation(out: []u8, received: Invariant, versions: []const u32, unused: u8) Writer.Error![]u8 {
    assert(received.version != null and received.version.? != 0);
    var w: Writer = .init(out);
    try w.byte(long_form | fixed_bit | unused);
    try writeVersionAndCids(&w, 0, received.scid, received.dcid);
    for (versions) |version| try w.int(u32, version);
    return w.written();
}

/// Writes a Retry packet up to its tag, which `protection.writeRetry` adds.
pub fn writeRetryHeader(w: *Writer, dcid: []const u8, scid: []const u8, token: []const u8, unused: u4) Writer.Error!void {
    assert(token.len > 0);
    try w.byte(long_form | fixed_bit | @as(u8, @backingInt(Type.retry)) << 4 | unused);
    try writeVersionAndCids(w, version_1, dcid, scid);
    try w.bytes(token);
}

const testing = std.testing;

test "RFC 9000 A.2 and A.3 sample packet numbers" {
    try testing.expectEqual(2, packetNumberLength(0xac5c02, 0xabe8b3));
    try testing.expectEqual(3, packetNumberLength(0xace8fe, 0xabe8b3));
    try testing.expectEqual(0xa82f9b32, decodePacketNumber(0xa82f30ea, 0x9b32, 2));
}

test "a packet number is recovered from every length that its distance allows" {
    try testing.expectEqual(1, packetNumberLength(0, null));
    try testing.expectEqual(1, packetNumberLength(126, null));
    try testing.expectEqual(2, packetNumberLength(127, null));
    const distances = [_]u64{ 1, 2, 126, 127, 128, 0x7ffe, 0x7fff, 0x8000, 0x7f_ffff, 0x80_0000, 0x7fff_ffff };
    const starts = [_]?u64{ null, 0, 1, 0xff, 0x100, 0xffff, 0xabe8b3, 0xffff_ffff, types.packet_number_max - 0x8000_0000 };
    for (starts) |acked| for (distances) |distance| {
        const pn = if (acked) |a| a + distance else distance - 1;
        const len = packetNumberLength(pn, acked);
        var out: [4]u8 = undefined;
        encodePacketNumber(out[0..len], pn);
        var truncated: u32 = 0;
        for (out[0..len]) |b| truncated = truncated << 8 | b;
        try testing.expectEqual(pn, decodePacketNumber(acked, truncated, len));
        // Also when everything sent before it has arrived.
        if (pn > 0) try testing.expectEqual(pn, decodePacketNumber(pn - 1, truncated, len));
    };
    // The window does not reach below zero or above the largest number.
    try testing.expectEqual(0xff, decodePacketNumber(null, 0xff, 1));
    try testing.expectEqual(types.packet_number_max, decodePacketNumber(types.packet_number_max - 1, 0xff, 1));
    for (0..256) |low| try testing.expect(decodePacketNumber(types.packet_number_max, @intCast(low), 1) <= types.packet_number_max);
}

fn buildLong(out: []u8, packet_type: Type, payload: usize) []u8 {
    var w: Writer = .init(out);
    writeLongHeader(&w, .{
        .type = packet_type,
        .dcid = "\x01\x02\x03\x04\x05\x06\x07\x08",
        .scid = "source",
        .token = if (packet_type == .initial) "token" else "",
        .pn = 7,
        .pn_length = 2,
    }) catch unreachable;
    const pn_offset = w.pos - 2;
    @memset(w.reserve(payload) catch unreachable, 0xaa);
    finishLongHeader(w.out, pn_offset, 2 + payload);
    return w.written();
}

test "long headers round trip and every truncation is refused" {
    for ([_]Type{ .initial, .zero_rtt, .handshake }) |packet_type| {
        var out: [128]u8 = undefined;
        const bytes = buildLong(&out, packet_type, 40);
        const p = (try parse(bytes, 8)).protected;
        try testing.expectEqual(packet_type, p.type);
        try testing.expectEqualStrings("\x01\x02\x03\x04\x05\x06\x07\x08", p.dcid);
        try testing.expectEqualStrings("source", p.scid);
        try testing.expectEqualStrings(if (packet_type == .initial) "token" else "", p.token);
        try testing.expectEqual(bytes.len, p.len);
        try testing.expectEqual(bytes.len - 42, p.pn_offset);
        try testing.expectEqualSlices(u8, "\x00\x07", bytes[p.pn_offset..][0..2]);
        for (0..bytes.len) |cut| try testing.expectError(error.InvalidPacket, parse(bytes[0..cut], 8));
        bytes[0] &= ~fixed_bit;
        try testing.expectError(error.InvalidPacket, parse(bytes, 8));
    }
}

test "short headers need their connection ID and the fixed bit" {
    var out: [64]u8 = undefined;
    var w: Writer = .init(&out);
    try writeShortHeader(&w, .{ .dcid = "12345678", .pn = 0x1234, .pn_length = 2, .key_phase = 1, .spin = true });
    try testing.expectEqualSlices(u8, "\x6512345678\x12\x34", w.written());
    const p = (try parse(w.written(), 8)).protected;
    try testing.expectEqual(.one_rtt, p.type);
    try testing.expectEqualStrings("12345678", p.dcid);
    try testing.expectEqual(9, p.pn_offset);
    for (0..9) |cut| try testing.expectError(error.InvalidPacket, parse(out[0..cut], 8));
    out[0] = 0x25;
    try testing.expectError(error.InvalidPacket, parse(w.written(), 8));
    for (0..11) |room| {
        var small: Writer = .init(out[0..room]);
        try testing.expectError(error.NoSpaceLeft, writeShortHeader(&small, .{ .dcid = "12345678", .pn = 1, .pn_length = 2, .key_phase = 0 }));
        try testing.expectEqual(0, small.pos);
    }
}

test "connection IDs over 20 octets belong to other versions only" {
    const long_cid: [21]u8 = @splat(9);
    var out: [128]u8 = undefined;
    for ([_]u32{ version_1, 0x6b3343cf }) |version| {
        var w: Writer = .init(&out);
        try w.byte(0xc0);
        try writeVersionAndCids(&w, version, &long_cid, "abc");
        try w.bytes(&@as([40]u8, @splat(0)));
        if (version == version_1) {
            try testing.expectError(error.InvalidPacket, parse(w.written(), 0));
            continue;
        }
        const received = (try parse(w.written(), 0)).unsupported;
        try testing.expectEqualSlices(u8, &long_cid, received.dcid);
        var answer: [64]u8 = undefined;
        const vn_bytes = try writeVersionNegotiation(&answer, received, &.{ version_1, 0x1a2a3a4a }, 0x2f);
        const vn = (try parse(vn_bytes, 0)).version_negotiation;
        try testing.expectEqualStrings("abc", vn.dcid);
        try testing.expectEqualSlices(u8, &long_cid, vn.scid);
        try testing.expect(vn.offers(version_1) and vn.offers(0x1a2a3a4a) and !vn.offers(version));
        // Only whole versions, and at least one, make a valid list.
        for (0..vn_bytes.len) |cut| {
            const list = cut -| (vn_bytes.len - 8);
            if (list > 0 and list % 4 == 0) continue;
            try testing.expectError(error.InvalidPacket, parse(vn_bytes[0..cut], 0));
        }
    }
}

test "a datagram ends at a foreign connection ID, a short header or garbage" {
    var out: [512]u8 = undefined;
    var len = buildLong(&out, .initial, 30).len;
    len += buildLong(out[len..], .handshake, 30).len;
    const short_start = len;
    var w: Writer = .init(out[len..]);
    try writeShortHeader(&w, .{ .dcid = "\x01\x02\x03\x04\x05\x06\x07\x08", .pn = 1, .pn_length = 1, .key_phase = 0 });
    try w.bytes(&@as([20]u8, @splat(1)));
    len += w.pos;

    var d: Datagram = .init(out[0..len], 8);
    try testing.expectEqual(.initial, d.next().?.packet.protected.type);
    try testing.expectEqual(.handshake, d.next().?.packet.protected.type);
    const last = d.next().?;
    try testing.expectEqual(.one_rtt, last.packet.protected.type);
    try testing.expectEqual(short_start, last.start);
    try testing.expect(d.next() == null);

    out[short_start + 1] ^= 1;
    d = .init(out[0..len], 8);
    _ = d.next().?;
    _ = d.next().?;
    try testing.expect(d.next() == null);
    try testing.expect(d.next() == null);

    @memset(out[short_start..len], 0);
    d = .init(out[0..len], 8);
    _ = d.next().?;
    _ = d.next().?;
    try testing.expect(d.next() == null);
}
