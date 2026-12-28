//! Transport parameters (RFC 9000 Section 18).

const std = @import("std");
const frame = @import("frame.zig");
const packet = @import("packet.zig");
const varint = @import("varint.zig");

const ConnectionId = packet.ConnectionId;
const Reader = varint.Reader;
const Writer = varint.Writer;
const Role = frame.Role;

pub const Error = error{TransportParameterError};

/// Unknown parameters that `decode` remembers to find duplicates. More are
/// ignored like any unknown parameter.
const unknown_tracked = 32;

const Id = enum(u64) {
    original_destination_connection_id = 0x00,
    max_idle_timeout = 0x01,
    stateless_reset_token = 0x02,
    max_udp_payload_size = 0x03,
    initial_max_data = 0x04,
    initial_max_stream_data_bidi_local = 0x05,
    initial_max_stream_data_bidi_remote = 0x06,
    initial_max_stream_data_uni = 0x07,
    initial_max_streams_bidi = 0x08,
    initial_max_streams_uni = 0x09,
    ack_delay_exponent = 0x0a,
    max_ack_delay = 0x0b,
    disable_active_migration = 0x0c,
    preferred_address = 0x0d,
    active_connection_id_limit = 0x0e,
    initial_source_connection_id = 0x0f,
    retry_source_connection_id = 0x10,
    _,
};
const last_known = @backingInt(Id.retry_source_connection_id);

pub const PreferredAddress = struct {
    ip4: [4]u8 = @splat(0),
    port4: u16 = 0,
    ip6: [16]u8 = @splat(0),
    port6: u16 = 0,
    cid: ConnectionId,
    reset_token: [frame.reset_token_length]u8,
};

pub const TransportParams = struct {
    original_destination_connection_id: ?ConnectionId = null,
    /// Milliseconds. Zero is the same as no timeout.
    max_idle_timeout: u64 = 0,
    stateless_reset_token: ?[frame.reset_token_length]u8 = null,
    max_udp_payload_size: u64 = 65527,
    initial_max_data: u64 = 0,
    initial_max_stream_data_bidi_local: u64 = 0,
    initial_max_stream_data_bidi_remote: u64 = 0,
    initial_max_stream_data_uni: u64 = 0,
    initial_max_streams_bidi: u64 = 0,
    initial_max_streams_uni: u64 = 0,
    ack_delay_exponent: u6 = 3,
    /// Milliseconds.
    max_ack_delay: u64 = 25,
    disable_active_migration: bool = false,
    preferred_address: ?PreferredAddress = null,
    active_connection_id_limit: u64 = 2,
    initial_source_connection_id: ?ConnectionId = null,
    retry_source_connection_id: ?ConnectionId = null,

    /// Reads what `sender` declared. Unknown parameters are ignored.
    pub fn decode(bytes: []const u8, sender: Role) Error!TransportParams {
        return decodeInner(bytes, sender) catch error.TransportParameterError;
    }

    fn decodeInner(bytes: []const u8, sender: Role) (Reader.Error || Error)!TransportParams {
        var p: TransportParams = .{};
        var r: Reader = .init(bytes);
        var seen: std.StaticBitSet(last_known + 1) = .empty;
        var unknown: [unknown_tracked]u64 = undefined;
        var unknown_len: usize = 0;
        while (r.remaining() > 0) {
            const id = try r.varint();
            var v: Reader = .init(try r.take(try r.varint()));
            if (id > last_known) {
                if (std.mem.findScalar(u64, unknown[0..unknown_len], id) != null) return error.TransportParameterError;
                if (unknown_len < unknown.len) {
                    unknown[unknown_len] = id;
                    unknown_len += 1;
                }
                continue;
            }
            if (seen.isSet(@intCast(id))) return error.TransportParameterError;
            seen.set(@intCast(id));
            const known: Id = @fromBackingInt(id);
            if (sender == .client and isServerOnly(known)) return error.TransportParameterError;
            switch (known) {
                .original_destination_connection_id => p.original_destination_connection_id = try readCid(&v),
                .initial_source_connection_id => p.initial_source_connection_id = try readCid(&v),
                .retry_source_connection_id => p.retry_source_connection_id = try readCid(&v),
                .max_idle_timeout => p.max_idle_timeout = try v.varint(),
                .stateless_reset_token => p.stateless_reset_token = (try v.array(frame.reset_token_length)).*,
                .max_udp_payload_size => p.max_udp_payload_size = try inRange(&v, packet.initial_datagram_min, varint.max),
                .initial_max_data => p.initial_max_data = try v.varint(),
                .initial_max_stream_data_bidi_local => p.initial_max_stream_data_bidi_local = try v.varint(),
                .initial_max_stream_data_bidi_remote => p.initial_max_stream_data_bidi_remote = try v.varint(),
                .initial_max_stream_data_uni => p.initial_max_stream_data_uni = try v.varint(),
                .initial_max_streams_bidi => p.initial_max_streams_bidi = try inRange(&v, 0, frame.stream_count_max),
                .initial_max_streams_uni => p.initial_max_streams_uni = try inRange(&v, 0, frame.stream_count_max),
                .ack_delay_exponent => p.ack_delay_exponent = @intCast(try inRange(&v, 0, 20)),
                .max_ack_delay => p.max_ack_delay = try inRange(&v, 0, (1 << 14) - 1),
                .disable_active_migration => p.disable_active_migration = true,
                .preferred_address => p.preferred_address = try readPreferredAddress(&v),
                .active_connection_id_limit => p.active_connection_id_limit = try inRange(&v, 2, varint.max),
                _ => unreachable,
            }
            if (v.remaining() != 0) return error.TransportParameterError;
        }
        return p;
    }

    /// Writes what differs from the defaults.
    pub fn encode(p: *const TransportParams, w: *Writer) Writer.Error!void {
        const defaults: TransportParams = .{};
        try writeCid(w, .original_destination_connection_id, p.original_destination_connection_id);
        try writeCid(w, .initial_source_connection_id, p.initial_source_connection_id);
        try writeCid(w, .retry_source_connection_id, p.retry_source_connection_id);
        if (p.stateless_reset_token) |*token| try writeBytes(w, .stateless_reset_token, token);
        inline for (.{
            "max_idle_timeout",                    "max_udp_payload_size",
            "initial_max_data",                    "initial_max_stream_data_bidi_local",
            "initial_max_stream_data_bidi_remote", "initial_max_stream_data_uni",
            "initial_max_streams_bidi",            "initial_max_streams_uni",
            "ack_delay_exponent",                  "max_ack_delay",
            "active_connection_id_limit",
        }) |name| {
            const value: u64 = @field(p, name);
            if (value != @field(defaults, name)) {
                try w.varint(@backingInt(@field(Id, name)));
                try w.varint(varint.length(value));
                try w.varint(value);
            }
        }
        if (p.disable_active_migration) try writeBytes(w, .disable_active_migration, "");
        if (p.preferred_address) |*a| {
            try w.varint(@backingInt(Id.preferred_address));
            try w.varint(4 + 2 + 16 + 2 + 1 + a.cid.slice().len + a.reset_token.len);
            try w.bytes(&a.ip4);
            try w.int(u16, a.port4);
            try w.bytes(&a.ip6);
            try w.int(u16, a.port6);
            try w.byte(a.cid.len);
            try w.bytes(a.cid.slice());
            try w.bytes(&a.reset_token);
        }
    }

    /// The connection IDs that packets carried, which the peer's parameters
    /// have to repeat (RFC 9000 Section 7.3).
    pub const SeenIds = struct {
        /// The Source Connection ID of the peer's first Initial.
        initial_source: ConnectionId,
        /// The rest is for a client: the first Destination Connection ID that
        /// it chose, and the Source Connection ID of a Retry that it followed.
        original_destination: ?ConnectionId = null,
        retry_source: ?ConnectionId = null,
    };

    pub fn authenticate(p: *const TransportParams, seen: SeenIds) Error!void {
        if (!same(p.initial_source_connection_id, seen.initial_source)) return error.TransportParameterError;
        if (!same(p.original_destination_connection_id, seen.original_destination)) return error.TransportParameterError;
        if (!same(p.retry_source_connection_id, seen.retry_source)) return error.TransportParameterError;
        // A server without connection IDs has none for another address.
        if (p.preferred_address != null and seen.initial_source.len == 0) return error.TransportParameterError;
    }

    fn same(declared: ?ConnectionId, seen: ?ConnectionId) bool {
        const a = declared orelse return seen == null;
        return a.eql(seen orelse return false);
    }
};

fn isServerOnly(id: Id) bool {
    return switch (id) {
        .original_destination_connection_id, .preferred_address, .retry_source_connection_id, .stateless_reset_token => true,
        else => false,
    };
}

fn inRange(v: *Reader, min: u64, max: u64) (Reader.Error || Error)!u64 {
    const value = try v.varint();
    return if (value < min or value > max) error.TransportParameterError else value;
}

fn readCid(v: *Reader) (Reader.Error || Error)!ConnectionId {
    return ConnectionId.init(try v.take(v.remaining())) catch error.TransportParameterError;
}

fn readPreferredAddress(v: *Reader) (Reader.Error || Error)!PreferredAddress {
    const ip4 = (try v.array(4)).*;
    const port4 = try v.int(u16);
    const ip6 = (try v.array(16)).*;
    const port6 = try v.int(u16);
    const cid = ConnectionId.init(try v.take(try v.byte())) catch return error.TransportParameterError;
    if (cid.len == 0) return error.TransportParameterError;
    return .{ .ip4 = ip4, .port4 = port4, .ip6 = ip6, .port6 = port6, .cid = cid, .reset_token = (try v.array(frame.reset_token_length)).* };
}

fn writeBytes(w: *Writer, id: Id, value: []const u8) Writer.Error!void {
    try w.varint(@backingInt(id));
    try w.varint(value.len);
    try w.bytes(value);
}

fn writeCid(w: *Writer, id: Id, cid: ?ConnectionId) Writer.Error!void {
    if (cid) |c| try writeBytes(w, id, c.slice());
}

const testing = std.testing;

pub const sample: TransportParams = .{
    .original_destination_connection_id = .{ .len = 8, .bytes = "original".* ++ @as([12]u8, @splat(0)) },
    .max_idle_timeout = 30_000,
    .stateless_reset_token = @splat(0x5a),
    .max_udp_payload_size = 1452,
    .initial_max_data = 1 << 20,
    .initial_max_stream_data_bidi_local = 1 << 18,
    .initial_max_stream_data_bidi_remote = (1 << 18) + 1,
    .initial_max_stream_data_uni = 1 << 16,
    .initial_max_streams_bidi = 100,
    .initial_max_streams_uni = 10,
    .ack_delay_exponent = 20,
    .max_ack_delay = 16383,
    .disable_active_migration = true,
    .preferred_address = .{ .ip4 = .{ 192, 0, 2, 1 }, .port4 = 443, .cid = .{ .len = 4 }, .reset_token = @splat(0xa5) },
    .active_connection_id_limit = 4,
    .initial_source_connection_id = .empty,
    .retry_source_connection_id = .{ .len = 20 },
};

test "parameters round trip, and a cut inside a parameter is refused" {
    var out: [512]u8 = undefined;
    var w: Writer = .init(&out);
    try sample.encode(&w);
    try testing.expectEqualDeep(sample, try TransportParams.decode(w.written(), .server));
    // Where each parameter ends, a shorter list is valid.
    var ends: std.StaticBitSet(512) = .empty;
    ends.set(0);
    var r: Reader = .init(w.written());
    while (r.remaining() > 0) {
        _ = try r.varint();
        _ = try r.take(try r.varint());
        ends.set(r.pos);
    }
    for (0..w.pos) |cut| {
        if (TransportParams.decode(out[0..cut], .server)) |_| {
            try testing.expect(ends.isSet(cut));
        } else |_| try testing.expect(!ends.isSet(cut));
        var small: [512]u8 = undefined;
        var short: Writer = .init(small[0..cut]);
        try testing.expectError(error.NoSpaceLeft, sample.encode(&short));
    }
    // Defaults take no space, and nothing declares nothing.
    w = .init(&out);
    try (TransportParams{}).encode(&w);
    try testing.expectEqual(0, w.pos);
    try testing.expectEqualDeep(TransportParams{}, try TransportParams.decode("", .client));
}

test "invalid values, lengths, duplicates and senders are refused" {
    const refused = [_][]const u8{
        "\x03\x02\x44\xaf", // max_udp_payload_size 1199
        "\x0a\x01\x15", // ack_delay_exponent 21
        "\x0b\x04\x80\x00\x40\x00", // max_ack_delay 2^14
        "\x0e\x01\x01", // active_connection_id_limit 1
        "\x08\x08\xd0\x00\x00\x00\x00\x00\x00\x01", // 2^60 + 1 streams
        "\x09\x08\xd0\x00\x00\x00\x00\x00\x00\x01",
        "\x04\x02\x05\x05", // more than the integer
        "\x04\x01\x40", // less than the integer
        "\x04\x00", // no integer
        "\x0c\x01\x00", // disable_active_migration with a value
        "\x0f\x15" ++ "123456789012345678901", // a connection ID of 21 octets
        "\x04\x01\x05\x04\x01\x05", // the same parameter twice
        "\x1b\x00\x1b\x00", // the same unknown one twice
        "\x40", // half an ID
        "\x04\xff\xff\xff\xff\xff\xff\xff\xff", // a length past the end
    };
    for (refused) |bytes| for ([_]Role{ .client, .server }) |sender| {
        try testing.expectError(error.TransportParameterError, TransportParams.decode(bytes, sender));
    };
    const servers_only = [_][]const u8{
        "\x00\x01a",
        "\x10\x01a",
        "\x02\x10" ++ "0123456789abcdef",
        "\x0d\x2a" ++ "\x01\x02\x03\x04\x01\xbb" ++ "0123456789abcdef\x01\xbb" ++ "\x01a" ++ "0123456789abcdef",
    };
    for (servers_only) |bytes| {
        _ = try TransportParams.decode(bytes, .server);
        try testing.expectError(error.TransportParameterError, TransportParams.decode(bytes, .client));
    }
    // A preferred address without a connection ID, and a short reset token.
    try testing.expectError(error.TransportParameterError, TransportParams.decode("\x0d\x29" ++ "\x01\x02\x03\x04\x01\xbb" ++ "0123456789abcdef\x01\xbb" ++ "\x00" ++ "0123456789abcdef", .server));
    try testing.expectError(error.TransportParameterError, TransportParams.decode("\x02\x0f" ++ "0123456789abcde", .server));
    // Limits themselves are valid, and so is what nobody knows.
    const p = try TransportParams.decode("\x03\x02\x44\xb0\x0a\x01\x14\x0b\x02\x7f\xff\x0e\x01\x02\x08\x08\xd0\x00\x00\x00\x00\x00\x00\x00\x1b\x03abc\x3a\x00", .client);
    try testing.expectEqual(1200, p.max_udp_payload_size);
    try testing.expectEqual(20, p.ack_delay_exponent);
    try testing.expectEqual(16383, p.max_ack_delay);
    try testing.expectEqual(1 << 60, p.initial_max_streams_bidi);
}

test "declared connection IDs have to match the packets" {
    const a: ConnectionId = try .init("aaaa");
    const b: ConnectionId = try .init("bbbb");
    const empty: ConnectionId = .empty;
    const client: TransportParams = .{ .initial_source_connection_id = a };
    try client.authenticate(.{ .initial_source = a });
    try testing.expectError(error.TransportParameterError, client.authenticate(.{ .initial_source = b }));
    try testing.expectError(error.TransportParameterError, (TransportParams{}).authenticate(.{ .initial_source = empty }));

    var server: TransportParams = .{ .initial_source_connection_id = a, .original_destination_connection_id = b };
    try server.authenticate(.{ .initial_source = a, .original_destination = b });
    try testing.expectError(error.TransportParameterError, server.authenticate(.{ .initial_source = a, .original_destination = a }));
    // A Retry has to appear in both places or in neither.
    try testing.expectError(error.TransportParameterError, server.authenticate(.{ .initial_source = a, .original_destination = b, .retry_source = a }));
    server.retry_source_connection_id = a;
    try server.authenticate(.{ .initial_source = a, .original_destination = b, .retry_source = a });
    try testing.expectError(error.TransportParameterError, server.authenticate(.{ .initial_source = a, .original_destination = b, .retry_source = b }));
    try testing.expectError(error.TransportParameterError, server.authenticate(.{ .initial_source = a, .original_destination = b }));
    server = .{ .initial_source_connection_id = a };
    try testing.expectError(error.TransportParameterError, server.authenticate(.{ .initial_source = a, .original_destination = b }));
    server = .{ .initial_source_connection_id = empty, .original_destination_connection_id = b, .preferred_address = .{ .cid = a, .reset_token = @splat(0) } };
    try testing.expectError(error.TransportParameterError, server.authenticate(.{ .initial_source = empty, .original_destination = b }));
}
