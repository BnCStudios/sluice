//! Tests of `connection.zig` over a scripted TLS and a virtual network.

const std = @import("std");
const cid = @import("cid.zig");
const connection = @import("connection.zig");
const errors = @import("errors.zig");
const frame = @import("frame.zig");
const packet = @import("packet.zig");
const protection = @import("protection.zig");
const test_peer = @import("test_peer.zig");
const token = @import("token.zig");
const types = @import("types.zig");
const varint = @import("varint.zig");

const Endpoint = test_peer.Endpoint;
const Frame = frame.Frame;
const Pair = test_peer.Pair;
const testing = std.testing;
const ms = std.time.ns_per_ms;

var large: [300_000]u8 = undefined;

fn largeText() []const u8 {
    if (large[1] == 0) {
        for (&large, 0..) |*b, i| b.* = @truncate(i *% 31 +% i / 251);
    }
    return &large;
}

test "a handshake completes, keeps to its limits and drops its keys" {
    for ([_]@import("crypto.zig").Suite{ .aes_128_gcm_sha256, .aes_256_gcm_sha384, .chacha20_poly1305_sha256 }) |suite| {
        // The certificate is longer than what a server may send at once.
        var p: Pair = try .init(testing.allocator, 1, .{ .suite = suite }, .{ .suite = suite, .certificate = 9000 });
        defer p.deinit();
        try p.connect();
        for ([_]*Endpoint{ p.client, p.server }) |e| {
            const c = &e.conn;
            try testing.expectEqual(.active, c.state());
            for (0..2) |i| {
                try testing.expect(c.discarded[i] and c.keys[i].read == null and c.keys[i].write == null);
            }
            try testing.expectEqual(null, c.failure());
            try testing.expectEqual(0, c.recovery.bytes_in_flight);
            try testing.expectEqual(1 << 20, c.maxDataLeft());
        }
        try testing.expectEqual(1, p.client.tickets);
        try testing.expect(p.client.conn.remoteParams().?.original_destination_connection_id.?.eql(p.client.conn.original_dcid));
    }
}

test "streams carry data both ways and end" {
    var p: Pair = try .init(testing.allocator, 2, .{}, .{ .response = largeText() });
    defer p.deinit();
    try p.connect();
    var ids: [5]u64 = undefined;
    for (&ids, 0..) |*id, i| {
        id.* = try p.client.conn.openStream(.bidi);
        try p.client.send(id.*, largeText()[0 .. i * 20_000], true);
    }
    const one_way = try p.server.conn.openStream(.uni);
    try testing.expectEqual(3, one_way);
    try p.server.send(one_way, largeText()[0..200_000], true);
    try p.run(20_000, Pair.idle);
    for (ids, 0..) |id, i| {
        const up = p.server.streams.get(id).?;
        try testing.expectEqualSlices(u8, largeText()[0 .. i * 20_000], up.data.items);
        try testing.expect(up.fin and up.closed and up.code == null and up.acked == large.len);
        const down = p.client.streams.get(id).?;
        try testing.expectEqualSlices(u8, largeText(), down.data.items);
        try testing.expect(down.fin and down.closed and down.code == null and down.acked == i * 20_000);
    }
    try testing.expectEqualSlices(u8, largeText()[0..200_000], p.client.streams.get(one_way).?.data.items);
    // Everything was used and returned.
    try testing.expectEqual(p.client.conn.out_total, p.server.conn.in_total);
    try testing.expectError(error.StreamNotFound, p.client.conn.writeStream(&large_out, ids[0], &.{"x"}, false, p.now));
}

var large_out: [1500]u8 = undefined;

test "handshakes and transfers survive loss, reordering, duplicates and damage" {
    const rates = [_]u32{ 0, 10, 50, 100, 200, 300 };
    for (0..60) |seed| {
        const rate = rates[seed % rates.len];
        var p: Pair = try .init(testing.allocator, 100 + seed, .{}, .{ .response = largeText()[0..60_000], .certificate = 100 * seed });
        defer p.deinit();
        p.network = .{ .loss = rate, .duplicate = rate / 2, .reorder = 300, .corrupt = rate / 4 };
        errdefer std.debug.print("seed {} rate {}\n", .{ seed, rate });
        try p.run(20_000, Pair.confirmed);
        for (0..3) |_| {
            const id = try p.client.conn.openStream(.bidi);
            try p.client.send(id, largeText()[0..30_000], true);
        }
        try p.run(100_000, Pair.idle);
        for ([_]u64{ 0, 4, 8 }) |id| {
            try testing.expectEqualSlices(u8, largeText()[0..30_000], p.server.streams.get(id).?.data.items);
            try testing.expectEqualSlices(u8, largeText()[0..60_000], p.client.streams.get(id).?.data.items);
        }
    }
}

test "a Retry is followed once and its connection IDs are checked" {
    const gpa = testing.allocator;
    for ([_]bool{ true, false }) |honest| {
        var p: Pair = try .init(gpa, 3, .{}, .{});
        defer p.deinit();
        var first: [1500]u8 = undefined;
        const first_len = try p.client.next(&first, p.now);
        try testing.expectEqual(1200, first_len);
        const head = (try packet.parse(first[0..first_len], 0)).protected;
        const chosen = p.server.randomId(8);
        var out: [1500]u8 = undefined;

        // A tag for another connection ID, and an unchanged connection ID.
        const wrong = try protection.writeRetry(&out, head.scid, chosen.slice(), "otherwise", "token", 0);
        try p.client.conn.readPacket(wrong, .{}, p.now);
        try testing.expectEqual(null, p.client.conn.retry_scid);

        const retry = try protection.writeRetry(&out, head.scid, chosen.slice(), head.dcid, "token", 0);
        try p.client.conn.readPacket(retry, .{}, p.now);
        try testing.expect(p.client.conn.retry_scid != null);
        const second = try protection.writeRetry(&out, head.scid, "another1", chosen.slice(), "again", 0);
        try p.client.conn.readPacket(second, .{}, p.now);

        var again: [1500]u8 = undefined;
        const again_len = try p.client.next(&again, p.now);
        const answer = (try packet.parse(again[0..again_len], 0)).protected;
        try testing.expectEqualStrings("token", answer.token);
        try testing.expectEqualSlices(u8, chosen.slice(), answer.dcid);

        var c = p.server.config(p.now, try .init(answer.scid), p.server.randomId(8));
        c.initial_dcid = chosen;
        if (honest) c.retried_from = try .init(head.dcid);
        c.address_validated = true;
        try p.server.start(c);
        p.accepted = true;
        try p.server.conn.readPacket(again[0..again_len], .{}, p.now);
        if (honest) {
            try p.connect();
        } else {
            try testing.expectError(error.TransportParameterError, p.connect());
            try testing.expectEqual(0x08, p.client.conn.failure().?.transport.code);
        }
    }
}

test "a client gives up on a server without version 1" {
    var p: Pair = try .init(testing.allocator, 4, .{}, .{});
    defer p.deinit();
    var first: [1500]u8 = undefined;
    const n = try p.client.next(&first, p.now);
    const head = try packet.parseInvariant(first[0..n], 0);
    var out: [100]u8 = undefined;
    const c = &p.client.conn;
    // A list with version 1 cannot be an answer to version 1.
    try c.readPacket(try packet.writeVersionNegotiation(&out, head, &.{ 0x0a0a0a0a, 1 }, 0), .{}, p.now);
    try testing.expectEqual(.handshaking, c.state());
    const vn = try packet.writeVersionNegotiation(&out, head, &.{0x6b3343cf}, 0);
    try testing.expectError(error.VersionNegotiation, c.readPacket(vn, .{}, p.now));
    try testing.expectEqual(.closed, c.state());
    try testing.expectEqual(0, try c.writePacket(&first, p.now));
}

test "flow control holds data back until there is credit" {
    var params = test_peer.default_params;
    params.initial_max_data = 5000;
    params.initial_max_stream_data_bidi_remote = 3000;
    var p: Pair = try .init(testing.allocator, 5, .{}, .{ .params = params, .give_credit = false });
    defer p.deinit();
    try p.connect();
    const c = &p.client.conn;
    var out: [1500]u8 = undefined;
    const a = try c.openStream(.bidi);
    const b = try c.openStream(.bidi);
    try p.client.send(a, largeText()[0..4000], true);
    try p.client.send(b, largeText()[0..4000], true);
    try p.runFor(500 * ms);
    try testing.expectEqual(0, c.maxDataLeft());
    try testing.expectEqual(3000, p.server.streams.get(a).?.data.items.len);
    try testing.expectEqual(2000, p.server.streams.get(b).?.data.items.len);
    try testing.expectError(error.StreamDataBlocked, c.writeStream(&out, a, &.{"x"}, false, p.now));
    try testing.expectError(error.StreamDataBlocked, c.writeStream(&out, b, &.{"x"}, false, p.now));

    // Too little to be worth a frame.
    p.server.conn.extendMaxOffset(100);
    p.server.conn.extendMaxStreamOffset(a, 100);
    try p.runFor(500 * ms);
    try testing.expectEqual(0, c.maxDataLeft());
    p.server.conn.extendMaxOffset(4900);
    p.server.conn.extendMaxStreamOffset(a, 2900);
    p.server.conn.extendMaxStreamOffset(b, 3000);
    try p.runFor(500 * ms);
    for ([_]u64{ a, b }) |id| {
        try testing.expectEqualSlices(u8, largeText()[0..4000], p.server.streams.get(id).?.data.items);
        try testing.expect(p.server.streams.get(id).?.fin);
    }
    try testing.expectEqual(2000, c.maxDataLeft());
    try testing.expectError(error.StreamShutWrite, c.writeStream(&out, a, &.{"x"}, false, p.now));
}

test "stream limits hold until the peer raises them" {
    var params = test_peer.default_params;
    params.initial_max_streams_bidi = 1;
    params.initial_max_streams_uni = 0;
    var p: Pair = try .init(testing.allocator, 6, .{}, .{ .params = params });
    defer p.deinit();
    try testing.expectError(error.StreamLimit, p.client.conn.openStream(.bidi));
    try p.connect();
    try testing.expectError(error.StreamLimit, p.client.conn.openStream(.uni));
    try testing.expectEqual(0, try p.client.conn.openStream(.bidi));
    try testing.expectError(error.StreamLimit, p.client.conn.openStream(.bidi));
    p.server.conn.extendMaxStreams(.bidi, 1);
    p.server.conn.extendMaxStreams(.uni, 2);
    try p.runFor(100 * ms);
    try testing.expectEqual(4, try p.client.conn.openStream(.bidi));
    try testing.expectEqual(2, try p.client.conn.openStream(.uni));
    try testing.expectEqual(6, try p.client.conn.openStream(.uni));
    try testing.expectError(error.StreamLimit, p.client.conn.openStream(.uni));
}

test "a reset ends one direction and returns the credit" {
    var p: Pair = try .init(testing.allocator, 7, .{}, .{ .give_credit = false });
    defer p.deinit();
    try p.connect();
    const c = &p.client.conn;
    const s = &p.server.conn;
    const id = try c.openStream(.bidi);
    try p.client.send(id, largeText()[0..200_000], true);
    for (0..3) |_| _ = try p.step();
    c.shutdownWrite(id, 77);
    var out: [1500]u8 = undefined;
    try testing.expectError(error.StreamShutWrite, c.writeStream(&out, id, &.{"x"}, false, p.now));
    try p.runFor(300 * ms);
    const got = p.server.streams.get(id).?;
    try testing.expectEqual(77, got.reset);
    try testing.expect(!got.closed);
    // The application still owes the credit for what it received.
    s.extendMaxOffset(got.data.items.len);
    try testing.expectEqual(s.in_total + (1 << 20), s.in_credit.next);

    // The other direction still works.
    try p.server.send(id, "answer", true);
    try p.runFor(300 * ms);
    try testing.expectEqualStrings("answer", p.client.streams.get(id).?.data.items);
    try testing.expectEqual(77, p.client.streams.get(id).?.code);
    try testing.expect(p.client.streams.get(id).?.closed and p.server.streams.get(id).?.closed);
    try testing.expectEqual(0, c.streams.count() + s.streams.count());
}

test "data that a reset or a shutdown keeps from the application returns its credit" {
    var p: Pair = try .init(testing.allocator, 27, .{}, .{ .give_credit = false });
    defer p.deinit();
    try p.connect();
    const s = &p.server.conn;
    // Ten octets are delivered, and there is a gap behind them.
    const frames = [_]Frame{ .{ .stream = .{ .id = 0, .data = "0123456789" } }, .{ .stream = .{ .id = 0, .offset = 100, .data = "x" } } };
    try testing.expectEqual(null, try p.inject(p.server, &frames));
    try testing.expectEqual(1 << 20, s.in_credit.next);
    try testing.expectEqual(null, try p.inject(p.server, &.{.{ .reset_stream = .{ .id = 0, .code = 1, .final_size = 5000 } }}));
    try testing.expectEqual((1 << 20) + 4990, s.in_credit.next);

    try testing.expectEqual(null, try p.inject(p.server, &.{ .{ .stream = .{ .id = 4, .data = "0123456789" } }, .{ .stream = .{ .id = 4, .offset = 100, .data = "x" } } }));
    s.shutdownRead(4, 9);
    try testing.expectEqual((1 << 20) + 4990 + 91, s.in_credit.next);
    // What comes later is returned at once.
    try testing.expectEqual(null, try p.inject(p.server, &.{.{ .stream = .{ .id = 4, .offset = 10, .data = "y" } }}));
    try testing.expectEqual(null, try p.inject(p.server, &.{.{ .reset_stream = .{ .id = 4, .code = 9, .final_size = 1000 } }}));
    try testing.expectEqual((1 << 20) + 4990 + 990, s.in_credit.next);
    try testing.expectEqual(6000, s.in_total);
}

test "acknowledging a packet that was left out ends the connection" {
    var p: Pair = try .init(testing.allocator, 28, .{}, .{});
    defer p.deinit();
    try p.connect();
    const skipped = p.client.conn.skipped_pn;
    const id = try p.client.conn.openStream(.uni);
    try p.client.send(id, largeText(), true);
    try p.run(20_000, Pair.idle);
    try testing.expect(p.client.conn.skipped_pn > skipped);
    try testing.expectEqual(null, p.client.conn.failure());
    try testing.expect(!p.server.conn.spaces[2].received.isDuplicate(skipped));
    const top = p.client.conn.recovery.spaces[2].largest_sent.?;
    const skipped_again = p.client.conn.recovery.spaces[2].gaps[p.client.conn.recovery.spaces[2].gaps_len - 1].largest;
    try testing.expect(top > skipped_again);
    const got = try p.inject(p.client, &.{.{ .ack = .{ .largest = top, .delay = 0, .first_range = top - skipped_again, .more = "" } }});
    try testing.expect(got.? == error.ProtocolViolation);
}

test "STOP_SENDING makes the peer reset the stream" {
    var p: Pair = try .init(testing.allocator, 8, .{}, .{ .give_credit = false });
    defer p.deinit();
    p.network.loss = 100;
    try p.run(20_000, Pair.confirmed);
    const id = try p.client.conn.openStream(.uni);
    try p.client.send(id, largeText()[0..60_000], true);
    for (0..100) |_| {
        _ = try p.step();
        if (p.server.streams.get(id)) |s| if (s.data.items.len > 0) break;
    }
    const before = p.server.streams.get(id).?.data.items.len;
    p.server.conn.shutdownRead(id, 5);
    try p.run(20_000, Pair.idle);
    try testing.expectEqual(before, p.server.streams.get(id).?.data.items.len);
    try testing.expectEqual(5, p.client.streams.get(id).?.stopped);
    try testing.expectEqual(5, p.client.streams.get(id).?.code);
    p.server.conn.extendMaxOffset(before);
    try testing.expectEqual(p.server.conn.in_total + (1 << 20), p.server.conn.in_credit.next);
}

test "frames that break the rules end the connection with the right code" {
    const id_frame = struct {
        fn make(sequence: u64, retire_prior_to: u64) Frame {
            var new: frame.NewConnectionId = .{ .sequence = sequence, .retire_prior_to = retire_prior_to, .cid = .{ .len = 8 }, .reset_token = @splat(@truncate(sequence)) };
            std.mem.writeInt(u64, new.cid.bytes[0..8], sequence ^ 0xffff, .big);
            return .{ .new_connection_id = new };
        }
    }.make;
    const Case = struct { to_server: bool = true, code: errors.Code, frames: []const Frame };
    const cases = [_]Case{
        // Streams that the sender of the frame may not touch.
        .{ .code = .stream_state_error, .frames = &.{.{ .stream = .{ .id = 1, .data = "x" } }} },
        .{ .code = .stream_state_error, .frames = &.{.{ .stream = .{ .id = 3, .data = "x" } }} },
        .{ .code = .stream_state_error, .frames = &.{.{ .reset_stream = .{ .id = 3, .code = 0, .final_size = 0 } }} },
        .{ .code = .stream_state_error, .frames = &.{.{ .max_stream_data = .{ .id = 2, .max = 9 } }} },
        .{ .code = .stream_state_error, .frames = &.{.{ .stop_sending = .{ .id = 2, .code = 0 } }} },
        .{ .code = .stream_state_error, .frames = &.{.{ .stop_sending = .{ .id = 5, .code = 0 } }} },
        .{ .code = .stream_state_error, .to_server = false, .frames = &.{.{ .stream = .{ .id = 0, .data = "x" } }} },
        .{ .code = .stream_limit_error, .frames = &.{.{ .stream = .{ .id = 400, .data = "x" } }} },
        .{ .code = .stream_limit_error, .frames = &.{.{ .stream_data_blocked = .{ .id = varint.max - 3, .max = 1 } }} },
        .{ .code = .stream_limit_error, .frames = &.{.{ .reset_stream = .{ .id = 42, .code = 0, .final_size = 0 } }} },
        // Flow control and final sizes.
        .{ .code = .flow_control_error, .frames = &.{.{ .stream = .{ .id = 0, .offset = 1 << 18, .data = "x" } }} },
        .{ .code = .flow_control_error, .frames = &.{.{ .reset_stream = .{ .id = 0, .code = 0, .final_size = (1 << 18) + 1 } }} },
        .{ .code = .flow_control_error, .frames = &.{
            .{ .stream = .{ .id = 0, .offset = (1 << 18) - 1, .data = "x" } },
            .{ .stream = .{ .id = 4, .offset = (1 << 18) - 1, .data = "x" } },
            .{ .stream = .{ .id = 8, .offset = (1 << 18) - 1, .data = "x" } },
            .{ .stream = .{ .id = 12, .offset = (1 << 18) - 1, .data = "x" } },
            .{ .stream = .{ .id = 16, .data = "x" } },
        } },
        .{ .code = .final_size_error, .frames = &.{ .{ .stream = .{ .id = 0, .data = "abc", .fin = true } }, .{ .stream = .{ .id = 0, .offset = 3, .data = "d" } } } },
        .{ .code = .final_size_error, .frames = &.{ .{ .stream = .{ .id = 0, .offset = 5, .data = "abc" } }, .{ .reset_stream = .{ .id = 0, .code = 1, .final_size = 7 } } } },
        // Handshake data, acknowledgments and connection IDs.
        .{ .code = .crypto_buffer_exceeded, .frames = &.{.{ .crypto = .{ .offset = 70_000, .data = "x" } }} },
        .{ .code = .protocol_violation, .frames = &.{.{ .ack = .{ .largest = 5000, .delay = 0, .first_range = 0, .more = "" } }} },
        .{ .code = .protocol_violation, .frames = &.{.handshake_done} },
        .{ .code = .protocol_violation, .frames = &.{.{ .new_token = "x" }} },
        .{ .code = .protocol_violation, .frames = &.{.{ .retire_connection_id = 40 }} },
        .{ .code = .protocol_violation, .frames = &.{.{ .retire_connection_id = 0 }} },
        .{ .code = .connection_id_limit_error, .to_server = false, .frames = &.{id_frame(100, 0)} },
    };
    for (cases, 0..) |case, i| {
        errdefer std.debug.print("case {}\n", .{i});
        var p: Pair = try .init(testing.allocator, 9, .{}, .{});
        defer p.deinit();
        try p.connect();
        const to = if (case.to_server) p.server else p.client;
        const got = try p.inject(to, case.frames);
        const reason = to.conn.failure().?.transport;
        try testing.expectEqual(@backingInt(case.code), reason.code);
        try testing.expectEqual(got.?, switch (case.code) {
            .stream_state_error => error.StreamStateError,
            .stream_limit_error => error.StreamLimitError,
            .flow_control_error => error.FlowControlError,
            .final_size_error => error.FinalSizeError,
            .crypto_buffer_exceeded => error.CryptoBufferExceeded,
            .protocol_violation => error.ProtocolViolation,
            .connection_id_limit_error => error.ConnectionIdLimitError,
            else => unreachable,
        });
        // The peer learns the code and the frame.
        try p.runFor(100 * ms);
        const from = if (case.to_server) p.client else p.server;
        try testing.expectEqual(.draining, from.conn.state());
        const told = from.conn.peerClose().?.transport;
        try testing.expectEqual(reason.code, told.code);
        const last = case.frames[case.frames.len - 1];
        var one: [64]u8 = undefined;
        var w: varint.Writer = .init(&one);
        try last.write(&w);
        var r: varint.Reader = .init(w.written());
        try testing.expectEqual(try r.varint(), told.frame_type);
    }
}

test "frames that only look odd are accepted" {
    var p: Pair = try .init(testing.allocator, 10, .{}, .{});
    defer p.deinit();
    try p.connect();
    for (0..3) |_| _ = try p.client.conn.openStream(.bidi);
    // Stream 8 opens the two below it.
    try testing.expectEqual(null, try p.inject(p.server, &.{
        .{ .stream = .{ .id = 8, .offset = 3, .data = "def", .fin = true } },
        .{ .stream = .{ .id = 8, .data = "abcd" } },
        .{ .data_blocked = 1 },
        .{ .streams_blocked = .{ .kind = .uni, .max = 1 } },
        .{ .path_response = @splat(1) },
        .{ .max_data = 1 },
        .{ .max_streams = .{ .kind = .bidi, .max = 1 } },
        .{ .padding = 5 },
    }));
    try testing.expectEqual(3, p.server.conn.streams.count());
    try testing.expectEqualStrings("abcdef", p.server.streams.get(8).?.data.items);
    try testing.expect(p.server.streams.get(8).?.fin);
    try testing.expectEqual(1 << 20, p.server.conn.out_max);
    // A repeated final frame after the end changes nothing.
    try testing.expectEqual(null, try p.inject(p.server, &.{.{ .stream = .{ .id = 8, .offset = 3, .data = "def", .fin = true } }}));
    try testing.expectEqual(null, try p.inject(p.server, &.{.{ .reset_stream = .{ .id = 8, .code = 1, .final_size = 6 } }}));
    try testing.expectEqual(null, p.server.streams.get(8).?.reset);
    // Frames for a stream that has closed are ignored.
    p.server.conn.shutdownWrite(8, 0);
    try p.runFor(100 * ms);
    try testing.expectEqual(null, try p.inject(p.server, &.{ .{ .stream = .{ .id = 8, .data = "abcd" } }, .{ .stop_sending = .{ .id = 8, .code = 3 } } }));
}

test "too many gaps leave a packet unacknowledged and the stream intact" {
    var p: Pair = try .init(testing.allocator, 11, .{}, .{});
    defer p.deinit();
    try p.connect();
    for (0..80) |i| try testing.expectEqual(null, try p.inject(p.server, &.{.{ .stream = .{ .id = 0, .offset = 1 + 2 * i, .data = "x" } }}));
    const received = &p.server.conn.spaces[2].received;
    const top = p.client.conn.spaces[2].next_pn - 1;
    try testing.expect(!received.isDuplicate(top));
    try testing.expect(received.isDuplicate(top - 16));
    var all: [161]u8 = @splat('y');
    try testing.expectEqual(null, try p.inject(p.server, &.{.{ .stream = .{ .id = 0, .data = &all } }}));
    try testing.expectEqual(161, p.server.streams.get(0).?.data.items.len);
}

test "closing says why, answers less and less, and ends" {
    var p: Pair = try .init(testing.allocator, 12, .{}, .{});
    defer p.deinit();
    try p.connect();
    var out: [1500]u8 = undefined;
    const c = &p.client.conn;
    const s = &p.server.conn;
    const n = try c.writeClose(&out, .{ .application = .{ .code = 0x100, .reason = "done" } }, p.now);
    try testing.expect(n > 0);
    try testing.expectEqual(.closing, c.state());
    try testing.expectEqual(0, try c.writePacket(&out, p.now));
    try testing.expectError(error.Closing, c.writeStream(&out, 0, &.{"x"}, false, p.now));

    // What still arrives gets answers after 1, 2, 4, 8 ... datagrams.
    var answers: usize = 0;
    for (0..20) |_| {
        var late: [40]u8 = @splat(0x40);
        try testing.expectError(error.Closing, c.readPacket(&late, .{}, p.now));
        var again: [1500]u8 = undefined;
        if (try c.writePacket(&again, p.now) > 0) answers += 1;
    }
    try testing.expectEqual(5, answers);

    try testing.expectError(error.Draining, s.readPacket(out[0..n], .{}, p.now));
    const reason = s.peerClose().?.application;
    try testing.expectEqual(0x100, reason.code);
    try testing.expectEqualStrings("done", reason.reason);
    try testing.expectEqual(0, try s.writePacket(&out, p.now));
    for ([_]*connection.Connection{ c, s }) |conn| {
        const at = conn.deadline();
        try testing.expect(at > p.now);
        try conn.onTimeout(at - 1);
        try testing.expect(conn.state() != .closed);
        try conn.onTimeout(at);
        try testing.expectEqual(.closed, conn.state());
        try testing.expectEqual(connection.never, conn.deadline());
        try testing.expectError(error.Closed, conn.readPacket(out[0..10], .{}, at));
    }
}

test "an application's reason stays private during the handshake" {
    var p: Pair = try .init(testing.allocator, 13, .{}, .{});
    defer p.deinit();
    var out: [1500]u8 = undefined;
    const n = try p.client.next(&out, p.now);
    try p.accept(out[0..n]);
    try p.server.conn.readPacket(out[0..n], .{}, p.now);
    const m = try p.server.conn.writeClose(&out, .{ .application = .{ .code = 0x102, .reason = "secret" } }, p.now);
    try testing.expect(m <= 3600);
    try testing.expectError(error.Draining, p.client.conn.readPacket(out[0..m], .{}, p.now));
    const reason = p.client.conn.peerClose().?.transport;
    try testing.expectEqual(@backingInt(errors.Code.application_error), reason.code);
    try testing.expectEqualStrings("", reason.reason);
}

test "a TLS alert closes the connection on both sides" {
    for ([_]bool{ true, false }) |client_fails| {
        var p: Pair = try .init(testing.allocator, 14, .{ .fail_with = if (client_fails) 42 else null }, .{ .fail_with = if (client_fails) null else 40 });
        defer p.deinit();
        try testing.expectError(error.CryptoFailed, p.connect());
        const failed = if (client_fails) p.client else p.server;
        const other = if (client_fails) p.server else p.client;
        const alert: u8 = if (client_fails) 42 else 40;
        try testing.expectEqual(alert, failed.conn.failure().?.tls_alert);
        try testing.expectEqual(alert, failed.conn.tlsAlert());
        try p.runFor(100 * ms);
        try testing.expectEqual(.draining, other.conn.state());
        try testing.expectEqual(alert, other.conn.peerClose().?.tls_alert);
    }
    // A peer without transport parameters.
    var p: Pair = try .init(testing.allocator, 14, .{}, .{ .omit_params = true });
    defer p.deinit();
    try testing.expectError(error.CryptoFailed, p.connect());
    try testing.expectEqual(109, p.client.conn.failure().?.tls_alert);
}

test "silence ends the connection" {
    var p: Pair = try .init(testing.allocator, 15, .{}, .{});
    defer p.deinit();
    try p.connect();
    const c = &p.client.conn;
    const start = c.active_at;
    p.network.loss = 1000;
    try testing.expectEqual(start + 30_000 * ms, c.deadline());
    // Sending counts once, not for every probe.
    const id = try c.openStream(.bidi);
    try p.client.send(id, "anyone?", true);
    try p.runFor(29_000 * ms);
    try testing.expectEqual(.active, c.state());
    try testing.expect(p.sent[0] > 5);
    try p.runFor(2_000 * ms);
    try testing.expectEqual(.closed, c.state());
    try testing.expectEqual(error.IdleTimeout, p.errors[0].?);

    var alone: Pair = try .init(testing.allocator, 15, .{ .handshake_timeout = 3000 * ms }, .{});
    defer alone.deinit();
    alone.network.loss = 1000;
    try testing.expectError(error.HandshakeTimeout, alone.connect());
}

test "a stateless reset ends the connection silently" {
    var p: Pair = try .init(testing.allocator, 16, .{}, .{});
    defer p.deinit();
    try p.connect();
    var reset: [43]u8 = @splat(0x55);
    try p.client.conn.readPacket(&reset, .{}, p.now);
    const bytes = token.writeReset(&reset, 100, @splat(0x77)).?;
    try testing.expectError(error.Draining, p.client.conn.readPacket(bytes, .{}, p.now));
    try testing.expectEqual(.draining, p.client.conn.state());
    try testing.expectEqual(null, p.client.conn.peerClose());
    // The client declared no token.
    try p.server.conn.readPacket(&reset, .{}, p.now);
    try testing.expectEqual(.active, p.server.conn.state());
}

test "keys are updated by either side and when they are used up" {
    var p: Pair = try .init(testing.allocator, 17, .{}, .{ .response = largeText() });
    defer p.deinit();
    try testing.expectError(error.NotAllowed, p.client.conn.initiateKeyUpdate());
    try p.connect();
    p.network.reorder = 200;
    for (0..4) |i| {
        const e = if (i % 2 == 0) p.client else p.server;
        try e.conn.initiateKeyUpdate();
        try testing.expectError(error.NotAllowed, e.conn.initiateKeyUpdate());
        const id = try p.client.conn.openStream(.bidi);
        try p.client.send(id, "more", true);
        try p.run(20_000, Pair.idle);
        try p.runFor(2000 * ms);
        // Traffic after the timeout makes both sides forget the old keys.
        try testing.expectEqual(null, try p.inject(p.server, &.{.ping}));
        try p.runFor(100 * ms);
        try testing.expectEqual(null, try p.inject(p.client, &.{.ping}));
        try p.runFor(100 * ms);
        try testing.expectEqual(@as(u1, @truncate(i + 1)), p.client.conn.one_rtt.phase);
        try testing.expectEqual(p.client.conn.one_rtt.phase, p.server.conn.one_rtt.phase);
        try testing.expectEqualSlices(u8, &large, p.client.streams.get(id).?.data.items);
    }
    // The server's key wears out during the next answer.
    const w = &p.server.conn.one_rtt.writer.?;
    w.confidentiality_limit = w.current.used + 200;
    const before = p.server.conn.one_rtt.phase;
    const id = try p.client.conn.openStream(.bidi);
    try p.client.send(id, "more", true);
    try p.run(20_000, Pair.idle);
    try testing.expect(before != p.server.conn.one_rtt.phase or w.current.used < 200);
    try testing.expectEqual(null, p.server.conn.failure());
}

test "connection IDs are issued, retired and replaced" {
    var params = test_peer.default_params;
    params.active_connection_id_limit = 100;
    var p: Pair = try .init(testing.allocator, 18, .{ .params = params }, .{});
    defer p.deinit();
    var ids: [12]packet.ConnectionId = undefined;
    try testing.expectEqual(1, p.client.conn.sourceIds(&ids));
    try p.connect();
    try testing.expectEqual(cid.active_max, p.server.conn.sourceIds(&ids));
    try testing.expectEqual(4, p.client.conn.sourceIds(ids[0..1]));
    try testing.expectEqual(cid.active_max, p.client.conn.remote.len);

    // The server replaces everything that it issued.
    const old = p.client.conn.remote.destination().*;
    var new: frame.NewConnectionId = .{ .sequence = 8, .retire_prior_to = 8, .cid = .{ .len = 8 }, .reset_token = @splat(9) };
    try testing.expectEqual(null, try p.inject(p.client, &.{.{ .new_connection_id = new }}));
    try testing.expect(!old.eql(p.client.conn.remote.destination().*));
    try testing.expectEqual(cid.active_max, p.client.conn.remote.retired_len);
    new.cid.bytes[0] = 1;
    try testing.expect((try p.inject(p.client, &.{.{ .new_connection_id = new }})).? == error.ProtocolViolation);

    // The client retires one, and gets another for it.
    var q: Pair = try .init(testing.allocator, 18, .{}, .{});
    defer q.deinit();
    try q.connect();
    try testing.expectEqual(4, q.server.conn.sourceIds(&ids));
    try testing.expectEqual(null, try q.inject(q.server, &.{.{ .retire_connection_id = 2 }}));
    try testing.expectEqual(4, q.server.conn.sourceIds(&ids));
    try testing.expectEqual(5, q.server.conn.local.next_sequence);
}

/// Frames that retire more IDs than an endpoint remembers. `last` is the
/// largest sequence number so far. In the end one frame retires four IDs, the
/// one in use first, when there is room for three more. That one is `in_use`,
/// so that the attacker can read what is sent to it.
fn retireTooMany(last: u64, in_use: packet.ConnectionId) [14]Frame {
    var frames: [14]Frame = undefined;
    var sequence = last + 1;
    for (&frames, 0..) |*f, i| {
        // After two frames that each replace everything: three that add an ID
        // and one that replaces all four.
        const replaces = i < 2 or i % 4 == 1;
        f.* = randomId(sequence, if (replaces) sequence else sequence - ((i - 2) % 4 + 1));
        if (i == 9) f.new_connection_id.cid = in_use;
        sequence += 1;
    }
    return frames;
}

test "a peer that retires too many connection IDs at once gets a close" {
    for ([_]bool{ true, false }) |attacks_server| {
        var p: Pair = try .init(testing.allocator, 29, .{}, .{});
        defer p.deinit();
        try p.connect();
        const to = if (attacks_server) p.server else p.client;
        const from = if (attacks_server) p.client else p.server;
        try testing.expectEqual(4, to.conn.remote.len);
        try testing.expectEqual(0, to.conn.remote.retired_len);
        const frames = retireTooMany(3, from.conn.local.entries[0].cid);
        try testing.expect((try p.inject(to, &frames)).? == error.ConnectionIdLimitError);
        to.conn.remote.checkInvariants();
        try testing.expectEqual(13, to.conn.remote.retired_len);
        try testing.expectEqual(@backingInt(errors.Code.connection_id_limit_error), to.conn.failure().?.transport.code);

        var out: [1500]u8 = undefined;
        const n = try to.conn.writeClose(&out, null, p.now);
        try testing.expect(n > 0);
        try testing.expectError(error.Draining, from.conn.readPacket(out[0..n], .{}, p.now));
        try testing.expectEqual(@backingInt(errors.Code.connection_id_limit_error), from.conn.peerClose().?.transport.code);
        try finish(&p);
    }
}

test "PATH_CHALLENGE is answered in a full datagram and other paths are ignored" {
    var p: Pair = try .init(testing.allocator, 19, .{}, .{});
    defer p.deinit();
    try p.connect();
    try testing.expectEqual(null, try p.inject(p.server, &.{.{ .path_challenge = "12345678".* }}));
    var out: [1500]u8 = undefined;
    const n = try p.server.conn.writePacket(&out, p.now);
    try testing.expectEqual(1200, n);
    const before = p.client.conn.spaces[2].received.largest();
    var copy = out;
    try p.client.conn.readPacket(copy[0..n], .{ .other_path = true }, p.now);
    try testing.expectEqual(before, p.client.conn.spaces[2].received.largest());
    try p.client.conn.readPacket(out[0..n], .{}, p.now);
    try testing.expect(before.? < p.client.conn.spaces[2].received.largest().?);
}

test "acknowledgments wait for a second packet or the delay" {
    var p: Pair = try .init(testing.allocator, 20, .{}, .{});
    defer p.deinit();
    try p.connect();
    const s = &p.server.conn;
    var out: [1500]u8 = undefined;
    try testing.expectEqual(null, try p.inject(p.server, &.{.ping}));
    try testing.expectEqual(0, try s.writePacket(&out, p.now));
    try testing.expectEqual(p.now + 25 * ms, s.deadline());
    try testing.expect(try s.writePacket(&out, p.now + 25 * ms) > 0);
    p.now += 25 * ms;
    try testing.expectEqual(null, try p.inject(p.server, &.{.ping}));
    try testing.expectEqual(null, try p.inject(p.server, &.{.ping}));
    try testing.expect(try s.writePacket(&out, p.now) > 0);
    // Packets without anything to acknowledge get no answer.
    try testing.expectEqual(null, try p.inject(p.server, &.{.{ .padding = 4 }}));
    try testing.expectEqual(0, try s.writePacket(&out, p.now + 1000 * ms));
}

test "small Initial datagrams and foreign connection IDs are dropped" {
    var p: Pair = try .init(testing.allocator, 21, .{}, .{});
    defer p.deinit();
    var out: [1500]u8 = undefined;
    const n = try p.client.next(&out, p.now);
    try p.accept(out[0..n]);
    const head = (try packet.parse(out[0..n], 0)).protected;
    var cut = out;
    // The packet is whole, but its datagram is one octet short.
    if (head.len == n) {
        try p.server.conn.readPacket(cut[0 .. n - 1], .{}, p.now);
        try testing.expect(!p.server.conn.received_packet);
    }
    cut = out;
    cut[6] ^= 1;
    try p.server.conn.readPacket(cut[0..n], .{}, p.now);
    try testing.expect(!p.server.conn.received_packet);
    try p.server.conn.readPacket(out[0..n], .{}, p.now);
    try testing.expect(p.server.conn.received_packet);
    // Room of 3 * (1200 + 1200 + 1199) octets, whatever was dropped.
    try testing.expectEqual(3 * (3 * n - 1), p.server.conn.amplification.allowance());
}

test "a server ignores 1-RTT packets until the client has finished" {
    var p: Pair = try .init(testing.allocator, 26, .{}, .{ .early_read = true });
    defer p.deinit();
    while (!p.client.conn.handshakeCompleted()) _ = try p.step();
    try testing.expect(!p.server.conn.handshakeCompleted());
    try testing.expect(p.server.conn.one_rtt.reader != null);
    try testing.expectEqual(null, try p.inject(p.server, &.{.{ .stream = .{ .id = 0, .data = "early" } }}));
    try testing.expectEqual(0, p.server.streams.count());
    try p.connect();
    try testing.expectEqual(null, try p.inject(p.server, &.{.{ .stream = .{ .id = 0, .data = "late" } }}));
    try testing.expectEqualStrings("late", p.server.streams.get(0).?.data.items);
}

test "an amplification limit is lifted by the client's probes" {
    var p: Pair = try .init(testing.allocator, 22, .{}, .{ .certificate = 20_000 });
    defer p.deinit();
    try p.connect();
    try testing.expectEqual(null, p.server.conn.failure());
}

test "a server answers the probes of a client without its handshake at once, five times" {
    // The client repeats its ClientHello, or knows that it arrived and sends PING.
    for ([_]bool{ false, true }) |acknowledged| {
        // Six flights with a small certificate fit into the congestion window.
        var p: Pair = try .init(testing.allocator, 27, .{}, .{ .certificate = 100 });
        defer p.deinit();
        var out: [1500]u8 = undefined;
        var first: usize = 0;
        for (0..8) |round| {
            while (true) {
                const n = try p.client.next(&out, p.now);
                if (n == 0) break;
                if (!p.accepted) try p.accept(out[0..n]);
                p.server_received += n;
                try p.server.conn.readPacket(out[0..n], .{}, p.now);
            }
            // All of it is lost, and the server's probe timeout never runs.
            var sent: usize = 0;
            while (true) {
                const n = try p.server.next(&out, p.now);
                if (n == 0) break;
                sent += n;
            }
            p.server_sent += sent;
            errdefer std.debug.print("round {} sent {} of {}\n", .{ round, sent, first });
            switch (round) {
                0 => {
                    first = sent;
                    try testing.expect(first >= 1200);
                },
                // This probe comes too early to be about the last answer.
                2, 7 => try testing.expect(sent > 0 and sent < 100),
                else => try testing.expect(sent >= first),
            }
            const crypto_out = &p.client.conn.spaces[0].crypto_out;
            if (acknowledged) _ = crypto_out.onAcked(testing.allocator, crypto_out.base, @intCast(crypto_out.sent - crypto_out.base));
            crypto_out.probe(connection.crypto_send_max);
            p.client.conn.spaces[0].probes = 1;
            p.now += if (round == 1) 99 * ms else 100 * ms;
        }
        try p.connect();
    }
}

test "a failing callback ends the connection with a defined error" {
    var p: Pair = try .init(testing.allocator, 23, .{}, .{});
    defer p.deinit();
    try p.connect();
    p.server.fail_callback = true;
    try testing.expect((try p.inject(p.server, &.{.{ .stream = .{ .id = 0, .data = "x" } }})).? == error.CallbackFailed);
    try testing.expectEqual(@backingInt(errors.Code.internal_error), p.server.conn.failure().?.transport.code);
}

fn exchange(gpa: std.mem.Allocator) !void {
    var p: Pair = try .init(gpa, 24, .{}, .{ .response = largeText()[0..20_000] });
    defer p.deinit();
    p.network.loss = 100;
    p.network.reorder = 500;
    p.run(20_000, Pair.confirmed) catch |err| return checkFailure(&p, err);
    const id = p.client.conn.openStream(.bidi) catch |err| return checkFailure(&p, err);
    try p.client.send(id, largeText()[0..20_000], true);
    p.run(20_000, Pair.idle) catch |err| return checkFailure(&p, err);
}

/// A connection that ran out of memory says so, and nothing else goes wrong.
fn checkFailure(p: *Pair, err: anyerror) !void {
    for ([_]*Endpoint{ p.client, p.server }) |e| {
        if (!e.live) continue;
        if (e.conn.failure()) |reason| switch (reason) {
            .transport => |t| try testing.expectEqual(@backingInt(errors.Code.internal_error), t.code),
            .tls_alert => |alert| try testing.expectEqual(80, alert),
            .application => return error.Unexpected,
        };
    }
    return switch (err) {
        // Without memory to remember packets nothing is sent any more.
        error.OutOfMemory, error.CallbackFailed, error.CryptoFailed, error.Draining, error.IdleTimeout => error.OutOfMemory,
        else => err,
    };
}

test "every failed allocation ends the connection or changes nothing" {
    // Running out of memory in `Recovery.reserve` only delays packets, so not
    // every failure becomes an error.
    var counter: testing.FailingAllocator = .init(testing.allocator, .{});
    try exchange(counter.allocator());
    const total = counter.alloc_index;
    try testing.expect(total > 50);
    for (0..total) |i| {
        var failing: testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = i });
        exchange(failing.allocator()) catch |err| switch (err) {
            error.OutOfMemory => {},
            else => {
                std.debug.print("allocation {} of {}\n", .{ i, total });
                return err;
            },
        };
        try testing.expectEqual(failing.allocated_bytes, failing.freed_bytes);
    }
}

test "a steady transfer does not allocate" {
    const gpa = testing.allocator;
    var counters: [2]testing.FailingAllocator = undefined;
    for (&counters) |*counter| counter.* = .init(gpa, .{});
    var p: Pair = try .init(gpa, 25, .{}, .{});
    defer p.deinit();
    try p.connect();
    const id = try p.client.conn.openStream(.bidi);
    // The endpoints of the test allocate, but the connections must not.
    try (try p.server.stream(id)).data.ensureTotalCapacity(gpa, 4 << 20);
    try p.client.outgoing.ensureTotalCapacity(gpa, 100);
    for (0..30) |i| {
        if (i == 10) {
            p.client.conn.gpa = counters[0].allocator();
            p.server.conn.gpa = counters[1].allocator();
        }
        try p.client.send(id, largeText()[0..100_000], false);
        for (0..10_000) |_| {
            _ = try p.step();
            if (p.client.isSent() and !p.client.conn.streams.get(id).?.out.isInFlight()) break;
        }
        for (p.errors) |err| try testing.expectEqual(null, err);
    }
    try testing.expectEqual(3_000_000, p.server.streams.get(id).?.data.items.len);
    for (&counters) |*counter| try testing.expectEqual(0, counter.alloc_index);
    p.client.conn.gpa = gpa;
    p.server.conn.gpa = gpa;
}

test "a probe of two packets in one datagram leaves the second probe its turn" {
    var p: Pair = try .init(testing.allocator, 28, .{}, .{ .certificate = 20_000 });
    defer p.deinit();
    var out: [1500]u8 = undefined;
    const hello = try p.client.next(&out, p.now);
    try p.accept(out[0..hello]);
    const c = &p.server.conn;
    // As after a Retry: only the congestion window holds the server back.
    c.amplification.validate();
    try c.readPacket(out[0..hello], .{}, p.now);
    // All that fits into the window is lost.
    while (true) {
        if (try p.server.next(&out, p.now) > 0) continue;
        const at = c.recovery.sendAllowance(p.now).at;
        if (at == connection.never) break;
        try testing.expect(at > p.now);
        p.now = at;
    }
    try testing.expect(c.recovery.congestion.window - c.recovery.bytes_in_flight < 1200);

    p.now = c.recovery.deadline().?;
    try c.onTimeout(p.now);
    var n: usize = 0;
    for (0..2) |_| {
        const before = .{ c.spaces[0].next_pn, c.spaces[1].next_pn };
        n = try p.server.next(&out, p.now);
        try testing.expect(n > 0 and n <= 1200);
        try testing.expectEqual(before[0] + 1, c.spaces[0].next_pn);
        try testing.expectEqual(before[1] + 1, c.spaces[1].next_pn);
    }
    var none: [1500]u8 = undefined;
    try testing.expectEqual(0, try p.server.next(&none, p.now));
    // The first probe is lost as well, and the second is enough to go on.
    try testing.expect(p.client.conn.keys[1].read == null);
    try p.client.conn.readPacket(out[0..n], .{}, p.now);
    try testing.expect(p.client.conn.keys[1].read != null);
    const timeouts = c.recovery.pto_count;
    p.network.latency = 1 * ms;
    try p.connect();
    try testing.expect(c.recovery.pto_count <= timeouts);
}

test "a probe repeats HANDSHAKE_DONE, and so does its second datagram" {
    var p: Pair = try .init(testing.allocator, 40, .{}, .{});
    defer p.deinit();
    try p.run(5000, struct {
        fn done(q: *Pair) bool {
            return q.server.live and q.server.conn.confirmed;
        }
    }.done);
    // HANDSHAKE_DONE is lost, and from here on every acknowledgment.
    try p.deafenServer();
    try testing.expect(!p.client.conn.confirmed);
    const c = &p.server.conn;
    p.now = c.recovery.deadline().?;
    try c.onTimeout(p.now);
    var out: [1500]u8 = undefined;
    try testing.expect(try p.server.next(&out, p.now) > 0);
    // The first datagram of the probe is lost too.
    const n = try p.server.next(&out, p.now);
    try testing.expect(n > 0);
    try p.client.conn.readPacket(out[0..n], .{}, p.now);
    try testing.expect(p.client.conn.confirmed);
}

test "a probe repeats what is unacknowledged ahead of new data" {
    var p: Pair = try .init(testing.allocator, 42, .{}, .{});
    defer p.deinit();
    try p.run(5000, struct {
        fn done(q: *Pair) bool {
            return q.server.live and q.server.conn.confirmed;
        }
    }.done);
    // More waits to be sent than the window takes.
    const c = &p.server.conn;
    try p.server.send(try c.openStream(.uni), largeText(), true);
    try p.deafenServer();
    p.now = c.recovery.deadline().?;
    try c.onTimeout(p.now);
    var out: [1500]u8 = undefined;
    const n = try p.server.next(&out, p.now);
    try testing.expect(n > 0);
    try p.client.conn.readPacket(out[0..n], .{}, p.now);
    try testing.expect(p.client.conn.confirmed);
}

test "probes repeat stream data and resets until an acknowledgment arrives" {
    var p: Pair = try .init(testing.allocator, 41, .{}, .{});
    defer p.deinit();
    try p.connect();
    const c = &p.server.conn;
    var ids: [3]u64 = undefined;
    for (&ids) |*id| id.* = try c.openStream(.uni);
    try p.server.send(ids[0], largeText()[0..300], true);
    try p.server.send(ids[1], largeText()[300..600], true);
    c.shutdownWrite(ids[2], 77);
    try p.deafenServer();
    try p.runFor(2000 * ms);
    for (ids[0..2], 0..) |id, i| {
        const got = try p.client.stream(id);
        try testing.expectEqualSlices(u8, largeText()[i * 300 ..][0..300], got.data.items);
        try testing.expect(got.fin);
    }
    try testing.expectEqual(77, (try p.client.stream(ids[2])).reset);

    // One acknowledgment settles every copy, each only once.
    p.network.lose_to_server = false;
    try p.run(20_000, Pair.idle);
    for (ids[0..2]) |id| {
        const sent = p.server.streams.get(id).?;
        try testing.expect(sent.closed and sent.acked == 300);
    }
    try p.runFor(2000 * ms);
    try testing.expectEqual(0, c.recovery.bytes_in_flight);
    try testing.expectEqual(c.records.items.items.len, c.records.free_count);
}

test "data of a reset stream does not use up a probe" {
    var p: Pair = try .init(testing.allocator, 43, .{}, .{});
    defer p.deinit();
    try p.connect();
    const c = &p.server.conn;
    const id = try c.openStream(.uni);
    // More than the two datagrams of a probe, then the reset behind them.
    try p.server.send(id, largeText()[0..3000], false);
    try p.deafenServer();
    c.shutdownWrite(id, 77);
    try p.deafenServer();
    try p.runFor(2000 * ms);
    try testing.expectEqual(77, (try p.client.stream(id)).reset);
}

test "acknowledged data does not use up a probe" {
    var p: Pair = try .init(testing.allocator, 44, .{}, .{});
    defer p.deinit();
    try p.connect();
    const c = &p.server.conn;
    const id = try c.openStream(.uni);
    try p.server.send(id, largeText()[0..3000], false);
    try p.deafenServer();
    const before = p.client.conn.out_max;
    c.extendMaxOffset(1 << 20);
    try p.deafenServer();
    // As if copies of the data had been acknowledged.
    _ = c.streams.get(id).?.out.onAcked(testing.allocator, 0, 3000);
    try p.runFor(2000 * ms);
    try testing.expectEqual(before + (1 << 20), p.client.conn.out_max);
}

/// The end of a round with hostile input: whatever happened, each connection
/// can write its close, and its timers lead to the end.
fn finish(p: *Pair) !void {
    for ([_]*Endpoint{ p.client, p.server }) |e| {
        if (!e.live) continue;
        const c = &e.conn;
        checkConnection(c);
        var out: [1500]u8 = undefined;
        _ = try c.writeClose(&out, null, p.now);
        checkConnection(c);
        for (0..4) |_| {
            const at = c.deadline();
            if (at == connection.never) break;
            c.onTimeout(at) catch {};
            _ = try c.writePacket(&out, @max(at, p.now));
            checkConnection(c);
        }
        try testing.expectEqual(.closed, c.state());
    }
}

fn checkConnection(c: *const connection.Connection) void {
    c.recovery.checkInvariants();
    c.remote.checkInvariants();
}

/// Raised by hand for long runs.
const fuzz_rounds = 300;

test "damaged datagrams never do more than end the connection" {
    var prng: std.Random.DefaultPrng = .init(0x9000);
    const random = prng.random();
    for (0..fuzz_rounds) |round| {
        errdefer std.debug.print("round {}\n", .{round});
        var p: Pair = try .init(testing.allocator, 1000 + round, .{}, .{ .response = "answer" });
        defer p.deinit();
        const early = random.boolean();
        if (!early) try p.connect();
        var out: [1500]u8 = undefined;
        for (0..60) |_| {
            if (!early and p.client.conn.state() == .active and random.uintLessThan(u8, 8) == 0) {
                if (p.client.conn.openStream(.bidi)) |id| try p.client.send(id, "request", true) else |_| {}
            }
            for ([_]*Endpoint{ p.client, p.server }) |e| {
                if (!e.live) continue;
                const n = try e.next(&out, p.now);
                if (n == 0) continue;
                var damaged = out;
                for (0..random.uintLessThan(usize, 4)) |_| damaged[random.uintLessThan(usize, if (random.boolean()) 40 else n)] = random.int(u8);
                const len = if (random.uintLessThan(u8, 8) == 0) random.uintLessThan(usize, n) else n;
                const to = if (e == p.client) p.server else p.client;
                if (!to.live) p.accept(damaged[0..len]) catch continue;
                to.conn.readPacket(damaged[0..len], .{}, p.now) catch {};
                if (random.uintLessThan(u8, 4) > 0) to.conn.readPacket(out[0..n], .{}, p.now) catch {};
            }
            p.now += random.uintLessThan(u64, 50 * ms);
            for ([_]*Endpoint{ p.client, p.server }) |e| {
                if (e.live and e.conn.deadline() <= p.now) e.conn.onTimeout(p.now) catch {};
                if (e.live) checkConnection(&e.conn);
            }
        }
        try finish(&p);
    }
}

test "authentic packets with random frames never do more than end the connection" {
    var prng: std.Random.DefaultPrng = .init(0x9001);
    const random = prng.random();
    // Rounds that used up the room for retired connection IDs.
    var exhausted: usize = 0;
    for (0..fuzz_rounds) |round| {
        errdefer std.debug.print("round {}\n", .{round});
        var p: Pair = try .init(testing.allocator, 5000 + round, .{}, .{ .response = "answer" });
        defer p.deinit();
        try p.connect();
        for (0..6) |i| {
            const id = try p.client.conn.openStream(.bidi);
            if (i % 2 == 0) try p.client.send(id, largeText()[0..5000], random.boolean());
        }
        for (0..60) |_| {
            const to = if (random.boolean()) p.client else p.server;
            var sequence: u64 = 0;
            var plain: [600]u8 = undefined;
            var w: varint.Writer = .init(&plain);
            if (random.uintLessThan(u8, 8) == 0) {
                for (0..random.intRangeAtMost(usize, 1, 20)) |_| {
                    const base = @max(to.conn.remote.retire_prior_to, 4);
                    sequence = @max(sequence, base) + random.uintLessThan(u64, 3);
                    randomId(sequence, sequence - random.uintAtMost(u64, 3)).write(&w) catch break;
                }
            } else for (0..random.intRangeAtMost(usize, 1, 6)) |_| randomFrame(random).write(&w) catch break;
            if (random.uintLessThan(u8, 10) == 0 and w.pos > 0) w.out[random.uintLessThan(usize, w.pos)] = random.int(u8);
            const from = if (to == p.client) p.server else p.client;
            // An endpoint whose peer retired its number cannot go on.
            if (from.conn.state() != .active) break;
            if (try p.injectRaw(to, w.written())) |err| {
                const remote = &to.conn.remote;
                if (err == error.ConnectionIdLimitError and remote.retired_len + remote.len > cid.retired_max) exhausted += 1;
            }
            checkConnection(&to.conn);
            if (random.boolean()) _ = try p.step();
            if (random.uintLessThan(u8, 10) == 0) to.conn.shutdownStream(random.uintLessThan(u64, 24), random.int(u8));
        }
        try finish(&p);
    }
    try testing.expect(exhausted > fuzz_rounds / 20);
}

/// The same number always means the same ID.
fn randomId(sequence: u64, retire_prior_to: u64) Frame {
    var new: frame.NewConnectionId = .{ .sequence = sequence, .retire_prior_to = retire_prior_to, .cid = .{ .len = 8 }, .reset_token = @splat(@truncate(sequence)) };
    std.mem.writeInt(u64, new.cid.bytes[0..8], sequence, .big);
    return .{ .new_connection_id = new };
}

/// Mostly sensible values, so that frames get past the first check.
fn randomFrame(random: std.Random) Frame {
    const id = random.uintLessThan(u64, 24);
    const small = random.uintLessThan(u64, 40);
    const offset = if (random.uintLessThan(u8, 20) == 0) random.int(u62) >> random.int(u5) else random.uintLessThan(u64, 3000);
    const data = largeText()[0..random.uintLessThan(usize, 60)];
    return switch (random.uintLessThan(u8, 18)) {
        0 => .ping,
        1 => .{ .ack = .{ .largest = small, .delay = small, .first_range = small / 2, .more = "" } },
        2 => .{ .reset_stream = .{ .id = id, .code = small, .final_size = offset } },
        3 => .{ .stop_sending = .{ .id = id, .code = small } },
        4 => .{ .crypto = .{ .offset = offset, .data = data } },
        5...9 => .{ .stream = .{ .id = id, .offset = offset, .data = data, .fin = random.uintLessThan(u8, 6) == 0 } },
        10 => .{ .max_data = offset },
        11 => .{ .max_stream_data = .{ .id = id, .max = offset } },
        12 => .{ .max_streams = .{ .kind = .bidi, .max = small } },
        13 => .{ .stream_data_blocked = .{ .id = id, .max = offset } },
        14 => randomId(small, random.uintAtMost(u64, small)),
        15 => .{ .retire_connection_id = random.uintLessThan(u64, 6) },
        16 => .{ .path_challenge = @splat(@intCast(small)) },
        else => .{ .streams_blocked = .{ .kind = .uni, .max = small } },
    };
}
