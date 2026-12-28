//! Seeded mutation of everything that a peer can send. A run must not panic,
//! read out of bounds or loop, and what is accepted has to keep its promises.
//! `iterations` is small enough for every CI run; a longer run only needs a
//! larger number.

const std = @import("std");
const ack = @import("ack.zig");
const cid = @import("cid.zig");
const frame = @import("frame.zig");
const packet = @import("packet.zig");
const protection = @import("protection.zig");
const reassembly = @import("reassembly.zig");
const token = @import("token.zig");
const transport_params = @import("transport_params.zig");
const types = @import("types.zig");
const varint = @import("varint.zig");

const testing = std.testing;

const seeds = [_]u64{ 1, 0x9000, 0x9001, 0xdead_beef };
const iterations = 20_000;

/// Changes a few octets, or cuts, repeats or extends `bytes`. Returns the new
/// length.
fn mutate(random: std.Random, buffer: []u8, len: usize) usize {
    var n = len;
    for (0..random.intRangeAtMost(usize, 1, 4)) |_| {
        switch (random.uintLessThan(u8, 8)) {
            0, 1, 2 => if (n > 0) {
                buffer[random.uintLessThan(usize, n)] ^= @as(u8, 1) << random.int(u3);
            },
            3, 4 => if (n > 0) {
                const interesting = [_]u8{ 0, 1, 0x3f, 0x40, 0x7f, 0x80, 0xbf, 0xc0, 0xff };
                buffer[random.uintLessThan(usize, n)] = interesting[random.uintLessThan(usize, interesting.len)];
            },
            5 => n = random.uintAtMost(usize, n),
            6 => {
                const more = random.uintAtMost(usize, @min(16, buffer.len - n));
                random.bytes(buffer[n..][0..more]);
                n += more;
            },
            else => if (n > 1) {
                const from = random.uintLessThan(usize, n);
                const to = random.uintLessThan(usize, n);
                const count = random.uintAtMost(usize, @min(8, n - @max(from, to)));
                @memmove(buffer[to..][0..count], buffer[from..][0..count]);
            },
        }
    }
    return n;
}

fn within(outer: []const u8, inner: []const u8) bool {
    if (inner.len == 0) return true;
    const start = @intFromPtr(inner.ptr);
    return start >= @intFromPtr(outer.ptr) and start + inner.len <= @intFromPtr(outer.ptr) + outer.len;
}

test "fuzz: datagrams" {
    for (seeds) |seed| {
        var prng: std.Random.DefaultPrng = .init(seed);
        const random = prng.random();
        const secret: [32]u8 = @splat(7);
        var keys: protection.Keys = try .init(null, .aes_128_gcm_sha256, &secret);
        defer keys.deinit();
        var one_rtt: protection.OneRtt = .init(null);
        defer one_rtt.deinit();
        try one_rtt.installRead(.aes_128_gcm_sha256, &secret);
        try one_rtt.installWrite(.aes_128_gcm_sha256, &secret);
        var failures: protection.Failures = .{};
        for (0..iterations) |_| {
            var buffer: [512]u8 = undefined;
            var w: varint.Writer = .init(&buffer);
            switch (random.uintLessThan(u8, 4)) {
                0 => _ = try w.reserve((try protection.writeRetry(&buffer, "client", "server", "original", "token", 0)).len),
                1 => {
                    const received = packet.parseInvariant("\xc0\x0a\x0b\x0c\x0d\x08destinat\x03src", 0) catch unreachable;
                    _ = try w.reserve((try packet.writeVersionNegotiation(&buffer, received, &.{ 1, 2, 3 }, 0)).len);
                },
                else => {
                    for ([_]packet.Type{ .initial, .zero_rtt, .handshake }) |packet_type| {
                        const start = w.pos;
                        try packet.writeLongHeader(&w, .{ .type = packet_type, .dcid = "destinat", .scid = "source", .token = if (packet_type == .initial) "token" else "", .pn = 5, .pn_length = 2 });
                        const pn_offset = w.pos - start - 2;
                        _ = try w.reserve(4 + 16);
                        packet.finishLongHeader(buffer[start..w.pos], pn_offset, 2 + 4 + 16);
                        try keys.seal(buffer[start..w.pos], pn_offset, 2, 5);
                    }
                    const start = w.pos;
                    try packet.writeShortHeader(&w, .{ .dcid = "destinat", .pn = 5, .pn_length = 2, .key_phase = one_rtt.phase });
                    _ = try w.reserve(4 + 16);
                    try one_rtt.seal(buffer[start..w.pos], 9, 2, 5);
                },
            }
            const n = mutate(random, &buffer, w.pos);
            const bytes = buffer[0..n];
            var datagram: packet.Datagram = .init(bytes, 8);
            var last: usize = 0;
            var count: usize = 0;
            while (datagram.next()) |entry| {
                count += 1;
                try testing.expect(entry.start >= last and datagram.pos > entry.start and datagram.pos <= n);
                last = entry.start;
                switch (entry.packet) {
                    .protected => |p| {
                        try testing.expect(within(bytes, p.dcid) and within(bytes, p.scid) and within(bytes, p.token));
                        try testing.expect(p.dcid.len <= 20 and p.scid.len <= 20 and p.pn_offset <= p.len);
                        const one = bytes[entry.start..][0..p.len];
                        const largest = if (random.boolean()) null else random.uintAtMost(u64, types.packet_number_max);
                        const result = if (p.type == .one_rtt) one_rtt.open(one, p.pn_offset, largest, &failures) else keys.open(one, p.pn_offset, largest, &failures);
                        const opened = result catch continue;
                        try testing.expect(opened.pn <= types.packet_number_max and within(one, opened.payload));
                    },
                    .retry => |r| {
                        _ = protection.verifyRetry("original", r);
                        try testing.expect(r.token.len > 0);
                    },
                    .version_negotiation => |vn| _ = vn.offers(1),
                    .unsupported => |i| {
                        var answer: [600]u8 = undefined;
                        _ = try packet.writeVersionNegotiation(&answer, i, &.{1}, 0x3f);
                    },
                }
            }
            try testing.expect(count <= n);
        }
    }
}

test "fuzz: frames" {
    for (seeds) |seed| {
        var prng: std.Random.DefaultPrng = .init(seed);
        const random = prng.random();
        var accepted: usize = 0;
        for (0..iterations) |_| {
            var buffer: [512]u8 = undefined;
            var w: varint.Writer = .init(&buffer);
            for (0..random.intRangeAtMost(usize, 1, 3)) |_| {
                const f = frame.samples[random.uintLessThan(usize, frame.samples.len)];
                try f.write(&w);
            }
            const n = mutate(random, &buffer, w.pos);
            const packet_type = ([_]packet.Type{ .initial, .zero_rtt, .handshake, .one_rtt, .one_rtt, .one_rtt })[random.uintLessThan(usize, 6)];
            var it = frame.Iterator.init(buffer[0..n], packet_type, random.enumValue(frame.Role)) catch {
                try testing.expectEqual(0, n);
                continue;
            };
            while (it.next() catch null) |f| {
                accepted += 1;
                if (f == .ack) {
                    var ranges = f.ack.ranges();
                    var below: u64 = types.packet_number_max + 1;
                    while (ranges.next()) |range| {
                        try testing.expect(range.smallest <= range.largest and range.largest < below);
                        below = range.smallest;
                    }
                }
                // What was accepted can be written and reads the same again.
                var again: [600]u8 = undefined;
                var out: varint.Writer = .init(&again);
                try f.write(&out);
                var second: frame.Iterator = try .init(out.written(), .one_rtt, .server);
                try testing.expectEqualDeep(f, (try second.next()).?);
            }
        }
        try testing.expect(accepted > iterations / 4);
    }
}

test "fuzz: transport parameters" {
    for (seeds) |seed| {
        var prng: std.Random.DefaultPrng = .init(seed);
        const random = prng.random();
        var original: [512]u8 = undefined;
        var w: varint.Writer = .init(&original);
        try transport_params.sample.encode(&w);
        var accepted: usize = 0;
        for (0..iterations) |_| {
            var buffer = original;
            const n = mutate(random, &buffer, w.pos);
            const p = transport_params.TransportParams.decode(buffer[0..n], .server) catch continue;
            accepted += 1;
            try testing.expect(p.max_udp_payload_size >= 1200 and p.ack_delay_exponent <= 20 and p.max_ack_delay < 1 << 14);
            try testing.expect(p.active_connection_id_limit >= 2 and p.initial_max_streams_bidi <= 1 << 60);
            var again: [512]u8 = undefined;
            var out: varint.Writer = .init(&again);
            try p.encode(&out);
            try testing.expectEqualDeep(p, try transport_params.TransportParams.decode(out.written(), .server));
        }
        try testing.expect(accepted > 0);
    }
}

test "fuzz: tokens" {
    var sealer: token.Sealer = .init("secret");
    defer sealer.deinit();
    const original: packet.ConnectionId = try .init("original");
    const valid = sealer.retry(@splat(1), 1, "address", "retry", original, 10);
    for (seeds) |seed| {
        var prng: std.Random.DefaultPrng = .init(seed);
        for (0..iterations / 10) |_| {
            var buffer: [128]u8 = undefined;
            buffer[0..valid.len].* = valid;
            const n = mutate(prng.random(), &buffer, valid.len);
            const unchanged = std.mem.eql(u8, &valid, buffer[0..n]);
            const result = sealer.verifyRetry(buffer[0..n], 1, "address", "retry", 10, 10);
            if (unchanged) _ = try result else try testing.expectError(error.InvalidToken, result);
        }
    }
}

test "fuzz: reassembly holds its limits, also when allocations fail" {
    for (seeds) |seed| {
        var prng: std.Random.DefaultPrng = .init(seed);
        const random = prng.random();
        var failing: testing.FailingAllocator = .init(testing.allocator, .{});
        const gpa = failing.allocator();
        const window = 32 * 1024;
        var r: reassembly.Reassembler = .init(window);
        defer r.deinit(gpa);
        var extent: reassembly.Extent = .{};
        const data: [1400]u8 = @splat(0x55);
        for (0..iterations) |_| {
            failing.fail_index = if (random.uintLessThan(u8, 8) == 0) failing.alloc_index else std.math.maxInt(usize);
            const offset = switch (random.uintLessThan(u8, 8)) {
                0 => random.uintAtMost(u64, varint.max - data.len),
                1 => r.offset,
                else => r.offset -| 500 + random.uintLessThan(u64, window + 1000),
            };
            const len = random.uintAtMost(usize, data.len);
            _ = extent.check(offset, len, random.boolean()) catch {};
            const before = r.offset;
            const fresh = r.insert(gpa, offset, data[0..len]) catch {
                try testing.expectEqual(before, r.offset);
                continue;
            };
            try testing.expect(fresh.len <= len);
            while (r.next()) |piece| {
                try testing.expectEqualSlices(u8, data[0..1], piece[0..1]);
                r.consume(gpa, piece.len);
            }
            try testing.expect(r.offset >= before);
            try testing.expect(r.blocks.items.len <= window / reassembly.block_length + 1);
        }
        // A block that a failed frame left behind counts, but not more than that.
        try testing.expect(failing.allocated_bytes - failing.freed_bytes <= window + 2 * reassembly.block_length);
    }
}

test "fuzz: received packet numbers" {
    for (seeds) |seed| {
        var prng: std.Random.DefaultPrng = .init(seed);
        const random = prng.random();
        var r: ack.Received = .{};
        var top: u64 = 0;
        var now: types.Instant = 0;
        for (0..iterations) |_| {
            now += random.uintLessThan(u64, 1_000_000);
            const pn = if (random.boolean()) top + random.uintLessThan(u64, 4) else top -| random.uintLessThan(u64, 200);
            if (!r.isDuplicate(pn)) {
                r.onPacket(pn, now, random.boolean(), random.enumValue(ack.Ecn), 25);
                try testing.expect(r.isDuplicate(pn));
                top = @max(top, pn);
            }
            if (random.uintLessThan(u8, 4) != 0) continue;
            var out: [300]u8 = undefined;
            var w: varint.Writer = .init(out[0..random.uintAtMost(usize, out.len)]);
            const largest = r.write(&w, now, 3) orelse {
                try testing.expectEqual(0, w.pos);
                continue;
            };
            try testing.expectEqual(top, largest);
            var it: frame.Iterator = try .init(w.written(), .one_rtt, .client);
            var ranges = (try it.next()).?.ack.ranges();
            while (ranges.next()) |range| {
                try testing.expect(r.isDuplicate(range.smallest) and r.isDuplicate(range.largest));
            }
            try testing.expect(try it.next() == null);
            r.onAckSent();
            if (random.boolean()) r.onAckAcked(largest);
        }
    }
}
