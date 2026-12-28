//! Variable-length integers (RFC 9000 Section 16) and the bounded cursors that
//! every other file reads and writes with.

const std = @import("std");
const assert = std.debug.assert;

pub const max: u64 = (1 << 62) - 1;

/// Octets that `value` takes in its shortest encoding.
pub fn length(value: u64) usize {
    assert(value <= max);
    if (value < 1 << 6) return 1;
    if (value < 1 << 14) return 2;
    if (value < 1 << 30) return 4;
    return 8;
}

pub const Reader = struct {
    bytes: []const u8,
    pos: usize = 0,

    pub const Error = error{Truncated};

    pub fn init(bytes: []const u8) Reader {
        return .{ .bytes = bytes };
    }

    pub fn remaining(r: *const Reader) usize {
        return r.bytes.len - r.pos;
    }

    pub fn rest(r: *const Reader) []const u8 {
        return r.bytes[r.pos..];
    }

    /// Consumes nothing when it fails.
    pub fn take(r: *Reader, n: u64) Error![]const u8 {
        if (n > r.remaining()) return error.Truncated;
        const start = r.pos;
        r.pos += @intCast(n);
        return r.bytes[start..r.pos];
    }

    pub fn array(r: *Reader, comptime n: usize) Error!*const [n]u8 {
        return (try r.take(n))[0..n];
    }

    pub fn byte(r: *Reader) Error!u8 {
        return (try r.take(1))[0];
    }

    pub fn int(r: *Reader, comptime T: type) Error!T {
        return std.mem.readInt(T, try r.array(@divExact(@bitSizeOf(T), 8)), .big);
    }

    pub fn varint(r: *Reader) Error!u64 {
        if (r.remaining() == 0) return error.Truncated;
        const n = @as(usize, 1) << @intCast(r.bytes[r.pos] >> 6);
        const encoded = try r.take(n);
        var value: u64 = encoded[0] & 0x3f;
        for (encoded[1..]) |b| value = value << 8 | b;
        return value;
    }
};

pub const Writer = struct {
    out: []u8,
    pos: usize = 0,

    pub const Error = error{NoSpaceLeft};

    pub fn init(out: []u8) Writer {
        return .{ .out = out };
    }

    pub fn remaining(w: *const Writer) usize {
        return w.out.len - w.pos;
    }

    pub fn written(w: *const Writer) []u8 {
        return w.out[0..w.pos];
    }

    /// Reserves `n` octets for the caller to fill.
    pub fn reserve(w: *Writer, n: usize) Error![]u8 {
        if (n > w.remaining()) return error.NoSpaceLeft;
        const start = w.pos;
        w.pos += n;
        return w.out[start..w.pos];
    }

    pub fn bytes(w: *Writer, data: []const u8) Error!void {
        @memcpy(try w.reserve(data.len), data);
    }

    pub fn byte(w: *Writer, value: u8) Error!void {
        (try w.reserve(1))[0] = value;
    }

    pub fn int(w: *Writer, comptime T: type, value: T) Error!void {
        const n = @divExact(@bitSizeOf(T), 8);
        std.mem.writeInt(T, (try w.reserve(n))[0..n], value, .big);
    }

    pub fn varint(w: *Writer, value: u64) Error!void {
        const n = length(value);
        put(try w.reserve(n), value);
    }

    /// Fills `out`, whose length must be a valid encoding length that fits.
    /// Longer encodings than necessary are allowed, except for frame types.
    pub fn put(out: []u8, value: u64) void {
        assert(length(value) <= out.len);
        const prefix: u8 = switch (out.len) {
            1 => 0x00,
            2 => 0x40,
            4 => 0x80,
            8 => 0xc0,
            else => unreachable,
        };
        var left = value;
        var i = out.len;
        while (i > 0) {
            i -= 1;
            out[i] = @truncate(left);
            left >>= 8;
        }
        out[0] |= prefix;
    }
};

test "RFC 9000 A.1 sample integers" {
    const samples = [_]struct { []const u8, u64 }{
        .{ "\xc2\x19\x7c\x5e\xff\x14\xe8\x8c", 151_288_809_941_952_652 },
        .{ "\x9d\x7f\x3e\x7d", 494_878_333 },
        .{ "\x7b\xbd", 15_293 },
        .{ "\x25", 37 },
    };
    for (samples) |sample| {
        var r: Reader = .init(sample[0]);
        try std.testing.expectEqual(sample[1], try r.varint());
        try std.testing.expectEqual(0, r.remaining());
        var out: [8]u8 = undefined;
        var w: Writer = .init(&out);
        try w.varint(sample[1]);
        try std.testing.expectEqualSlices(u8, sample[0], w.written());
        for (0..sample[0].len) |cut| {
            r = .init(sample[0][0..cut]);
            try std.testing.expectError(error.Truncated, r.varint());
            try std.testing.expectEqual(0, r.pos);
            w = .init(out[0..cut]);
            try std.testing.expectError(error.NoSpaceLeft, w.varint(sample[1]));
        }
    }
    var r: Reader = .init("\x40\x25");
    try std.testing.expectEqual(37, try r.varint());
}

test "integers round trip at every length boundary" {
    const boundaries = [_]u64{ 0, 1, 63, 64, 16383, 16384, (1 << 30) - 1, 1 << 30, max };
    for (boundaries) |value| {
        var out: [8]u8 = undefined;
        var w: Writer = .init(&out);
        try w.varint(value);
        try std.testing.expectEqual(length(value), w.pos);
        var r: Reader = .init(w.written());
        try std.testing.expectEqual(value, try r.varint());
        Writer.put(&out, value);
        r = .init(&out);
        try std.testing.expectEqual(value, try r.varint());
    }
}
