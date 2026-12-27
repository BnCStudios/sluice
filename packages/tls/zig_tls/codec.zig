//! Bounds-checked reading and writing of TLS presentation language.

const std = @import("std");
const types = @import("types.zig");

const Error = types.Error;

/// Every read past the end is `DecodeError`; nothing is ever clamped.
pub const Reader = struct {
    rest: []const u8,

    pub fn init(bytes: []const u8) Reader {
        return .{ .rest = bytes };
    }

    pub fn empty(r: *const Reader) bool {
        return r.rest.len == 0;
    }

    /// Fails on trailing bytes.
    pub fn finish(r: *const Reader) Error!void {
        if (r.rest.len != 0) return error.DecodeError;
    }

    pub fn take(r: *Reader, count: usize) Error![]const u8 {
        if (r.rest.len < count) return error.DecodeError;
        const out = r.rest[0..count];
        r.rest = r.rest[count..];
        return out;
    }

    pub fn array(r: *Reader, comptime count: usize) Error!*const [count]u8 {
        return (try r.take(count))[0..count];
    }

    pub fn int(r: *Reader, comptime T: type) Error!T {
        const count = @divExact(@typeInfo(T).int.bits, 8);
        return std.mem.readInt(T, try r.array(count), .big);
    }

    /// A vector whose length prefix is a `Length`, for example u8, u16 or u24.
    pub fn vector(r: *Reader, comptime Length: type) Error![]const u8 {
        const length = try r.int(Length);
        return r.take(length);
    }

    /// The same, but at least `min` bytes long.
    pub fn vectorMin(r: *Reader, comptime Length: type, min: usize) Error![]const u8 {
        const out = try r.vector(Length);
        if (out.len < min) return error.DecodeError;
        return out;
    }

    /// A non-empty vector of 16-bit values.
    pub fn list16(r: *Reader, comptime Length: type) Error!List16 {
        const bytes = try r.vectorMin(Length, 2);
        if (bytes.len % 2 != 0) return error.DecodeError;
        return .{ .bytes = bytes };
    }
};

/// A checked list of big-endian 16-bit values.
pub const List16 = struct {
    bytes: []const u8 = &.{},

    pub fn count(l: List16) usize {
        return l.bytes.len / 2;
    }

    pub fn at(l: List16, index: usize) u16 {
        return std.mem.readInt(u16, l.bytes[index * 2 ..][0..2], .big);
    }

    pub fn contains(l: List16, value: u16) bool {
        for (0..l.count()) |i| {
            if (l.at(i) == value) return true;
        }
        return false;
    }
};

/// A set of 16-bit code points. It keeps checks over long lists linear.
pub const Set16 = struct {
    bits: [65536 / 8]u8 = @splat(0),

    pub fn contains(s: *const Set16, value: u16) bool {
        return s.bits[value >> 3] & bit(value) != 0;
    }

    /// False if the value was already there.
    pub fn insert(s: *Set16, value: u16) bool {
        if (s.contains(value)) return false;
        s.bits[value >> 3] |= bit(value);
        return true;
    }

    fn bit(value: u16) u8 {
        return @as(u8, 1) << @as(u3, @truncate(value));
    }
};

/// Appends to a growing buffer. Lengths are patched in when a block closes.
pub const Writer = struct {
    gpa: std.mem.Allocator,
    list: std.ArrayList(u8) = .empty,

    pub fn init(gpa: std.mem.Allocator) Writer {
        return .{ .gpa = gpa };
    }

    pub fn deinit(w: *Writer) void {
        w.list.deinit(w.gpa);
        w.* = undefined;
    }

    /// For buffers that held secrets. Growing may leave old copies behind, so
    /// reserve the full size first.
    pub fn deinitSecret(w: *Writer) void {
        std.crypto.secureZero(u8, w.list.allocatedSlice());
        w.deinit();
    }

    pub fn written(w: *const Writer) []u8 {
        return w.list.items;
    }

    pub fn bytes(w: *Writer, data: []const u8) Error!void {
        try w.list.appendSlice(w.gpa, data);
    }

    pub fn int(w: *Writer, comptime T: type, value: T) Error!void {
        var buffer: [@divExact(@typeInfo(T).int.bits, 8)]u8 = undefined;
        std.mem.writeInt(T, &buffer, value, .big);
        try w.bytes(&buffer);
    }

    pub fn Block(comptime Length: type) type {
        return struct {
            start: usize,

            /// Fails with `InternalError` when the content does not fit.
            pub fn close(b: @This(), w: *Writer) Error!void {
                const size = @divExact(@typeInfo(Length).int.bits, 8);
                const length = std.math.cast(Length, w.list.items.len - b.start - size) orelse return error.InternalError;
                std.mem.writeInt(Length, w.list.items[b.start..][0..size], length, .big);
            }
        };
    }

    pub fn open(w: *Writer, comptime Length: type) Error!Block(Length) {
        const start = w.list.items.len;
        try w.int(Length, 0);
        return .{ .start = start };
    }

    pub fn vector(w: *Writer, comptime Length: type, data: []const u8) Error!void {
        const length = std.math.cast(Length, data.len) orelse return error.InternalError;
        try w.int(Length, length);
        try w.bytes(data);
    }
};

test "reader refuses short input and trailing bytes" {
    var r = Reader.init(&.{ 0, 3, 1, 2, 3, 9 });
    try std.testing.expectEqualSlices(u8, &.{ 1, 2, 3 }, try r.vector(u16));
    try std.testing.expectError(error.DecodeError, r.finish());
    try std.testing.expectError(error.DecodeError, r.int(u16));
    try std.testing.expectError(error.DecodeError, r.vector(u8));
    var odd = Reader.init(&.{ 0, 3, 1, 2, 3 });
    try std.testing.expectError(error.DecodeError, odd.list16(u16));
    var none = Reader.init(&.{ 0, 0 });
    try std.testing.expectError(error.DecodeError, none.list16(u16));
}

test "writer patches nested lengths and refuses an overlong block" {
    var w = Writer.init(std.testing.allocator);
    defer w.deinit();
    const outer = try w.open(u16);
    const inner = try w.open(u8);
    try w.bytes("abc");
    try inner.close(&w);
    try outer.close(&w);
    try std.testing.expectEqualSlices(u8, &.{ 0, 4, 3, 'a', 'b', 'c' }, w.written());
    const small = try w.open(u8);
    try w.bytes(&@as([256]u8, @splat(0)));
    try std.testing.expectError(error.InternalError, small.close(&w));
}
