//! A strict DER reader and a writer over caller-owned bytes. Nothing here
//! allocates or recurses, and a length is compared with the bytes that are
//! really there before it is used.

const std = @import("std");

pub const Error = error{Malformed};

/// Elements read and, in units of 16 bytes, names compared. Tests hold it
/// against the limits of a path search. Not counted outside of tests.
pub threadlocal var work: u64 = 0;

pub fn count(units: usize) void {
    if (@import("builtin").is_test) work += units;
}

pub const Tag = struct {
    pub const boolean = 0x01;
    pub const integer = 0x02;
    pub const bit_string = 0x03;
    pub const octet_string = 0x04;
    pub const null_value = 0x05;
    pub const object_identifier = 0x06;
    pub const utf8_string = 0x0c;
    pub const printable_string = 0x13;
    pub const ia5_string = 0x16;
    pub const utc_time = 0x17;
    pub const generalized_time = 0x18;
    pub const sequence = 0x30;
    pub const set = 0x31;

    /// `[n]` around a complete element, or of a constructed type.
    pub fn constructed(comptime n: u5) u8 {
        return 0xa0 | @as(u8, n);
    }

    /// `[n] IMPLICIT` of a primitive type.
    pub fn primitive(comptime n: u5) u8 {
        return 0x80 | @as(u8, n);
    }
};

pub const Element = struct {
    tag: u8,
    /// With the header.
    encoded: []const u8,
    value: []const u8,
};

/// Reads elements off the front. An element never reaches past `rest`, so a
/// reader of nested contents stays inside its parent.
pub const Reader = struct {
    rest: []const u8,

    pub fn init(bytes: []const u8) Reader {
        return .{ .rest = bytes };
    }

    /// Lengths are definite and minimal and at most 16 MiB; tags are one byte.
    pub fn next(r: *Reader) Error!Element {
        count(1);
        const bytes = r.rest;
        if (bytes.len < 2 or bytes[0] == 0 or bytes[0] & 0x1f == 0x1f) return error.Malformed;
        var header: usize = 2;
        var length: usize = bytes[1];
        if (length >= 0x80) {
            const size = length & 0x7f;
            if (size == 0 or size > 3 or size > bytes.len - header or bytes[header] == 0) return error.Malformed;
            length = 0;
            for (bytes[header..][0..size]) |byte| length = length << 8 | byte;
            if (length < 0x80) return error.Malformed;
            header += size;
        }
        if (length > bytes.len - header) return error.Malformed;
        const end = header + length;
        r.rest = bytes[end..];
        return .{ .tag = bytes[0], .encoded = bytes[0..end], .value = bytes[header..end] };
    }

    pub fn takeElement(r: *Reader, tag: u8) Error!Element {
        const element = try r.next();
        if (element.tag != tag) return error.Malformed;
        return element;
    }

    pub fn take(r: *Reader, tag: u8) Error![]const u8 {
        return (try r.takeElement(tag)).value;
    }

    pub fn peek(r: Reader, tag: u8) bool {
        return r.rest.len != 0 and r.rest[0] == tag;
    }

    pub fn optional(r: *Reader, tag: u8) Error!?[]const u8 {
        return if (r.peek(tag)) try r.take(tag) else null;
    }

    /// Contents of an element that holds others.
    pub fn enter(r: *Reader, tag: u8) Error!Reader {
        return .init(try r.take(tag));
    }

    pub fn isEmpty(r: Reader) bool {
        return r.rest.len == 0;
    }

    pub fn finish(r: Reader) Error!void {
        if (r.rest.len != 0) return error.Malformed;
    }

    pub fn oid(r: *Reader) Error![]const u8 {
        const value = try r.take(Tag.object_identifier);
        return if (isOid(value)) value else error.Malformed;
    }

    /// Magnitude of a minimally encoded INTEGER that is not negative, without
    /// a sign byte. Zero is the single byte 0.
    pub fn unsigned(r: *Reader, max_len: usize) Error![]const u8 {
        return unsignedDigits(try r.take(Tag.integer), max_len);
    }

    pub fn small(r: *Reader) Error!u32 {
        var n: u32 = 0;
        for (try r.unsigned(4)) |byte| n = n << 8 | byte;
        return n;
    }

    /// A BOOLEAN DEFAULT FALSE. DER leaves the default out, so one that is
    /// present has to be TRUE.
    pub fn flag(r: *Reader) Error!bool {
        const value = try r.optional(Tag.boolean) orelse return false;
        if (value.len != 1 or value[0] != 0xff) return error.Malformed;
        return true;
    }

    /// A BIT STRING of whole bytes.
    pub fn wholeBytes(r: *Reader) Error![]const u8 {
        const value = try r.take(Tag.bit_string);
        if (value.len == 0 or value[0] != 0) return error.Malformed;
        return value[1..];
    }
};

/// `Reader.unsigned` for the contents of an INTEGER.
pub fn unsignedDigits(value: []const u8, max_len: usize) Error![]const u8 {
    if (value.len == 0 or value[0] & 0x80 != 0) return error.Malformed;
    if (value.len > 1 and value[0] == 0 and value[1] & 0x80 == 0) return error.Malformed;
    const digits = if (value.len > 1 and value[0] == 0) value[1..] else value;
    return if (digits.len <= max_len) digits else error.Malformed;
}

/// True for the contents of an OBJECT IDENTIFIER, with minimal numbers.
pub fn isOid(value: []const u8) bool {
    if (value.len == 0 or value.len > 128) return false;
    var first = true;
    for (value) |byte| {
        if (first and byte == 0x80) return false;
        first = byte & 0x80 == 0;
    }
    return first;
}

/// Checks elements that are not used, with everything inside them. Refuses what
/// is nested more than 16 deep.
pub fn checkAll(contents: []const u8) Error!void {
    var open: [16]Reader = undefined;
    open[0] = .init(contents);
    var depth: usize = 1;
    while (depth > 0) {
        const r = &open[depth - 1];
        if (r.isEmpty()) {
            depth -= 1;
            continue;
        }
        const element = try r.next();
        if (element.tag & 0x20 == 0) continue;
        if (depth == open.len) return error.Malformed;
        open[depth] = .init(element.value);
        depth += 1;
    }
}

/// Contents of an element that must be all there is.
pub fn single(bytes: []const u8, tag: u8) Error![]const u8 {
    var r: Reader = .init(bytes);
    const value = try r.take(tag);
    try r.finish();
    return value;
}

/// Appends elements to a fixed buffer. `open` and `close` go around contents
/// whose length is not known yet.
pub const Writer = struct {
    buffer: []u8,
    len: usize = 0,

    pub const Error = error{NoSpaceLeft};

    pub fn init(buffer: []u8) Writer {
        return .{ .buffer = buffer };
    }

    pub fn written(w: *const Writer) []u8 {
        return w.buffer[0..w.len];
    }

    pub fn bytes(w: *Writer, data: []const u8) Writer.Error!void {
        if (data.len > w.buffer.len - w.len) return error.NoSpaceLeft;
        @memcpy(w.buffer[w.len..][0..data.len], data);
        w.len += data.len;
    }

    /// Returns where the contents start, for `close`.
    pub fn open(w: *Writer, tag: u8) Writer.Error!usize {
        try w.bytes(&.{ tag, 0 });
        return w.len;
    }

    pub fn close(w: *Writer, start: usize) Writer.Error!void {
        const length = w.len - start;
        if (length < 0x80) {
            w.buffer[start - 1] = @intCast(length);
            return;
        }
        if (length > 0xff_ffff) return error.NoSpaceLeft;
        const size: usize = if (length > 0xffff) 3 else if (length > 0xff) 2 else 1;
        if (size > w.buffer.len - w.len) return error.NoSpaceLeft;
        @memmove(w.buffer[start + size ..][0..length], w.buffer[start..][0..length]);
        w.buffer[start - 1] = 0x80 | @as(u8, @intCast(size));
        for (0..size) |i| w.buffer[start + i] = @truncate(length >> @intCast(8 * (size - 1 - i)));
        w.len += size;
    }

    pub fn element(w: *Writer, tag: u8, value: []const u8) Writer.Error!void {
        const start = try w.open(tag);
        try w.bytes(value);
        try w.close(start);
    }

    /// An INTEGER from its big-endian magnitude, with or without leading zeros.
    pub fn unsigned(w: *Writer, magnitude: []const u8) Writer.Error!void {
        const start = try w.open(Tag.integer);
        const first = std.mem.indexOfNone(u8, magnitude, "\x00") orelse magnitude.len;
        const digits = magnitude[first..];
        if (digits.len == 0 or digits[0] & 0x80 != 0) try w.bytes("\x00");
        try w.bytes(digits);
        try w.close(start);
    }

    pub fn wholeBytes(w: *Writer, data: []const u8) Writer.Error!void {
        const start = try w.open(Tag.bit_string);
        try w.bytes("\x00");
        try w.bytes(data);
        try w.close(start);
    }
};

const testing = std.testing;

test "DER lengths must be definite, minimal and inside the input" {
    const refused = [_][]const u8{
        "",                                         "\x30",                 "\x30\x80\x00\x00",
        "\x04\x81\x01\x00",                         "\x04\x82\x00\x80\x00", "\x04\x84\x00\x00\x00\x01\x00",
        "\x04\x05abcd",                             "\x04\x82\x01",         "\x00\x00",
        "\x1f\x01\x00",                             "\x04\xff\x00",         "\x04\x83\xff\xff\xff\x00",
        "\x04\x88\xff\xff\xff\xff\xff\xff\xff\xff",
    };
    for (refused) |bytes| {
        var r: Reader = .init(bytes);
        try testing.expectError(error.Malformed, r.next());
    }
    var r: Reader = .init("\x04\x02ab\x05\x00");
    try testing.expectEqualStrings("ab", try r.take(Tag.octet_string));
    try testing.expectError(error.Malformed, r.finish());
    try testing.expectEqual(0, (try r.take(Tag.null_value)).len);
    try r.finish();
}

test "INTEGER, BOOLEAN and OBJECT IDENTIFIER have one encoding" {
    for ([_][]const u8{ "\x02\x00", "\x02\x01\x80", "\x02\x02\x00\x7f", "\x02\x02\x00\x00" }) |bytes| {
        var r: Reader = .init(bytes);
        try testing.expectError(error.Malformed, r.unsigned(8));
    }
    var number: Reader = .init("\x02\x02\x00\x80");
    try testing.expectEqualSlices(u8, "\x80", try number.unsigned(1));
    for ([_][]const u8{ "\x01\x01\x00", "\x01\x01\x01", "\x01\x02\xff\xff" }) |bytes| {
        var r: Reader = .init(bytes);
        try testing.expectError(error.Malformed, r.flag());
    }
    for ([_][]const u8{ "\x06\x00", "\x06\x01\x80", "\x06\x02\x55\x80", "\x06\x03\x55\x80\x01" }) |bytes| {
        var r: Reader = .init(bytes);
        try testing.expectError(error.Malformed, r.oid());
    }
}

test "the writer makes minimal lengths that the reader accepts" {
    const contents: [70_000]u8 = @splat(7);
    const buffer = try testing.allocator.alloc(u8, 70_010);
    defer testing.allocator.free(buffer);
    for ([_]usize{ 0, 1, 127, 128, 255, 256, 65_535, 65_536, 70_000 }) |length| {
        var w: Writer = .init(buffer);
        const outer = try w.open(Tag.sequence);
        try w.element(Tag.octet_string, contents[0..length]);
        try w.close(outer);
        const value = try single(try single(w.written(), Tag.sequence), Tag.octet_string);
        try testing.expectEqualSlices(u8, contents[0..length], value);
        // One byte less never fits.
        var short: Writer = .init(buffer[0 .. w.len - 1]);
        const failed = blk: {
            const start = short.open(Tag.sequence) catch break :blk true;
            short.element(Tag.octet_string, contents[0..length]) catch break :blk true;
            short.close(start) catch break :blk true;
            break :blk false;
        };
        try testing.expect(failed);
    }
    var w: Writer = .init(buffer);
    try w.unsigned("\x00\x00\x80");
    try w.unsigned("\x00");
    try testing.expectEqualSlices(u8, "\x02\x02\x00\x80\x02\x01\x00", w.written());
}
