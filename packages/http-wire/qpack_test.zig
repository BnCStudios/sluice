const std = @import("std");
const huffman = @import("huffman.zig");
const prefix_coding = @import("prefix_coding.zig");
const qpack = @import("qpack.zig");
const testing = std.testing;
const Field = qpack.Field;

fn fromHex(comptime hex: []const u8) *const [hex.len / 2]u8 {
    return comptime blk: {
        @setEvalBranchQuota(10_000);
        var out: [hex.len / 2]u8 = undefined;
        _ = std.fmt.hexToBytes(&out, hex) catch unreachable;
        const result = out;
        break :blk &result;
    };
}

fn expectField(expected: Field, actual: Field) !void {
    try testing.expectEqualStrings(expected.name, actual.name);
    try testing.expectEqualStrings(expected.value, actual.value);
    try testing.expectEqual(expected.never_index, actual.never_index);
}

const LineError = qpack.DecodeError || error{Truncated};
const DecodedLine = struct { field: Field, len: usize };

fn decodeInSteps(in: []const u8, scratch: []u8, name_max: usize, step: usize) LineError!DecodedLine {
    var decoder: qpack.SectionDecoder = .{ .step = .start };
    var at: usize = 0;
    while (at < in.len) {
        const piece = in[at..@min(at + step, in.len)];
        var rest = piece;
        const field = try decoder.next(&rest, scratch, name_max);
        at += piece.len - rest.len;
        if (field) |found| return .{ .field = found, .len = at };
    }
    return error.Truncated;
}

/// Decodes the first line of `in`, whole and octet by octet, which must not
/// make a difference.
fn decodeLine(in: []const u8, scratch: []u8, name_max: usize) LineError!DecodedLine {
    var split_scratch: [16 * 1024]u8 = undefined;
    const split = decodeInSteps(in, split_scratch[0..scratch.len], name_max, 1);
    const whole = decodeInSteps(in, scratch, name_max, in.len);
    if (whole) |line| {
        const other = split catch |err| std.debug.panic("split: {t}", .{err});
        expectField(line.field, other.field) catch @panic("split field differs");
        testing.expectEqual(line.len, other.len) catch @panic("split length differs");
    } else |err| testing.expectError(err, split) catch @panic("split error differs");
    return whole;
}

/// Returns the length of the section prefix.
fn decodePrefix(in: []const u8) LineError!usize {
    var decoder: qpack.SectionDecoder = .{};
    for (0..in.len) |at| {
        var octet: []const u8 = in[at..][0..1];
        _ = try decoder.next(&octet, &.{}, 0);
        if (decoder.complete()) return at + 1;
    }
    return error.Truncated;
}

/// Decodes a line and checks that every shorter input only asks for more.
fn expectLine(line: []const u8, expected: Field) !void {
    var scratch: [512]u8 = undefined;
    for (0..line.len) |cut| try testing.expectError(error.Truncated, decodeLine(line[0..cut], &scratch, 128));
    const decoded = try decodeLine(line, &scratch, 128);
    try testing.expectEqual(line.len, decoded.len);
    try expectField(expected, decoded.field);
}

test "RFC 9204 Appendix B.1: literal field line with name reference" {
    const section = fromHex("0000510b2f696e6465782e68746d6c");
    const prefix_len = try decodePrefix(section);
    try testing.expectEqual(2, prefix_len);
    try expectLine(section[prefix_len..], .{ .name = ":path", .value = "/index.html" });
}

test "RFC 9204 Appendix B.2 to B.5: everything dynamic is refused" {
    // Field sections of B.2 and B.4.
    for ([_][]const u8{ fromHex("03811011"), fromHex("050080c181") }) |section| {
        try testing.expectError(error.DynamicReference, decodePrefix(section));
    }
    // Their lines are refused even behind a prefix that claims to need nothing.
    var scratch: [64]u8 = undefined;
    for ([_]u8{ 0x10, 0x11, 0x80, 0x81 }) |line| {
        try testing.expectError(error.DynamicReference, decodeLine(&.{line}, &scratch, 64));
    }
    try expectLine(fromHex("c1"), .{ .name = ":path", .value = "/" });

    for ([_][]const u8{
        // Set Dynamic Table Capacity=220, and the insertions of B.2.
        fromHex("3fbd01"),
        fromHex("c00f7777772e6578616d706c652e636f6d"),
        fromHex("c10c2f73616d706c652f70617468"),
        // B.3 Insert With Literal Name, B.4 Duplicate, B.5 Insert With Name Reference.
        fromHex("4a637573746f6d2d6b65790c637573746f6d2d76616c7565"),
        fromHex("02"),
        fromHex("810d637573746f6d2d76616c756532"),
    }) |instruction| {
        var stream: qpack.EncoderStream = .{};
        try testing.expectError(error.EncoderStreamError, stream.check(instruction));
    }
    // Section Acknowledgment of B.2 and Insert Count Increment of B.3.
    for ([_]u8{ 0x84, 0x01 }) |instruction| {
        var stream: qpack.DecoderStream = .{};
        try testing.expectError(error.DecoderStreamError, stream.check(&.{instruction}));
    }
    // Stream Cancellation of B.4 does not depend on the table.
    var stream: qpack.DecoderStream = .{};
    try testing.expectEqual(1, try stream.check(fromHex("48")));
}

test "the static table is that of RFC 9204 Appendix A" {
    try testing.expectEqual(99, qpack.static_table.len);
    // Spot checks at the ends and where names repeat.
    try expectField(.{ .name = ":authority", .value = "" }, qpack.static_table[0]);
    try expectField(.{ .name = ":method", .value = "CONNECT" }, qpack.static_table[15]);
    try expectField(.{ .name = ":status", .value = "103" }, qpack.static_table[24]);
    try expectField(.{ .name = "content-type", .value = "text/plain;charset=utf-8" }, qpack.static_table[54]);
    try expectField(.{ .name = ":status", .value = "500" }, qpack.static_table[71]);
    try expectField(.{ .name = "x-frame-options", .value = "sameorigin" }, qpack.static_table[98]);
    // Any other change shows here. The text comes from the RFC.
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    for (qpack.static_table) |field| for ([_][]const u8{ field.name, "\x00", field.value, "\n" }) |part| hash.update(part);
    try testing.expectEqualStrings(static_table_sha256, &std.fmt.bytesToHex(hash.finalResult(), .lower));
}

const static_table_sha256 = "9307b633418c79d57bfdf23f0108cda7f5744480633dc3e4d72c96bd740d2e90";

test "every static entry is one index, except credentials" {
    for (qpack.static_table, 0..) |field, index| {
        var line: [64]u8 = undefined;
        const len = qpack.encodeField(field, &line);
        // Credentials and short cookies must stay literals at every hop.
        const secret = std.mem.eql(u8, field.name, "authorization") or std.mem.eql(u8, field.name, "cookie");
        if (!secret) {
            const expected: []const u8 = if (index < 63) &.{0xc0 | @as(u8, @intCast(index))} else &.{ 0xff, @intCast(index - 63) };
            try testing.expectEqualSlices(u8, expected, line[0..len]);
        }
        try expectLine(line[0..len], .{ .name = field.name, .value = field.value, .never_index = secret });
    }
    var scratch: [64]u8 = undefined;
    for ([_][]const u8{ "\xff\x24", "\xff\xff\xff\x7f", "\x5f\x54\x00" }) |line| {
        try testing.expectError(error.InvalidIndex, decodeLine(line, &scratch, 64));
    }
    for ([_][]const u8{ "\xff\xff\xff\xff\xff\x7f", "\x5f\xff\xff\xff\xff\x7f", "\x27\xff\xff\xff\xff\xff\xff\xff\xff\xff\x7f" }) |line| {
        try testing.expectError(error.InvalidInteger, decodeLine(line, &scratch, 64));
    }
}

test "all static field line representations decode" {
    const cases = [_]struct { []const u8, Field }{
        // Indexed, static.
        .{ "\xd1", .{ .name = ":method", .value = "GET" } },
        // Literal with name reference: plain, never indexed, Huffman value, empty value.
        .{ "\x51\x02/a", .{ .name = ":path", .value = "/a" } },
        .{ "\x71\x02/a", .{ .name = ":path", .value = "/a", .never_index = true } },
        .{ "\x50\x8c\xf1\xe3\xc2\xe5\xf2\x3a\x6b\xa0\xab\x90\xf4\xff", .{ .name = ":authority", .value = "www.example.com" } },
        .{ "\x51\x00", .{ .name = ":path", .value = "" } },
        // Literal with literal name: plain, never indexed, Huffman name.
        .{ "\x23abc\x01d", .{ .name = "abc", .value = "d" } },
        .{ "\x33abc\x01d", .{ .name = "abc", .value = "d", .never_index = true } },
        .{ "\x2f\x01\x25\xa8\x49\xe9\x5b\xa9\x7d\x7f\x01v", .{ .name = "custom-key", .value = "v" } },
    };
    for (cases) |case| try expectLine(case[0], case[1]);
    var scratch: [64]u8 = undefined;
    // A dynamic name reference, in both its forms.
    for ([_]u8{ 0x40, 0x60, 0x4f, 0x00, 0x08, 0x1f }) |line| {
        try testing.expectError(error.DynamicReference, decodeLine(&.{ line, 0 }, &scratch, 64));
    }
    // Padding that is too long, and an encoded EOS.
    for ([_][]const u8{ "\x51\x82\x1f\xff", "\x51\x84\xff\xff\xff\xff" }) |line| {
        try testing.expectError(error.InvalidHuffman, decodeLine(line, &scratch, 64));
    }
}

test "the section prefix must not need the dynamic table" {
    for ([_]struct { []const u8, LineError!usize }{
        .{ "", error.Truncated },
        .{ "\x00", error.Truncated },
        .{ "\x00\x00", 2 },
        .{ "\x00\x00\xd1", 2 },
        // Without references the Base may be anything, but not negative.
        .{ "\x00\x01", 2 },
        .{ "\x00\x7f", error.Truncated },
        .{ "\x00\x7f\x05", 3 },
        .{ "\x00\x80", error.DynamicReference },
        .{ "\x01\x00", error.DynamicReference },
        .{ "\xff", error.Truncated },
        .{ "\xff\x00\x00", error.DynamicReference },
        .{ "\x00\x7f\xff\xff\xff\xff\xff\xff\xff\xff\xff\x7f", error.InvalidInteger },
    }) |case| try testing.expectEqual(case[1], decodePrefix(case[0]));
}

test "limits apply to announced lengths before the text arrives" {
    var scratch: [100]u8 = undefined;
    // A value one octet over the limit fails on its length alone.
    try testing.expectError(error.Truncated, decodeLine("\x51\x5f", &scratch, 10));
    try testing.expectError(error.FieldTooLarge, decodeLine("\x51\x60", &scratch, 10));
    // Names count as decoded, since only the encoding may expand.
    const name = "abcdefghijk";
    try testing.expectEqual(16, (try decodeLine("\x27\x03" ++ name[0..10] ++ "\x03xyz", &scratch, 10)).len);
    try testing.expectError(error.FieldTooLarge, decodeLine("\x27\x04" ++ name ++ "\x03xyz", &scratch, 10));
    try testing.expectError(error.FieldTooLarge, decodeLine("\x27\x22", &scratch, 10));
    // Name and value together, both from the wire and from the static table.
    var line: [128]u8 = @splat('a');
    line[0..2].* = .{ 0x23, 'n' };
    line[4] = 97;
    try testing.expectEqual(102, (try decodeLine(&line, &scratch, 10)).len);
    line[4] = 98;
    try testing.expectError(error.FieldTooLarge, decodeLine(&line, &scratch, 10));
    line[0..2].* = .{ 0x51, 95 };
    try testing.expectEqual(97, (try decodeLine(&line, &scratch, 10)).len);
    line[1] = 96;
    try testing.expectError(error.FieldTooLarge, decodeLine(&line, &scratch, 10));
    // Huffman text that expands over the limit: '0' takes five bits.
    var coded: [64]u8 = @splat(0);
    coded[0..2].* = .{ 0x50, 0x80 | 60 };
    try testing.expectError(error.FieldTooLarge, decodeLine(&coded, scratch[0..90], 10));
}

test "static text counts against the limits like any other" {
    var scratch: [64]u8 = undefined;
    for ([_]struct { []const u8, usize, usize, bool }{
        // ":method: GET" as an index.
        .{ "\xd1", 7, 10, true },
        .{ "\xd1", 6, 10, false },
        .{ "\xd1", 7, 9, false },
        // "x-frame-options: deny" as an index and as a name reference.
        .{ "\xff\x22", 15, 19, true },
        .{ "\xff\x22", 10, 64, false },
        .{ "\xff\x22", 15, 18, false },
        .{ "\x5f\x52\x00", 15, 15, true },
        .{ "\x5f\x52\x00", 14, 64, false },
        .{ "\x5f\x52\x00", 15, 14, false },
    }) |case| {
        const line = decodeLine(case[0], scratch[0..case[2]], case[1]);
        if (case[3]) try testing.expectEqual(case[0].len, (try line).len) else try testing.expectError(error.FieldTooLarge, line);
    }
}

test "Huffman text is limited by its decoded length" {
    const value_max = 10_000;
    var scratch: [":path".len + value_max]u8 = undefined;
    var wire: [60_000]u8 = undefined;
    // An octet that takes 20 bits makes the encoding longer than the limit.
    const text: [value_max + 1]u8 = @splat(0x80);
    for ([_]usize{ value_max, value_max + 1 }) |text_len| {
        const len = huffmanValue(text[0..text_len], &wire);
        try testing.expect(len > 2 * value_max);
        const line = decodeLine(wire[0..len], &scratch, 64);
        if (text_len > value_max) {
            try testing.expectError(error.FieldTooLarge, line);
        } else try expectField(.{ .name = ":path", .value = text[0..text_len] }, (try line).field);
    }
    // The longest codes have 30 bits. No more octets than that can be needed.
    const name: [8]u8 = @splat('\n');
    wire[0..2].* = .{ 0x2f, 30 - 7 };
    try testing.expectEqual(30, huffman.encode(&name, wire[2..]).len);
    wire[32] = 0;
    try testing.expectEqualStrings(&name, (try decodeLine(wire[0..33], &scratch, 8)).field.name);
    try testing.expectError(error.FieldTooLarge, decodeLine(wire[0..33], &scratch, 7));
    try testing.expectError(error.FieldTooLarge, decodeLine("\x2f\x18", &scratch, 8));

    // Text of five-bit codes passes the limit early, and decoding stops there.
    const zeros: [value_max * 2]u8 = @splat('0');
    const len = huffmanValue(&zeros, &wire);
    var decoder: qpack.SectionDecoder = .{ .step = .start };
    var rest: []const u8 = wire[0..len];
    try testing.expectError(error.FieldTooLarge, decoder.next(&rest, &scratch, 64));
    // One piece of 64 octets holds at most 102 symbols.
    try testing.expect(decoder.text.len > value_max and decoder.text.len <= value_max + 102);

    // Whichever comes first, the limit or an encoded EOS, decides.
    try testing.expectError(error.InvalidHuffman, decodeLine("\x51\x85\x00\xff\xff\xff\xff", scratch[0..9], 64));
    try testing.expectError(error.FieldTooLarge, decodeLine("\x51\x88\x00\x00\x00\x00\xff\xff\xff\xff", scratch[0..9], 64));
}

/// Writes ":path" with this value, Huffman coded in any case.
fn huffmanValue(value: []const u8, out: []u8) usize {
    const len = prefix_coding.encodeInt(u32, 7, 0x80, @intCast(huffman.encodedLen(value)), out[1..]);
    out[0] = 0x51;
    return 1 + len + huffman.encode(value, out[1 + len ..]).len;
}

test "encoder stream instructions" {
    var good: qpack.EncoderStream = .{};
    try testing.expectEqual(0, try good.check(""));
    try testing.expectEqual(3, try good.check("\x20\x20\x20"));
    for (0..256) |octet| {
        var stream: qpack.EncoderStream = .{};
        const result = stream.check(&.{@intCast(octet)});
        switch (octet) {
            0x20 => try testing.expectEqual(1, try result),
            // A capacity of at least 31, whose integer goes on.
            0x3f => {
                _ = try result;
                try testing.expectError(error.EncoderStreamError, stream.check("\x00"));
            },
            else => try testing.expectError(error.EncoderStreamError, result),
        }
    }
}

test "decoder stream instructions may be cut anywhere" {
    // Cancellations of streams 0, 62, 63 and 4 611 686 018 427 387 903.
    const wire = "\x40\x7e\x7f\x00\x7f\xc0\xff\xff\xff\xff\xff\xff\xff\x3f";
    for (0..wire.len + 1) |cut| {
        var stream: qpack.DecoderStream = .{};
        const first = try stream.check(wire[0..cut]);
        try testing.expectEqual(4, first + try stream.check(wire[cut..]));
    }
    for ([_][]const u8{
        "\x80",     "\xff",                                     "\x00",                              "\x01", "\x3f",
        "\x40\x01",
        // Stream numbers above 2^62 - 1, and endless ones.
        "\x7f\xc1\xff\xff\xff\xff\xff\xff\xff\x3f", "\x7f" ++ @as([16]u8, @splat(0x80)),
    }) |bad| {
        var stream: qpack.DecoderStream = .{};
        try testing.expectError(error.DecoderStreamError, stream.check(bad));
    }
}

const names = [_][]const u8{ ":path", "accept", "authorization", "content-type", "cookie", "x", "x-custom-name", ":status" };

test "random fields round trip, in lowercase and in any bytes" {
    var prng = std.Random.DefaultPrng.init(0x9204);
    const random = prng.random();
    for (0..4000) |_| {
        var text: [200]u8 = undefined;
        const value = text[0..random.uintAtMost(usize, text.len)];
        for (value) |*octet| octet.* = if (random.boolean()) random.intRangeAtMost(u8, ' ', '~') else random.int(u8);
        const field: Field = .{
            .name = names[random.uintLessThan(usize, names.len)],
            .value = if (random.uintLessThan(u8, 8) == 0) "" else value,
            .never_index = random.uintLessThan(u8, 8) == 0,
        };
        var line: [512]u8 = undefined;
        const len = qpack.encodeField(field, &line);
        try testing.expect(len <= qpack.encodedLenMax(field));
        var scratch: [512]u8 = undefined;
        const decoded = try decodeLine(line[0..len], &scratch, 64);
        try testing.expectEqual(len, decoded.len);
        try testing.expectEqualStrings(field.name, decoded.field.name);
        try testing.expectEqualStrings(field.value, decoded.field.value);
        if (field.never_index or std.mem.eql(u8, field.name, "authorization")) try testing.expect(decoded.field.never_index);
    }
}

test "random input never reads or writes out of bounds" {
    var prng = std.Random.DefaultPrng.init(0x5146);
    const random = prng.random();
    for (0..50_000) |_| {
        var in: [48]u8 = undefined;
        random.bytes(&in);
        // Short strings make whole lines likely.
        for (in[1..8]) |*octet| octet.* &= 0x8f;
        const bytes = in[0..random.uintAtMost(usize, in.len)];
        var scratch: [32]u8 = undefined;
        if (decodeLine(bytes, &scratch, 16)) |decoded| {
            try testing.expect(decoded.len <= bytes.len);
            try testing.expect(decoded.field.name.len <= 16);
            try testing.expect(decoded.field.name.len + decoded.field.value.len <= scratch.len);
        } else |_| {}
    }
}
