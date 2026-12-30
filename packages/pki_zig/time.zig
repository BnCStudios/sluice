//! UTCTime and GeneralizedTime as RFC 5280 section 4.1.2.5 profiles them:
//! whole seconds, UTC and a real calendar date.

const std = @import("std");
const der = @import("der.zig");

const Tag = der.Tag;

/// Seconds since 1970.
pub fn read(r: *der.Reader) der.Error!i64 {
    const element = try r.next();
    const text = element.value;
    const year: i64, const tail = switch (element.tag) {
        Tag.utc_time => blk: {
            if (text.len != 13) return error.Malformed;
            const yy: i64 = try digits(text[0..2]);
            break :blk .{ if (yy < 50) 2000 + yy else 1900 + yy, text[2..] };
        },
        Tag.generalized_time => blk: {
            if (text.len != 15) return error.Malformed;
            break :blk .{ try digits(text[0..4]), text[4..] };
        },
        else => return error.Malformed,
    };
    if (tail[10] != 'Z') return error.Malformed;
    const month = try digits(tail[0..2]);
    const day = try digits(tail[2..4]);
    if (month < 1 or month > 12 or day < 1 or day > daysIn(year, month)) return error.Malformed;
    const hour = try digits(tail[4..6]);
    const minute = try digits(tail[6..8]);
    const second = try digits(tail[8..10]);
    if (hour > 23 or minute > 59 or second > 59) return error.Malformed;
    return daysSinceEpoch(year, month, day) * 86400 + @as(i64, hour) * 3600 + @as(i64, minute) * 60 + second;
}

/// UTCTime through 2049 and GeneralizedTime from 2050 on.
pub fn write(w: *der.Writer, epoch: i64) (der.Writer.Error || error{InvalidTime})!void {
    const days = @divFloor(epoch, 86400);
    const seconds: u32 = @intCast(@mod(epoch, 86400));
    // From 1950, where UTCTime starts, to 9999, where four digits end.
    const first = daysSinceEpoch(1950, 1, 1);
    if (days < first or days >= daysSinceEpoch(10000, 1, 1)) return error.InvalidTime;
    var year: u16 = @intCast(1950 + @divFloor(days - first, 366));
    while (daysSinceEpoch(year + 1, 1, 1) <= days) year += 1;
    var month: u16 = 1;
    var day: u16 = @intCast(days - daysSinceEpoch(year, 1, 1));
    while (day >= daysIn(year, month)) : (month += 1) day -= daysIn(year, month);

    var buffer: [15]u8 = undefined;
    const text = std.fmt.bufPrint(&buffer, "{d:0>4}{d:0>2}{d:0>2}{d:0>2}{d:0>2}{d:0>2}Z", .{
        year, month, day + 1, seconds / 3600, seconds / 60 % 60, seconds % 60,
    }) catch unreachable;
    if (year < 2050) return w.element(Tag.utc_time, text[2..]);
    return w.element(Tag.generalized_time, text);
}

fn digits(text: []const u8) der.Error!u16 {
    var value: u16 = 0;
    for (text) |c| {
        if (c < '0' or c > '9') return error.Malformed;
        value = value * 10 + (c - '0');
    }
    return value;
}

fn daysIn(year: i64, month: u16) u16 {
    const leap = @mod(year, 4) == 0 and (@mod(year, 100) != 0 or @mod(year, 400) == 0);
    const lengths = [12]u16{ 31, if (leap) 29 else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    return lengths[month - 1];
}

/// Days from 1970-01-01, counting years from March so that a leap day is last.
fn daysSinceEpoch(year: i64, month: u16, day: u16) i64 {
    const y = if (month <= 2) year - 1 else year;
    const era = @divFloor(y, 400);
    const year_of_era = y - era * 400;
    const month_from_march: i64 = if (month > 2) month - 3 else month + 9;
    const day_of_year = @divFloor(153 * month_from_march + 2, 5) + day - 1;
    const day_of_era = year_of_era * 365 + @divFloor(year_of_era, 4) - @divFloor(year_of_era, 100) + day_of_year;
    return era * 146097 + day_of_era - 719468;
}

const testing = std.testing;

fn parse(tag: u8, text: []const u8) !i64 {
    var buffer: [40]u8 = undefined;
    var w: der.Writer = .init(&buffer);
    try w.element(tag, text);
    var r: der.Reader = .init(w.written());
    return read(&r);
}

test "certificate times are real UTC dates in whole seconds" {
    try testing.expectEqual(0, try parse(Tag.utc_time, "700101000000Z"));
    try testing.expectEqual(951782400, try parse(Tag.utc_time, "000229000000Z"));
    try testing.expectEqual(2524607999, try parse(Tag.utc_time, "491231235959Z"));
    try testing.expectEqual(-631152000, try parse(Tag.utc_time, "500101000000Z"));
    try testing.expectEqual(253402300799, try parse(Tag.generalized_time, "99991231235959Z"));
    const refused = [_][]const u8{
        "010229000000Z", "230431000000Z", "231301000000Z", "230001000000Z", "230100000000Z", "230101240000Z",
        "230101006000Z", "230101000060Z", "2301010000Z",   "230101000000",  "230101000000+", "23010100000 Z",
        "2301010000:0Z",
    };
    for (refused) |text| try testing.expectError(error.Malformed, parse(Tag.utc_time, text));
    for ([_][]const u8{ "21000229000000Z", "20230101000000.5Z", "230101000000Z" }) |text|
        try testing.expectError(error.Malformed, parse(Tag.generalized_time, text));
}

test "written times read back, on both sides of 2050" {
    var prng: std.Random.DefaultPrng = .init(5280);
    for (0..20_000) |i| {
        const fixed = [_]i64{ -631152000, -1, 0, 951782399, 951782400, 2524607999, 2524608000, 253402300799 };
        const epoch = if (i < fixed.len) fixed[i] else prng.random().intRangeAtMost(i64, -631152000, 253402300799);
        var buffer: [20]u8 = undefined;
        var w: der.Writer = .init(&buffer);
        try write(&w, epoch);
        try testing.expectEqual(@as(u8, if (epoch < 2524608000) Tag.utc_time else Tag.generalized_time), buffer[0]);
        var r: der.Reader = .init(w.written());
        try testing.expectEqual(epoch, try read(&r));
    }
    var buffer: [20]u8 = undefined;
    var w: der.Writer = .init(&buffer);
    for ([_]i64{ -631152001, 253402300800, std.math.maxInt(i64), std.math.minInt(i64) }) |epoch|
        try testing.expectError(error.InvalidTime, write(&w, epoch));
}
