//! Puts CRYPTO and STREAM data in order.
//!
//! Data that arrives in order passes through without a copy or an allocation.
//! Data behind a gap is kept in blocks of a fixed size that are allocated when
//! data for them arrives, so memory never follows an offset that a peer merely
//! names. The window limits the blocks, and `range_capacity` the gaps.

const std = @import("std");
const assert = std.debug.assert;
const varint = @import("varint.zig");
const RangeSet = @import("range_set.zig").RangeSet;

const Allocator = std.mem.Allocator;

pub const block_length = 4096;
/// Separate runs of data that may wait for the gaps between them.
pub const range_capacity = 64;
/// CRYPTO data that is kept out of order at each level. RFC 9000 Section 7.5
/// asks for at least 4096 octets.
pub const crypto_window = 64 * 1024;

pub const Reassembler = struct {
    /// Everything below has been delivered.
    offset: u64 = 0,
    /// Data may lie up to this far above `offset`.
    window: u64,
    /// Received data above `offset`.
    ranges: RangeSet(range_capacity) = .{},
    /// Ascending by index. A block covers `index * block_length` and up.
    blocks: std.ArrayList(Block) = .empty,

    const Block = struct { index: u64, bytes: *[block_length]u8 };

    pub const Error = error{
        OutOfMemory,
        /// The data ends above the window.
        WindowExceeded,
        /// There are too many gaps. Nothing of the frame was kept.
        TooManyRanges,
    };

    pub fn init(window: u64) Reassembler {
        return .{ .window = window };
    }

    pub fn deinit(r: *Reassembler, gpa: Allocator) void {
        for (r.blocks.items) |block| gpa.destroy(block.bytes);
        r.blocks.deinit(gpa);
        r.* = undefined;
    }

    /// Takes the data of one frame. If it continues what was delivered, the new
    /// part of it is returned and counts as delivered. The caller then drains
    /// `next`. Otherwise the data is kept, or on an error nothing of it.
    pub fn insert(r: *Reassembler, gpa: Allocator, offset: u64, data: []const u8) Error![]const u8 {
        assert(offset <= varint.max and data.len <= varint.max - offset);
        const end = offset + data.len;
        if (end <= r.offset) return "";
        if (offset <= r.offset) {
            // Data of any length that is in order takes no room.
            const fresh = data[@intCast(r.offset - offset)..];
            r.advance(gpa, end);
            return fresh;
        }
        if (end - r.offset > r.window) return error.WindowExceeded;
        if (data.len == 0) return "";
        try r.keep(gpa, offset, data);
        return "";
    }

    fn keep(r: *Reassembler, gpa: Allocator, offset: u64, data: []const u8) Error!void {
        const end = offset + data.len;
        const before = r.ranges;
        r.ranges.insert(offset, end - 1) catch return error.TooManyRanges;
        errdefer r.ranges = before;
        // Blocks that stay behind after a failure are used later or freed.
        var index = offset / block_length;
        while (index <= (end - 1) / block_length) : (index += 1) try r.ensureBlock(gpa, index);
        var at = offset;
        while (at < end) {
            const block = r.findBlock(at / block_length).?;
            const start: usize = @intCast(at % block_length);
            const n: usize = @intCast(@min(block_length - start, end - at));
            // Data that arrives twice must be the same (RFC 9000 Section 2.2).
            // If it is not, the copy that came last counts.
            @memcpy(block.bytes[start..][0..n], data[@intCast(at - offset)..][0..n]);
            at += n;
        }
    }

    fn position(r: *const Reassembler, index: u64) usize {
        var i = r.blocks.items.len;
        while (i > 0 and r.blocks.items[i - 1].index >= index) i -= 1;
        return i;
    }

    fn findBlock(r: *const Reassembler, index: u64) ?Block {
        const i = r.position(index);
        if (i == r.blocks.items.len or r.blocks.items[i].index != index) return null;
        return r.blocks.items[i];
    }

    fn ensureBlock(r: *Reassembler, gpa: Allocator, index: u64) error{OutOfMemory}!void {
        const i = r.position(index);
        if (i < r.blocks.items.len and r.blocks.items[i].index == index) return;
        try r.blocks.ensureUnusedCapacity(gpa, 1);
        const bytes = try gpa.create([block_length]u8);
        r.blocks.insertAssumeCapacity(i, .{ .index = index, .bytes = bytes });
    }

    /// The next piece of kept data that is in order now, or null. It is valid
    /// until `consume`, which has to follow.
    pub fn next(r: *const Reassembler) ?[]const u8 {
        if (r.ranges.len == 0 or r.ranges.items[0].smallest > r.offset) return null;
        const end = r.ranges.items[0].largest + 1;
        const block = r.findBlock(r.offset / block_length).?;
        const start: usize = @intCast(r.offset % block_length);
        const n: usize = @intCast(@min(block_length - start, end - r.offset));
        return block.bytes[start..][0..n];
    }

    pub fn consume(r: *Reassembler, gpa: Allocator, n: usize) void {
        r.advance(gpa, r.offset + n);
    }

    fn advance(r: *Reassembler, gpa: Allocator, offset: u64) void {
        assert(offset >= r.offset);
        r.offset = offset;
        r.ranges.removeBelow(offset);
        // Keep the block that holds `offset` only while there is data in it.
        const keep_from = if (r.ranges.len == 0) std.math.maxInt(u64) else r.ranges.items[0].smallest / block_length;
        var freed: usize = 0;
        while (freed < r.blocks.items.len and r.blocks.items[freed].index < keep_from) : (freed += 1) {
            gpa.destroy(r.blocks.items[freed].bytes);
        }
        if (freed > 0) r.blocks.replaceRangeAssumeCapacity(0, freed, &.{});
    }
};

/// How far a stream reaches and where it ends (RFC 9000 Section 4.5).
pub const Extent = struct {
    /// One above the highest octet that was received or announced.
    end: u64 = 0,
    final: ?u64 = null,

    pub const Error = error{ FinalSizeError, FrameEncodingError };

    /// Checks a frame that covers `length` octets from `offset`. A RESET_STREAM
    /// frame is `offset` = its final size, no octets and `fin`. Returns by how
    /// much `end` grows. `commit` applies it, once flow control allows it.
    pub fn check(e: *const Extent, offset: u64, length: u64, fin: bool) Error!u64 {
        if (offset > varint.max or length > varint.max - offset) return error.FrameEncodingError;
        const end = offset + length;
        if (e.final) |final| {
            if (end > final or (fin and end != final)) return error.FinalSizeError;
        } else if (fin and end < e.end) return error.FinalSizeError;
        return end -| e.end;
    }

    pub fn commit(e: *Extent, offset: u64, length: u64, fin: bool) void {
        e.end = @max(e.end, offset + length);
        if (fin) e.final = offset + length;
    }
};

const testing = std.testing;

test "data in order takes no memory" {
    var r: Reassembler = .init(100);
    defer r.deinit(testing.failing_allocator);
    try testing.expectEqualStrings("abc", try r.insert(testing.failing_allocator, 0, "abc"));
    try testing.expectEqualStrings("de", try r.insert(testing.failing_allocator, 1, "bcde"));
    try testing.expectEqualStrings("", try r.insert(testing.failing_allocator, 0, "abc"));
    try testing.expectEqualStrings("", try r.insert(testing.failing_allocator, 5, ""));
    try testing.expect(r.next() == null);
    // Longer than the window, but in order.
    const long: [500]u8 = @splat('x');
    try testing.expectEqual(500, (try r.insert(testing.failing_allocator, 5, &long)).len);
    try testing.expectEqual(505, r.offset);
}

test "windows and gaps are limited" {
    const gpa = testing.allocator;
    var r: Reassembler = .init(3 * block_length);
    defer r.deinit(gpa);
    _ = try r.insert(gpa, 0, "0123456789");
    try testing.expectError(error.WindowExceeded, r.insert(gpa, 10 + 3 * block_length, "x"));
    try testing.expectError(error.WindowExceeded, r.insert(gpa, varint.max - 1, "x"));
    _ = try r.insert(gpa, 9 + 3 * block_length, "x");
    try testing.expectEqual(1, r.blocks.items.len);
    for (1..range_capacity) |i| _ = try r.insert(gpa, 10 + i * 2, "y");
    try testing.expectError(error.TooManyRanges, r.insert(gpa, 11 + range_capacity * 2, "z"));
    try testing.expectEqual(range_capacity, r.ranges.len);
    // Data that joins ranges or is in order is still taken.
    _ = try r.insert(gpa, 13, "z");
    _ = try r.insert(gpa, 11 + range_capacity * 2, "z");
    try testing.expectEqualStrings("w", try r.insert(gpa, 10, "w"));
}

test "random frames of a stream come out as the stream" {
    var prng: std.Random.DefaultPrng = .init(0xda7a);
    const random = prng.random();
    var stream: [5 * block_length]u8 = undefined;
    random.bytes(&stream);
    for (0..300) |_| {
        var failing: testing.FailingAllocator = .init(testing.allocator, .{});
        const gpa = failing.allocator();
        var r: Reassembler = .init(2 * block_length);
        defer r.deinit(gpa);
        var out: usize = 0;
        while (out < stream.len) {
            // Every now and then an allocation fails, and the frame comes again.
            failing.fail_index = if (random.uintLessThan(u8, 4) == 0) failing.alloc_index else std.math.maxInt(usize);
            const low = out -| 300;
            const start = random.intRangeLessThan(usize, low, @min(out + 2 * block_length, stream.len));
            const len = random.uintAtMost(usize, @min(1400, stream.len - start));
            const fresh = r.insert(gpa, start, stream[start..][0..len]) catch |err| {
                try testing.expect(err != error.OutOfMemory or failing.has_induced_failure);
                if (err == error.TooManyRanges) {
                    const direct = try r.insert(gpa, out, stream[out..][0..1]);
                    try testing.expectEqualSlices(u8, stream[out..][0..1], direct);
                    out += 1;
                }
                continue;
            };
            try testing.expectEqualSlices(u8, stream[out..][0..fresh.len], fresh);
            out += fresh.len;
            while (r.next()) |piece| {
                const n = random.intRangeAtMost(usize, 1, piece.len);
                try testing.expectEqualSlices(u8, stream[out..][0..n], piece[0..n]);
                out += n;
                r.consume(gpa, n);
            }
            try testing.expectEqual(out, r.offset);
            try testing.expect(r.blocks.items.len <= 3);
            if (fresh.len > 0 and r.ranges.len == 0) try testing.expectEqual(0, r.blocks.items.len);
        }
    }
}

test "final sizes do not change and are not exceeded" {
    var e: Extent = .{};
    try testing.expectEqual(10, try e.check(0, 10, false));
    e.commit(0, 10, false);
    try testing.expectEqual(0, try e.check(3, 5, false));
    // The end cannot be below what has arrived.
    try testing.expectError(error.FinalSizeError, e.check(3, 5, true));
    try testing.expectError(error.FinalSizeError, e.check(9, 0, true));
    try testing.expectEqual(0, try e.check(10, 0, true));
    try testing.expectEqual(5, try e.check(12, 3, true));
    e.commit(12, 3, true);
    try testing.expectEqual(0, try e.check(12, 3, true));
    try testing.expectEqual(0, try e.check(0, 15, false));
    try testing.expectError(error.FinalSizeError, e.check(0, 16, false));
    try testing.expectError(error.FinalSizeError, e.check(16, 0, true));
    try testing.expectError(error.FinalSizeError, e.check(14, 0, true));
    try testing.expectError(error.FrameEncodingError, e.check(varint.max, 1, false));
    try testing.expectError(error.FrameEncodingError, e.check(1, varint.max, false));
}
