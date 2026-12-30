//! Data that was given to a CRYPTO or a STREAM stream and that the peer has not
//! acknowledged yet.
//!
//! The octets are borrowed or copied. Borrowed ones must stay valid until
//! `onAcked` has passed them or the buffer is released. What is lost is sent
//! again by offset, in frames that need not match the ones that were lost.

const std = @import("std");
const assert = std.debug.assert;
const RangeSet = @import("range_set.zig").RangeSet;

const Allocator = std.mem.Allocator;

/// Pieces that may wait for an acknowledgment. Data in one piece of memory
/// counts once, however many packets it takes.
pub const chunks_max = 4096;
/// Runs of acknowledged data behind a gap, and runs of lost data.
const range_capacity = 32;

pub const SendBuffer = struct {
    /// Ascending and without gaps. Those before `head` are released.
    chunks: std.ArrayList(Chunk) = .empty,
    head: usize = 0,
    /// Everything below is acknowledged.
    base: u64 = 0,
    /// Everything below has been sent at least once.
    sent: u64 = 0,
    end: u64 = 0,
    /// Acknowledged data above `base`.
    acked: RangeSet(range_capacity) = .{},
    /// What to send again.
    lost: RangeSet(range_capacity) = .{},

    const Chunk = struct { offset: u64, bytes: []const u8, owned: bool };

    pub const Range = struct { offset: u64, len: usize };

    pub fn deinit(b: *SendBuffer, gpa: Allocator) void {
        b.release(gpa);
        b.* = undefined;
    }

    /// Forgets the data. The offsets stay.
    pub fn release(b: *SendBuffer, gpa: Allocator) void {
        for (b.chunks.items[b.head..]) |chunk| if (chunk.owned) gpa.free(chunk.bytes);
        b.chunks.clearAndFree(gpa);
        b.head = 0;
        b.lost = .{};
        b.acked = .{};
    }

    pub fn chunkCount(b: *const SendBuffer) usize {
        return b.chunks.items.len - b.head;
    }

    /// Makes room for `n` calls of `appendBorrowed`.
    pub fn reserve(b: *SendBuffer, gpa: Allocator, n: usize) error{OutOfMemory}!void {
        if (b.chunks.capacity - b.chunks.items.len >= n) return;
        if (b.head > 0) {
            const kept = b.chunkCount();
            @memmove(b.chunks.items[0..kept], b.chunks.items[b.head..]);
            b.chunks.shrinkRetainingCapacity(kept);
            b.head = 0;
        }
        // Keep half of the list free, so that moving it stays rare.
        try b.chunks.ensureTotalCapacity(gpa, 2 * b.chunks.items.len + n);
    }

    pub fn appendBorrowed(b: *SendBuffer, bytes: []const u8) void {
        if (bytes.len == 0) return;
        defer b.end += bytes.len;
        if (b.chunkCount() > 0) {
            const last = &b.chunks.items[b.chunks.items.len - 1];
            if (!last.owned and last.bytes.ptr + last.bytes.len == bytes.ptr) {
                last.bytes.len += bytes.len;
                return;
            }
        }
        b.chunks.appendAssumeCapacity(.{ .offset = b.end, .bytes = bytes, .owned = false });
    }

    pub fn appendCopy(b: *SendBuffer, gpa: Allocator, bytes: []const u8) error{OutOfMemory}!void {
        if (bytes.len == 0) return;
        try b.reserve(gpa, 1);
        const copy = try gpa.dupe(u8, bytes);
        b.chunks.appendAssumeCapacity(.{ .offset = b.end, .bytes = copy, .owned = true });
        b.end += bytes.len;
    }

    /// The next data to send again, or else for the first time.
    pub fn next(b: *const SendBuffer) ?Range {
        if (b.nextLost()) |range| return range;
        if (b.sent == b.end) return null;
        return .{ .offset = b.sent, .len = @intCast(b.end - b.sent) };
    }

    pub fn nextLost(b: *const SendBuffer) ?Range {
        if (b.lost.len == 0) return null;
        const range = b.lost.items[0];
        return .{ .offset = range.smallest, .len = @intCast(range.largest - range.smallest + 1) };
    }

    /// Copies data that is not acknowledged yet into a frame.
    pub fn read(b: *const SendBuffer, offset: u64, out: []u8) void {
        assert(offset >= b.base and offset + out.len <= b.end);
        if (out.len == 0) return;
        const chunks = b.chunks.items[b.head..];
        var low: usize = 0;
        var high = chunks.len;
        while (high - low > 1) {
            const middle = low + (high - low) / 2;
            if (chunks[middle].offset <= offset) low = middle else high = middle;
        }
        var done: usize = 0;
        while (done < out.len) : (low += 1) {
            const chunk = chunks[low];
            const rest = chunk.bytes[@intCast(offset + done - chunk.offset)..];
            const n = @min(rest.len, out.len - done);
            @memcpy(out[done..][0..n], rest[0..n]);
            done += n;
        }
    }

    pub fn onSent(b: *SendBuffer, offset: u64, len: usize) void {
        if (len == 0) return;
        b.lost.removeLoose(offset, offset + len - 1);
        b.sent = @max(b.sent, offset + len);
    }

    /// Returns by how much `base` moves up.
    pub fn onAcked(b: *SendBuffer, gpa: Allocator, offset: u64, len: usize) u64 {
        const end = offset + len;
        if (len == 0 or end <= b.base) return 0;
        if (offset > b.base) {
            if (b.acked.insert(offset, end - 1)) {
                b.lost.removeLoose(offset, end - 1);
            } else |_| {
                // It is sent again although the peer has it.
                b.lost.insertLoose(offset, end - 1);
            }
            return 0;
        }
        const before = b.base;
        b.base = end;
        while (b.acked.len > 0 and b.acked.items[0].smallest <= b.base) {
            b.base = @max(b.base, b.acked.removeFirst().largest + 1);
        }
        b.lost.removeBelow(b.base);
        while (b.head < b.chunks.items.len) : (b.head += 1) {
            const chunk = b.chunks.items[b.head];
            if (chunk.offset + chunk.bytes.len > b.base) break;
            if (chunk.owned) gpa.free(chunk.bytes);
        }
        if (b.head == b.chunks.items.len) {
            b.chunks.clearRetainingCapacity();
            b.head = 0;
        }
        return b.base - before;
    }

    /// Returns whether octets wait to be sent that did not before.
    pub fn onLost(b: *SendBuffer, offset: u64, len: usize) bool {
        const start = @max(offset, b.base);
        const end = @min(offset + len, b.sent);
        if (start >= end) return false;
        const before = b.waiting();
        b.lost.insertLoose(start, end - 1);
        for (b.acked.slice()) |range| {
            if (range.smallest >= end) break;
            if (range.largest >= start) b.lost.removeLoose(range.smallest, range.largest);
        }
        return b.waiting() > before;
    }

    fn waiting(b: *const SendBuffer) u64 {
        var n: u64 = 0;
        for (b.lost.slice()) |range| n += range.largest - range.smallest + 1;
        return n;
    }

    pub fn isInFlight(b: *const SendBuffer) bool {
        return b.base < b.sent;
    }

    /// Queues the oldest unacknowledged data for a probe.
    pub fn probe(b: *SendBuffer, limit: usize) void {
        _ = b.onLost(b.base, @intCast(@min(limit, b.sent - b.base)));
    }
};

const testing = std.testing;

test "data is borrowed until it is acknowledged, and lost data is sent again" {
    const gpa = testing.allocator;
    var b: SendBuffer = .{};
    defer b.deinit(gpa);
    const text = "The quick brown fox jumps over the lazy dog";
    try b.reserve(gpa, 3);
    b.appendBorrowed(text[0..10]);
    b.appendBorrowed(text[10..20]);
    try testing.expectEqual(1, b.chunkCount());
    try b.appendCopy(gpa, text[20..]);
    try testing.expectEqual(2, b.chunkCount());

    try testing.expectEqual(SendBuffer.Range{ .offset = 0, .len = text.len }, b.next().?);
    for (0..5) |i| b.onSent(i * 8, 8);
    b.onSent(40, text.len - 40);
    try testing.expectEqual(null, b.next());

    try testing.expectEqual(0, b.onAcked(gpa, 16, 8));
    try testing.expect(b.onLost(8, 24));
    try testing.expectEqual(SendBuffer.Range{ .offset = 8, .len = 8 }, b.next().?);
    var out: [16]u8 = undefined;
    b.read(8, &out);
    try testing.expectEqualStrings(text[8..24], &out);
    b.onSent(8, 8);
    try testing.expectEqual(SendBuffer.Range{ .offset = 24, .len = 8 }, b.next().?);
    // An acknowledgment of the original makes the repetition unnecessary.
    try testing.expectEqual(0, b.onAcked(gpa, 24, 8));
    try testing.expectEqual(null, b.next());

    try testing.expectEqual(8, b.onAcked(gpa, 0, 8));
    try testing.expectEqual(24, b.onAcked(gpa, 8, 8));
    try testing.expectEqual(1, b.chunkCount());
    try testing.expectEqual(0, b.onAcked(gpa, 0, 32));
    try testing.expectEqual(text.len - 32, b.onAcked(gpa, 32, text.len - 32));
    try testing.expectEqual(0, b.chunkCount());
    try testing.expect(!b.isInFlight());
}

test "random losses and acknowledgments deliver every octet" {
    const gpa = testing.allocator;
    var prng: std.Random.DefaultPrng = .init(11);
    const random = prng.random();
    var source: [6000]u8 = undefined;
    random.bytes(&source);
    for (0..60) |_| {
        var b: SendBuffer = .{};
        defer b.deinit(gpa);
        var received: [source.len]u8 = @splat(0);
        var has: std.StaticBitSet(source.len) = .empty;
        var flight: std.ArrayList(SendBuffer.Range) = .empty;
        defer flight.deinit(gpa);
        var released: u64 = 0;
        while (released < source.len) {
            if (b.end < source.len and random.boolean()) {
                const n = @min(random.uintAtMost(usize, 200), source.len - b.end);
                const piece = source[@intCast(b.end)..][0..n];
                if (random.boolean()) try b.appendCopy(gpa, piece) else {
                    try b.reserve(gpa, 1);
                    b.appendBorrowed(piece);
                }
            }
            if (b.next()) |range| {
                const n = random.intRangeAtMost(usize, 1, @min(range.len, 60));
                var out: [60]u8 = undefined;
                b.read(range.offset, out[0..n]);
                b.onSent(range.offset, n);
                try flight.append(gpa, .{ .offset = range.offset, .len = n });
                if (random.uintLessThan(u8, 4) > 0) {
                    @memcpy(received[@intCast(range.offset)..][0..n], out[0..n]);
                    has.setRangeValue(.{ .start = @intCast(range.offset), .end = @intCast(range.offset + n) }, true);
                }
            }
            if (flight.items.len > 0 and (b.next() == null or random.uintLessThan(u8, 3) == 0)) {
                const range = flight.swapRemove(random.uintLessThan(usize, flight.items.len));
                var all = true;
                for (0..range.len) |i| all = all and has.isSet(@intCast(range.offset + i));
                if (all) released += b.onAcked(gpa, range.offset, range.len) else _ = b.onLost(range.offset, range.len);
            }
            try testing.expectEqual(released, b.base);
        }
        try testing.expectEqualSlices(u8, &source, &received);
    }
}
