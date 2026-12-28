//! A sorted set of integers kept as inclusive ranges in fixed storage. Received
//! packet numbers and out-of-order stream data both use it.

const std = @import("std");
const assert = std.debug.assert;

pub const Range = @import("types.zig").PacketRange;

pub fn RangeSet(comptime capacity: usize) type {
    return struct {
        /// Ascending, and never adjacent to each other.
        items: [capacity]Range = undefined,
        len: usize = 0,

        const Self = @This();

        pub fn slice(s: *const Self) []const Range {
            return s.items[0..s.len];
        }

        /// The index of the first range that ends at `value` or later.
        fn find(s: *const Self, value: u64) usize {
            // New values are nearly always at the end.
            if (s.len == 0 or s.items[s.len - 1].largest < value) return s.len;
            var low: usize = 0;
            var high = s.len - 1;
            while (low < high) {
                const middle = low + (high - low) / 2;
                if (s.items[middle].largest < value) low = middle + 1 else high = middle;
            }
            return low;
        }

        pub fn contains(s: *const Self, value: u64) bool {
            const i = s.find(value);
            return i < s.len and s.items[i].smallest <= value;
        }

        /// Adds a range and joins it with those it touches. Fails without a
        /// change if that needs one more range than there is room for.
        pub fn insert(s: *Self, smallest: u64, largest: u64) error{Full}!void {
            assert(smallest <= largest and largest < std.math.maxInt(u64));
            // From the first range that touches the new one ...
            const first = s.find(smallest -| 1);
            // ... up to the first one behind it.
            var end = first;
            while (end < s.len and s.items[end].smallest <= largest + 1) end += 1;
            if (first == end) {
                if (s.len == capacity) return error.Full;
                @memmove(s.items[first + 1 .. s.len + 1], s.items[first..s.len]);
                s.items[first] = .{ .smallest = smallest, .largest = largest };
                s.len += 1;
                return;
            }
            const joined: Range = .{
                .smallest = @min(smallest, s.items[first].smallest),
                .largest = @max(largest, s.items[end - 1].largest),
            };
            s.items[first] = joined;
            s.removeFrom(first + 1, end);
        }

        fn removeFrom(s: *Self, start: usize, end: usize) void {
            const kept = s.len - end;
            @memmove(s.items[start .. start + kept], s.items[end..s.len]);
            s.len = start + kept;
        }

        /// Like `insert`, but without room it joins the range to its nearer
        /// neighbor. The set then also covers what lies between them.
        pub fn insertLoose(s: *Self, smallest: u64, largest: u64) void {
            s.insert(smallest, largest) catch {
                const i = s.find(smallest);
                const below = if (i > 0) smallest - s.items[i - 1].largest else std.math.maxInt(u64);
                const above = if (i < s.len) s.items[i].smallest - largest else std.math.maxInt(u64);
                if (below <= above) s.items[i - 1].largest = largest else s.items[i].smallest = smallest;
            };
        }

        /// Removes a range. If that would split a range and there is no room
        /// for the second part, that range stays whole.
        pub fn removeLoose(s: *Self, smallest: u64, largest: u64) void {
            assert(smallest <= largest);
            const i = s.find(smallest);
            if (i == s.len) return;
            var end = i;
            var first = i;
            const range = s.items[i];
            if (range.smallest < smallest) {
                if (range.largest > largest) {
                    if (s.len == capacity) return;
                    @memmove(s.items[i + 1 .. s.len + 1], s.items[i..s.len]);
                    s.len += 1;
                    s.items[i].largest = smallest - 1;
                    s.items[i + 1].smallest = largest + 1;
                    return;
                }
                s.items[i].largest = smallest - 1;
                first += 1;
                end += 1;
            }
            while (end < s.len and s.items[end].largest <= largest) end += 1;
            s.removeFrom(first, end);
            if (first < s.len and s.items[first].smallest <= largest) s.items[first].smallest = largest + 1;
        }

        /// Removes the lowest range.
        pub fn removeFirst(s: *Self) Range {
            const first = s.items[0];
            s.removeFrom(0, 1);
            return first;
        }

        /// Removes every value below `limit`.
        pub fn removeBelow(s: *Self, limit: u64) void {
            const i = s.find(limit);
            s.removeFrom(0, i);
            if (s.len > 0) s.items[0].smallest = @max(s.items[0].smallest, limit);
        }
    };
}

test "ranges agree with a plain set of flags" {
    var prng: std.Random.DefaultPrng = .init(0x5eed);
    const random = prng.random();
    for (0..200) |_| {
        var set: RangeSet(8) = .{};
        var flags: [64]bool = @splat(false);
        for (0..60) |_| {
            if (random.uintLessThan(u8, 10) == 0) {
                const limit = random.uintLessThan(u64, 64);
                set.removeBelow(limit);
                @memset(flags[0..@intCast(limit)], false);
            } else {
                const smallest = random.uintLessThan(u64, 64);
                const largest: u64 = @min(63, smallest + random.uintLessThan(u64, 6));
                const before = set;
                if (set.insert(smallest, largest)) {
                    @memset(flags[@intCast(smallest)..@intCast(largest + 1)], true);
                } else |_| {
                    try std.testing.expectEqual(8, set.len);
                    try std.testing.expectEqualSlices(Range, before.slice(), set.slice());
                }
            }
            for (flags, 0..) |flag, value| try std.testing.expectEqual(flag, set.contains(value));
            for (set.slice(), 0..) |range, i| {
                try std.testing.expect(range.smallest <= range.largest);
                if (i > 0) try std.testing.expect(set.items[i - 1].largest + 1 < range.smallest);
            }
        }
    }
}

test "loose operations never forget what they should cover" {
    var prng: std.Random.DefaultPrng = .init(7);
    const random = prng.random();
    for (0..2000) |_| {
        var set: RangeSet(4) = .{};
        // What the set must have, and what it may have.
        var must: u64 = 0;
        for (0..24) |_| {
            const low = random.uintLessThan(u6, 60);
            const high = low + random.uintAtMost(u6, 3);
            const bits = (@as(u64, 2) << high) - (@as(u64, 1) << low);
            if (random.boolean()) {
                set.insertLoose(low, high);
                must |= bits;
            } else {
                const full = set.len == 4;
                set.removeLoose(low, high);
                must &= ~bits;
                if (!full) for (low..high + 1) |value| try std.testing.expect(!set.contains(value));
            }
            for (0..64) |value| {
                if (must >> @intCast(value) & 1 != 0) try std.testing.expect(set.contains(value));
            }
            for (set.slice(), 0..) |range, i| {
                try std.testing.expect(range.smallest <= range.largest);
                if (i > 0) try std.testing.expect(set.items[i - 1].largest + 1 < range.smallest);
            }
        }
    }
}
