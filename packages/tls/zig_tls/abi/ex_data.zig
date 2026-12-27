//! Per-object application data. libcrypto keeps its own registry private, so
//! libssl's objects get one here with the same rules: index 0 belongs to the
//! application, and free callbacks run for every registered index.

const std = @import("std");
const c = @import("openssl_c");

const gpa = std.heap.c_allocator;

pub const FreeFn = *const fn (?*anyopaque, ?*anyopaque, ?*c.CRYPTO_EX_DATA, c_int, c_long, ?*anyopaque) callconv(.c) void;

const index_max = 64;

pub const Registry = struct {
    const Entry = struct { free: ?FreeFn = null, argl: c_long = 0, argp: ?*anyopaque = null };

    entries: [index_max]Entry = @splat(.{}),
    /// Index 0 is reserved.
    reserved: std.atomic.Value(u32) = .init(1),
    /// Entries below this are filled in and never change again.
    ready: std.atomic.Value(u32) = .init(1),

    /// Returns -1 when every index is taken.
    pub fn register(r: *Registry, argl: c_long, argp: ?*anyopaque, free: ?FreeFn) c_int {
        var index = r.reserved.load(.monotonic);
        while (true) {
            if (index >= index_max) return -1;
            index = r.reserved.cmpxchgWeak(index, index + 1, .monotonic, .monotonic) orelse break;
        }
        r.entries[index] = .{ .free = free, .argl = argl, .argp = argp };
        while (r.ready.cmpxchgWeak(index, index + 1, .release, .monotonic) != null) std.atomic.spinLoopHint();
        return @intCast(index);
    }
};

pub const Values = struct {
    items: std.ArrayList(?*anyopaque) = .empty,

    pub fn set(v: *Values, index: c_int, value: ?*anyopaque) bool {
        const at = std.math.cast(usize, index) orelse return false;
        if (at >= index_max) return false;
        if (at >= v.items.items.len) v.items.appendNTimes(gpa, null, at + 1 - v.items.items.len) catch return false;
        v.items.items[at] = value;
        return true;
    }

    pub fn get(v: *const Values, index: c_int) ?*anyopaque {
        const at = std.math.cast(usize, index) orelse return null;
        return if (at < v.items.items.len) v.items.items[at] else null;
    }

    pub fn deinit(v: *Values, registry: *Registry, parent: ?*anyopaque) void {
        for (1..registry.ready.load(.acquire)) |index| {
            const entry = registry.entries[index];
            const free = entry.free orelse continue;
            // Callbacks get the value directly; the container has no use.
            var unused = std.mem.zeroes(c.CRYPTO_EX_DATA);
            free(parent, v.get(@intCast(index)), &unused, @intCast(index), entry.argl, entry.argp);
        }
        v.items.deinit(gpa);
        v.* = .{};
    }
};

test "free callbacks see their value once, and index 0 has none" {
    const Seen = struct {
        var calls: u32 = 0;
        var value: ?*anyopaque = null;
        fn free(_: ?*anyopaque, ptr: ?*anyopaque, _: ?*c.CRYPTO_EX_DATA, _: c_int, _: c_long, _: ?*anyopaque) callconv(.c) void {
            calls += 1;
            value = ptr;
        }
    };
    var registry: Registry = .{};
    const index = registry.register(0, null, Seen.free);
    try std.testing.expectEqual(@as(c_int, 1), index);
    var word: u32 = 0;
    var values: Values = .{};
    try std.testing.expect(values.set(0, &word));
    try std.testing.expect(values.set(index, &word));
    try std.testing.expect(!values.set(-1, &word));
    try std.testing.expect(!values.set(index_max, &word));
    values.deinit(&registry, null);
    try std.testing.expectEqual(@as(u32, 1), Seen.calls);
    try std.testing.expectEqual(@as(?*anyopaque, &word), Seen.value);
}
