//! Random bytes from the operating system for every call: the kernel's on Linux
//! and Windows, `arc4random_buf` on Apple systems. No state is kept here that
//! a fork could repeat.

const std = @import("std");

/// Ends the process if the system has no randomness: going on without it would
/// expose every key.
pub fn fill(out: []u8) void {
    const io = std.Io.Threaded.global_single_threaded.io();
    // A cancelled task must not look like a system without randomness.
    const previous = io.swapCancelProtection(.blocked);
    defer _ = io.swapCancelProtection(previous);
    io.randomSecure(out) catch std.process.abort();
}

pub fn array(comptime length: usize) [length]u8 {
    var out: [length]u8 = undefined;
    fill(&out);
    return out;
}

test "all of a buffer is filled, each time differently" {
    var first: [1000]u8 = @splat(0);
    var second: [1000]u8 = @splat(0);
    fill(&first);
    fill(&second);
    try std.testing.expect(!std.mem.eql(u8, &first, &second));
    // A run of 16 zeros is as good as impossible.
    for ([_]*const [1000]u8{ &first, &second }) |bytes| {
        try std.testing.expectEqual(null, std.mem.find(u8, bytes, &@as([16]u8, @splat(0))));
        try std.testing.expect(!std.mem.allEqual(u8, bytes[bytes.len - 16 ..], 0));
    }
    fill(first[0..0]);
}
