//! Cleaning up after std's cryptography, which leaves copies of keys and
//! nonces in stack frames that have ended.

const std = @import("std");
const builtin = @import("builtin");

/// Overwrites the part of the stack that a call made just before this one has
/// used. The best that can be done from outside: registers, and frames deeper
/// than this, keep what they hold.
pub fn wipeStack() void {
    // Debug frames are larger, but such a build protects nothing anyway.
    var stack: [32 * 1024]u8 = undefined;
    std.crypto.secureZero(u8, &stack);
    // Keeps the buffer in a frame of its own below the caller's.
    std.mem.doNotOptimizeAway(&stack);
}

/// Runs `function` in a frame of its own and wipes the stack it used.
pub fn call(comptime function: anytype, args: anytype) @TypeOf(@call(.auto, function, args)) {
    defer @call(.never_inline, wipeStack, .{});
    return @call(.never_inline, function, args);
}
