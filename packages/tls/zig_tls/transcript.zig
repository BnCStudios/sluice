//! The running hash of all handshake messages. A copy is an independent
//! transcript, which is how a PSK binder hashes a truncated ClientHello.

const std = @import("std");
const types = @import("types.zig");
const key_schedule = @import("key_schedule.zig");

const Digest = key_schedule.Digest;
const HashAlgorithm = types.HashAlgorithm;

pub const Transcript = struct {
    sha256: std.crypto.hash.sha2.Sha256,
    sha384: std.crypto.hash.sha2.Sha384,
    /// Null until the cipher suite is known; both hashes run until then.
    selected: ?HashAlgorithm,

    pub fn init() Transcript {
        return .{ .sha256 = .init(.{}), .sha384 = .init(.{}), .selected = null };
    }

    /// Takes whole handshake messages, header included.
    pub fn update(t: *Transcript, bytes: []const u8) void {
        if (t.selected != .sha384) t.sha256.update(bytes);
        if (t.selected != .sha256) t.sha384.update(bytes);
    }

    /// Settles on one hash. The other one stops, so the choice is final.
    pub fn select(t: *Transcript, hash: HashAlgorithm) void {
        if (t.selected) |selected| {
            if (selected != hash) @panic("transcript hash selected twice");
        }
        t.selected = hash;
    }

    /// Hash of the messages so far. `select` must have been called.
    pub fn current(t: *const Transcript) Digest {
        return t.peek(t.selected orelse @panic("transcript hash not selected"));
    }

    /// Replaces ClientHello1 with a message_hash message after a
    /// HelloRetryRequest (RFC 8446 section 4.4.1).
    pub fn replaceWithMessageHash(t: *Transcript) void {
        inline for (comptime std.enums.values(HashAlgorithm)) |hash| {
            const first = t.peek(hash);
            const state = &@field(t, @tagName(hash));
            state.* = .init(.{});
            state.update(&.{ @backingInt(types.HandshakeType.message_hash), 0, 0, first.len });
            state.update(first.slice());
        }
    }

    fn peek(t: *const Transcript, hash: HashAlgorithm) Digest {
        var out: Digest = .{ .len = @intCast(hash.digestLength()) };
        switch (hash) {
            inline else => |h| {
                var copy = @field(t, @tagName(h));
                copy.final(out.bytes[0..key_schedule.Hash(h).digest_length]);
            },
        }
        return out;
    }
};

test "both hashes run until one is selected, and copies are independent" {
    for (std.enums.values(HashAlgorithm)) |hash| {
        var t: Transcript = .init();
        t.update("client");
        t.select(hash);
        t.select(hash);
        t.update("server");
        try std.testing.expectEqualSlices(u8, key_schedule.digest(hash, "clientserver").slice(), t.current().slice());
        var copy = t;
        copy.update("more");
        try std.testing.expectEqualSlices(u8, key_schedule.digest(hash, "clientserver").slice(), t.current().slice());
        try std.testing.expectEqualSlices(u8, key_schedule.digest(hash, "clientservermore").slice(), copy.current().slice());
    }
}

test "the message hash replaces the first hello for either hash, before or after selection" {
    for (std.enums.values(HashAlgorithm)) |hash| {
        const first = key_schedule.digest(hash, "hello one");
        var expected: std.ArrayList(u8) = .empty;
        defer expected.deinit(std.testing.allocator);
        try expected.appendSlice(std.testing.allocator, &.{ 254, 0, 0, first.len });
        try expected.appendSlice(std.testing.allocator, first.slice());
        try expected.appendSlice(std.testing.allocator, "retry");
        for ([_]bool{ false, true }) |early| {
            var t: Transcript = .init();
            t.update("hello one");
            if (early) t.select(hash);
            t.replaceWithMessageHash();
            t.select(hash);
            t.update("retry");
            try std.testing.expectEqualSlices(u8, key_schedule.digest(hash, expected.items).slice(), t.current().slice());
        }
    }
}
