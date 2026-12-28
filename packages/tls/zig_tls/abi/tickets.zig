//! Session ticket protection. Each context draws its own keys at random and
//! replaces them on a schedule, so a leaked key opens a bounded set of tickets.

const std = @import("std");

const Aead = std.crypto.aead.chacha_poly.XChaCha20Poly1305;

const rotation_ms = 24 * 60 * 60 * 1000;
/// Threads read the clock before they get here, so the time a caller brings
/// may be older than the newest key. Only a longer way back is a clock that
/// was set.
const lag_max_ms = 60 * 1000;
const name_length = 16;
pub const overhead = name_length + Aead.nonce_length + Aead.tag_length;

pub const RandomFn = *const fn ([]u8) void;

pub const Key = struct {
    name: [name_length]u8,
    secret: [Aead.key_length]u8,
    created_ms: i64,

    fn age(key: *const Key, now_ms: i64) i64 {
        return now_ms -| key.created_ms;
    }

    /// A clock that was set back also retires the key.
    fn current(key: *const Key, now_ms: i64) bool {
        const elapsed = key.age(now_ms);
        return elapsed >= -lag_max_ms and elapsed < rotation_ms;
    }

    /// A retired key still opens tickets for one more period.
    fn opens(key: *const Key, now_ms: i64) bool {
        const elapsed = key.age(now_ms);
        return elapsed >= -lag_max_ms and elapsed < 2 * rotation_ms;
    }
};

const Lock = struct {
    held: std.atomic.Value(bool) = .init(false),

    fn acquire(lock: *Lock) void {
        while (lock.held.swap(true, .acquire)) std.atomic.spinLoopHint();
    }

    fn release(lock: *Lock) void {
        lock.held.store(false, .release);
    }
};

pub const Keys = struct {
    /// Held only to copy or rotate keys, never during encryption.
    lock: Lock = .{},
    newest: ?Key = null,
    previous: ?Key = null,
    /// Counts rotations, to notice one that happened without the lock.
    generation: u64 = 0,

    pub fn wipe(keys: *Keys) void {
        std.crypto.secureZero(u8, std.mem.asBytes(&keys.newest));
        std.crypto.secureZero(u8, std.mem.asBytes(&keys.previous));
        keys.newest = null;
        keys.previous = null;
    }

    pub fn sealing(keys: *Keys, now_ms: i64, random: RandomFn) Key {
        const seen = seen: {
            keys.lock.acquire();
            defer keys.lock.release();
            if (keys.newest) |*key| if (key.current(now_ms)) return key.*;
            break :seen keys.generation;
        };
        // Drawn without the lock, since that may be slow. When threads get here
        // together, the first one's key counts, whatever time each brought.
        var fresh: Key = .{ .name = undefined, .secret = undefined, .created_ms = now_ms };
        defer std.crypto.secureZero(u8, std.mem.asBytes(&fresh));
        random(&fresh.name);
        random(&fresh.secret);
        keys.lock.acquire();
        defer keys.lock.release();
        if (keys.generation != seen) if (keys.newest) |key| return key;
        keys.previous = keys.newest;
        keys.newest = fresh;
        keys.generation += 1;
        return fresh;
    }

    fn opening(keys: *Keys, name: *const [name_length]u8, now_ms: i64) ?Key {
        keys.lock.acquire();
        defer keys.lock.release();
        for ([_]*const ?Key{ &keys.newest, &keys.previous }) |slot| {
            const key = &(slot.* orelse continue);
            if (!std.mem.eql(u8, &key.name, name)) continue;
            return if (key.opens(now_ms)) key.* else null;
        }
        return null;
    }

    /// Encrypts `plaintext` into `out`; null when it does not fit, or when the
    /// key is another caller's and too far from this one's clock for the ticket
    /// to open.
    pub fn seal(keys: *Keys, now_ms: i64, random: RandomFn, plaintext: []const u8, out: []u8) ?usize {
        if (out.len < overhead or out.len - overhead < plaintext.len) return null;
        var key = keys.sealing(now_ms, random);
        defer std.crypto.secureZero(u8, std.mem.asBytes(&key));
        if (!key.opens(now_ms)) return null;
        const nonce = out[name_length..][0..Aead.nonce_length];
        out[0..name_length].* = key.name;
        random(nonce);
        const ciphertext = out[name_length + Aead.nonce_length ..][0..plaintext.len];
        const tag = out[overhead - Aead.tag_length + plaintext.len ..][0..Aead.tag_length];
        Aead.encrypt(ciphertext, tag, plaintext, &key.name, nonce.*, key.secret);
        return overhead + plaintext.len;
    }

    pub fn open(keys: *Keys, now_ms: i64, ticket: []const u8, out: []u8) ?usize {
        if (ticket.len < overhead) return null;
        const length = ticket.len - overhead;
        if (out.len < length) return null;
        var key = keys.opening(ticket[0..name_length], now_ms) orelse return null;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&key));
        const nonce = ticket[name_length..][0..Aead.nonce_length].*;
        const ciphertext = ticket[name_length + Aead.nonce_length ..][0..length];
        const tag = ticket[ticket.len - Aead.tag_length ..][0..Aead.tag_length].*;
        Aead.decrypt(out[0..length], ciphertext, tag, &key.name, nonce, key.secret) catch return null;
        return length;
    }
};

fn testRandom(out: []u8) void {
    const State = struct {
        var next: u8 = 0;
    };
    for (out) |*byte| {
        State.next +%= 1;
        byte.* = State.next;
    }
}

test "tickets open under their own context only, and not once changed" {
    var keys: Keys = .{};
    var other: Keys = .{};
    var ticket: [128]u8 = undefined;
    var plain: [128]u8 = undefined;
    const length = keys.seal(0, testRandom, "session", &ticket).?;
    _ = other.seal(0, testRandom, "session", &plain).?;
    try std.testing.expectEqualStrings("session", plain[0..keys.open(0, ticket[0..length], &plain).?]);
    try std.testing.expectEqual(null, other.open(0, ticket[0..length], &plain));
    for (0..length) |i| {
        ticket[i] ^= 1;
        try std.testing.expectEqual(null, keys.open(0, ticket[0..length], &plain));
        ticket[i] ^= 1;
    }
    for (0..length) |cut| try std.testing.expectEqual(null, keys.open(0, ticket[0..cut], &plain));
    try std.testing.expectEqual(null, keys.seal(0, testRandom, "session", ticket[0 .. length - 1]));
}

test "a retired ticket key works for one more period" {
    var keys: Keys = .{};
    var ticket: [128]u8 = undefined;
    var newer: [128]u8 = undefined;
    var plain: [128]u8 = undefined;
    const length = keys.seal(0, testRandom, "session", &ticket).?;
    _ = keys.seal(rotation_ms, testRandom, "session", &newer).?;
    try std.testing.expect(!std.mem.eql(u8, ticket[0..name_length], newer[0..name_length]));
    try std.testing.expect(keys.open(rotation_ms, ticket[0..length], &plain) != null);
    try std.testing.expectEqual(null, keys.open(2 * rotation_ms, ticket[0..length], &plain));
    try std.testing.expect(keys.open(-lag_max_ms, ticket[0..length], &plain) != null);
    try std.testing.expectEqual(null, keys.open(-lag_max_ms - 1, ticket[0..length], &plain));
}

test "a caller with an older time never replaces the key another one installed" {
    // Drawing randomness is where a caller has let go of the lock, so another
    // one can overtake it there.
    const Overtaken = struct {
        var keys: Keys = .{};
        var later: ?i64 = null;
        var winner: Key = undefined;

        fn random(out: []u8) void {
            if (later) |now_ms| {
                later = null;
                winner = keys.sealing(now_ms, testRandom);
            }
            testRandom(out);
        }
    };
    const keys = &Overtaken.keys;
    // The last case is further apart than `lag_max_ms`, where only the count of
    // rotations tells that the key is new.
    for ([_]i64{ 0, 1, lag_max_ms, lag_max_ms + 1 }) |lead| {
        keys.* = .{};
        const first = keys.sealing(0, testRandom);
        Overtaken.later = rotation_ms + lead;
        const got = keys.sealing(rotation_ms, Overtaken.random);
        try std.testing.expectEqual(Overtaken.winner, got);
        try std.testing.expectEqual(Overtaken.winner, keys.newest.?);
        try std.testing.expectEqual(first, keys.previous.?);
        try std.testing.expectEqual(2, keys.generation);
    }
    // A ticket that would not open is not made.
    for ([_]i64{ lag_max_ms, lag_max_ms + 1, 1 - 2 * rotation_ms, -2 * rotation_ms }, [_]bool{ true, false, true, false }) |lead, opens| {
        keys.* = .{};
        Overtaken.later = lead;
        var ticket: [128]u8 = undefined;
        var plain: [128]u8 = undefined;
        const length = keys.seal(0, Overtaken.random, "session", &ticket);
        try std.testing.expectEqual(opens, length != null);
        if (length) |n| try std.testing.expect(keys.open(0, ticket[0..n], &plain) != null);
    }
    // One that comes entirely after the rotation, but read the clock before it.
    keys.* = .{};
    const first = keys.sealing(0, testRandom);
    const second = keys.sealing(rotation_ms + 5, testRandom);
    try std.testing.expectEqual(second, keys.sealing(rotation_ms, testRandom));
    try std.testing.expectEqual(first, keys.previous.?);
    // A clock that was set back still retires the key.
    const reset = keys.sealing(rotation_ms + 5 - lag_max_ms - 1, testRandom);
    try std.testing.expect(!std.mem.eql(u8, &second.name, &reset.name));
}
