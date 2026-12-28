//! Tokens that a server gives out and checks later without keeping state:
//! Retry tokens, address validation tokens for NEW_TOKEN, and stateless reset
//! tokens.
//!
//! The first two are sealed with XChaCha20-Poly1305 under a key derived from a
//! server secret. The client address, the version and, for a Retry, the
//! connection ID that the server chose are authenticated but not sent.

const std = @import("std");
const crypto = @import("crypto.zig");
const packet = @import("packet.zig");
const types = @import("types.zig");
const varint = @import("varint.zig");

const Aead = std.crypto.aead.chacha_poly.XChaCha20Poly1305;
const Hkdf = std.crypto.kdf.hkdf.HkdfSha256;
const ConnectionId = packet.ConnectionId;

/// The first octet of a token tells which kind it is (RFC 9000 Section 8.1.1).
pub const Kind = enum(u8) { retry = 0xb6, address = 0x36, _ };

pub const nonce_length = Aead.nonce_length;
/// The longest address that a token can be bound to.
pub const address_length_max = 64;

// Issue time and original connection ID, padded so that its length is hidden.
const plain_length = 8 + 1 + packet.cid_length_max;
pub const length = 1 + nonce_length + plain_length + Aead.tag_length;

pub fn kind(token: []const u8) ?Kind {
    if (token.len == 0) return null;
    return switch (@as(Kind, @fromBackingInt(token[0]))) {
        .retry, .address => |k| k,
        _ => null,
    };
}

pub const Error = error{InvalidToken};

pub const Sealer = struct {
    key: [Aead.key_length]u8,

    pub fn init(secret: []const u8) Sealer {
        var s: Sealer = undefined;
        var prk = Hkdf.extract("sluice quic token", secret);
        defer std.crypto.secureZero(u8, &prk);
        Hkdf.expand(&s.key, "xchacha20-poly1305", prk);
        return s;
    }

    pub fn deinit(s: *Sealer) void {
        std.crypto.secureZero(u8, &s.key);
    }

    /// `address` is the client's IP address and port in any fixed form,
    /// `retry_scid` the connection ID that the Retry packet gives the client,
    /// and `original` the one that the client chose. `nonce` must be random.
    pub fn retry(s: *const Sealer, nonce: [nonce_length]u8, version: u32, address: []const u8, retry_scid: []const u8, original: ConnectionId, now: types.Instant) [length]u8 {
        return s.seal(.retry, nonce, version, address, retry_scid, original, now);
    }

    /// Returns the original Destination Connection ID. `dcid` is the one of the
    /// Initial that brought the token.
    pub fn verifyRetry(s: *const Sealer, token: []const u8, version: u32, address: []const u8, dcid: []const u8, now: types.Instant, lifetime: u64) Error!ConnectionId {
        return s.open(.retry, token, version, address, dcid, now, lifetime);
    }

    /// For a NEW_TOKEN frame. `address` should be without the port, which a new
    /// connection seldom keeps.
    pub fn addressToken(s: *const Sealer, nonce: [nonce_length]u8, version: u32, address: []const u8, now: types.Instant) [length]u8 {
        return s.seal(.address, nonce, version, address, "", .empty, now);
    }

    pub fn verifyAddress(s: *const Sealer, token: []const u8, version: u32, address: []const u8, now: types.Instant, lifetime: u64) Error!void {
        _ = try s.open(.address, token, version, address, "", now, lifetime);
    }

    fn seal(s: *const Sealer, k: Kind, nonce: [nonce_length]u8, version: u32, address: []const u8, cid: []const u8, original: ConnectionId, now: types.Instant) [length]u8 {
        var plain: [plain_length]u8 = @splat(0);
        std.mem.writeInt(u64, plain[0..8], now, .big);
        plain[8] = original.len;
        @memcpy(plain[9..][0..original.len], original.slice());
        var token: [length]u8 = undefined;
        token[0] = @backingInt(k);
        token[1..][0..nonce_length].* = nonce;
        var ad: Additional = undefined;
        const additional = ad.fill(k, version, address, cid);
        Aead.encrypt(token[1 + nonce_length ..][0..plain_length], token[length - Aead.tag_length ..][0..Aead.tag_length], &plain, additional, nonce, s.key);
        return token;
    }

    fn open(s: *const Sealer, k: Kind, token: []const u8, version: u32, address: []const u8, cid: []const u8, now: types.Instant, lifetime: u64) Error!ConnectionId {
        if (token.len != length or token[0] != @backingInt(k) or cid.len > packet.cid_length_max) return error.InvalidToken;
        var plain: [plain_length]u8 = undefined;
        var ad: Additional = undefined;
        const additional = ad.fill(k, version, address, cid);
        const nonce = token[1..][0..nonce_length].*;
        Aead.decrypt(&plain, token[1 + nonce_length ..][0..plain_length], token[length - Aead.tag_length ..][0..Aead.tag_length].*, additional, nonce, s.key) catch
            return error.InvalidToken;
        const issued = std.mem.readInt(u64, plain[0..8], .big);
        if (issued > now or now - issued >= lifetime) return error.InvalidToken;
        const original_length = plain[8];
        if (original_length > packet.cid_length_max) return error.InvalidToken;
        return ConnectionId.init(plain[9..][0..original_length]) catch unreachable;
    }
};

const Additional = struct {
    bytes: [1 + 4 + 1 + address_length_max + 1 + packet.cid_length_max]u8,

    fn fill(a: *Additional, k: Kind, version: u32, address: []const u8, cid: []const u8) []const u8 {
        std.debug.assert(address.len <= address_length_max and cid.len <= packet.cid_length_max);
        var w: varint.Writer = .init(&a.bytes);
        w.byte(@backingInt(k)) catch unreachable;
        w.int(u32, version) catch unreachable;
        w.byte(@intCast(address.len)) catch unreachable;
        w.bytes(address) catch unreachable;
        w.byte(@intCast(cid.len)) catch unreachable;
        w.bytes(cid) catch unreachable;
        return w.written();
    }
};

pub const reset_token_length = 16;
/// Two octets for a header that looks right, and then the token.
pub const reset_packet_min = 5 + reset_token_length;

/// The stateless reset token of a connection ID (RFC 9000 Section 10.3.2).
/// `key` must be secret and the same for every connection of the endpoint.
pub fn resetToken(key: *const [32]u8, cid: []const u8) [reset_token_length]u8 {
    var mac: [32]u8 = undefined;
    std.crypto.auth.hmac.sha2.HmacSha256.create(&mac, cid, key);
    return mac[0..reset_token_length].*;
}

/// Compares in constant time.
pub fn resetTokenEql(a: [reset_token_length]u8, b: [reset_token_length]u8) bool {
    return std.crypto.timing_safe.eql([reset_token_length]u8, a, b);
}

/// Turns `out`, which holds random octets, into a stateless reset. Null if the
/// packet that it answers is so short that an answer could loop. The result is
/// always shorter than that packet.
pub fn writeReset(out: []u8, received_length: usize, token: [reset_token_length]u8) ?[]u8 {
    const n = @min(out.len, received_length -| 1, 43);
    if (n < reset_packet_min) return null;
    out[0] = out[0] & 0x3f | packet.fixed_bit;
    out[n - reset_token_length ..][0..reset_token_length].* = token;
    return out[0..n];
}

const testing = std.testing;

test "a Retry token names its connection and nothing else opens it" {
    var s: Sealer = .init("server secret");
    defer s.deinit();
    const original: ConnectionId = try .init("original");
    const nonce: [nonce_length]u8 = @splat(3);
    const token = s.retry(nonce, 1, "addr:port", "retryscid", original, 1000);
    try testing.expectEqual(.retry, kind(&token));
    const opened = try s.verifyRetry(&token, 1, "addr:port", "retryscid", 1000, 10);
    try testing.expect(opened.eql(original));
    _ = try s.verifyRetry(&token, 1, "addr:port", "retryscid", 1009, 10);

    // Too old, from the future, another version, address, port or ID.
    try testing.expectError(error.InvalidToken, s.verifyRetry(&token, 1, "addr:port", "retryscid", 1010, 10));
    try testing.expectError(error.InvalidToken, s.verifyRetry(&token, 1, "addr:port", "retryscid", 999, 10));
    try testing.expectError(error.InvalidToken, s.verifyRetry(&token, 2, "addr:port", "retryscid", 1000, 10));
    try testing.expectError(error.InvalidToken, s.verifyRetry(&token, 1, "addr:Port", "retryscid", 1000, 10));
    try testing.expectError(error.InvalidToken, s.verifyRetry(&token, 1, "addr:por", "tretryscid", 1000, 10));
    try testing.expectError(error.InvalidToken, s.verifyRetry(&token, 1, "addr:port", "retryscie", 1000, 10));
    try testing.expectError(error.InvalidToken, s.verifyRetry(&token, 1, "addr:port", &@as([21]u8, @splat(0)), 1000, 10));
    var other: Sealer = .init("Server secret");
    defer other.deinit();
    try testing.expectError(error.InvalidToken, other.verifyRetry(&token, 1, "addr:port", "retryscid", 1000, 10));
    for (0..token.len) |i| {
        var changed = token;
        changed[i] ^= 0x10;
        try testing.expectError(error.InvalidToken, s.verifyRetry(&changed, 1, "addr:port", "retryscid", 1000, 10));
        try testing.expectError(error.InvalidToken, s.verifyRetry(token[0..i], 1, "addr:port", "retryscid", 1000, 10));
    }
}

test "the two kinds of token do not stand in for each other" {
    var s: Sealer = .init("server secret");
    defer s.deinit();
    const token = s.addressToken(@splat(1), 1, "addr", 0);
    try testing.expectEqual(.address, kind(&token));
    try s.verifyAddress(&token, 1, "addr", 5, 10);
    try testing.expectError(error.InvalidToken, s.verifyAddress(&token, 1, "adds", 5, 10));
    try testing.expectError(error.InvalidToken, s.verifyRetry(&token, 1, "addr", "", 5, 10));
    var relabelled = token;
    relabelled[0] = @backingInt(Kind.retry);
    try testing.expectError(error.InvalidToken, s.verifyRetry(&relabelled, 1, "addr", "", 5, 10));
    try testing.expect(kind("") == null and kind("x") == null);
}

test "a stateless reset looks like a short packet and gets shorter" {
    const key: [32]u8 = @splat(9);
    const token = resetToken(&key, "cid one");
    try testing.expect(resetTokenEql(token, resetToken(&key, "cid one")));
    try testing.expect(!resetTokenEql(token, resetToken(&key, "cid two")));
    var out: [64]u8 = undefined;
    for (0..100) |received| {
        @memset(&out, 0xff);
        const reset = writeReset(&out, received, token) orelse {
            try testing.expect(received <= reset_packet_min);
            continue;
        };
        try testing.expect(reset.len < received and reset.len >= reset_packet_min);
        try testing.expectEqual(0x40, reset[0] & 0xc0);
        try testing.expectEqualSlices(u8, &token, reset[reset.len - 16 ..]);
    }
}
