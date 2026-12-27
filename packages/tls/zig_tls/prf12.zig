//! The TLS 1.2 key derivation (RFC 5246 sections 5, 6.3, 7.4.9 and 8.1,
//! RFC 7627, RFC 5705).

const std = @import("std");
const types = @import("types.zig");
const key_schedule = @import("key_schedule.zig");

const CipherSuite = types.CipherSuite;
const Error = types.Error;
const HashAlgorithm = types.HashAlgorithm;
const Role = types.Role;

pub const master_length = 48;
pub const verify_data_length = 12;

/// P_hash over the concatenation of `parts`, which starts with the label.
fn prf(hash: HashAlgorithm, secret: []const u8, comptime count: usize, parts: [count][]const u8, out: []u8) void {
    const digest_length = hash.digestLength();
    var a: [types.digest_length_max]u8 = undefined;
    var block: [types.digest_length_max]u8 = undefined;
    defer std.crypto.secureZero(u8, &a);
    defer std.crypto.secureZero(u8, &block);

    key_schedule.hmac(hash, secret, &parts, &a);
    var written: usize = 0;
    while (written < out.len) {
        const with_a = [1][]const u8{a[0..digest_length]} ++ parts;
        key_schedule.hmac(hash, secret, &with_a, &block);
        const n = @min(digest_length, out.len - written);
        @memcpy(out[written..][0..n], block[0..n]);
        written += n;
        const previous = a;
        key_schedule.hmac(hash, secret, &.{previous[0..digest_length]}, &a);
    }
}

pub fn masterSecret(hash: HashAlgorithm, premaster: []const u8, client_random: *const [32]u8, server_random: *const [32]u8) [master_length]u8 {
    var out: [master_length]u8 = undefined;
    prf(hash, premaster, 3, .{ "master secret", client_random, server_random }, &out);
    return out;
}

/// `session_hash` covers ClientHello to ClientKeyExchange (RFC 7627 section 4).
pub fn extendedMasterSecret(hash: HashAlgorithm, premaster: []const u8, session_hash: []const u8) [master_length]u8 {
    var out: [master_length]u8 = undefined;
    prf(hash, premaster, 2, .{ "extended master secret", session_hash }, &out);
    return out;
}

/// Key block of an AEAD suite, which has no MAC keys. The IVs are the
/// implicit nonce parts.
pub const KeyBlock = struct {
    bytes: [2 * (32 + 12)]u8,
    key_length: u8,
    iv_length: u8,

    pub fn clientKey(b: *const KeyBlock) []const u8 {
        return b.bytes[0..b.key_length];
    }

    pub fn serverKey(b: *const KeyBlock) []const u8 {
        return b.bytes[b.key_length..][0..b.key_length];
    }

    pub fn clientIv(b: *const KeyBlock) []const u8 {
        return b.bytes[2 * @as(usize, b.key_length) ..][0..b.iv_length];
    }

    pub fn serverIv(b: *const KeyBlock) []const u8 {
        return b.bytes[2 * @as(usize, b.key_length) + b.iv_length ..][0..b.iv_length];
    }

    pub fn wipe(b: *KeyBlock) void {
        std.crypto.secureZero(u8, &b.bytes);
    }
};

pub fn keyBlock(suite: CipherSuite, master: *const [master_length]u8, client_random: *const [32]u8, server_random: *const [32]u8) KeyBlock {
    const aead = suite.aead();
    var out: KeyBlock = .{
        .bytes = @splat(0),
        .key_length = @intCast(aead.keyLength()),
        .iv_length = @intCast(aead.tls12FixedIvLength()),
    };
    const length = 2 * (aead.keyLength() + aead.tls12FixedIvLength());
    // The server's random comes first here, unlike in the master secret.
    prf(suite.hash(), master, 3, .{ "key expansion", server_random, client_random }, out.bytes[0..length]);
    return out;
}

pub fn verifyData(hash: HashAlgorithm, master: *const [master_length]u8, side: Role, transcript_hash: []const u8) [verify_data_length]u8 {
    var out: [verify_data_length]u8 = undefined;
    prf(hash, master, 2, .{ switch (side) {
        .client => "client finished",
        .server => "server finished",
    }, transcript_hash }, &out);
    return out;
}

/// Labels the handshake itself uses. RFC 5705 section 4 bars them here, because
/// their output is secret or proves something.
const reserved_labels = [_][]const u8{
    "client finished", "server finished", "master secret", "extended master secret", "key expansion",
};

/// RFC 5705. Unlike in TLS 1.3, an absent context differs from an empty one.
pub fn exportSecret(
    hash: HashAlgorithm,
    master: *const [master_length]u8,
    client_random: *const [32]u8,
    server_random: *const [32]u8,
    label: []const u8,
    context: ?[]const u8,
    out: []u8,
) Error!void {
    for (reserved_labels) |reserved| {
        if (std.mem.eql(u8, label, reserved)) return error.InternalError;
    }
    if (context) |bytes| {
        const length = std.math.cast(u16, bytes.len) orelse return error.InternalError;
        var encoded: [2]u8 = undefined;
        std.mem.writeInt(u16, &encoded, length, .big);
        prf(hash, master, 5, .{ label, client_random, server_random, &encoded, bytes }, out);
    } else {
        prf(hash, master, 3, .{ label, client_random, server_random }, out);
    }
}

fn expectPrf(hash: HashAlgorithm, comptime secret: []const u8, comptime seed: []const u8, comptime output: []const u8) !void {
    var secret_bytes: [secret.len / 2]u8 = undefined;
    var seed_bytes: [seed.len / 2]u8 = undefined;
    var output_bytes: [output.len / 2]u8 = undefined;
    _ = try std.fmt.hexToBytes(&secret_bytes, secret);
    _ = try std.fmt.hexToBytes(&seed_bytes, seed);
    _ = try std.fmt.hexToBytes(&output_bytes, output);
    var out: [output.len / 2]u8 = undefined;
    prf(hash, &secret_bytes, 2, .{ "test label", &seed_bytes }, &out);
    try std.testing.expectEqualSlices(u8, &output_bytes, &out);
}

// Published on the IETF TLS mailing list.
test "PRF test vectors" {
    try expectPrf(.sha256, "9bbe436ba940f017b17652849a71db35", "a0ba9f936cda311827a6f796ffd5198c", "e3f229ba727be17b8d122620557cd453" ++
        "c2aab21d07c3d495329b52d4e61edb5a6b301791e90d35c9c9a46b4e14baf9af0fa022f7077def17abfd3797c0564bab" ++
        "4fbc91666e9def9b97fce34f796789baa48082d122ee42c5a72e5a5110fff70187347b66");
    try expectPrf(.sha384, "b80b733d6ceefcdc71566ea48e5567df", "cd665cf6a8447dd6ff8b27555edb7465", "7b0c18e9ced410ed1804f2cfa34a336a" ++
        "1c14dffb4900bb5fd7942107e81c83cde9ca0faa60be9fe34f82b1233c9146a0e534cb400fed2700884f9dc236f80edd" ++
        "8bfa961144c9e8d792eca722a7b32fc3d416d473ebc2c5fd4abfdad05d9184259b5bf8cd4d90fa0d31e2dec479e4f1a2" ++
        "6066f2eea9a69236a3e52655c9e9aee691c8f3a26854308d5eaa3be85e0990703d73e56f");
}
