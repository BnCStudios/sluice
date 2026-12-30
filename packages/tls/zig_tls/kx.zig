//! Ephemeral key exchange: X25519, P-256, P-384 and X25519MLKEM768.
//! Every operation on a secret scalar runs in constant time.

const std = @import("std");
const types = @import("types.zig");

const Error = types.Error;
const NamedGroup = types.NamedGroup;

const X25519 = std.crypto.dh.X25519;
const P256 = std.crypto.ecc.P256;
const P384 = std.crypto.ecc.P384;
const MlKem768 = std.crypto.kem.ml_kem.MLKem768;

const mlkem_public_length = MlKem768.PublicKey.encoded_length;
const mlkem_ciphertext_length = MlKem768.ciphertext_length;
const x25519_length = X25519.public_length;

comptime {
    std.debug.assert(mlkem_public_length == 1184 and mlkem_ciphertext_length == 1088);
}

/// Another implementation of X25519 and ML-KEM-768 with the same results.
/// Std's have no assembly and take several times as long as libcrypto's.
pub const Provider = struct {
    x25519PublicFn: *const fn (secret: *const [32]u8, out: *[32]u8) void,
    /// False if the result is all zero, which it must not be.
    x25519Fn: *const fn (secret: *const [32]u8, peer: *const [32]u8, out: *[32]u8) bool,
    /// The key pair is always made from its seed.
    mlkemPublicFn: *const fn (seed: *const [64]u8, out: *[mlkem_public_length]u8) Error!void,
    /// `error.BadKeyShare` for a public key that is not reduced.
    encapsulateFn: *const fn (public: *const [mlkem_public_length]u8, seed: *const [32]u8, ciphertext: *[mlkem_ciphertext_length]u8, shared: *[32]u8) Error!void,
    /// A wrong ciphertext gives an unrelated secret, not an error.
    decapsulateFn: *const fn (seed: *const [64]u8, ciphertext: *const [mlkem_ciphertext_length]u8, shared: *[32]u8) Error!void,
};

/// What a key exchange needs from the caller.
pub const Source = struct {
    ptr: *anyopaque,
    fill: *const fn (*anyopaque, []u8) void,
    provider: ?*const Provider = null,

    fn array(random: Source, comptime length: usize) [length]u8 {
        var out: [length]u8 = undefined;
        random.fill(random.ptr, &out);
        return out;
    }
};

pub const public_length_max = mlkem_public_length + x25519_length;

/// Length of a client's public key, or zero for a group that is not known.
pub fn clientPublicLength(group: NamedGroup) usize {
    return switch (group) {
        .x25519 => x25519_length,
        .secp256r1 => 65,
        .secp384r1 => 97,
        .x25519_mlkem768 => public_length_max,
        _ => 0,
    };
}

const secret_length_max = MlKem768.shared_length + X25519.shared_length;

pub const SharedSecret = struct {
    bytes: [secret_length_max]u8,
    len: u8,

    pub fn slice(s: *const SharedSecret) []const u8 {
        return s.bytes[0..s.len];
    }

    pub fn wipe(s: *SharedSecret) void {
        std.crypto.secureZero(u8, &s.bytes);
        s.len = 0;
    }

    fn init(parts: []const []const u8) SharedSecret {
        var out: SharedSecret = .{ .bytes = @splat(0), .len = 0 };
        for (parts) |part| {
            @memcpy(out.bytes[out.len..][0..part.len], part);
            out.len += @intCast(part.len);
        }
        return out;
    }
};

pub const KeyPair = struct {
    group: NamedGroup,
    public: [public_length_max]u8,
    public_length: u16,
    /// Scalar, or for the hybrid the ML-KEM seed and then the X25519 scalar.
    secret: [MlKem768.seed_length + X25519.secret_length]u8,
    provider: ?*const Provider,

    /// The client side, for a key share or a TLS 1.2 ClientKeyExchange.
    pub fn generate(group: NamedGroup, random: Source) Error!KeyPair {
        var pair: KeyPair = .{ .group = group, .public = @splat(0), .public_length = 0, .secret = @splat(0), .provider = random.provider };
        errdefer pair.wipe();
        switch (group) {
            .x25519 => {
                random.fill(random.ptr, pair.secret[0..X25519.secret_length]);
                pair.setPublic(&.{&x25519Public(random.provider, pair.secret[0..X25519.secret_length])});
            },
            inline .secp256r1, .secp384r1 => |g| {
                const C = Curve(g);
                var scalar = try randomScalar(C, random);
                defer std.crypto.secureZero(u8, &scalar);
                pair.secret[0..scalar.len].* = scalar;
                pair.setPublic(&.{&try publicPoint(C, scalar)});
            },
            .x25519_mlkem768 => {
                random.fill(random.ptr, &pair.secret);
                const quantum_public = try mlkemPublic(random.provider, pair.secret[0..MlKem768.seed_length]);
                const x25519_public = x25519Public(random.provider, pair.secret[MlKem768.seed_length..]);
                pair.setPublic(&.{ &quantum_public, &x25519_public });
            },
            _ => return error.InternalError,
        }
        return pair;
    }

    pub fn publicKey(pair: *const KeyPair) []const u8 {
        return pair.public[0..pair.public_length];
    }

    /// Any bad peer value is `error.BadKeyShare`.
    pub fn clientFinish(pair: *const KeyPair, peer_public: []const u8) Error!SharedSecret {
        switch (pair.group) {
            .x25519 => {
                var shared = try x25519(pair.provider, pair.secret[0..X25519.secret_length], peer_public);
                defer std.crypto.secureZero(u8, &shared);
                return .init(&.{&shared});
            },
            inline .secp256r1, .secp384r1 => |g| {
                const C = Curve(g);
                var shared = try ecdh(C, pair.secret[0..C.scalar.encoded_length].*, try parsePoint(C, peer_public));
                defer std.crypto.secureZero(u8, &shared);
                return .init(&.{&shared});
            },
            .x25519_mlkem768 => {
                if (peer_public.len != mlkem_ciphertext_length + x25519_length) return error.BadKeyShare;
                var classical = try x25519(pair.provider, pair.secret[MlKem768.seed_length..], peer_public[mlkem_ciphertext_length..]);
                defer std.crypto.secureZero(u8, &classical);
                var quantum = try decapsulate(pair.provider, pair.secret[0..MlKem768.seed_length], peer_public[0..mlkem_ciphertext_length]);
                defer std.crypto.secureZero(u8, &quantum);
                return .init(&.{ &quantum, &classical });
            },
            _ => return error.InternalError,
        }
    }

    pub fn wipe(pair: *KeyPair) void {
        std.crypto.secureZero(u8, &pair.secret);
    }

    fn setPublic(pair: *KeyPair, parts: []const []const u8) void {
        pair.public_length = @intCast(concat(&pair.public, parts));
    }
};

pub const Response = struct { public_length: usize, secret: SharedSecret };

/// Server side: makes our share and the shared secret at once. The peer's
/// value is checked first; any fault in it is `error.BadKeyShare`.
pub fn respond(group: NamedGroup, peer_public: []const u8, random: Source, out_public: *[public_length_max]u8) Error!Response {
    switch (group) {
        .x25519 => {
            var secret = random.array(X25519.secret_length);
            defer std.crypto.secureZero(u8, &secret);
            var shared = try x25519(random.provider, &secret, peer_public);
            defer std.crypto.secureZero(u8, &shared);
            return .{
                .public_length = concat(out_public, &.{&x25519Public(random.provider, &secret)}),
                .secret = .init(&.{&shared}),
            };
        },
        inline .secp256r1, .secp384r1 => |g| {
            const C = Curve(g);
            const peer = try parsePoint(C, peer_public);
            var secret = try randomScalar(C, random);
            defer std.crypto.secureZero(u8, &secret);
            var shared = try ecdh(C, secret, peer);
            defer std.crypto.secureZero(u8, &shared);
            return .{
                .public_length = concat(out_public, &.{&try publicPoint(C, secret)}),
                .secret = .init(&.{&shared}),
            };
        },
        .x25519_mlkem768 => {
            if (peer_public.len != mlkem_public_length + x25519_length) return error.BadKeyShare;
            var secret = random.array(X25519.secret_length);
            defer std.crypto.secureZero(u8, &secret);
            var classical = try x25519(random.provider, &secret, peer_public[mlkem_public_length..]);
            defer std.crypto.secureZero(u8, &classical);
            var seed = random.array(MlKem768.encaps_seed_length);
            defer std.crypto.secureZero(u8, &seed);
            var sealed = try encapsulate(random.provider, peer_public[0..mlkem_public_length], &seed);
            defer std.crypto.secureZero(u8, &sealed.shared_secret);
            return .{
                .public_length = concat(out_public, &.{ &sealed.ciphertext, &x25519Public(random.provider, &secret) }),
                .secret = .init(&.{ &sealed.shared_secret, &classical }),
            };
        },
        _ => return error.InternalError,
    }
}

fn concat(out: *[public_length_max]u8, parts: []const []const u8) usize {
    var length: usize = 0;
    for (parts) |part| {
        @memcpy(out[length..][0..part.len], part);
        length += part.len;
    }
    return length;
}

fn x25519Public(provider: ?*const Provider, secret: *const [X25519.secret_length]u8) [x25519_length]u8 {
    const given = provider orelse return X25519.recoverPublicKey(secret.*);
    var out: [x25519_length]u8 = undefined;
    given.x25519PublicFn(secret, &out);
    return out;
}

fn x25519(provider: ?*const Provider, secret: *const [X25519.secret_length]u8, peer_public: []const u8) Error![X25519.shared_length]u8 {
    if (peer_public.len != x25519_length) return error.BadKeyShare;
    if (provider) |given| {
        var out: [X25519.shared_length]u8 = undefined;
        return if (given.x25519Fn(secret, peer_public[0..x25519_length], &out)) out else error.BadKeyShare;
    }
    // std reports an all-zero result, which a peer value of small order
    // gives, as an error (RFC 8446 section 7.4.2).
    return X25519.scalarmult(secret.*, peer_public[0..x25519_length].*) catch return error.BadKeyShare;
}

fn mlkemPublic(provider: ?*const Provider, seed: *const [MlKem768.seed_length]u8) Error![mlkem_public_length]u8 {
    if (provider) |given| {
        var out: [mlkem_public_length]u8 = undefined;
        try given.mlkemPublicFn(seed, &out);
        return out;
    }
    var keys = MlKem768.KeyPair.generateDeterministic(seed.*) catch return error.InternalError;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&keys));
    return keys.public_key.toBytes();
}

/// Refuses coefficients that are not reduced (FIPS 203 section 7.2).
fn encapsulate(provider: ?*const Provider, peer: *const [mlkem_public_length]u8, seed: *const [MlKem768.encaps_seed_length]u8) Error!MlKem768.EncapsulatedSecret {
    if (provider) |given| {
        var out: MlKem768.EncapsulatedSecret = undefined;
        try given.encapsulateFn(peer, seed, &out.ciphertext, &out.shared_secret);
        return out;
    }
    const key = MlKem768.PublicKey.fromBytes(peer) catch return error.BadKeyShare;
    return key.encapsDeterministic(seed);
}

/// A wrong ciphertext gives an unrelated secret, not an error.
fn decapsulate(provider: ?*const Provider, seed: *const [MlKem768.seed_length]u8, ciphertext: *const [mlkem_ciphertext_length]u8) Error![MlKem768.shared_length]u8 {
    if (provider) |given| {
        var out: [MlKem768.shared_length]u8 = undefined;
        try given.decapsulateFn(seed, ciphertext, &out);
        return out;
    }
    var keys = MlKem768.KeyPair.generateDeterministic(seed.*) catch return error.InternalError;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&keys));
    return keys.secret_key.decaps(ciphertext) catch return error.InternalError;
}

fn Curve(comptime group: NamedGroup) type {
    return switch (group) {
        .secp256r1 => P256,
        .secp384r1 => P384,
        else => comptime unreachable,
    };
}

/// A uniform scalar from 1 to the group order minus 1.
fn randomScalar(comptime C: type, random: Source) Error![C.scalar.encoded_length]u8 {
    // One draw in 2^32 at most is out of range, so running out of attempts
    // means that the random source is broken.
    for (0..16) |_| {
        var bytes = random.array(C.scalar.encoded_length);
        const scalar = C.scalar.Scalar.fromBytes(bytes, .big) catch continue;
        if (!scalar.isZero()) return bytes;
        std.crypto.secureZero(u8, &bytes);
    }
    return error.InternalError;
}

/// Only the uncompressed form is allowed (RFC 8446 section 4.2.8.2, RFC 8422
/// section 5.4.1). A point on these curves other than the identity has the
/// right order, because their cofactor is 1.
fn parsePoint(comptime C: type, bytes: []const u8) Error!C {
    if (bytes.len != 1 + 2 * C.Fe.encoded_length or bytes[0] != 4) return error.BadKeyShare;
    const point = C.fromSec1(bytes) catch return error.BadKeyShare;
    point.rejectIdentity() catch return error.BadKeyShare;
    return point;
}

fn publicPoint(comptime C: type, secret: [C.scalar.encoded_length]u8) Error![1 + 2 * C.Fe.encoded_length]u8 {
    const point = C.basePoint.mul(secret, .big) catch return error.InternalError;
    return point.toUncompressedSec1();
}

/// `mul` runs in constant time; `mulPublic` does not.
fn ecdh(comptime C: type, secret: [C.scalar.encoded_length]u8, peer: C) Error![C.Fe.encoded_length]u8 {
    const point = peer.mul(secret, .big) catch return error.BadKeyShare;
    return point.affineCoordinates().x.toBytes(.big);
}
