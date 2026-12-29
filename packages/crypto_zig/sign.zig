//! Signatures with a private key: ECDSA on P-256 and P-384, and Ed25519.
//! There is no RSA here, and nothing falls back to another library for it.
//! Signatures of a peer are checked in `packages/tls/zig_tls/signature.zig`.

const std = @import("std");
const random = @import("random.zig");
const secret = @import("secret.zig");

const sha2 = std.crypto.hash.sha2;
const P256 = std.crypto.ecc.P256;
const P384 = std.crypto.ecc.P384;
const Ed25519 = std.crypto.sign.Ed25519;

pub const Error = error{
    /// The private key is not one: a scalar out of range or a wrong length.
    BadPrivateKey,
    /// Not a hash that goes with this kind of key.
    BadHash,
    BufferTooSmall,
    /// What std reports for events of negligible probability.
    SigningFailed,
};

pub const Kind = enum { p256, p384, ed25519 };
pub const Hash = enum { sha256, sha384, sha512 };

/// The longest signature: DER of two 48-byte integers.
pub const signature_length_max = 104;

pub const PrivateKey = union(Kind) {
    /// Big-endian scalars, from 1 to the group order minus 1.
    p256: [32]u8,
    p384: [48]u8,
    ed25519: Ed25519.KeyPair,

    /// `bytes` is the scalar, or the seed of RFC 8032.
    pub fn init(kind: Kind, bytes: []const u8) Error!PrivateKey {
        switch (kind) {
            inline .p256, .p384 => |k| {
                const Scalar = Curve(k).scalar.Scalar;
                if (bytes.len != Curve(k).scalar.encoded_length) return error.BadPrivateKey;
                const scalar = Scalar.fromBytes(bytes[0..Curve(k).scalar.encoded_length].*, .big) catch return error.BadPrivateKey;
                if (scalar.isZero()) return error.BadPrivateKey;
                return @unionInit(PrivateKey, @tagName(k), bytes[0..Curve(k).scalar.encoded_length].*);
            },
            .ed25519 => {
                if (bytes.len != 32) return error.BadPrivateKey;
                var key: PrivateKey = .{ .ed25519 = undefined };
                try secret.call(expandEd25519, .{ bytes[0..32], &key.ed25519 });
                return key;
            },
        }
    }

    pub fn deinit(key: *PrivateKey) void {
        std.crypto.secureZero(u8, std.mem.asBytes(key));
    }

    /// Signs `message` itself, not its hash. ECDSA signatures are in DER, and
    /// `hash` is null exactly for Ed25519. Returns the length.
    pub fn sign(key: *const PrivateKey, hash: ?Hash, message: []const u8, out: []u8) Error!usize {
        var signature: [signature_length_max]u8 = undefined;
        const length = switch (key.*) {
            inline .p256, .p384 => |*scalar, kind| switch (hash orelse return error.BadHash) {
                inline else => |h| try secret.call(signEcdsa, .{ Curve(kind), HashType(h), scalar, message, &signature }),
            },
            .ed25519 => |*pair| if (hash == null) try secret.call(signEd25519, .{ pair, message, &signature }) else return error.BadHash,
        };
        if (out.len < length) return error.BufferTooSmall;
        @memcpy(out[0..length], signature[0..length]);
        return length;
    }
};

fn Curve(comptime kind: Kind) type {
    return switch (kind) {
        .p256 => P256,
        .p384 => P384,
        .ed25519 => comptime unreachable,
    };
}

fn HashType(comptime hash: Hash) type {
    return switch (hash) {
        .sha256 => sha2.Sha256,
        .sha384 => sha2.Sha384,
        .sha512 => sha2.Sha512,
    };
}

/// The nonce comes from the key, the message and fresh randomness, so neither
/// a bad random source nor a fault while signing twice gives the key away.
fn signEcdsa(comptime C: type, comptime H: type, scalar: *const [C.scalar.encoded_length]u8, message: []const u8, out: *[signature_length_max]u8) Error!usize {
    const Ecdsa = std.crypto.sign.ecdsa.Ecdsa(C, H);
    // Signing never looks at the public key, and computing it takes as long
    // as the signature.
    const pair: Ecdsa.KeyPair = .{ .secret_key = .{ .bytes = scalar.* }, .public_key = .{ .p = C.basePoint } };
    const signature = pair.sign(message, random.array(Ecdsa.noise_length)) catch return error.SigningFailed;
    var der: [Ecdsa.Signature.der_encoded_length_max]u8 = undefined;
    const encoded = signature.toDer(&der);
    @memcpy(out[0..encoded.len], encoded);
    return encoded.len;
}

fn expandEd25519(seed: *const [32]u8, out: *Ed25519.KeyPair) Error!void {
    out.* = Ed25519.KeyPair.generateDeterministic(seed.*) catch return error.BadPrivateKey;
}

/// Deterministic, as RFC 8032 has it.
fn signEd25519(pair: *const Ed25519.KeyPair, message: []const u8, out: *[signature_length_max]u8) Error!usize {
    const signature = pair.sign(message, null) catch return error.SigningFailed;
    out[0..64].* = signature.toBytes();
    return 64;
}

test "ECDSA signatures verify with std, for each curve and hash" {
    var bytes: [48]u8 = undefined;
    for (&bytes, 0..) |*byte, i| byte.* = @truncate(i * 5 + 1);
    inline for (.{ .p256, .p384 }) |kind| {
        const C = Curve(kind);
        const length = C.scalar.encoded_length;
        var key: PrivateKey = try .init(kind, bytes[0..length]);
        defer key.deinit();
        inline for (.{ .sha256, .sha384, .sha512 }) |hash| {
            const Ecdsa = std.crypto.sign.ecdsa.Ecdsa(C, HashType(hash));
            const public: Ecdsa.PublicKey = .{ .p = try C.basePoint.mul(bytes[0..length].*, .big) };
            var previous: [signature_length_max]u8 = @splat(0);
            for (0..20) |i| {
                var out: [signature_length_max]u8 = @splat(0);
                const written = try key.sign(hash, "message"[0 .. i % 8], &out);
                try (try Ecdsa.Signature.fromDer(out[0..written])).verify("message"[0 .. i % 8], public);
                // Each signature has fresh randomness.
                try std.testing.expect(!std.mem.eql(u8, &previous, &out));
                previous = out;
            }
        }
        var out: [signature_length_max]u8 = undefined;
        try std.testing.expectError(error.BadHash, key.sign(null, "message", &out));
        try std.testing.expectError(error.BufferTooSmall, key.sign(.sha256, "message", out[0..60]));
    }
}

test "the first signature of RFC 8032, and keys that are none" {
    var seed: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&seed, "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    var key: PrivateKey = try .init(.ed25519, &seed);
    var out: [64]u8 = undefined;
    try std.testing.expectEqual(64, try key.sign(null, "", &out));
    try std.testing.expectEqualStrings("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b", &std.fmt.bytesToHex(out, .lower));
    try std.testing.expectError(error.BadHash, key.sign(.sha256, "", &out));
    key.deinit();
    try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&key), 0));

    const zeros: [48]u8 = @splat(0);
    const ones: [48]u8 = @splat(0xff);
    inline for (.{ .p256, .p384 }) |kind| {
        const scalar = Curve(kind).scalar;
        const length = scalar.encoded_length;
        try std.testing.expectError(error.BadPrivateKey, PrivateKey.init(kind, zeros[0..length]));
        try std.testing.expectError(error.BadPrivateKey, PrivateKey.init(kind, ones[0..length]));
        try std.testing.expectError(error.BadPrivateKey, PrivateKey.init(kind, ones[0 .. length - 1]));
        var order: [length]u8 = undefined;
        std.mem.writeInt(@Int(.unsigned, 8 * length), &order, scalar.field_order, .big);
        try std.testing.expectError(error.BadPrivateKey, PrivateKey.init(kind, &order));
        order[length - 1] -= 1;
        _ = try PrivateKey.init(kind, &order);
    }
    try std.testing.expectError(error.BadPrivateKey, PrivateKey.init(.ed25519, zeros[0..31]));
}
