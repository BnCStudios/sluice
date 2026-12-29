//! Private keys that sign: ECDSA on P-256 and P-384, and Ed25519. The only file
//! of this package that uses the signing code of `std.crypto`.

const std = @import("std");
const der = @import("der.zig");
const verify = @import("verify.zig");

const P256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;
const P384 = std.crypto.sign.ecdsa.EcdsaP384Sha384;
const Ed25519 = std.crypto.sign.Ed25519;

pub const Kind = enum {
    p256,
    p384,
    ed25519,

    /// Length of the private scalar or seed.
    pub fn secretLen(kind: Kind) usize {
        return switch (kind) {
            .p256, .ed25519 => 32,
            .p384 => 48,
        };
    }
};

pub const secret_len_max = 48;
pub const public_len_max = 97;
pub const signature_len_max = P384.Signature.der_encoded_length_max;

/// A key pair. Wipe it with `deinit`.
pub const KeyPair = union(Kind) {
    p256: P256.KeyPair,
    p384: P384.KeyPair,
    ed25519: Ed25519.KeyPair,

    /// Makes a key from the system's entropy, and fails if there is none.
    pub fn generate(io: std.Io, kind: Kind) !KeyPair {
        var seed: [secret_len_max]u8 = undefined;
        defer std.crypto.secureZero(u8, &seed);
        try io.randomSecure(&seed);
        return switch (kind) {
            .p256 => .{ .p256 = try .generateDeterministic(seed[0..P256.KeyPair.seed_length].*) },
            .p384 => .{ .p384 = try .generateDeterministic(seed[0..P384.KeyPair.seed_length].*) },
            .ed25519 => .{ .ed25519 = try .generateDeterministic(seed[0..Ed25519.KeyPair.seed_length].*) },
        };
    }

    /// From a big-endian scalar in [1, n-1], or an Ed25519 seed.
    pub fn fromSecret(kind: Kind, bytes: []const u8) error{InvalidKey}!KeyPair {
        if (bytes.len != kind.secretLen()) return error.InvalidKey;
        switch (kind) {
            .p256 => return .{ .p256 = try fromScalar(P256, bytes[0..32]) },
            .p384 => return .{ .p384 = try fromScalar(P384, bytes[0..48]) },
            .ed25519 => return .{ .ed25519 = Ed25519.KeyPair.generateDeterministic(bytes[0..32].*) catch return error.InvalidKey },
        }
    }

    fn fromScalar(comptime Scheme: type, scalar: *const [Scheme.SecretKey.encoded_length]u8) error{InvalidKey}!Scheme.KeyPair {
        Scheme.Curve.scalar.rejectNonCanonical(scalar.*, .big) catch return error.InvalidKey;
        // Zero gives the point at infinity, which is an error here.
        return Scheme.KeyPair.fromSecretKey(.{ .bytes = scalar.* }) catch return error.InvalidKey;
    }

    pub fn deinit(key: *KeyPair) void {
        switch (key.*) {
            inline else => |*pair| std.crypto.secureZero(u8, std.mem.asBytes(&pair.secret_key)),
        }
    }

    /// The scalar or seed. The caller wipes `out`.
    pub fn secret(key: *const KeyPair, out: *[secret_len_max]u8) []const u8 {
        switch (key.*) {
            .p256 => |*pair| out[0..32].* = pair.secret_key.bytes,
            .p384 => |*pair| out[0..48].* = pair.secret_key.bytes,
            .ed25519 => |*pair| out[0..32].* = pair.secret_key.seed(),
        }
        return out[0..std.meta.activeTag(key.*).secretLen()];
    }

    /// The uncompressed point, or the Ed25519 public key.
    pub fn public(key: *const KeyPair, out: *[public_len_max]u8) []const u8 {
        switch (key.*) {
            .p256 => |*pair| {
                out[0..65].* = pair.public_key.toUncompressedSec1();
                return out[0..65];
            },
            .p384 => |*pair| {
                out[0..97].* = pair.public_key.toUncompressedSec1();
                return out[0..97];
            },
            .ed25519 => |*pair| {
                out[0..32].* = pair.public_key.toBytes();
                return out[0..32];
            },
        }
    }

    pub fn algorithm(key: KeyPair) verify.Algorithm {
        return switch (key) {
            .p256 => .ecdsa_sha256,
            .p384 => .ecdsa_sha384,
            .ed25519 => .ed25519,
        };
    }

    /// ECDSA nonces are derived from the key and the message, so signing needs
    /// no entropy.
    pub fn sign(key: *const KeyPair, message: []const u8, out: *[signature_len_max]u8) error{SigningFailed}![]const u8 {
        switch (key.*) {
            inline .p256, .p384 => |*pair| {
                const signature = pair.sign(message, null) catch return error.SigningFailed;
                var w: der.Writer = .init(out);
                const start = w.open(der.Tag.sequence) catch unreachable;
                w.unsigned(&signature.r) catch unreachable;
                w.unsigned(&signature.s) catch unreachable;
                w.close(start) catch unreachable;
                return w.written();
            },
            .ed25519 => |*pair| {
                const signature = pair.sign(message, null) catch return error.SigningFailed;
                out[0..64].* = signature.toBytes();
                return out[0..64];
            },
        }
    }
};
