//! X25519 and ML-KEM-768 on std's constant-time code, with fixed-size
//! arguments and nothing secret left on the stack.

const std = @import("std");
const secret = @import("secret.zig");

const X25519 = std.crypto.dh.X25519;
const MlKem768 = std.crypto.kem.ml_kem.MLKem768;

pub const mlkem_public_length = MlKem768.PublicKey.encoded_length;
pub const mlkem_ciphertext_length = MlKem768.ciphertext_length;

pub const Error = error{BadPublicKey};

pub fn x25519Public(scalar: *const [32]u8, out: *[32]u8) void {
    secret.call(x25519PublicInner, .{ scalar, out });
}

fn x25519PublicInner(scalar: *const [32]u8, out: *[32]u8) void {
    out.* = X25519.recoverPublicKey(scalar.*);
}

/// Refuses a peer value of small order, whose result is zero for every scalar
/// (RFC 7748 section 6.1).
pub fn x25519(scalar: *const [32]u8, peer: *const [32]u8, out: *[32]u8) Error!void {
    return secret.call(x25519Inner, .{ scalar, peer, out });
}

fn x25519Inner(scalar: *const [32]u8, peer: *const [32]u8, out: *[32]u8) Error!void {
    out.* = X25519.scalarmult(scalar.*, peer.*) catch return error.BadPublicKey;
}

/// The key pair is always made from its seed, d and then z (FIPS 203).
pub fn mlkemPublic(seed: *const [64]u8, out: *[mlkem_public_length]u8) void {
    secret.call(mlkemPublicInner, .{ seed, out });
}

fn mlkemPublicInner(seed: *const [64]u8, out: *[mlkem_public_length]u8) void {
    var keys = MlKem768.KeyPair.generateDeterministic(seed.*) catch unreachable;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&keys));
    out.* = keys.public_key.toBytes();
}

/// Refuses a key with coefficients that are not reduced (FIPS 203 section 7.2).
pub fn mlkemEncapsulate(public: *const [mlkem_public_length]u8, seed: *const [32]u8, ciphertext: *[mlkem_ciphertext_length]u8, shared: *[32]u8) Error!void {
    return secret.call(mlkemEncapsulateInner, .{ public, seed, ciphertext, shared });
}

fn mlkemEncapsulateInner(public: *const [mlkem_public_length]u8, seed: *const [32]u8, ciphertext: *[mlkem_ciphertext_length]u8, shared: *[32]u8) Error!void {
    const key = MlKem768.PublicKey.fromBytes(public) catch return error.BadPublicKey;
    const result = key.encapsDeterministic(seed);
    ciphertext.* = result.ciphertext;
    shared.* = result.shared_secret;
}

/// A wrong ciphertext gives an unrelated secret, not an error.
pub fn mlkemDecapsulate(seed: *const [64]u8, ciphertext: *const [mlkem_ciphertext_length]u8, shared: *[32]u8) void {
    secret.call(mlkemDecapsulateInner, .{ seed, ciphertext, shared });
}

fn mlkemDecapsulateInner(seed: *const [64]u8, ciphertext: *const [mlkem_ciphertext_length]u8, shared: *[32]u8) void {
    var keys = MlKem768.KeyPair.generateDeterministic(seed.*) catch unreachable;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&keys));
    shared.* = keys.secret_key.decaps(ciphertext) catch unreachable;
}

test "X25519 of RFC 7748 section 6.1, and peers of small order" {
    var alice: [32]u8 = undefined;
    var bob: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&alice, "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    _ = try std.fmt.hexToBytes(&bob, "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    var alice_public: [32]u8 = undefined;
    var bob_public: [32]u8 = undefined;
    x25519Public(&alice, &alice_public);
    x25519Public(&bob, &bob_public);
    try std.testing.expectEqualStrings("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", &std.fmt.bytesToHex(alice_public, .lower));
    var shared: [32]u8 = undefined;
    try x25519(&alice, &bob_public, &shared);
    try std.testing.expectEqualStrings("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", &std.fmt.bytesToHex(shared, .lower));
    try x25519(&bob, &alice_public, &shared);
    try std.testing.expectEqualStrings("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", &std.fmt.bytesToHex(shared, .lower));

    // 0, 1, p - 1, p, p + 1 and the two points of order eight.
    for ([_][]const u8{
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
    }) |hex| {
        var peer: [32]u8 = undefined;
        _ = try std.fmt.hexToBytes(&peer, hex);
        try std.testing.expectError(error.BadPublicKey, x25519(&alice, &peer, &shared));
    }
}

test "ML-KEM agrees with itself, and a wrong ciphertext gives another secret" {
    const seed: [64]u8 = @splat(3);
    const message: [32]u8 = @splat(9);
    var public: [mlkem_public_length]u8 = undefined;
    mlkemPublic(&seed, &public);
    var ciphertext: [mlkem_ciphertext_length]u8 = undefined;
    var sent: [32]u8 = undefined;
    var received: [32]u8 = undefined;
    try mlkemEncapsulate(&public, &message, &ciphertext, &sent);
    mlkemDecapsulate(&seed, &ciphertext, &received);
    try std.testing.expectEqual(sent, received);
    ciphertext[500] ^= 1;
    mlkemDecapsulate(&seed, &ciphertext, &received);
    try std.testing.expect(!std.mem.eql(u8, &sent, &received));
    // 4095 is above the modulus.
    public[0..3].* = @splat(0xff);
    try std.testing.expectError(error.BadPublicKey, mlkemEncapsulate(&public, &message, &ciphertext, &sent));
}
