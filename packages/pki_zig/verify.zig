//! Signatures on certificates, requests and revocation lists. The checks are
//! those of the TLS engine in `zig_tls/signature.zig`, so there is one RSA
//! verifier. It finds the key in a certificate; here that is an empty shell
//! around the SubjectPublicKeyInfo, which this package has already parsed.

const std = @import("std");
const der = @import("der.zig");
const signature = @import("zig_tls").signature;
const SignatureScheme = @import("zig_tls").types.SignatureScheme;

const Tag = der.Tag;

/// Algorithms with a hash of at least 256 bits. SHA-1 and MD5, and ECDSA with
/// SHA-512, which the verifier does not have, are left out.
pub const Algorithm = enum {
    rsa_pkcs1_sha256,
    rsa_pkcs1_sha384,
    rsa_pkcs1_sha512,
    rsa_pss_sha256,
    rsa_pss_sha384,
    rsa_pss_sha512,
    ecdsa_sha256,
    ecdsa_sha384,
    ed25519,

    /// Compares the whole AlgorithmIdentifier, so parameters have one form. Null
    /// stands for an algorithm that cannot be verified.
    pub fn fromDer(encoded: []const u8) ?Algorithm {
        for (std.enums.values(Algorithm)) |algorithm| if (std.mem.eql(u8, algorithm.toDer(), encoded)) return algorithm;
        return null;
    }

    pub fn toDer(algorithm: Algorithm) []const u8 {
        return switch (algorithm) {
            .rsa_pkcs1_sha256 => "\x30\x0d\x06\x09" ++ pkcs1 ++ "\x0b\x05\x00",
            .rsa_pkcs1_sha384 => "\x30\x0d\x06\x09" ++ pkcs1 ++ "\x0c\x05\x00",
            .rsa_pkcs1_sha512 => "\x30\x0d\x06\x09" ++ pkcs1 ++ "\x0d\x05\x00",
            .rsa_pss_sha256 => pss("\x01", "\x20"),
            .rsa_pss_sha384 => pss("\x02", "\x30"),
            .rsa_pss_sha512 => pss("\x03", "\x40"),
            .ecdsa_sha256 => "\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02",
            .ecdsa_sha384 => "\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x03",
            .ed25519 => "\x30\x05\x06\x03\x2b\x65\x70",
        };
    }

    const pkcs1 = "\x2a\x86\x48\x86\xf7\x0d\x01\x01";

    /// MGF1 with the same hash and a salt as long as the hash (RFC 4055 3.1).
    fn pss(comptime hash: *const [1]u8, comptime salt: *const [1]u8) []const u8 {
        const digest = "\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02" ++ hash ++ "\x05\x00";
        return "\x30\x41\x06\x09" ++ pkcs1 ++ "\x0a\x30\x34\xa0\x0f" ++ digest ++
            "\xa1\x1c\x30\x1a\x06\x09" ++ pkcs1 ++ "\x08" ++ digest ++ "\xa2\x03\x02\x01" ++ salt;
    }

    fn scheme(algorithm: Algorithm) SignatureScheme {
        return switch (algorithm) {
            .rsa_pkcs1_sha256 => .rsa_pkcs1_sha256,
            .rsa_pkcs1_sha384 => .rsa_pkcs1_sha384,
            .rsa_pkcs1_sha512 => .rsa_pkcs1_sha512,
            .rsa_pss_sha256 => .rsa_pss_rsae_sha256,
            .rsa_pss_sha384 => .rsa_pss_rsae_sha384,
            .rsa_pss_sha512 => .rsa_pss_rsae_sha512,
            .ecdsa_sha256 => .ecdsa_secp256r1_sha256,
            .ecdsa_sha384 => .ecdsa_secp384r1_sha384,
            .ed25519 => .ed25519,
        };
    }
};

/// Longer than the SubjectPublicKeyInfo of an RSA key of 8192 bits.
pub const spki_len_max = 1200;

/// Checks `sig` over `message` with the key in `spki`, an encoded
/// SubjectPublicKeyInfo. Any curve goes with any hash, as in X.509.
pub fn verify(algorithm: ?Algorithm, spki: []const u8, message: []const u8, sig: []const u8) error{ BadSignature, UnsupportedSignature }!void {
    const known = algorithm orelse return error.UnsupportedSignature;
    if (spki.len > spki_len_max) return error.UnsupportedSignature;
    var buffer: [spki_len_max + 32]u8 = undefined;
    const shell = writeShell(&buffer, spki) catch unreachable;
    signature.verifyTls12(known.scheme(), shell, message, sig) catch |err| return switch (err) {
        error.UnsupportedCertificate, error.IllegalParameter => error.UnsupportedSignature,
        else => error.BadSignature,
    };
}

fn writeShell(buffer: []u8, spki: []const u8) der.Writer.Error![]const u8 {
    var w: der.Writer = .init(buffer);
    const certificate = try w.open(Tag.sequence);
    const tbs = try w.open(Tag.sequence);
    try w.unsigned("\x01");
    for (0..4) |_| try w.element(Tag.sequence, ""); // algorithm, issuer, validity, subject
    try w.bytes(spki);
    try w.close(tbs);
    try w.element(Tag.sequence, "");
    try w.wholeBytes("");
    try w.close(certificate);
    return w.written();
}

const testing = std.testing;

test "algorithm identifiers are complete DER and tell the algorithms apart" {
    for (std.enums.values(Algorithm)) |algorithm| {
        const encoded = algorithm.toDer();
        _ = try der.single(encoded, Tag.sequence);
        try testing.expectEqual(algorithm, Algorithm.fromDer(encoded).?);
    }
    // sha1WithRSAEncryption, ecdsa-with-SHA1 and sha256WithRSAEncryption without NULL.
    try testing.expectEqual(null, Algorithm.fromDer("\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x05\x05\x00"));
    try testing.expectEqual(null, Algorithm.fromDer("\x30\x09\x06\x07\x2a\x86\x48\xce\x3d\x04\x01"));
    try testing.expectEqual(null, Algorithm.fromDer("\x30\x0b\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b"));
    try testing.expectError(error.UnsupportedSignature, verify(null, "", "", ""));
}
