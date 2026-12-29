//! Decides about server identities with `-Dcrypto-backend=zig`: `x509.zig` asks
//! here first and gives libcrypto only the certificates that passed. Refusals
//! have names of their own, because an operator sees the name and little else.

const std = @import("std");
const pki_zig = @import("pki_zig");
const path = pki_zig.path;
const Certificate = pki_zig.Certificate;

pub const Error = error{
    OutOfMemory,
    CaLoadFailed,
    CaBundleMalformed,
    CaNotCurrentlyValid,
    CaNotCertificateAuthority,
    CertLoadFailed,
    CertChainMalformed,
    CertEncrypted,
    CertNotCurrentlyValid,
    CertCriticalExtension,
    CertServerPurpose,
    CertChainIssuerNotCa,
    CertChainBroken,
    CertChainPathLength,
    CertNameConstraint,
    // Only this backend has these. AWS-LC accepts most of what they refuse.
    CertChainTooLong,
    CertNamesTooMany,
    CertKeyUnsupported,
    CertSignatureUnsupported,
    CertNameConstraintUnsupported,
    CertNameConstraintForm,
    CertKeyIdentifierForm,
    CertExtendedKeyUsageMissing,
    CertExtendedKeyUsageForm,
    CertLeafIsCertificateAuthority,
    CertSerialNumberZero,
    CertAlternativeNameForm,
};

/// Reads the trust anchors for clients. The handshake itself checks client
/// chains against them with libcrypto, so they need no more here than there.
pub fn readAnchors(arena: std.mem.Allocator, pem: []const u8, now: i64) Error![]const Certificate {
    const anchors = try read(arena, pem, error.CaLoadFailed, error.CaBundleMalformed);
    for (anchors) |*anchor| {
        if (!isValidAt(anchor, now)) return error.CaNotCurrentlyValid;
        const may_issue = if (anchor.ext.key_usage) |usage| usage.has(pki_zig.extensions.KeyUsage.key_cert_sign) else true;
        if (!anchor.isCa() or !may_issue) return error.CaNotCertificateAuthority;
    }
    return anchors;
}

/// Reads a server certificate and the issuers after it, each of which issued
/// the one before. The chain need not end with a root.
pub fn readChain(arena: std.mem.Allocator, pem: []const u8, now: i64) Error![]const Certificate {
    const certs = try read(arena, pem, error.CertLoadFailed, error.CertChainMalformed);
    for (certs) |*cert| if (!isValidAt(cert, now)) return error.CertNotCurrentlyValid;
    const end = &certs[certs.len - 1];
    const has_root = certs.len > 1 and end.isSelfIssued();
    if (certs.len - 1 - @intFromBool(has_root) > path.depth_max) return error.CertChainTooLong;
    const options: path.Options = .{
        .profile = .private,
        .usage = .server_auth,
        .now = now,
        .identity = null,
        // Enough for the most expensive key in every issuer.
        .limits = .{ .signature_checks = 8 * (path.depth_max + 1) },
    };
    var budget: path.Budget = .init(options.limits);
    var chain = path.Path.start(&options, &budget, &certs[0]) catch |err| return named(err);
    // It issued itself, so it is what its authority key identifier has to name.
    if (certs.len == 1 and certs[0].isSelfIssued() and !path.isOwnAuthority(&certs[0])) return error.CertKeyIdentifierForm;
    for (certs[1..]) |*issuer| {
        const extended = if (has_root and issuer == end) chain.extend(issuer, .anchor, false) else chain.extend(issuer, .intermediate, false);
        extended catch |err| return named(err);
    }
    // Without its issuer a signature cannot be checked, but its algorithm can.
    // That of a root says nothing.
    if (!has_root and pki_zig.verify.Algorithm.fromDer(end.signed.algorithm) == null) return error.CertSignatureUnsupported;
    return certs;
}

/// True if the subjectAltName of the certificate `der` covers `host`. A host
/// like `*.example.com` needs that very entry.
pub fn coversHost(der: []const u8, host: []const u8) error{ CertLoadFailed, InvalidHost }!bool {
    const cert = Certificate.parse(der) catch return error.CertLoadFailed;
    if (std.mem.startsWith(u8, host, "*.")) {
        const alternative = cert.ext.alternative_names orelse return false;
        return alternative.list.hasWildcard(host);
    }
    return cert.covers(try .parse(host));
}

fn read(arena: std.mem.Allocator, pem: []const u8, first: Error, later: Error) Error![]const Certificate {
    var certs: std.ArrayList(Certificate) = .empty;
    var blocks: pki_zig.pem.Blocks = .init(pem);
    while (true) {
        const malformed = if (certs.items.len == 0) first else later;
        const block = (blocks.next() catch return malformed) orelse break;
        if (!std.mem.eql(u8, block.label, "CERTIFICATE")) return malformed;
        const der = block.decode(try arena.alloc(u8, block.decodedLenMax())) catch |err| switch (err) {
            error.Encrypted => return error.CertEncrypted,
            error.Malformed, error.NoSpaceLeft => return malformed,
        };
        try certs.append(arena, Certificate.parse(der) catch return malformed);
    }
    if (certs.items.len == 0) return first;
    return certs.items;
}

/// As `x509.zig` has it: the last second of the period no longer counts.
fn isValidAt(cert: *const Certificate, now: i64) bool {
    return cert.not_before <= now and now < cert.not_after;
}

fn named(err: path.Error) Error {
    return switch (err) {
        error.Malformed => error.CertChainMalformed,
        error.NotYetValid, error.Expired => error.CertNotCurrentlyValid,
        error.UnhandledCriticalExtension => error.CertCriticalExtension,
        error.WrongUsage => error.CertServerPurpose,
        error.NotCertificateAuthority => error.CertChainIssuerNotCa,
        error.UnknownIssuer, error.BadSignature => error.CertChainBroken,
        error.PathLengthExceeded => error.CertChainPathLength,
        error.NameConstraintViolation => error.CertNameConstraint,
        error.LimitExceeded => error.CertNamesTooMany, // the only limit that `readChain` leaves
        error.UnsupportedKey => error.CertKeyUnsupported,
        error.UnsupportedSignature => error.CertSignatureUnsupported,
        error.UnsupportedNameConstraint => error.CertNameConstraintUnsupported,
        error.NameConstraintForm => error.CertNameConstraintForm,
        error.KeyIdentifierForm => error.CertKeyIdentifierForm,
        error.ExtendedKeyUsageMissing => error.CertExtendedKeyUsageMissing,
        error.ExtendedKeyUsageForm => error.CertExtendedKeyUsageForm,
        error.CertificateAuthorityAsLeaf => error.CertLeafIsCertificateAuthority,
        error.SerialNumberZero => error.CertSerialNumberZero,
        error.AlternativeNameForm => error.CertAlternativeNameForm,
        // Of the web profile, of a name or a revocation list: none is asked for.
        error.BasicConstraintsNotCritical, error.NameMismatch, error.Revoked, error.InvalidCrl, error.RevocationUnknown => error.CertLoadFailed,
    };
}
