//! X.509 v3 certificates (RFC 5280 section 4.1). `Certificate` borrows the DER
//! it was read from and allocates nothing.

const std = @import("std");
const der = @import("der.zig");
const time = @import("time.zig");
const names = @import("names.zig");
const verify = @import("verify.zig");
const key = @import("key.zig");
const extensions = @import("extensions.zig");

const Tag = der.Tag;
const Sha256 = std.crypto.hash.sha2.Sha256;

/// Longer certificates are refused before they are decoded.
pub const len_max = 64 * 1024;
pub const serial_len_max = 20;

/// A distinguished name. Two names are equal if their encodings are.
pub const Name = struct {
    encoded: []const u8,
    has_email: bool,

    /// Checks every attribute: an identifier and one directory string.
    pub fn read(r: *der.Reader) der.Error!Name {
        const element = try r.takeElement(Tag.sequence);
        var it: Attributes = .{ .rdns = .init(element.value) };
        var has_email = false;
        while (try it.read()) |attribute| has_email = has_email or std.mem.eql(u8, attribute.id, email_address);
        return .{ .encoded = element.encoded, .has_email = has_email };
    }

    pub fn isEmpty(name: Name) bool {
        return name.encoded.len == 2;
    }

    pub fn eql(a: Name, b: Name) bool {
        if (a.encoded.len == b.encoded.len) der.count(a.encoded.len / 16);
        return std.mem.eql(u8, a.encoded, b.encoded);
    }

    pub fn sha256(name: Name) [32]u8 {
        return hash(name.encoded);
    }

    pub const Attribute = struct { id: []const u8, value: []const u8 };

    pub const common_name = "\x55\x04\x03";
    const email_address = "\x2a\x86\x48\x86\xf7\x0d\x01\x09\x01";

    pub const Attributes = struct {
        rdns: der.Reader,
        rdn: der.Reader = .{ .rest = "" },

        fn read(it: *Attributes) der.Error!?Attribute {
            if (it.rdn.isEmpty()) {
                if (it.rdns.isEmpty()) return null;
                it.rdn = try it.rdns.enter(Tag.set);
            }
            var fields = try it.rdn.enter(Tag.sequence);
            const id = try fields.oid();
            const value = try fields.next();
            try fields.finish();
            const well_formed = switch (value.tag) {
                0x0c => std.unicode.utf8ValidateSlice(value.value),
                // Numeric, Printable, Teletex, IA5, Visible. Real names have
                // characters outside of these sets, and AWS-LC takes them too.
                // No decision reads the text: names are compared as encoded.
                0x12, 0x13, 0x14, 0x16, 0x1a => true,
                0x1c => value.value.len % 4 == 0, // Universal
                0x1e => value.value.len % 2 == 0, // BMP
                else => false,
            };
            if (!well_formed) return error.Malformed;
            return .{ .id = id, .value = value.value };
        }

        pub fn next(it: *Attributes) ?Attribute {
            return it.read() catch unreachable; // checked by `Name.read`
        }
    };

    pub fn attributes(name: Name) Attributes {
        return .{ .rdns = .init(der.single(name.encoded, Tag.sequence) catch unreachable) };
    }

    pub fn constraintSubject(name: Name) names.Subject {
        return .{ .empty = name.isEmpty(), .has_email = name.has_email };
    }
};

/// The signed part, the algorithm and the signature, which certificates,
/// requests and revocation lists all have around their contents.
pub const Signed = struct {
    /// Encoded, as it is hashed.
    body: []const u8,
    contents: []const u8,
    /// The whole AlgorithmIdentifier.
    algorithm: []const u8,
    signature: []const u8,

    pub fn parse(bytes: []const u8) der.Error!Signed {
        var outer: der.Reader = .init(try der.single(bytes, Tag.sequence));
        const body = try outer.takeElement(Tag.sequence);
        const algorithm = try readAlgorithm(&outer);
        const signature = try outer.wholeBytes();
        try outer.finish();
        return .{ .body = body.encoded, .contents = body.value, .algorithm = algorithm, .signature = signature };
    }

    pub fn verifyWith(signed: Signed, spki: []const u8) error{ BadSignature, UnsupportedSignature }!void {
        return verify.verify(.fromDer(signed.algorithm), spki, signed.body, signed.signature);
    }
};

/// An encoded AlgorithmIdentifier, whatever the algorithm is.
pub fn readAlgorithm(r: *der.Reader) der.Error![]const u8 {
    const element = try r.takeElement(Tag.sequence);
    var fields: der.Reader = .init(element.value);
    _ = try fields.oid();
    if (!fields.isEmpty()) _ = try fields.next();
    try fields.finish();
    return element.encoded;
}

pub const Certificate = struct {
    der: []const u8,
    signed: Signed,
    /// Magnitude without leading zeros, 1 to 20 bytes. Zero is one byte.
    serial: []const u8,
    issuer: Name,
    /// Both ends belong to the validity period.
    not_before: i64,
    not_after: i64,
    subject: Name,
    is_self_issued: bool,
    /// The whole SubjectPublicKeyInfo.
    spki: []const u8,
    key: key.PublicKey,
    ext: extensions.Extensions,

    pub fn parse(bytes: []const u8) der.Error!Certificate {
        if (bytes.len > len_max) return error.Malformed;
        const signed: Signed = try .parse(bytes);
        var fields: der.Reader = .init(signed.contents);
        // Only version 3 has extensions, and a CA cannot be told without them.
        var version = try fields.enter(Tag.constructed(0));
        if (try version.small() != 2) return error.Malformed;
        try version.finish();
        const serial = try fields.unsigned(serial_len_max);
        // RFC 5280 section 4.1.1.2: both algorithms are the same.
        if (!std.mem.eql(u8, try readAlgorithm(&fields), signed.algorithm)) return error.Malformed;
        const issuer: Name = try .read(&fields);
        if (issuer.isEmpty()) return error.Malformed;
        var validity = try fields.enter(Tag.sequence);
        const not_before = try time.read(&validity);
        const not_after = try time.read(&validity);
        try validity.finish();
        if (not_before > not_after) return error.Malformed;
        const subject: Name = try .read(&fields);
        const spki = (try fields.takeElement(Tag.sequence)).encoded;
        const ext: extensions.Extensions = if (try fields.optional(Tag.constructed(3))) |wrapped| try .parse(wrapped) else .{};
        // Unique identifiers would be between the two and are refused here.
        try fields.finish();
        return .{
            .der = bytes,
            .signed = signed,
            .serial = serial,
            .issuer = issuer,
            .not_before = not_before,
            .not_after = not_after,
            .subject = subject,
            .is_self_issued = issuer.eql(subject),
            .spki = spki,
            .key = try .parse(spki),
            .ext = ext,
        };
    }

    pub fn isSelfIssued(cert: *const Certificate) bool {
        return cert.is_self_issued;
    }

    pub fn isCa(cert: *const Certificate) bool {
        const basic = cert.ext.basic_constraints orelse return false;
        return basic.ca;
    }

    /// The serial number if it fits, or else 64 bits of its SHA-256, as
    /// `pki.x509.extractCertSerial` has it.
    pub fn serial64(cert: *const Certificate) error{InvalidSerial}!u64 {
        if (std.mem.eql(u8, cert.serial, "\x00")) return error.InvalidSerial;
        if (cert.serial.len <= 8) {
            var value: u64 = 0;
            for (cert.serial) |byte| value = value << 8 | byte;
            return value;
        }
        const digest = hash(cert.serial);
        return @max(1, std.mem.readInt(u64, digest[0..8], .big));
    }

    /// SHA-256 of the whole certificate.
    pub fn sha256(cert: *const Certificate) [32]u8 {
        return hash(cert.der);
    }

    /// SHA-256 of the SubjectPublicKeyInfo, the value of a key pin.
    pub fn spkiSha256(cert: *const Certificate) [32]u8 {
        return hash(cert.spki);
    }

    /// True if the subjectAltName covers `identity`.
    pub fn covers(cert: *const Certificate, identity: names.Identity) bool {
        const alternative = cert.ext.alternative_names orelse return false;
        return alternative.list.match(identity);
    }
};

fn hash(bytes: []const u8) [32]u8 {
    var digest: [32]u8 = undefined;
    Sha256.hash(bytes, &digest, .{});
    return digest;
}
