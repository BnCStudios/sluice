//! Issues certificates, requests and revocation lists. `generateCa`,
//! `issueLeaf` and `generateCsr` make what the functions of the same names in
//! `pki.x509` make, with Zig types and with key identifiers.

const std = @import("std");
const der = @import("der.zig");
const time = @import("time.zig");
const names = @import("names.zig");
const key = @import("key.zig");
const signer = @import("signer.zig");
const extensions = @import("extensions.zig");
const certificate = @import("certificate.zig");
const csr = @import("csr.zig");
const crl = @import("crl.zig");

const Tag = der.Tag;
const Id = extensions.Id;
const Certificate = certificate.Certificate;
const KeyUsage = extensions.KeyUsage;
const KeyPair = signer.KeyPair;

pub const Error = der.Writer.Error || error{
    InvalidTime,
    InvalidName,
    InvalidSerial,
    InvalidConstraint,
    SigningFailed,
    /// This package could not read the result again, because of the `extra`
    /// extension or the public key.
    Malformed,
};

/// Common names have at most 64 characters (RFC 5280 appendix A.1).
pub const common_name_max = 64;

/// A name to put into a certificate, or a constraint on names.
pub const AlternativeName = union(enum) {
    dns: []const u8,
    /// 4 or 16 bytes. A constraint has as many mask bytes after them.
    ip: []const u8,
    uri: []const u8,
    email: []const u8,

    fn write(name: AlternativeName, w: *der.Writer) Error!void {
        const tag: u8, const value = switch (name) {
            .email => |email| .{ Tag.primitive(1), email },
            .dns => |dns| .{ Tag.primitive(2), dns },
            .uri => |uri| .{ Tag.primitive(6), uri },
            .ip => |ip| .{ Tag.primitive(7), ip },
        };
        if (name != .ip) for (value) |c| if (!std.ascii.isPrint(c)) return error.InvalidName;
        try w.element(tag, value);
    }
};

pub const Template = struct {
    /// Magnitude of 1 to 20 bytes, not zero.
    serial: []const u8,
    /// Empty for a subject without a name, which needs `alternative_names` and
    /// an issuer.
    common_name: []const u8,
    not_before: i64,
    not_after: i64,
    /// Null for a certificate that is not a CA.
    ca: ?struct { path_len: ?u32 } = null,
    /// Bits of `extensions.KeyUsage`. Zero leaves the extension out.
    key_usage: u8,
    server_auth: bool = false,
    client_auth: bool = false,
    alternative_names: []const AlternativeName = &.{},
    permitted: []const AlternativeName = &.{},
    excluded: []const AlternativeName = &.{},
    /// Another extension, critical if this package should not know it.
    extra: ?extensions.Extension = null,
};

/// Issues a certificate for the encoded SubjectPublicKeyInfo `spki`, signed by
/// `issuer_key`. Without `issuer` it is self-issued. Returns the DER in `out`,
/// which `Certificate.parse` accepts.
pub fn issue(out: []u8, template: *const Template, spki: []const u8, issuer: ?*const Certificate, issuer_key: *const KeyPair) Error![]const u8 {
    const serial = std.mem.trimStart(u8, template.serial, "\x00");
    if (serial.len == 0 or serial.len > certificate.serial_len_max) return error.InvalidSerial;
    if (template.common_name.len == 0 and (issuer == null or template.alternative_names.len == 0)) return error.InvalidName;
    if (issuer) |ca| if (ca.subject.isEmpty()) return error.InvalidName;
    if (template.not_before > template.not_after) return error.InvalidTime;

    var w: der.Writer = .init(out[0..@min(out.len, certificate.len_max)]);
    const outer = try w.open(Tag.sequence);
    const body = try w.open(Tag.sequence);
    try w.bytes("\xa0\x03\x02\x01\x02"); // version 3
    try w.unsigned(serial);
    try w.bytes(issuer_key.algorithm().toDer());
    if (issuer) |ca| try w.bytes(ca.subject.encoded) else try writeName(&w, template.common_name);
    const validity = try w.open(Tag.sequence);
    try time.write(&w, template.not_before);
    try time.write(&w, template.not_after);
    try w.close(validity);
    try writeName(&w, template.common_name);
    try w.bytes(spki);
    const wrapped = try w.open(Tag.constructed(3));
    const list = try w.open(Tag.sequence);

    {
        const ext = try openExtension(&w, Id.basic_constraints, true);
        const fields = try w.open(Tag.sequence);
        if (template.ca) |ca| {
            try w.element(Tag.boolean, "\xff");
            if (ca.path_len) |limit| try w.unsigned(&std.mem.toBytes(std.mem.nativeToBig(u32, limit)));
        }
        try w.close(fields);
        try closeExtension(&w, ext);
    }
    if (template.key_usage != 0) {
        const ext = try openExtension(&w, Id.key_usage, true);
        try w.element(Tag.bit_string, &.{ @ctz(template.key_usage), template.key_usage });
        try closeExtension(&w, ext);
    }
    if (template.server_auth or template.client_auth) {
        const ext = try openExtension(&w, Id.ext_key_usage, false);
        const fields = try w.open(Tag.sequence);
        if (template.server_auth) try w.element(Tag.object_identifier, extensions.purpose.server_auth);
        if (template.client_auth) try w.element(Tag.object_identifier, extensions.purpose.client_auth);
        try w.close(fields);
        try closeExtension(&w, ext);
    }
    if (template.alternative_names.len != 0) try writeAlternativeNames(&w, template.alternative_names, template.common_name.len == 0);
    if (template.permitted.len != 0 or template.excluded.len != 0) {
        const ext = try openExtension(&w, Id.name_constraints, true);
        const start = w.len;
        const fields = try w.open(Tag.sequence);
        try writeSubtrees(&w, Tag.constructed(0), template.permitted);
        try writeSubtrees(&w, Tag.constructed(1), template.excluded);
        try w.close(fields);
        const made = names.Constraints.parse(w.buffer[start..w.len]) catch return error.InvalidConstraint;
        if (made.leading_dot) return error.InvalidConstraint;
        try closeExtension(&w, ext);
    }
    {
        const ext = try openExtension(&w, Id.subject_key_id, false);
        try w.element(Tag.octet_string, &keyId(spki));
        try closeExtension(&w, ext);
    }
    const authority: ?[]const u8 = if (issuer) |ca| (if (ca.ext.subject_key_id) |id| id.bytes else null) else &keyId(spki);
    if (authority) |bytes| {
        const ext = try openExtension(&w, Id.authority_key_id, false);
        const fields = try w.open(Tag.sequence);
        try w.element(Tag.primitive(0), bytes);
        try w.close(fields);
        try closeExtension(&w, ext);
    }
    if (template.extra) |extra| try writeExtension(&w, extra);

    try w.close(list);
    try w.close(wrapped);
    try w.close(body);
    const bytes = try sign(&w, outer, issuer_key);
    _ = try Certificate.parse(bytes);
    return bytes;
}

/// Signs everything after `start`, one closed element, and closes the outer one.
fn sign(w: *der.Writer, start: usize, issuer_key: *const KeyPair) Error![]const u8 {
    var buffer: [signer.signature_len_max]u8 = undefined;
    const signature = try issuer_key.sign(w.buffer[start..w.len], &buffer);
    try w.bytes(issuer_key.algorithm().toDer());
    try w.wholeBytes(signature);
    try w.close(start);
    return w.written();
}

/// The first 160 bits of the SHA-256 of the key (RFC 7093 method 1).
fn keyId(spki: []const u8) [20]u8 {
    var info: der.Reader = .init(der.single(spki, Tag.sequence) catch "");
    _ = info.next() catch {};
    const bits = info.wholeBytes() catch spki;
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(bits, &digest, .{});
    return digest[0..20].*;
}

const Open = struct { ext: usize, value: usize };

fn openExtension(w: *der.Writer, id: u8, critical: bool) Error!Open {
    const ext = try w.open(Tag.sequence);
    try w.element(Tag.object_identifier, &.{ 0x55, 0x1d, id });
    if (critical) try w.element(Tag.boolean, "\xff");
    return .{ .ext = ext, .value = try w.open(Tag.octet_string) };
}

fn closeExtension(w: *der.Writer, open: Open) Error!void {
    try w.close(open.value);
    try w.close(open.ext);
}

fn writeExtension(w: *der.Writer, extension: extensions.Extension) Error!void {
    const ext = try w.open(Tag.sequence);
    try w.element(Tag.object_identifier, extension.id);
    if (extension.critical) try w.element(Tag.boolean, "\xff");
    try w.element(Tag.octet_string, extension.value);
    try w.close(ext);
}

fn writeAlternativeNames(w: *der.Writer, list: []const AlternativeName, critical: bool) Error!void {
    const ext = try openExtension(w, Id.subject_alt_name, critical);
    const fields = try w.open(Tag.sequence);
    for (list) |name| {
        switch (name) {
            .dns => |dns| if (!names.isDnsName(dns, .{ .wildcard = true, .underscore = true })) return error.InvalidName,
            .ip => |ip| if (ip.len != 4 and ip.len != 16) return error.InvalidName,
            else => {},
        }
        try name.write(w);
    }
    try w.close(fields);
    try closeExtension(w, ext);
}

fn writeSubtrees(w: *der.Writer, tag: u8, list: []const AlternativeName) Error!void {
    if (list.len == 0) return;
    const subtrees = try w.open(tag);
    for (list) |name| {
        const subtree = try w.open(Tag.sequence);
        try name.write(w);
        try w.close(subtree);
    }
    try w.close(subtrees);
}

fn writeName(w: *der.Writer, common_name: []const u8) Error!void {
    const name = try w.open(Tag.sequence);
    if (common_name.len != 0) {
        if (common_name.len > common_name_max) return error.InvalidName;
        for (common_name) |c| if (!std.ascii.isPrint(c)) return error.InvalidName;
        const rdn = try w.open(Tag.set);
        const attribute = try w.open(Tag.sequence);
        try w.element(Tag.object_identifier, certificate.Name.common_name);
        try w.element(Tag.utf8_string, common_name);
        try w.close(attribute);
        try w.close(rdn);
    }
    try w.close(name);
}

/// Writes a certification request for `common_name` as a DNS name, which may be
/// longer than a common name; then the subject is empty. Returns the DER.
pub fn request(out: []u8, common_name: []const u8, subject_key: *const KeyPair) Error![]const u8 {
    if (!names.isDnsName(common_name, .{})) return error.InvalidName;
    var w: der.Writer = .init(out[0..@min(out.len, csr.len_max)]);
    const outer = try w.open(Tag.sequence);
    const body = try w.open(Tag.sequence);
    try w.unsigned("\x00");
    try writeName(&w, if (common_name.len <= common_name_max) common_name else "");
    try key.writePublic(&w, subject_key);
    const attributes = try w.open(Tag.constructed(0));
    const attribute = try w.open(Tag.sequence);
    try w.element(Tag.object_identifier, csr.extension_request);
    const values = try w.open(Tag.set);
    const list = try w.open(Tag.sequence);
    try writeAlternativeNames(&w, &.{.{ .dns = common_name }}, false);
    try w.close(list);
    try w.close(values);
    try w.close(attribute);
    try w.close(attributes);
    try w.close(body);
    const bytes = try sign(&w, outer, subject_key);
    _ = try csr.Request.parse(bytes);
    return bytes;
}

pub const Revoked = struct { serial: []const u8, at: i64 };

pub const CrlTemplate = struct {
    number: u64,
    this_update: i64,
    next_update: i64,
    revoked: []const Revoked,
    extra: ?extensions.Extension = null,
};

/// Issues a revocation list. Returns the DER in `out`, which `Crl.parse` accepts.
pub fn issueCrl(out: []u8, template: *const CrlTemplate, issuer: *const Certificate, issuer_key: *const KeyPair) Error![]const u8 {
    if (issuer.subject.isEmpty()) return error.InvalidName;
    if (template.this_update > template.next_update) return error.InvalidTime;
    var w: der.Writer = .init(out[0..@min(out.len, crl.len_max)]);
    const outer = try w.open(Tag.sequence);
    const body = try w.open(Tag.sequence);
    try w.unsigned("\x01"); // version 2
    try w.bytes(issuer_key.algorithm().toDer());
    try w.bytes(issuer.subject.encoded);
    try time.write(&w, template.this_update);
    try time.write(&w, template.next_update);
    if (template.revoked.len != 0) {
        const entries = try w.open(Tag.sequence);
        for (template.revoked) |revoked| {
            const entry = try w.open(Tag.sequence);
            const serial = std.mem.trimStart(u8, revoked.serial, "\x00");
            if (serial.len > certificate.serial_len_max) return error.InvalidSerial;
            try w.unsigned(serial);
            try time.write(&w, revoked.at);
            try w.close(entry);
        }
        try w.close(entries);
    }
    const wrapped = try w.open(Tag.constructed(0));
    const list = try w.open(Tag.sequence);
    if (issuer.ext.subject_key_id) |id| {
        const ext = try openExtension(&w, Id.authority_key_id, false);
        const fields = try w.open(Tag.sequence);
        try w.element(Tag.primitive(0), id.bytes);
        try w.close(fields);
        try closeExtension(&w, ext);
    }
    const ext = try openExtension(&w, Id.crl_number, false);
    try w.unsigned(&std.mem.toBytes(std.mem.nativeToBig(u64, template.number)));
    try closeExtension(&w, ext);
    if (template.extra) |extra| try writeExtension(&w, extra);
    try w.close(list);
    try w.close(wrapped);
    try w.close(body);
    const bytes = try sign(&w, outer, issuer_key);
    _ = try crl.Crl.parse(bytes);
    return bytes;
}

/// A key pair and its certificate, which are kept in this value.
pub const Identity = struct {
    key: KeyPair,
    buffer: [len_max]u8,
    len: usize,

    pub const len_max = 4096;

    pub fn deinit(self: *Identity) void {
        self.key.deinit();
    }

    pub fn encoded(self: *const Identity) []const u8 {
        return self.buffer[0..self.len];
    }

    /// Borrows this value.
    pub fn certificate(self: *const Identity) Certificate {
        return Certificate.parse(self.encoded()) catch unreachable; // checked by `issue`
    }
};

pub const LeafUsage = enum { server_auth, client_auth, both };

/// Makes a P-256 root CA, or an intermediate under `parent` that may only issue
/// end-entity certificates. Valid from a minute before `now`.
pub fn generateCa(io: std.Io, common_name: []const u8, parent: ?*const Identity, serial: u64, now: i64, ttl_seconds: u32) !Identity {
    return make(io, &.{
        .serial = &std.mem.toBytes(std.mem.nativeToBig(u64, serial)),
        .common_name = common_name,
        .not_before = now -| 60,
        .not_after = now +| ttl_seconds,
        .ca = .{ .path_len = if (parent == null) null else 0 },
        .key_usage = KeyUsage.key_cert_sign | KeyUsage.crl_sign,
    }, parent);
}

/// Makes a P-256 leaf under `issuer`, or a self-signed one.
pub fn issueLeaf(
    io: std.Io,
    issuer: ?*const Identity,
    common_name: []const u8,
    alternative_names: []const AlternativeName,
    usage: LeafUsage,
    serial: u64,
    now: i64,
    ttl_seconds: u32,
) !Identity {
    return make(io, &.{
        .serial = &std.mem.toBytes(std.mem.nativeToBig(u64, serial)),
        .common_name = common_name,
        .not_before = now -| 60,
        .not_after = now +| ttl_seconds,
        .key_usage = KeyUsage.digital_signature,
        .server_auth = usage != .client_auth,
        .client_auth = usage != .server_auth,
        .alternative_names = alternative_names,
    }, issuer);
}

/// Makes a P-256 key and a certificate for it as `template` says.
pub fn make(io: std.Io, template: *const Template, issuer: ?*const Identity) !Identity {
    var self: Identity = .{ .key = try .generate(io, .p256), .buffer = undefined, .len = 0 };
    errdefer self.key.deinit();
    var spki_buffer: [128]u8 = undefined;
    var spki: der.Writer = .init(&spki_buffer);
    try key.writePublic(&spki, &self.key);
    const parent: ?Certificate = if (issuer) |ca| ca.certificate() else null;
    const signing_key = if (issuer) |ca| &ca.key else &self.key;
    self.len = (try issue(&self.buffer, template, spki.written(), if (parent) |*ca| ca else null, signing_key)).len;
    return self;
}

/// Makes a P-256 key and a request for `dns_name` with it.
pub fn generateCsr(io: std.Io, dns_name: []const u8, out: []u8) !struct { key: KeyPair, der: []const u8 } {
    var subject_key: KeyPair = try .generate(io, .p256);
    errdefer subject_key.deinit();
    const bytes = try request(out, dns_name, &subject_key);
    return .{ .key = subject_key, .der = bytes };
}
