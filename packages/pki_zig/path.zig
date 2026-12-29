//! Certification path validation (RFC 5280 section 6) and a bounded search for
//! a path. Everything a peer can multiply is counted: certificates, depth,
//! steps, signature checks and name comparisons. A limit that is reached
//! refuses the chain. Revocation is checked on a complete path; see
//! `Options.revocation` for a certificate that no list covers.

const std = @import("std");
const der = @import("der.zig");
const names = @import("names.zig");
const extensions = @import("extensions.zig");
const certificate = @import("certificate.zig");
const Certificate = certificate.Certificate;
const Crl = @import("crl.zig").Crl;
const KeyUsage = extensions.KeyUsage;

/// The most intermediates that any path has.
pub const depth_max = 16;

/// How closely certificates have to follow their profile. Whatever decides
/// about trust is the same in both: signatures, keys, dates, basic constraints,
/// usages, name constraints and critical extensions.
pub const Profile = enum {
    /// RFC 5280 and the parts of the CA/Browser Forum Baseline Requirements
    /// that can be seen in a certificate.
    web_pki,
    /// For a CA of one's own. Key identifiers may be missing, clients need no
    /// subjectAltName and DNS names may have an underscore. An authority key
    /// identifier may state the issuer and serial number of the issuing CA, if
    /// it states both and they are right. Basic and name constraints of a CA need
    /// not be critical; they apply all the same.
    private,
};

pub const Usage = enum { server_auth, client_auth };

pub const Limits = struct {
    /// Certificates sent along with the leaf.
    intermediates: u16 = 64,
    /// Intermediates on one path, at most `depth_max`.
    depth: u8 = 8,
    /// Issuers tried, over the whole search.
    steps: u32 = 2_000,
    /// A large RSA key counts as eight.
    signature_checks: u32 = 100,
    name_checks: u32 = 250_000,
};

pub const Options = struct {
    profile: Profile,
    usage: Usage,
    /// Seconds since 1970, rounded down.
    now: i64,
    /// Who a server has to be. Null leaves the name unchecked, for clients and
    /// for callers that check it with `Certificate.covers`.
    identity: ?names.Identity,
    /// Intermediates that are not self-issued, as a trust anchor's path length
    /// counts them.
    max_chain_depth: ?u8 = null,
    crls: []const Crl = &.{},
    revocation: Revocation = .if_covered,
    limits: Limits = .{},

    /// A list covers a certificate if both have the same issuer. A list that
    /// covers one and is not valid always refuses it.
    pub const Revocation = enum {
        /// Without a list for it, a certificate counts as not revoked. This is
        /// what `-Dcrypto-backend=aws-lc` does.
        if_covered,
        /// Every certificate below the trust anchor needs a list.
        required,
    };
};

pub const Error = error{
    /// The leaf is not strict DER or not an X.509 v3 certificate.
    Malformed,
    LimitExceeded,
    UnknownIssuer,
    NotYetValid,
    Expired,
    UnhandledCriticalExtension,
    UnsupportedKey,
    UnsupportedSignature,
    BadSignature,
    NotCertificateAuthority,
    /// Key usage or extended key usage does not allow this use.
    WrongUsage,
    PathLengthExceeded,
    NameConstraintViolation,
    UnsupportedNameConstraint,
    NameMismatch,
    // The form that `Options.profile` asks for.
    /// Missing, critical, incomplete, or on a root not its own.
    KeyIdentifierForm,
    BasicConstraintsNotCritical,
    /// Not critical, a DNS constraint with a leading dot, or not in a CA.
    NameConstraintForm,
    /// A certificate without it could be for anything.
    ExtendedKeyUsageMissing,
    /// Critical, anyExtendedKeyUsage in a leaf, or present in a root.
    ExtendedKeyUsageForm,
    /// The peer shows a CA certificate as its own.
    CertificateAuthorityAsLeaf,
    SerialNumberZero,
    /// Missing, critical next to a subject or not without one, or an entry that
    /// is no host name.
    AlternativeNameForm,
    Revoked,
    InvalidCrl,
    RevocationUnknown,
};

const Role = enum { leaf, intermediate, anchor };

pub const Budget = struct {
    steps: u32,
    signature_checks: u32,
    names: names.Budget,

    pub fn init(limits: Limits) Budget {
        return .{ .steps = limits.steps, .signature_checks = limits.signature_checks, .names = .{ .left = limits.name_checks } };
    }

    fn spend(counter: *u32) error{LimitExceeded}!void {
        if (counter.* == 0) return error.LimitExceeded;
        counter.* -= 1;
    }

    /// An RSA key above 4096 bits or with an exponent above 24 bits takes up to
    /// eight times as long as the slowest other key, and counts so.
    fn spendSignature(budget: *Budget, issuer: *const Certificate) error{LimitExceeded}!void {
        const cost: u32 = switch (issuer.key) {
            .rsa => |rsa| if (rsa.modulus.len > 512 or rsa.exponent.len > 3) 8 else 1,
            else => 1,
        };
        if (budget.signature_checks < cost) return error.LimitExceeded;
        budget.signature_checks -= cost;
    }
};

/// A path under construction, from the leaf up. Each step checks one more
/// certificate against all below it.
pub const Path = struct {
    options: *const Options,
    budget: *Budget,
    buffer: [depth_max + 2]*const Certificate = undefined,
    len: usize = 0,

    pub fn certificates(path: *const Path) []const *const Certificate {
        return path.buffer[0..path.len];
    }

    fn last(path: *const Path) *const Certificate {
        return path.buffer[path.len - 1];
    }

    /// Starts with the certificate of the peer.
    pub fn start(options: *const Options, budget: *Budget, leaf: *const Certificate) Error!Path {
        try checkCommon(options, leaf);
        try leaf.key.check();
        if (leaf.isCa()) return error.CertificateAuthorityAsLeaf;
        if (leaf.ext.key_usage) |usage| {
            if (!usage.has(KeyUsage.digital_signature)) return error.WrongUsage;
            if (usage.has(KeyUsage.key_cert_sign)) return error.WrongUsage;
        }
        try checkProfile(options.profile, leaf, .leaf);
        if (options.identity) |identity| if (!leaf.covers(identity)) return error.NameMismatch;
        var path: Path = .{ .options = options, .budget = budget };
        path.buffer[0] = leaf;
        path.len = 1;
        return path;
    }

    /// Adds the certificate that issued the last one. The signature comes last
    /// because it costs the most; `verified` tells that it was checked before.
    pub fn extend(path: *Path, issuer: *const Certificate, role: enum { intermediate, anchor }, verified: bool) Error!void {
        // One place is kept for the trust anchor.
        if (path.len >= path.buffer.len - @intFromBool(role == .intermediate)) return error.LimitExceeded;
        const subject = path.last();
        if (!issuer.isCa()) return error.NotCertificateAuthority;
        if (issuer.ext.key_usage) |usage| if (!usage.has(KeyUsage.key_cert_sign)) return error.NotCertificateAuthority;
        try checkCommon(path.options, issuer);
        if (!mayIssue(issuer, subject)) return error.UnknownIssuer;
        if (path.options.profile == .private and !namesIssuer(subject, issuer)) return error.UnknownIssuer;
        try issuer.key.check();
        if (issuer.ext.basic_constraints.?.path_len) |limit| if (path.intermediatesBelow() > limit) return error.PathLengthExceeded;
        try checkProfile(path.options.profile, issuer, if (role == .anchor) .anchor else .intermediate);
        if (issuer.ext.name_constraints) |*present| {
            const constraints = &present.list;
            for (path.certificates(), 0..) |cert, i| {
                // A self-issued certificate is exempt unless it is the leaf.
                if (i != 0 and cert.isSelfIssued()) continue;
                const alternative = if (cert.ext.alternative_names) |list| list.list else null;
                try constraints.check(cert.subject.constraintSubject(), alternative, &path.budget.names);
            }
        }
        if (!verified) {
            try path.budget.spendSignature(issuer);
            try subject.signed.verifyWith(issuer.spki);
        }
        path.buffer[path.len] = issuer;
        path.len += 1;
    }

    /// Intermediates so far that are not self-issued.
    fn intermediatesBelow(path: *const Path) usize {
        var count: usize = 0;
        for (path.certificates()[1..]) |cert| count += @intFromBool(!cert.isSelfIssued());
        return count;
    }

    /// Checks what needs the complete path, which ends with a trust anchor.
    fn finish(path: *const Path) Error!void {
        const certs = path.certificates();
        for (certs[0 .. certs.len - 1], certs[1..]) |cert, issuer| {
            var covered = false;
            for (path.options.crls) |*crl| {
                if (!crl.issuer.eql(cert.issuer)) continue;
                try path.budget.spendSignature(issuer);
                try crl.verify(issuer, path.options.now);
                if (crl.isRevoked(cert.serial)) return error.Revoked;
                covered = true;
            }
            if (!covered and path.options.revocation == .required) return error.RevocationUnknown;
        }
    }
};

/// Names, and key identifiers where both certificates have them.
fn mayIssue(issuer: *const Certificate, subject: *const Certificate) bool {
    if (!issuer.subject.eql(subject.issuer)) return false;
    const authority = subject.ext.authority_key_id orelse return true;
    if (authority.serial) |serial| {
        const digits = std.mem.trimStart(u8, serial, "\x00");
        if (!std.mem.eql(u8, digits, std.mem.trimStart(u8, issuer.serial, "\x00"))) return false;
    }
    const wanted = authority.bytes orelse return true;
    const id = issuer.ext.subject_key_id orelse return true;
    return std.mem.eql(u8, wanted, id.bytes);
}

/// True unless the authority key identifier of `subject` states another issuer
/// name and serial number than those in `issuer`.
fn namesIssuer(subject: *const Certificate, issuer: *const Certificate) bool {
    const authority = subject.ext.authority_key_id orelse return true;
    const wanted = authority.issuer orelse return true;
    // One name, and that a directory name.
    const name = der.single(wanted, der.Tag.constructed(4)) catch return false;
    der.count(name.len / 16);
    return std.mem.eql(u8, name, issuer.issuer.encoded);
}

/// True unless the authority key identifier of a self-issued certificate
/// states another issuer than the certificate itself.
pub fn isOwnAuthority(cert: *const Certificate) bool {
    return mayIssue(cert, cert) and namesIssuer(cert, cert);
}

/// What every certificate of a path needs, the trust anchor included.
fn checkCommon(options: *const Options, cert: *const Certificate) Error!void {
    if (options.now < cert.not_before) return error.NotYetValid;
    if (options.now > cert.not_after) return error.Expired;
    if (cert.ext.unhandled) return error.UnhandledCriticalExtension;
    // An extended key usage limits everything below a CA as well. One that has
    // only anyExtendedKeyUsage is refused, as libcrypto does.
    if (cert.ext.ext_key_usage) |usage| {
        const allowed = switch (options.usage) {
            .server_auth => usage.server_auth,
            .client_auth => usage.client_auth,
        };
        if (!allowed) return error.WrongUsage;
    }
}

fn checkProfile(profile: Profile, cert: *const Certificate, role: Role) Error!void {
    const ext = &cert.ext;
    const strict = profile == .web_pki;
    // Baseline Requirements section 6.1.5: RSA keys have whole bytes.
    if (strict and cert.key == .rsa and cert.key.rsa.modulus[0] & 0x80 == 0) return error.UnsupportedKey;
    if (ext.subject_key_id) |id| if (id.critical) return error.KeyIdentifierForm;
    if (ext.authority_key_id) |id| {
        if (id.critical) return error.KeyIdentifierForm;
        if (strict) {
            if (id.bytes == null) return error.KeyIdentifierForm;
        } else {
            // Issuer and serial number say something only together.
            if ((id.issuer == null) != (id.serial == null)) return error.KeyIdentifierForm;
            if (id.bytes == null and id.issuer == null) return error.KeyIdentifierForm;
        }
    }
    if (ext.name_constraints) |constraints| {
        if (role == .leaf or constraints.list.leading_dot or (strict and !constraints.critical)) return error.NameConstraintForm;
    }
    if (role != .leaf and strict) {
        if (ext.subject_key_id == null) return error.KeyIdentifierForm;
        if (!ext.basic_constraints.?.critical) return error.BasicConstraintsNotCritical;
    }
    if (role == .anchor) {
        if (ext.ext_key_usage != null) return error.ExtendedKeyUsageForm;
        const authority = ext.authority_key_id orelse
            return if (cert.isSelfIssued() or !strict) {} else error.KeyIdentifierForm;
        if (strict and (authority.issuer != null or authority.serial != null)) return error.KeyIdentifierForm;
        if (cert.isSelfIssued() and !isOwnAuthority(cert)) return error.KeyIdentifierForm;
        return;
    }
    if (std.mem.eql(u8, cert.serial, "\x00")) return error.SerialNumberZero;
    if (ext.authority_key_id == null and strict) return error.KeyIdentifierForm;
    if (role != .leaf) return;

    const usage = ext.ext_key_usage orelse return error.ExtendedKeyUsageMissing;
    if (usage.critical or usage.any) return error.ExtendedKeyUsageForm;
    // RFC 5280 section 4.1.2.6 about certificates without a subject.
    const unnamed = cert.subject.isEmpty();
    const alternative = ext.alternative_names orelse
        return if (strict or unnamed) error.AlternativeNameForm else {};
    if (alternative.critical != unnamed) return error.AlternativeNameForm;
    var it = alternative.list.iterate();
    while (it.next()) |name| switch (name) {
        .dns => |dns| if (!names.isDnsName(dns, .{ .wildcard = true, .underscore = !strict })) return error.AlternativeNameForm,
        else => {},
    };
}

/// A validated path, from the leaf to the trust anchor.
pub const Verified = struct {
    /// Includes both ends.
    length: usize,
    /// Which of `anchors` ended it.
    anchor: usize,
};

/// Finds and validates a path from `leaf` to one of `anchors`. Any anchor ends
/// a path, also one that is not self-signed, and has to be valid itself: its
/// dates, usages, path length and name constraints apply. `intermediates` come
/// from the peer in any order, and those that are of no use are ignored.
///
/// `gpa` holds the decoded intermediates during the call: a fixed size for each
/// one, and not more than `Limits.intermediates` of them.
pub fn verify(
    gpa: std.mem.Allocator,
    leaf: *const Certificate,
    intermediates: []const []const u8,
    anchors: []const Certificate,
    options: *const Options,
) (Error || std.mem.Allocator.Error)!Verified {
    if (intermediates.len > options.limits.intermediates) return error.LimitExceeded;
    const pool = try gpa.alloc(Certificate, intermediates.len);
    defer gpa.free(pool);
    var count: usize = 0;
    next: for (intermediates) |bytes| {
        for (pool[0..count]) |*known| if (std.mem.eql(u8, known.der, bytes)) continue :next;
        pool[count] = Certificate.parse(bytes) catch continue;
        count += 1;
    }
    const pairs = try gpa.alloc(Pair, (count + 1) * count);
    defer gpa.free(pairs);
    @memset(pairs, .{});

    var budget: Budget = .init(options.limits);
    var search: Search = .{
        .path = try .start(options, &budget, leaf),
        .pool = pool[0..count],
        .pairs = pairs,
        .anchors = anchors,
    };
    if (try search.run(0)) |anchor| return .{ .length = search.path.len, .anchor = anchor };
    return search.reason orelse error.UnknownIssuer;
}

/// What is known of the leaf or an intermediate next to an intermediate. Each
/// answer can cost as much as the certificates are long, and a search asks for
/// it again on every path, so it is found once.
const Pair = packed struct(u8) {
    /// Names and key identifiers let the second issue the first.
    may_issue: Answer = .unknown,
    /// Both have the same name and key.
    is_same: Answer = .unknown,
    is_signed: Answer = .unknown,
    unused: u2 = 0,

    const Answer = enum(u2) {
        unknown,
        no,
        yes,

        fn of(value: bool) Answer {
            return if (value) .yes else .no;
        }
    };
};

const Search = struct {
    path: Path,
    pool: []const Certificate,
    /// A row for the leaf and for each intermediate, with `pool.len` columns.
    pairs: []Pair,
    /// The rows of the certificates on the path.
    rows: [depth_max + 2]usize = undefined,
    anchors: []const Certificate,
    /// Why the first path that got somewhere failed, or that one was revoked.
    reason: ?Error = null,

    fn mayBeIssuedBy(self: *Search, row: usize, i: usize) bool {
        const answer = &self.pairs[row * self.pool.len + i].may_issue;
        if (answer.* == .unknown) answer.* = .of(mayIssue(&self.pool[i], self.path.last()));
        return answer.* == .yes;
    }

    /// The same key under the same name again adds nothing to a path (RFC 4158
    /// section 2.4.1).
    fn isOnPath(self: *Search, i: usize) bool {
        const cert = &self.pool[i];
        for (self.path.certificates(), self.rows[0..self.path.len]) |used, row| {
            const answer = &self.pairs[row * self.pool.len + i].is_same;
            if (answer.* == .unknown) answer.* = .of(std.mem.eql(u8, used.spki, cert.spki) and used.subject.eql(cert.subject));
            if (answer.* == .yes) return true;
        }
        return false;
    }

    /// Tries every issuer of the last certificate, whose row is `last`: 0 for
    /// the leaf. Depth first, and never deeper than `Limits.depth`.
    fn run(self: *Search, last: usize) error{LimitExceeded}!?usize {
        self.rows[self.path.len - 1] = last;
        for (self.anchors, 0..) |*anchor, i| {
            if (!mayIssue(anchor, self.path.last())) continue;
            try Budget.spend(&self.path.budget.steps);
            self.path.extend(anchor, .anchor, false) catch |err| {
                try self.failed(err);
                continue;
            };
            if (self.complete()) |_| return i else |err| try self.failed(err);
            self.path.len -= 1;
        }
        if (self.path.len > @min(self.path.options.limits.depth, depth_max)) return null;
        for (self.pool, 0..) |*issuer, i| {
            if (!self.mayBeIssuedBy(last, i) or self.isOnPath(i)) continue;
            try Budget.spend(&self.path.budget.steps);
            const is_signed = &self.pairs[last * self.pool.len + i].is_signed;
            if (is_signed.* == .no) continue;
            self.path.extend(issuer, .intermediate, is_signed.* == .yes) catch |err| {
                if (err == error.BadSignature or err == error.UnsupportedSignature) is_signed.* = .no;
                try self.failed(err);
                continue;
            };
            is_signed.* = .yes;
            if (try self.run(i + 1)) |anchor| return anchor;
            self.path.len -= 1;
        }
        return null;
    }

    fn complete(self: *Search) Error!void {
        if (self.path.options.max_chain_depth) |limit| {
            // The trust anchor is not an intermediate.
            const below: Path = blk: {
                var copy = self.path;
                copy.len -= 1;
                break :blk copy;
            };
            if (below.intermediatesBelow() > limit) return error.PathLengthExceeded;
        }
        return self.path.finish();
    }

    fn failed(self: *Search, err: Error) error{LimitExceeded}!void {
        if (err == error.LimitExceeded) return error.LimitExceeded;
        if (self.reason == null or err == error.Revoked) self.reason = err;
    }
};
