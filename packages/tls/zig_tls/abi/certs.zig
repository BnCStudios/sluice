//! Certificates and private keys of a context or connection. X.509 and key
//! operations stay in libcrypto; the engine sees DER and a signing callback.

const std = @import("std");
const builtin = @import("builtin");
const c = @import("openssl_c");
const zig_tls = @import("zig_tls");
const backend = @import("backend.zig");
const errors = @import("errors.zig");

const types = zig_tls.types;
const KeyType = zig_tls.config.KeyType;
const SignatureScheme = types.SignatureScheme;

const gpa = std.heap.c_allocator;

pub const X509Stack = c.struct_stack_st_X509;

pub const KeyMethod = c.SSL_PRIVATE_KEY_METHOD;

const Link = struct {
    x509: *c.X509,
    der: *c.CRYPTO_BUFFER,

    /// Takes a reference to `x509`.
    fn init(x509: *c.X509) ?Link {
        var der: [*c]u8 = null;
        const length = c.i2d_X509(x509, &der);
        if (length <= 0) return null;
        defer c.OPENSSL_free(der);
        const buffer = c.CRYPTO_BUFFER_new(der, @intCast(length), null) orelse return null;
        _ = c.X509_up_ref(x509);
        return .{ .x509 = x509, .der = buffer };
    }

    fn clone(link: Link) Link {
        _ = c.X509_up_ref(link.x509);
        _ = c.CRYPTO_BUFFER_up_ref(link.der);
        return link;
    }

    fn deinit(link: Link) void {
        c.X509_free(link.x509);
        c.CRYPTO_BUFFER_free(link.der);
    }

    fn bytes(link: Link) []const u8 {
        return c.CRYPTO_BUFFER_data(link.der)[0..c.CRYPTO_BUFFER_len(link.der)];
    }
};

/// One certificate per key kind, as in AWS-LC.
const Slot = struct {
    leaf: ?Link = null,
    /// Certificates after the leaf.
    chain: std.ArrayList(Link) = .empty,
    /// The same certificates for `SSL_CTX_get0_chain_certs`; null when empty.
    stack: ?*X509Stack = null,
    key: ?*c.EVP_PKEY = null,

    fn deinit(slot: *Slot) void {
        if (slot.leaf) |leaf| leaf.deinit();
        slot.clearChain();
        c.EVP_PKEY_free(slot.key);
        slot.* = .{};
    }

    fn clearChain(slot: *Slot) void {
        for (slot.chain.items) |link| link.deinit();
        slot.chain.deinit(gpa);
        slot.chain = .empty;
        c.sk_X509_pop_free(slot.stack, c.X509_free);
        slot.stack = null;
    }

    fn append(slot: *Slot, x509: *c.X509) bool {
        const link = Link.init(x509) orelse return false;
        slot.chain.ensureUnusedCapacity(gpa, 1) catch {
            link.deinit();
            return false;
        };
        const fresh = slot.stack == null;
        const stack = slot.stack orelse c.sk_X509_new_null() orelse {
            link.deinit();
            return false;
        };
        _ = c.X509_up_ref(x509);
        if (c.sk_X509_push(stack, x509) == 0) {
            c.X509_free(x509);
            if (fresh) c.sk_X509_free(stack);
            link.deinit();
            return false;
        }
        slot.stack = stack;
        slot.chain.appendAssumeCapacity(link);
        return true;
    }

    fn setKey(slot: *Slot, key: ?*c.EVP_PKEY) void {
        if (key) |k| _ = c.EVP_PKEY_up_ref(k);
        c.EVP_PKEY_free(slot.key);
        slot.key = key;
    }
};

pub const Kind = enum(u8) { rsa, ecc, ed25519 };

fn kindOf(key: *const c.EVP_PKEY) ?Kind {
    return switch (c.EVP_PKEY_id(key)) {
        c.EVP_PKEY_RSA => .rsa,
        c.EVP_PKEY_EC => .ecc,
        c.EVP_PKEY_ED25519 => .ed25519,
        else => null,
    };
}

pub const session_context_max = 32;

pub const Certs = struct {
    slots: [3]Slot = @splat(.{}),
    current: Kind = .rsa,
    /// Signs instead of the slot's key when set.
    key_method: ?*const KeyMethod = null,
    session_context: [session_context_max]u8 = @splat(0),
    session_context_length: u8 = 0,

    pub fn deinit(certs: *Certs) void {
        for (&certs.slots) |*slot| slot.deinit();
        certs.* = .{};
    }

    /// Shares the certificates and keys, so later changes to one side do not
    /// reach the other.
    pub fn clone(certs: *const Certs) ?Certs {
        var copy: Certs = .{
            .current = certs.current,
            .key_method = certs.key_method,
            .session_context = certs.session_context,
            .session_context_length = certs.session_context_length,
        };
        for (&certs.slots, &copy.slots) |*from, *to| {
            if (from.leaf) |leaf| to.leaf = leaf.clone();
            to.setKey(from.key);
            for (from.chain.items) |link| {
                to.chain.append(gpa, link.clone()) catch {
                    link.deinit();
                    copy.deinit();
                    return null;
                };
            }
        }
        return copy;
    }

    fn slotFor(certs: *Certs, kind: Kind) *Slot {
        return &certs.slots[@backingInt(kind)];
    }

    pub fn leafX509(certs: *const Certs) ?*c.X509 {
        const leaf = certs.slots[@backingInt(certs.current)].leaf orelse return null;
        return leaf.x509;
    }

    pub fn chainStack(certs: *const Certs) ?*X509Stack {
        return certs.slots[@backingInt(certs.current)].stack;
    }

    pub fn privateKey(certs: *const Certs) ?*c.EVP_PKEY {
        return certs.slots[@backingInt(certs.current)].key;
    }

    pub fn useCertificate(certs: *Certs, x509_or_null: ?*c.X509) bool {
        const x509 = x509_or_null orelse {
            errors.put(c.ERR_R_PASSED_NULL_PARAMETER);
            return false;
        };
        const public = c.X509_get0_pubkey(x509) orelse {
            errors.put(c.SSL_R_DECODE_ERROR);
            return false;
        };
        const kind = kindOf(public) orelse {
            errors.put(c.SSL_R_UNKNOWN_CERTIFICATE_TYPE);
            return false;
        };
        // An EC certificate may be for key agreement only.
        if (kind == .ecc and !allowsSignatures(x509)) {
            errors.put(c.SSL_R_KEY_USAGE_BIT_INCORRECT);
            errors.put(c.SSL_R_UNKNOWN_CERTIFICATE_TYPE);
            return false;
        }
        const link = Link.init(x509) orelse return false;
        const slot = certs.slotFor(kind);
        if (slot.key) |key| {
            // A new certificate usually comes before its key: drop the old key.
            if (c.EVP_PKEY_cmp(public, key) != 1) {
                slot.setKey(null);
                c.ERR_clear_error();
            }
        }
        if (slot.leaf) |old| old.deinit();
        slot.leaf = link;
        certs.current = kind;
        return true;
    }

    pub fn usePrivateKey(certs: *Certs, key_or_null: ?*c.EVP_PKEY) bool {
        const key = key_or_null orelse {
            errors.put(c.ERR_R_PASSED_NULL_PARAMETER);
            return false;
        };
        const kind = kindOf(key) orelse {
            errors.put(c.SSL_R_UNKNOWN_CERTIFICATE_TYPE);
            return false;
        };
        if (backend.zig) @import("zig_crypto.zig").checkPrivateKey(key) catch |err| {
            const text = switch (err) {
                error.Unsupported => "built with -Dcrypto-backend=zig, which signs with ECDSA P-256, ECDSA P-384 and Ed25519 keys only",
                error.BadPrivateKey => "not a usable private key",
            };
            errors.put(c.SSL_R_UNKNOWN_CERTIFICATE_TYPE);
            c.ERR_add_error_data(1, @as([*c]const u8, text));
            // Most callers report a failure without the error queue.
            if (!builtin.is_test) std.debug.print("TLS: private key refused: {s}\n", .{text});
            return false;
        };
        const slot = certs.slotFor(kind);
        if (slot.leaf) |leaf| {
            // Puts X509_R_KEY_VALUES_MISMATCH on the queue itself.
            if (c.X509_check_private_key(leaf.x509, key) != 1) return false;
        }
        slot.setKey(key);
        certs.key_method = null;
        certs.current = kind;
        return true;
    }

    pub fn setKeyMethod(certs: *Certs, method: ?*const KeyMethod) void {
        certs.key_method = method;
        certs.slotFor(certs.current).setKey(null);
    }

    /// Goes with the current leaf. Without one, the certificate's own key kind
    /// picks the slot, so a chain may be configured before its leaf.
    pub fn addExtraChain(certs: *Certs, x509: *c.X509) bool {
        var kind = certs.current;
        if (certs.slotFor(kind).leaf == null) {
            const public = c.X509_get0_pubkey(x509) orelse {
                errors.put(c.SSL_R_DECODE_ERROR);
                return false;
            };
            kind = kindOf(public) orelse {
                errors.put(c.SSL_R_UNKNOWN_CERTIFICATE_TYPE);
                return false;
            };
        }
        return certs.slotFor(kind).append(x509);
    }

    /// Replaces everything after the current leaf. Leaves the old chain alone
    /// on failure.
    pub fn setChain(certs: *Certs, chain: ?*X509Stack) bool {
        var next: Slot = .{};
        for (0..c.sk_X509_num(chain)) |i| {
            const x509 = c.sk_X509_value(chain, i) orelse {
                next.deinit();
                return false;
            };
            if (!next.append(x509)) {
                next.deinit();
                return false;
            }
        }
        const slot = certs.slotFor(certs.current);
        slot.clearChain();
        slot.chain = next.chain;
        slot.stack = next.stack;
        return true;
    }

    pub fn setSessionContext(certs: *Certs, bytes: []const u8) bool {
        if (bytes.len > session_context_max) {
            errors.put(c.SSL_R_SSL_SESSION_ID_CONTEXT_TOO_LONG);
            return false;
        }
        @memcpy(certs.session_context[0..bytes.len], bytes);
        certs.session_context_length = @intCast(bytes.len);
        return true;
    }

    pub fn sessionContext(certs: *const Certs) []const u8 {
        return certs.session_context[0..certs.session_context_length];
    }

    fn usable(certs: *const Certs, kind: Kind) bool {
        const slot = &certs.slots[@backingInt(kind)];
        if (slot.leaf == null) return false;
        return slot.key != null or (certs.key_method != null and kind == certs.current);
    }

    /// Certificate for a client that accepts `offer`, in libssl's order: the
    /// TLS 1.2 cipher suite decides on the kind of key, then our preference
    /// among signature schemes. If nothing fits, the current certificate goes
    /// to the engine, which ends the handshake with the right alert.
    pub fn chooseForClient(certs: *const Certs, offer: Offer) ?Kind {
        if (certs.anyFit(offer)) |kind| return kind;
        // libssl sends a certificate on a curve the client did not list, so
        // that is still better than nothing.
        var wider = offer;
        wider.peer_groups = null;
        if (certs.anyFit(wider)) |kind| return kind;
        // The handshake fails, for want of a scheme if there is a suite.
        wider.any_scheme = offer.tls12_suites != null;
        return (if (wider.any_scheme) certs.anyFit(wider) else null) orelse certs.own();
    }

    fn anyFit(certs: *const Certs, offer: Offer) ?Kind {
        if (offer.tls12_suites) |suites| {
            const outer, const inner = if (offer.prefer_ours) .{ suites.ours, suites.theirs } else .{ suites.theirs, suites.ours };
            for (outer) |suite| {
                if (std.mem.findScalar(types.CipherSuite, inner, suite) == null) continue;
                const authentication = suite.tls12Authentication() orelse continue;
                if (certs.firstFit(offer, authentication)) |kind| return kind;
            }
            return null;
        }
        return certs.firstFit(offer, null);
    }

    fn firstFit(certs: *const Certs, offer: Offer, authentication: ?types.Tls12Authentication) ?Kind {
        for (offer.our_schemes orelse &signing_order) |scheme| {
            const algorithm = Algorithm.of(scheme) orelse continue;
            if (authentication) |wanted| {
                if ((wanted == .rsa) != (algorithm.kind == .rsa)) continue;
            }
            if (!certs.usable(algorithm.kind)) continue;
            const leaf = certs.slots[@backingInt(algorithm.kind)].leaf orelse continue;
            const key = c.X509_get0_pubkey(leaf.x509) orelse continue;
            if (offer.peer_groups) |groups| if (leafGroup(key)) |group| {
                if (!contains16(groups, @backingInt(group))) continue;
            };
            if (!algorithm.fits(key, offer.tls12_suites == null)) continue;
            if (offer.any_scheme or contains16(offer.peer_schemes, @backingInt(scheme))) return algorithm.kind;
        }
        return null;
    }

    /// The certificate set last, the only one a client presents.
    pub fn own(certs: *const Certs) ?Kind {
        for ([_]Kind{ certs.current, .ecc, .rsa, .ed25519 }) |kind| {
            if (certs.usable(kind)) return kind;
        }
        return null;
    }
};

fn contains16(list: []const u8, wanted: u16) bool {
    var i: usize = 0;
    while (i + 2 <= list.len) : (i += 2) {
        if (std.mem.readInt(u16, list[i..][0..2], .big) == wanted) return true;
    }
    return false;
}

pub const Offer = struct {
    /// Big-endian u16 list, empty if the client sent none.
    peer_schemes: []const u8,
    /// The same for supported_groups. In TLS 1.2 it covers the curve of our
    /// certificate too (RFC 8422 section 5.1). Null when the client sent none,
    /// which is no limit, and in TLS 1.3, where the scheme names the curve.
    peer_groups: ?[]const u8 = null,
    /// Leaves `peer_schemes` out of account.
    any_scheme: bool = false,
    /// Null stands for `signing_order`.
    our_schemes: ?[]const SignatureScheme = null,
    /// Null in TLS 1.3, whose suites do not depend on the certificate.
    tls12_suites: ?struct { ours: []const types.CipherSuite, theirs: []const types.CipherSuite } = null,
    prefer_ours: bool = true,
};

/// libssl's preference, without SHA-1 and ML-DSA.
const signing_order = [_]SignatureScheme{
    .ed25519,                .ecdsa_secp256r1_sha256, .rsa_pss_rsae_sha256, .rsa_pkcs1_sha256,
    .ecdsa_secp384r1_sha384, .rsa_pss_rsae_sha384,    .rsa_pkcs1_sha384,    .ecdsa_secp521r1_sha512,
    .rsa_pss_rsae_sha512,    .rsa_pkcs1_sha512,
};

/// True unless the certificate has a key usage that leaves out signatures.
pub fn allowsSignatures(x509: *c.X509) bool {
    // All bits are set when the extension is absent.
    return c.X509_get_key_usage(x509) & c.X509v3_KU_DIGITAL_SIGNATURE != 0;
}

/// The group of an EC certificate's key, or null for other keys.
pub fn leafGroup(key: *const c.EVP_PKEY) ?types.NamedGroup {
    if (kindOf(key) != .ecc) return null;
    return @fromBackingInt(switch (curveOf(key)) {
        c.NID_X9_62_prime256v1 => 23,
        c.NID_secp384r1 => 24,
        c.NID_secp521r1 => 25,
        else => 0,
    });
}

const Algorithm = struct {
    kind: Kind,
    digest: ?*const fn () callconv(.c) ?*const c.EVP_MD,
    pss: bool = false,
    /// Curve that TLS 1.3 ties to the scheme.
    curve: c_int = c.NID_undef,

    fn of(scheme: SignatureScheme) ?Algorithm {
        return switch (scheme) {
            .rsa_pkcs1_sha256 => .{ .kind = .rsa, .digest = c.EVP_sha256 },
            .rsa_pkcs1_sha384 => .{ .kind = .rsa, .digest = c.EVP_sha384 },
            .rsa_pkcs1_sha512 => .{ .kind = .rsa, .digest = c.EVP_sha512 },
            .rsa_pss_rsae_sha256 => .{ .kind = .rsa, .digest = c.EVP_sha256, .pss = true },
            .rsa_pss_rsae_sha384 => .{ .kind = .rsa, .digest = c.EVP_sha384, .pss = true },
            .rsa_pss_rsae_sha512 => .{ .kind = .rsa, .digest = c.EVP_sha512, .pss = true },
            .ecdsa_secp256r1_sha256 => .{ .kind = .ecc, .digest = c.EVP_sha256, .curve = c.NID_X9_62_prime256v1 },
            .ecdsa_secp384r1_sha384 => .{ .kind = .ecc, .digest = c.EVP_sha384, .curve = c.NID_secp384r1 },
            .ecdsa_secp521r1_sha512 => .{ .kind = .ecc, .digest = c.EVP_sha512, .curve = c.NID_secp521r1 },
            .ed25519 => .{ .kind = .ed25519, .digest = null },
            else => null,
        };
    }

    /// TLS 1.2 lets an EC key sign with any digest, so the curve only counts
    /// for TLS 1.3.
    fn fits(algorithm: Algorithm, key: *const c.EVP_PKEY, tls13: bool) bool {
        if (kindOf(key) != algorithm.kind) return false;
        // The Zig cryptography has no P-521. ECDSA with SHA-512 is another
        // matter: in TLS 1.2 the smaller curves sign with it too.
        if (backend.zig and algorithm.kind == .ecc and curveOf(key) == c.NID_secp521r1) return false;
        if (!tls13) return true;
        if (algorithm.kind == .rsa) return algorithm.pss;
        return algorithm.kind != .ecc or curveOf(key) == algorithm.curve;
    }

    fn setPadding(algorithm: Algorithm, context: ?*c.EVP_PKEY_CTX) bool {
        if (!algorithm.pss) return true;
        // Salt length -1 means the digest length.
        return c.EVP_PKEY_CTX_set_rsa_padding(context, c.RSA_PKCS1_PSS_PADDING) == 1 and
            c.EVP_PKEY_CTX_set_rsa_pss_saltlen(context, -1) == 1;
    }
};

fn curveOf(key: *const c.EVP_PKEY) c_int {
    const ec = c.EVP_PKEY_get0_EC_KEY(key) orelse return c.NID_undef;
    return c.EC_GROUP_get_curve_name(c.EC_KEY_get0_group(ec));
}

/// Checks a handshake signature with the peer's key, which is the one in the
/// certificate `leaf`.
pub fn verifySignature(key: *c.EVP_PKEY, leaf: []const u8, scheme: SignatureScheme, tls13: bool, message: []const u8, sig: []const u8) types.Error!void {
    const algorithm = Algorithm.of(scheme) orelse return error.IllegalParameter;
    if (!algorithm.fits(key, tls13)) return error.IllegalParameter;
    if (backend.zig) return @import("zig_crypto.zig").verify(scheme, tls13, leaf, message, sig);
    const context = c.EVP_MD_CTX_new() orelse return error.OutOfMemory;
    defer c.EVP_MD_CTX_free(context);
    var key_context: ?*c.EVP_PKEY_CTX = null;
    const digest = if (algorithm.digest) |get| get() else null;
    if (c.EVP_DigestVerifyInit(context, &key_context, digest, null, key) != 1) return error.InternalError;
    if (!algorithm.setPadding(key_context)) return error.InternalError;
    if (c.EVP_DigestVerify(context, sig.ptr, sig.len, message.ptr, message.len) != 1) return error.DecryptError;
}

/// What the engine borrows while it presents a certificate. It keeps its own
/// references, so replacing the context's certificate does not disturb it.
pub const Presented = struct {
    credential: zig_tls.Credential,
    ders: std.ArrayList([]const u8) = .empty,
    links: std.ArrayList(Link) = .empty,
    key: ?*c.EVP_PKEY = null,
    key_method: ?*const KeyMethod = null,
    ssl: *c.SSL,
    connection: *const zig_tls.Connection,

    pub fn create(certs: *const Certs, kind: Kind, ssl: *c.SSL, connection: *const zig_tls.Connection) types.Error!*Presented {
        const slot = &certs.slots[@backingInt(kind)];
        const leaf = slot.leaf orelse return error.InternalError;
        const public = c.X509_get0_pubkey(leaf.x509) orelse return error.InternalError;
        const key_type: KeyType = switch (kind) {
            .rsa => .rsa,
            .ed25519 => .ed25519,
            .ecc => switch (curveOf(public)) {
                c.NID_X9_62_prime256v1 => .ecdsa_p256,
                c.NID_secp384r1 => .ecdsa_p384,
                c.NID_secp521r1 => .ecdsa_p521,
                else => return error.HandshakeFailure,
            },
        };
        const p = try gpa.create(Presented);
        p.* = .{ .credential = undefined, .ssl = ssl, .connection = connection };
        errdefer p.destroy();
        try p.links.ensureTotalCapacity(gpa, 1 + slot.chain.items.len);
        try p.ders.ensureTotalCapacity(gpa, 1 + slot.chain.items.len);
        p.links.appendAssumeCapacity(leaf.clone());
        for (slot.chain.items) |link| p.links.appendAssumeCapacity(link.clone());
        for (p.links.items) |link| p.ders.appendAssumeCapacity(link.bytes());
        if (certs.key_method != null and kind == certs.current) {
            p.key_method = certs.key_method;
        } else {
            const key = slot.key orelse return error.InternalError;
            _ = c.EVP_PKEY_up_ref(key);
            p.key = key;
        }
        p.credential = .{
            .chain = p.ders.items,
            .key_type = key_type,
            .rsa_modulus_length = if (kind == .rsa) std.math.cast(usize, c.EVP_PKEY_size(public)) orelse 0 else 0,
            .ptr = p,
            .signFn = sign,
        };
        return p;
    }

    pub fn destroy(p: *Presented) void {
        for (p.links.items) |link| link.deinit();
        p.links.deinit(gpa);
        p.ders.deinit(gpa);
        c.EVP_PKEY_free(p.key);
        gpa.destroy(p);
    }

    fn sign(ptr: *anyopaque, scheme: SignatureScheme, message: []const u8, out: []u8) types.Error!usize {
        const p: *Presented = @ptrCast(@alignCast(ptr));
        var length: usize = out.len;
        if (p.key_method) |method| {
            const signFn = method.sign orelse return error.InternalError;
            length = 0;
            // The engine cannot wait for a key operation, so a retry fails too.
            const result = signFn(p.ssl, out.ptr, &length, out.len, @backingInt(scheme), message.ptr, message.len);
            if (result != c.ssl_private_key_success or length == 0 or length > out.len) {
                errors.put(c.SSL_R_PRIVATE_KEY_OPERATION_FAILED);
                return error.InternalError;
            }
            return length;
        }
        const key = p.key orelse return error.InternalError;
        const algorithm = Algorithm.of(scheme) orelse return error.InternalError;
        if (!algorithm.fits(key, p.connection.info().version == .tls1_3)) return error.InternalError;
        if (backend.zig) return @import("zig_crypto.zig").sign(key, scheme, message, out);
        const context = c.EVP_MD_CTX_new() orelse return error.OutOfMemory;
        defer c.EVP_MD_CTX_free(context);
        var key_context: ?*c.EVP_PKEY_CTX = null;
        const digest = if (algorithm.digest) |get| get() else null;
        if (c.EVP_DigestSignInit(context, &key_context, digest, null, key) != 1) return error.InternalError;
        if (!algorithm.setPadding(key_context)) return error.InternalError;
        if (c.EVP_DigestSign(context, out.ptr, &length, message.ptr, message.len) != 1) return error.InternalError;
        if (length == 0 or length > out.len) return error.InternalError;
        return length;
    }
};

/// Parses one DER certificate with nothing after it.
pub fn parse(der: []const u8) ?*c.X509 {
    var next: [*c]const u8 = der.ptr;
    const length = std.math.cast(c_long, der.len) orelse return null;
    const x509 = c.d2i_X509(null, &next, length) orelse return null;
    if (@intFromPtr(next) != @intFromPtr(der.ptr) + der.len) {
        c.X509_free(x509);
        return null;
    }
    return x509;
}

const TestKey = enum { rsa, rsa_pss, p256, p384, p521, ed25519 };

fn testKey(kind: TestKey) !*c.EVP_PKEY {
    const context = c.EVP_PKEY_CTX_new_id(switch (kind) {
        .rsa => c.EVP_PKEY_RSA,
        .rsa_pss => c.EVP_PKEY_RSA_PSS,
        .p256, .p384, .p521 => c.EVP_PKEY_EC,
        .ed25519 => c.EVP_PKEY_ED25519,
    }, null) orelse return error.OutOfMemory;
    defer c.EVP_PKEY_CTX_free(context);
    try std.testing.expectEqual(1, c.EVP_PKEY_keygen_init(context));
    const curve: c_int = switch (kind) {
        .p256 => c.NID_X9_62_prime256v1,
        .p384 => c.NID_secp384r1,
        .p521 => c.NID_secp521r1,
        else => c.NID_undef,
    };
    if (curve != c.NID_undef) try std.testing.expectEqual(1, c.EVP_PKEY_CTX_set_ec_paramgen_curve_nid(context, curve));
    var key: ?*c.EVP_PKEY = null;
    try std.testing.expectEqual(1, c.EVP_PKEY_keygen(context, &key));
    return key.?;
}

/// Signs with the Zig cryptography and verifies with libcrypto.
fn expectSignedInZig(key: *c.EVP_PKEY, scheme: SignatureScheme) !void {
    var sig: [512]u8 = undefined;
    const length = try @import("zig_crypto.zig").sign(key, scheme, "message", &sig);
    const context = c.EVP_MD_CTX_new() orelse return error.OutOfMemory;
    defer c.EVP_MD_CTX_free(context);
    const digest = if (Algorithm.of(scheme).?.digest) |f| f() else null;
    try std.testing.expectEqual(1, c.EVP_DigestVerifyInit(context, null, digest, null, key));
    try std.testing.expectEqual(1, c.EVP_DigestVerify(context, &sig, length, "message", 7));
}

test "a signature scheme takes only its own kind of key" {
    const message = "what was signed";
    const schemes = [_]SignatureScheme{
        .rsa_pkcs1_sha256,       .rsa_pkcs1_sha384,       .rsa_pkcs1_sha512,
        .rsa_pss_rsae_sha256,    .rsa_pss_rsae_sha384,    .rsa_pss_rsae_sha512,
        .rsa_pss_pss_sha256,     .rsa_pss_pss_sha384,     .rsa_pss_pss_sha512,
        .ecdsa_secp256r1_sha256, .ecdsa_secp384r1_sha384, .ecdsa_secp521r1_sha512,
        .ed25519,
    };
    const issuer = try testKey(.p256);
    defer c.EVP_PKEY_free(issuer);
    for (std.enums.values(TestKey)) |kind| {
        const key = try testKey(kind);
        defer c.EVP_PKEY_free(key);
        const x509 = c.X509_new() orelse return error.OutOfMemory;
        defer c.X509_free(x509);
        _ = c.X509_gmtime_adj(c.X509_getm_notBefore(x509), 0);
        _ = c.X509_gmtime_adj(c.X509_getm_notAfter(x509), 3600);
        // libcrypto writes no RSASSA-PSS keys, and no scheme gets as far as
        // reading one.
        if (kind != .rsa_pss) try std.testing.expectEqual(1, c.X509_set_pubkey(x509, key));
        try std.testing.expect(kind == .rsa_pss or c.X509_sign(x509, issuer, c.EVP_sha256()) != 0);
        const link: ?Link = if (kind == .rsa_pss) null else Link.init(x509) orelse return error.OutOfMemory;
        defer if (link) |l| l.deinit();
        const leaf = if (link) |*l| l.bytes() else "";
        for (schemes) |scheme| for ([_]bool{ false, true }) |tls13| {
            const fitting = !(backend.zig and kind == .p521) and switch (scheme) {
                .rsa_pkcs1_sha256, .rsa_pkcs1_sha384, .rsa_pkcs1_sha512 => kind == .rsa and !tls13,
                .rsa_pss_rsae_sha256, .rsa_pss_rsae_sha384, .rsa_pss_rsae_sha512 => kind == .rsa,
                .ecdsa_secp256r1_sha256 => kind == .p256 or (!tls13 and (kind == .p384 or kind == .p521)),
                .ecdsa_secp384r1_sha384 => kind == .p384 or (!tls13 and (kind == .p256 or kind == .p521)),
                .ecdsa_secp521r1_sha512 => kind == .p521 or (!tls13 and (kind == .p256 or kind == .p384)),
                .ed25519 => kind == .ed25519,
                // Like libssl, which does not know RSASSA-PSS keys.
                else => false,
            };
            errdefer std.debug.print("{t} key, {t}, TLS 1.3: {}\n", .{ kind, scheme, tls13 });
            try std.testing.expectEqual(fitting, if (Algorithm.of(scheme)) |algorithm| algorithm.fits(key, tls13) else false);
            if (backend.zig and fitting and kind != .rsa) try expectSignedInZig(key, scheme);
            // The Zig cryptography does not offer this one to peers.
            const accepted = fitting and !(backend.zig and scheme == .ecdsa_secp521r1_sha512);
            if (!accepted) {
                try std.testing.expectError(error.IllegalParameter, verifySignature(key, leaf, scheme, tls13, message, "x"));
                continue;
            }
            const algorithm = Algorithm.of(scheme).?;
            const context = c.EVP_MD_CTX_new() orelse return error.OutOfMemory;
            defer c.EVP_MD_CTX_free(context);
            var key_context: ?*c.EVP_PKEY_CTX = null;
            try std.testing.expectEqual(1, c.EVP_DigestSignInit(context, &key_context, if (algorithm.digest) |get| get() else null, null, key));
            try std.testing.expect(algorithm.setPadding(key_context));
            var sig: [512]u8 = undefined;
            var length: usize = sig.len;
            try std.testing.expectEqual(1, c.EVP_DigestSign(context, &sig, &length, message, message.len));
            try verifySignature(key, leaf, scheme, tls13, message, sig[0..length]);
            // A stale error would end the connection.
            try std.testing.expectEqual(0, c.ERR_peek_error());
            try std.testing.expectError(error.DecryptError, verifySignature(key, leaf, scheme, tls13, "something else", sig[0..length]));
            c.ERR_clear_error();
        };
    }
}

test "the server picks a certificate that suits the client" {
    var certs: Certs = .{};
    defer certs.deinit();
    for ([_]TestKey{ .p256, .rsa }) |kind| {
        const key = try testKey(kind);
        defer c.EVP_PKEY_free(key);
        const x509 = c.X509_new() orelse return error.OutOfMemory;
        defer c.X509_free(x509);
        _ = c.X509_gmtime_adj(c.X509_getm_notBefore(x509), 0);
        _ = c.X509_gmtime_adj(c.X509_getm_notAfter(x509), 3600);
        try std.testing.expectEqual(1, c.X509_set_pubkey(x509, key));
        try std.testing.expect(c.X509_sign(x509, key, c.EVP_sha256()) != 0);
        try std.testing.expect(certs.useCertificate(x509));
        // Any key of our own will do here, also one held by the application.
        if (backend.zig and kind == .rsa) certs.setKeyMethod(&std.mem.zeroes(KeyMethod)) else try std.testing.expect(certs.usePrivateKey(key));
    }
    const rsa_suite: types.CipherSuite = .ecdhe_rsa_aes_128_gcm_sha256;
    const ecdsa_suite: types.CipherSuite = .ecdhe_ecdsa_aes_128_gcm_sha256;
    const all = "\x08\x04\x04\x01\x04\x03";
    // TLS 1.3 follows our scheme order, whatever was set last.
    try std.testing.expectEqual(.ecc, certs.chooseForClient(.{ .peer_schemes = all }));
    try std.testing.expectEqual(.rsa, certs.chooseForClient(.{ .peer_schemes = "\x08\x04" }));
    // In TLS 1.2 a client that knows every scheme may still have RSA suites only.
    try std.testing.expectEqual(.rsa, certs.chooseForClient(.{ .peer_schemes = all, .tls12_suites = .{ .ours = &.{ ecdsa_suite, rsa_suite }, .theirs = &.{rsa_suite} } }));
    try std.testing.expectEqual(.ecc, certs.chooseForClient(.{ .peer_schemes = all, .tls12_suites = .{ .ours = &.{ ecdsa_suite, rsa_suite }, .theirs = &.{ rsa_suite, ecdsa_suite } } }));
    try std.testing.expectEqual(.rsa, certs.chooseForClient(.{ .peer_schemes = all, .prefer_ours = false, .tls12_suites = .{ .ours = &.{ ecdsa_suite, rsa_suite }, .theirs = &.{ rsa_suite, ecdsa_suite } } }));
    // In TLS 1.2 the curve of the certificate must be among the groups.
    const both: @FieldType(Offer, "tls12_suites") = .{ .ours = &.{ ecdsa_suite, rsa_suite }, .theirs = &.{ ecdsa_suite, rsa_suite } };
    try std.testing.expectEqual(.rsa, certs.chooseForClient(.{ .peer_schemes = all, .peer_groups = "\x00\x1d\x00\x18", .tls12_suites = both }));
    try std.testing.expectEqual(.ecc, certs.chooseForClient(.{ .peer_schemes = all, .peer_groups = "\x00\x1d\x00\x17", .tls12_suites = both }));
    try std.testing.expectEqual(.ecc, certs.chooseForClient(.{ .peer_schemes = "\x04\x03", .peer_groups = "\x00\x1d", .tls12_suites = both }));
    // The client can only do ECDSA suites but verifies only RSA.
    try std.testing.expectEqual(.ecc, certs.chooseForClient(.{ .peer_schemes = "\x08\x04", .tls12_suites = .{ .ours = &.{ ecdsa_suite, rsa_suite }, .theirs = &.{ecdsa_suite} } }));
    // Nothing in common: the one set last.
    try std.testing.expectEqual(.rsa, certs.chooseForClient(.{ .peer_schemes = "\x08\x07" }));
}
