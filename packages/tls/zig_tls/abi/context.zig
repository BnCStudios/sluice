//! What an `SSL_CTX` pointer points to: configuration shared by connections.
//! As in libssl, a context is set up by one thread and then only read; the
//! reference count and the ticket keys are the exceptions.

const std = @import("std");
const c = @import("openssl_c");
const zig_tls = @import("zig_tls");
const backend = @import("backend.zig");
const errors = @import("errors.zig");
const ex_data = @import("ex_data.zig");
const suites = @import("suites.zig");
const tickets = @import("tickets.zig");
const Certs = @import("certs.zig").Certs;
const Ssl = @import("ssl.zig").Ssl;

const gpa = std.heap.c_allocator;

pub const VerifyCallback = ?*const fn (c_int, ?*c.X509_STORE_CTX) callconv(.c) c_int;
pub const ChainCallback = ?*const fn (?*c.X509_STORE_CTX, ?*anyopaque) callconv(.c) c_int;
pub const ServerNameCallback = ?*const fn (?*c.SSL, [*c]c_int, ?*anyopaque) callconv(.c) c_int;
pub const AlpnCallback = ?*const fn (?*c.SSL, [*c][*c]const u8, [*c]u8, [*c]const u8, c_uint, ?*anyopaque) callconv(.c) c_int;
pub const ClientHelloCallback = ?*const fn (?*c.SSL, [*c]c_int, ?*anyopaque) callconv(.c) c_int;
pub const KeyLogCallback = ?*const fn (?*const c.SSL, [*c]const u8) callconv(.c) void;

pub var registry: ex_data.Registry = .{};

/// Version bounds as configured. Zero means the default.
pub const Versions = struct {
    min: u16 = 0,
    max: u16 = 0,

    /// Bounds below TLS 1.2 are accepted for the minimum, since the engine
    /// starts at TLS 1.2 anyway, but not for the maximum.
    pub fn setMin(v: *Versions, version: u16) bool {
        if (version != 0 and (version < c.TLS1_VERSION or version > c.TLS1_3_VERSION)) {
            errors.put(c.SSL_R_UNKNOWN_SSL_VERSION);
            return false;
        }
        v.min = version;
        return true;
    }

    pub fn setMax(v: *Versions, version: u16) bool {
        if (version != 0 and (version < c.TLS1_2_VERSION or version > c.TLS1_3_VERSION)) {
            errors.put(c.SSL_R_UNSUPPORTED_PROTOCOL);
            return false;
        }
        v.max = version;
        return true;
    }

    pub const Range = struct { min: zig_tls.types.ProtocolVersion, max: zig_tls.types.ProtocolVersion };

    /// Null when nothing is left enabled.
    pub fn range(v: Versions, options: u32) ?Range {
        const newest: u16 = if (v.max == 0) c.TLS1_3_VERSION else v.max;
        const tls12 = v.min <= c.TLS1_2_VERSION and options & @as(u32, c.SSL_OP_NO_TLSv1_2) == 0;
        const tls13 = newest == c.TLS1_3_VERSION and options & @as(u32, c.SSL_OP_NO_TLSv1_3) == 0;
        if (tls12) return .{ .min = .tls1_2, .max = if (tls13) .tls1_3 else .tls1_2 };
        return if (tls13) .{ .min = .tls1_3, .max = .tls1_3 } else null;
    }
};

/// What libssl accepts by default, except SHA-1 and ML-DSA. The Zig
/// cryptography has no P-521.
const default_verify_schemes = if (backend.zig) zig_tls.config.default_verify_schemes else [_]zig_tls.types.SignatureScheme{
    .ecdsa_secp256r1_sha256, .rsa_pss_rsae_sha256, .rsa_pkcs1_sha256,
    .ecdsa_secp384r1_sha384, .rsa_pss_rsae_sha384, .rsa_pkcs1_sha384,
    .ecdsa_secp521r1_sha512, .rsa_pss_rsae_sha512, .rsa_pkcs1_sha512,
};

/// Set only by the test harness library.
pub const Overrides = struct {
    now_ms: ?*const fn () i64 = null,
    new_session: ?*const fn (?*c.SSL, ?*c.SSL_SESSION) callconv(.c) c_int = null,
    verify_schemes: []const zig_tls.types.SignatureScheme = &default_verify_schemes,
    signing_schemes: ?[]const zig_tls.types.SignatureScheme = null,
    custom_verify: ?*const fn (?*c.SSL, [*c]u8) callconv(.c) c.enum_ssl_verify_result_t = null,
    enforce_rsa_key_usage: bool = false,
};

pub const Context = struct {
    pub const default_groups: suites.GroupList = .from(&.{ .x25519_mlkem768, .x25519, .secp256r1, .secp384r1 });

    references: std.atomic.Value(u32) = .init(1),
    application: ex_data.Values = .{},

    options: u32 = 0,
    mode: u32 = c.SSL_MODE_NO_AUTO_CHAIN,
    session_cache_mode: c_int = c.SSL_SESS_CACHE_SERVER,
    quiet_shutdown: bool = false,
    versions: Versions = .{},
    quic_method: ?*const c.SSL_QUIC_METHOD = null,

    tls13_suites: suites.Tls13List,
    tls12_suites: suites.Tls12List,
    /// Every enabled suite, TLS 1.3 first, for `SSL_CTX_get_ciphers`.
    cipher_stack: ?*c.struct_stack_st_SSL_CIPHER = null,
    groups: suites.GroupList = default_groups,

    store: *c.X509_STORE,
    parameters: *c.X509_VERIFY_PARAM,
    /// Zero judges the peer's chain and keeps the result, but goes on anyway.
    verify_mode: c_int = 0,
    verify_callback: VerifyCallback = null,
    chain_callback: ChainCallback = null,
    chain_argument: ?*anyopaque = null,

    client_ca: ?*c.struct_stack_st_X509_NAME = null,
    client_ca_der: std.ArrayList([]const u8) = .empty,

    server_name_callback: ServerNameCallback = null,
    server_name_argument: ?*anyopaque = null,
    alpn_callback: AlpnCallback = null,
    alpn_argument: ?*anyopaque = null,
    client_hello_callback: ClientHelloCallback = null,
    client_hello_argument: ?*anyopaque = null,
    key_log_callback: KeyLogCallback = null,
    /// Client: told about each session that may be offered later.
    new_session: ?*const fn (*Ssl, *const zig_tls.Session) void = null,
    overrides: Overrides = .{},

    alpn: []const u8 = &.{},
    certs: Certs = .{},
    ticket_keys: tickets.Keys = .{},

    pub fn from(pointer: ?*const c.SSL_CTX) *Context {
        return @ptrCast(@alignCast(@constCast(pointer.?)));
    }

    pub fn handle(ctx: *Context) *c.SSL_CTX {
        return @ptrCast(ctx);
    }

    pub fn create() ?*Context {
        const store = c.X509_STORE_new() orelse return null;
        const parameters = c.X509_VERIFY_PARAM_new() orelse {
            c.X509_STORE_free(store);
            return null;
        };
        const ctx = gpa.create(Context) catch {
            c.X509_STORE_free(store);
            c.X509_VERIFY_PARAM_free(parameters);
            errors.put(c.ERR_R_MALLOC_FAILURE);
            return null;
        };
        const fast_aes = backend.hasAesHardware();
        ctx.* = .{
            .store = store,
            .parameters = parameters,
            .tls13_suites = suites.defaultTls13(fast_aes),
            .tls12_suites = suites.parseTls12("ALL", fast_aes) catch .{},
        };
        if (ctx.tls12_suites.len == 0 or !ctx.rebuildCipherStack()) {
            ctx.release();
            return null;
        }
        return ctx;
    }

    pub fn retain(ctx: *Context) *Context {
        _ = ctx.references.fetchAdd(1, .monotonic);
        return ctx;
    }

    pub fn release(ctx: *Context) void {
        if (ctx.references.fetchSub(1, .release) != 1) return;
        _ = ctx.references.load(.acquire);
        // Free callbacks may still look at the context.
        ctx.application.deinit(&registry, ctx);
        c.sk_SSL_CIPHER_free(ctx.cipher_stack);
        c.X509_STORE_free(ctx.store);
        c.X509_VERIFY_PARAM_free(ctx.parameters);
        c.sk_X509_NAME_pop_free(ctx.client_ca, c.X509_NAME_free);
        for (ctx.client_ca_der.items) |name| gpa.free(name);
        ctx.client_ca_der.deinit(gpa);
        gpa.free(ctx.alpn);
        ctx.certs.deinit();
        ctx.ticket_keys.wipe();
        gpa.destroy(ctx);
    }

    fn rebuildCipherStack(ctx: *Context) bool {
        const stack = c.sk_SSL_CIPHER_new_null() orelse return false;
        for ([_][]const zig_tls.types.CipherSuite{ ctx.tls13_suites.slice(), ctx.tls12_suites.slice() }) |list| {
            for (list) |suite| {
                const cipher = suites.find(suite);
                if (cipher == null or c.sk_SSL_CIPHER_push(stack, @ptrCast(cipher)) == 0) {
                    c.sk_SSL_CIPHER_free(stack);
                    return false;
                }
            }
        }
        c.sk_SSL_CIPHER_free(ctx.cipher_stack);
        ctx.cipher_stack = stack;
        return true;
    }

    pub fn setCipherList(ctx: *Context, text: []const u8) bool {
        const previous = ctx.tls12_suites;
        ctx.tls12_suites = suites.parseTls12(text, backend.hasAesHardware()) catch |err| {
            errors.put(switch (err) {
                error.InvalidCommand => c.SSL_R_INVALID_COMMAND,
                error.NoMatch => c.SSL_R_NO_CIPHER_MATCH,
            });
            return false;
        };
        if (ctx.rebuildCipherStack()) return true;
        ctx.tls12_suites = previous;
        return false;
    }

    pub fn addClientCa(ctx: *Context, x509: *c.X509) bool {
        const subject = c.X509_get_subject_name(x509) orelse return false;
        var der: [*c]u8 = null;
        const length = c.i2d_X509_NAME(subject, &der);
        if (length <= 0) return false;
        defer c.OPENSSL_free(der);
        ctx.client_ca_der.ensureUnusedCapacity(gpa, 1) catch return false;
        if (ctx.client_ca == null) ctx.client_ca = c.sk_X509_NAME_new_null() orelse return false;
        const bytes = gpa.dupe(u8, der[0..@intCast(length)]) catch return false;
        const copy = c.X509_NAME_dup(subject) orelse {
            gpa.free(bytes);
            return false;
        };
        if (c.sk_X509_NAME_push(ctx.client_ca, copy) == 0) {
            c.X509_NAME_free(copy);
            gpa.free(bytes);
            return false;
        }
        ctx.client_ca_der.appendAssumeCapacity(bytes);
        return true;
    }
};

pub fn setGroups(target: *suites.GroupList, text: []const u8) bool {
    target.* = suites.parseGroups(text) catch {
        errors.put(c.SSL_R_UNSUPPORTED_ELLIPTIC_CURVE);
        return false;
    };
    return true;
}

/// Checks a ProtocolNameList: names of 1 to 255 bytes that fill it exactly.
pub fn validAlpn(list: []const u8) bool {
    var rest = list;
    while (rest.len != 0) {
        // Not u8: the longest name plus one would overflow it.
        const length: usize = rest[0];
        if (length == 0 or rest.len - 1 < length) return false;
        rest = rest[1 + length ..];
    }
    return true;
}

pub fn setAlpn(target: *[]const u8, list: []const u8) bool {
    if (!validAlpn(list) or list.len > std.math.maxInt(u16)) {
        errors.put(c.SSL_R_INVALID_ALPN_PROTOCOL_LIST);
        return false;
    }
    const copy = gpa.dupe(u8, list) catch {
        errors.put(c.ERR_R_MALLOC_FAILURE);
        return false;
    };
    gpa.free(target.*);
    target.* = copy;
    return true;
}

test "disabled versions leave the lowest enabled range" {
    const v12 = zig_tls.types.ProtocolVersion.tls1_2;
    const v13 = zig_tls.types.ProtocolVersion.tls1_3;
    var versions: Versions = .{};
    try std.testing.expectEqual(Versions.Range{ .min = v12, .max = v13 }, versions.range(0).?);
    try std.testing.expectEqual(Versions.Range{ .min = v12, .max = v12 }, versions.range(c.SSL_OP_NO_TLSv1_3).?);
    try std.testing.expectEqual(Versions.Range{ .min = v13, .max = v13 }, versions.range(c.SSL_OP_NO_TLSv1_2).?);
    try std.testing.expect(versions.setMin(c.TLS1_3_VERSION));
    try std.testing.expectEqual(null, versions.range(c.SSL_OP_NO_TLSv1_3));
    try std.testing.expect(!versions.setMax(c.TLS1_1_VERSION));
    try std.testing.expect(versions.setMax(c.TLS1_2_VERSION));
    try std.testing.expectEqual(null, versions.range(0));
}

test "protocol lists must be well formed" {
    const longest = [_]u8{255} ++ @as([255]u8, @splat('x'));
    try std.testing.expect(validAlpn(&longest));
    try std.testing.expect(validAlpn(&(longest ++ "\x02h2".*)));
    try std.testing.expect(!validAlpn(longest[0..255]));
    try std.testing.expect(validAlpn("\x02h2\x08http/1.1"));
    try std.testing.expect(validAlpn(""));
    try std.testing.expect(!validAlpn("\x02h"));
    try std.testing.expect(!validAlpn("\x00"));
}
