//! TLS over memory BIOs, through the C interface.

const std = @import("std");
const c = @import("openssl_c");
const zig_tls = @import("zig_tls");
const backend = @import("backend.zig");
const Context = @import("context.zig").Context;
const Ssl = @import("ssl.zig").Ssl;

const expect = std.testing.expect;
const expectEqual = std.testing.expectEqual;
const gpa = std.testing.allocator;

const Certificate = struct {
    key: *c.EVP_PKEY,
    x509: *c.X509,

    const Options = struct {
        rsa: bool = false,
        names: [:0]const u8 = "DNS:server.example,IP:192.0.2.1",
        usage: ?[:0]const u8 = null,
        seconds: c_long = 3600,
        /// Self-signed without one.
        issuer: ?*const Certificate = null,
    };

    fn create(options: Options) !Certificate {
        const key = c.EVP_PKEY_new() orelse return error.Failed;
        errdefer c.EVP_PKEY_free(key);
        if (options.rsa) {
            const rsa = c.RSA_new() orelse return error.Failed;
            defer c.RSA_free(rsa);
            const e = c.BN_new() orelse return error.Failed;
            defer c.BN_free(e);
            if (c.BN_set_word(e, 65537) != 1 or c.RSA_generate_key_ex(rsa, 2048, e, null) != 1 or c.EVP_PKEY_set1_RSA(key, rsa) != 1) return error.Failed;
        } else {
            const ec = c.EC_KEY_new_by_curve_name(c.NID_X9_62_prime256v1) orelse return error.Failed;
            defer c.EC_KEY_free(ec);
            if (c.EC_KEY_generate_key(ec) != 1 or c.EVP_PKEY_set1_EC_KEY(key, ec) != 1) return error.Failed;
        }
        const x509 = c.X509_new() orelse return error.Failed;
        errdefer c.X509_free(x509);
        _ = c.X509_gmtime_adj(c.X509_getm_notBefore(x509), 0);
        _ = c.X509_gmtime_adj(c.X509_getm_notAfter(x509), options.seconds);
        if (c.X509_set_version(x509, c.X509_VERSION_3) != 1) return error.Failed;
        try extend(x509, c.NID_subject_alt_name, options.names);
        if (options.usage) |usage| try extend(x509, c.NID_key_usage, usage);
        const name = c.X509_get_subject_name(x509);
        const text = if (options.issuer == null) "root" else "leaf";
        if (c.X509_NAME_add_entry_by_txt(name, "CN", c.MBSTRING_ASC, text, 4, -1, 0) != 1) return error.Failed;
        if (options.issuer == null and options.usage == null) try extend(x509, c.NID_basic_constraints, "CA:TRUE");
        const parent = if (options.issuer) |issuer| c.X509_get_subject_name(issuer.x509) else name;
        const signer = if (options.issuer) |issuer| issuer.key else key;
        if (c.X509_set_issuer_name(x509, parent) != 1 or c.X509_set_pubkey(x509, key) != 1) return error.Failed;
        if (c.X509_sign(x509, signer, c.EVP_sha256()) == 0) return error.Failed;
        return .{ .key = key, .x509 = x509 };
    }

    fn extend(x509: *c.X509, nid: c_int, value: [:0]const u8) !void {
        const extension = c.X509V3_EXT_conf_nid(null, null, nid, value.ptr) orelse return error.Failed;
        defer c.X509_EXTENSION_free(extension);
        if (c.X509_add_ext(x509, extension, -1) != 1) return error.Failed;
    }

    fn deinit(certificate: Certificate) void {
        c.EVP_PKEY_free(certificate.key);
        c.X509_free(certificate.x509);
    }

    fn use(certificate: Certificate, ctx: *c.SSL_CTX) !void {
        if (c.SSL_CTX_use_certificate(ctx, certificate.x509) != 1 or c.SSL_CTX_use_PrivateKey(ctx, certificate.key) != 1) return error.Failed;
    }
};

/// The last session that a client was told about.
var latest: ?zig_tls.Session = null;

fn keepSession(_: *Ssl, session: *const zig_tls.Session) void {
    dropSession();
    latest = session.clone(gpa) catch null;
}

fn dropSession() void {
    if (latest) |*session| session.free(gpa);
    latest = null;
}

const Pair = struct {
    client_ctx: *c.SSL_CTX,
    server_ctx: *c.SSL_CTX,
    client: *c.SSL = undefined,
    server: *c.SSL = undefined,
    open: bool = false,

    fn init(certificate: Certificate) !Pair {
        const client_ctx = Context.create() orelse return error.Failed;
        client_ctx.new_session = keepSession;
        const pair: Pair = .{ .client_ctx = client_ctx.handle(), .server_ctx = (Context.create() orelse return error.Failed).handle() };
        try certificate.use(pair.server_ctx);
        return pair;
    }

    fn deinit(pair: *Pair) void {
        pair.close();
        c.SSL_CTX_free(pair.client_ctx);
        c.SSL_CTX_free(pair.server_ctx);
        c.ERR_clear_error();
    }

    fn close(pair: *Pair) void {
        if (pair.open) {
            c.SSL_free(pair.client);
            c.SSL_free(pair.server);
        }
        pair.open = false;
    }

    fn setVersion(pair: *Pair, version: u16) !void {
        for ([_]*c.SSL_CTX{ pair.client_ctx, pair.server_ctx }) |ctx| {
            if (c.SSL_CTX_set_min_proto_version(ctx, version) != 1 or c.SSL_CTX_set_max_proto_version(ctx, version) != 1) return error.Failed;
        }
    }

    /// New connections, joined by `room` bytes each way.
    fn start(pair: *Pair, room: usize) !void {
        pair.close();
        c.ERR_clear_error();
        pair.client = c.SSL_new(pair.client_ctx) orelse return error.Failed;
        pair.server = c.SSL_new(pair.server_ctx) orelse return error.Failed;
        pair.open = true;
        var a: ?*c.BIO = null;
        var b: ?*c.BIO = null;
        if (c.BIO_new_bio_pair(&a, room, &b, room) != 1) return error.Failed;
        c.SSL_set_bio(pair.client, a, a);
        c.SSL_set_bio(pair.server, b, b);
        c.SSL_set_connect_state(pair.client);
        c.SSL_set_accept_state(pair.server);
    }

    const Outcome = struct { client: c_int = 0, server: c_int = 0 };

    /// The first error of each side, or zero.
    fn run(pair: *Pair) Outcome {
        var out: Outcome = .{};
        for (0..30) |_| {
            if (out.client == 0) out.client = step(pair.client);
            if (out.server == 0) out.server = step(pair.server);
        }
        return out;
    }

    fn step(ssl: *c.SSL) c_int {
        const result = c.SSL_do_handshake(ssl);
        const wanted = c.SSL_get_error(ssl, result);
        if (result == 1 or wanted == c.SSL_ERROR_WANT_READ or wanted == c.SSL_ERROR_WANT_WRITE) return 0;
        const reason = c.ERR_GET_REASON(c.ERR_peek_error());
        return if (reason == 0) -1 else reason;
    }

    fn connect(pair: *Pair) !void {
        try expectEqual(Outcome{}, pair.run());
        try expect(c.SSL_is_init_finished(pair.client) == 1 and c.SSL_is_init_finished(pair.server) == 1);
    }

    /// Lets the client read the tickets.
    fn settle(pair: *Pair) !void {
        var byte: [1]u8 = undefined;
        // The server's tickets leave with its next write.
        try expectEqual(1, c.SSL_write(pair.server, "t", 1));
        try expectEqual(1, c.SSL_read(pair.client, &byte, 1));
    }

    /// Offers the latest session, as the test harness does.
    fn offer(pair: *Pair, session: *const zig_tls.Session) void {
        Ssl.from(pair.client).offered_session = session;
        Ssl.from(pair.client).ticket_verify_result = c.X509_V_OK;
    }
};

const versions = [_]u16{ c.TLS1_2_VERSION, c.TLS1_3_VERSION };
const wide = 1 << 17;

fn trust(ctx: *c.SSL_CTX, x509: *c.X509) !void {
    if (c.X509_STORE_add_cert(c.SSL_CTX_get_cert_store(ctx), x509) != 1) return error.Failed;
}

test "SSL_shutdown behind an unfinished write asks for the write first" {
    const certificate = try Certificate.create(.{});
    defer certificate.deinit();
    defer dropSession();
    for (versions) |version| {
        var pair: Pair = try .init(certificate);
        defer pair.deinit();
        try pair.setVersion(version);
        try pair.start(4096);
        try pair.connect();
        if (version == c.TLS1_3_VERSION) try pair.settle();
        const data: [16_000]u8 = @splat('d');
        try expectEqual(-1, c.SSL_write(pair.client, &data, data.len));
        try expectEqual(c.SSL_ERROR_WANT_WRITE, c.SSL_get_error(pair.client, -1));
        for (0..2) |_| {
            try expectEqual(-1, c.SSL_shutdown(pair.client));
            try expectEqual(c.SSL_ERROR_SSL, c.SSL_get_error(pair.client, -1));
            try expectEqual(c.SSL_R_BAD_WRITE_RETRY, c.ERR_GET_REASON(c.ERR_peek_error()));
            try expectEqual(0, c.SSL_get_shutdown(pair.client));
            try expect(Ssl.from(pair.client).pending_write != null);
        }
        var got: [data.len]u8 = undefined;
        var received: usize = 0;
        var sent: usize = 0;
        for (0..40) |_| {
            if (sent == 0) sent = @intCast(@max(0, c.SSL_write(pair.client, &data, data.len)));
            const count = c.SSL_read(pair.server, got[received..].ptr, @intCast(got.len - received));
            if (count > 0) received += @intCast(count);
            if (received == data.len) break;
        }
        try expectEqual(@as(usize, data.len), sent);
        try std.testing.expectEqualSlices(u8, &data, &got);
        try expectEqual(0, c.SSL_shutdown(pair.client));
        try expectEqual(c.SSL_SENT_SHUTDOWN, c.SSL_get_shutdown(pair.client));
        try expectEqual(0, c.SSL_read(pair.server, &got, got.len));
        try expectEqual(c.SSL_ERROR_ZERO_RETURN, c.SSL_get_error(pair.server, 0));
        try expectEqual(1, c.SSL_shutdown(pair.server));
        try expectEqual(1, c.SSL_shutdown(pair.client));
    }
}

test "SSL_shutdown leaves data that still waits to the caller" {
    const certificate = try Certificate.create(.{});
    defer certificate.deinit();
    defer dropSession();
    for (versions) |version| {
        var pair: Pair = try .init(certificate);
        defer pair.deinit();
        try pair.setVersion(version);
        try pair.start(wide);
        try pair.connect();
        try expectEqual(4, c.SSL_write(pair.server, "data", 4));
        try expectEqual(4, c.SSL_write(pair.server, "more", 4));
        try expectEqual(0, c.SSL_shutdown(pair.client));
        for (0..3) |_| {
            try expectEqual(-1, c.SSL_shutdown(pair.client));
            try expectEqual(c.SSL_R_APPLICATION_DATA_ON_SHUTDOWN, c.ERR_GET_REASON(c.ERR_peek_error()));
            try expectEqual(4, c.SSL_pending(pair.client));
        }
        var got: [8]u8 = undefined;
        try expectEqual(4, c.SSL_read(pair.client, &got, 8));
        try expectEqual(-1, c.SSL_shutdown(pair.client));
        try expectEqual(4, c.SSL_read(pair.client, got[4..], 4));
        try std.testing.expectEqualStrings("datamore", &got);
        try expectEqual(-1, c.SSL_shutdown(pair.client));
        try expectEqual(c.SSL_ERROR_WANT_READ, c.SSL_get_error(pair.client, -1));
        try expectEqual(0, c.SSL_shutdown(pair.server));
        try expectEqual(1, c.SSL_shutdown(pair.client));
        try expectEqual(1, c.SSL_shutdown(pair.server));
    }
}

test "SSL_read after an alert of our own says that the connection is shut down" {
    const certificate = try Certificate.create(.{});
    defer certificate.deinit();
    defer dropSession();
    var pair: Pair = try .init(certificate);
    defer pair.deinit();
    try pair.start(wide);
    try pair.connect();
    try expectEqual(1, c.SSL_send_fatal_alert(pair.server, c.SSL_AD_ACCESS_DENIED));
    var byte: [1]u8 = undefined;
    for (0..2) |_| {
        try expectEqual(-1, c.SSL_read(pair.server, &byte, 1));
        try expectEqual(c.SSL_R_PROTOCOL_IS_SHUTDOWN, c.ERR_GET_REASON(c.ERR_peek_error()));
        // Nothing has come from the client.
        try expectEqual(0, c.SSL_get_shutdown(pair.server));
    }
}

test "a client resumes only for the server it verified" {
    const certificate = try Certificate.create(.{});
    defer certificate.deinit();
    defer dropSession();
    const stranger = try Certificate.create(.{});
    defer stranger.deinit();
    const Want = union(enum) { host: [:0]const u8, address: [:0]const u8 };
    const Case = struct {
        verified: bool = true,
        first: Want,
        second: Want,
        /// The second connection trusts the certificate.
        trusted: bool = true,
        /// The application verifies by itself, and accepts everything.
        custom: bool = false,
        resumes: bool = false,
        reason: c_int = 0,
    };
    for (versions) |version| for ([_]Case{
        .{ .first = .{ .host = "server.example" }, .second = .{ .host = "server.example" }, .resumes = true },
        .{ .first = .{ .address = "192.0.2.1" }, .second = .{ .address = "192.0.2.1" }, .resumes = true },
        .{ .first = .{ .host = "server.example" }, .second = .{ .host = "other.example" }, .reason = c.SSL_R_CERTIFICATE_VERIFY_FAILED },
        .{ .first = .{ .address = "192.0.2.1" }, .second = .{ .address = "192.0.2.9" }, .reason = c.SSL_R_CERTIFICATE_VERIFY_FAILED },
        // The name was never checked, so it is now, and it is right.
        .{ .verified = false, .first = .{ .host = "other.example" }, .second = .{ .host = "server.example" } },
        .{ .custom = true, .first = .{ .address = "192.0.2.1" }, .second = .{ .address = "192.0.2.1" }, .resumes = true },
        .{ .custom = true, .first = .{ .address = "192.0.2.1" }, .second = .{ .address = "192.0.2.9" } },
        // Trust is not judged again, but the names are, even so.
        .{ .first = .{ .host = "server.example" }, .second = .{ .host = "server.example" }, .trusted = false, .resumes = true },
        .{ .first = .{ .address = "192.0.2.1" }, .second = .{ .address = "192.0.2.1" }, .trusted = false, .resumes = true },
        .{ .first = .{ .address = "192.0.2.1" }, .second = .{ .address = "192.0.2.9" }, .trusted = false, .reason = c.SSL_R_CERTIFICATE_VERIFY_FAILED },
        // Never verified: now it is, and fails.
        .{ .verified = false, .first = .{ .host = "other.example" }, .second = .{ .host = "server.example" }, .trusted = false, .reason = c.SSL_R_CERTIFICATE_VERIFY_FAILED },
    }) |case| {
        errdefer std.debug.print("{x} {any}\n", .{ version, case });
        var pair: Pair = try .init(certificate);
        defer pair.deinit();
        try pair.setVersion(version);
        try trust(pair.client_ctx, certificate.x509);
        if (case.custom) c.SSL_CTX_set_cert_verify_callback(pair.client_ctx, acceptChain, null);
        accepted = 0;
        var session: ?zig_tls.Session = null;
        defer if (session) |*s| s.free(gpa);
        for ([_]Want{ case.first, case.second }, 0..) |want, round| {
            try pair.start(wide);
            const verify = round == 1 or case.verified;
            c.SSL_set_verify(pair.client, if (verify) c.SSL_VERIFY_PEER else c.SSL_VERIFY_NONE, null);
            switch (want) {
                .host => |name| try expectEqual(1, c.SSL_set1_host(pair.client, name)),
                .address => |text| try expectEqual(1, c.X509_VERIFY_PARAM_set1_ip_asc(c.SSL_get0_param(pair.client), text)),
            }
            if (round == 0) {
                dropSession();
                try pair.connect();
                try pair.settle();
                session = try latest.?.clone(gpa);
                try expectEqual(case.verified, session.?.peer_verified);
                continue;
            }
            pair.offer(&session.?);
            const other = Context.create() orelse return error.Failed;
            defer other.release();
            if (!case.trusted) _ = c.SSL_set_SSL_CTX(pair.client, other.handle());
            const out = pair.run();
            try expectEqual(case.reason, out.client);
            try expectEqual(case.reason == 0, c.SSL_is_init_finished(pair.client) == 1);
            try expectEqual(case.resumes, c.SSL_session_reused(pair.client) == 1);
            if (case.reason == 0) try expectEqual(c.X509_V_OK, c.SSL_get_verify_result(pair.client));
            if (case.custom) try expectEqual(@as(usize, if (case.resumes) 1 else 2), accepted);
        }
    };
}

test "each refusal names the reason that libssl gives" {
    const certificate = try Certificate.create(.{});
    defer certificate.deinit();
    defer dropSession();
    for (versions) |version| {
        var pair: Pair = try .init(certificate);
        defer pair.deinit();
        try pair.setVersion(version);
        try pair.start(wide);
        c.SSL_set_verify(pair.server, c.SSL_VERIFY_PEER | c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT, null);
        try expectEqual(c.SSL_R_PEER_DID_NOT_RETURN_A_CERTIFICATE, pair.run().server);

        Context.from(pair.client_ctx).overrides.verify_schemes = &.{.ecdsa_secp384r1_sha384};
        try pair.start(wide);
        // The curve is part of the scheme in TLS 1.3 only.
        try expectEqual(if (version == c.TLS1_2_VERSION) 0 else c.SSL_R_NO_COMMON_SIGNATURE_ALGORITHMS, pair.run().server);
        Context.from(pair.client_ctx).overrides.verify_schemes = &.{.ed25519};
        try pair.start(wide);
        try expectEqual(c.SSL_R_NO_COMMON_SIGNATURE_ALGORITHMS, pair.run().server);
    }
    const Foreign = struct { bytes: []const u8, reason: c_int };
    for ([_]Foreign{
        .{ .bytes = "GET / HTTP/1.1\r\n\r\n", .reason = c.SSL_R_HTTP_REQUEST },
        .{ .bytes = "CONNECT a:1 HTTP/1.1\r\n\r\n", .reason = c.SSL_R_HTTPS_PROXY_REQUEST },
        .{ .bytes = "\x15\x03\x03\x00\x01\x02", .reason = c.SSL_R_BAD_ALERT },
        .{ .bytes = "SSH-2.0-client\r\n", .reason = c.SSL_R_WRONG_VERSION_NUMBER },
    }) |case| {
        var pair: Pair = try .init(certificate);
        defer pair.deinit();
        try pair.start(wide);
        try expectEqual(@as(c_int, @intCast(case.bytes.len)), c.BIO_write(c.SSL_get_wbio(pair.client), case.bytes.ptr, @intCast(case.bytes.len)));
        try expectEqual(case.reason, Pair.step(pair.server));
    }
}

test "a ClientHello that would be too long is this side's error" {
    const certificate = try Certificate.create(.{});
    defer certificate.deinit();
    defer dropSession();
    for (versions) |version| {
        var pair: Pair = try .init(certificate);
        defer pair.deinit();
        try pair.setVersion(version);
        try pair.start(wide);
        const protocols: [170 * 100]u8 = @splat(99);
        try expectEqual(0, c.SSL_set_alpn_protos(pair.client, &protocols, protocols.len));
        try expectEqual(-1, c.SSL_do_handshake(pair.client));
        try expectEqual(c.SSL_ERROR_SSL, c.SSL_get_error(pair.client, -1));
        try expectEqual(c.ERR_R_OVERFLOW, c.ERR_GET_REASON(c.ERR_peek_error()));
        c.ERR_clear_error();
        try expectEqual(c.SSL_R_TLSV1_ALERT_INTERNAL_ERROR, Pair.step(pair.server));
    }
}

test "a client whose certificate does not suit the server stops" {
    const certificate = try Certificate.create(.{});
    defer certificate.deinit();
    defer dropSession();
    for (versions) |version| {
        var pair: Pair = try .init(certificate);
        defer pair.deinit();
        try pair.setVersion(version);
        try certificate.use(pair.client_ctx);
        Context.from(pair.server_ctx).overrides.verify_schemes = &.{.rsa_pss_rsae_sha256};
        try pair.start(wide);
        c.SSL_set_verify(pair.server, c.SSL_VERIFY_PEER, null);
        const out = pair.run();
        try expectEqual(c.SSL_R_NO_COMMON_SIGNATURE_ALGORITHMS, out.client);
        try expectEqual(c.SSL_R_SSLV3_ALERT_HANDSHAKE_FAILURE, out.server);
    }
}

test "only in TLS 1.2 do the client's groups decide on the server's certificate" {
    const certificate = try Certificate.create(.{});
    defer certificate.deinit();
    // Our own key must be one that the backend signs with.
    if (backend.zig) return error.SkipZigTest;
    const other = try Certificate.create(.{ .rsa = true });
    defer other.deinit();
    defer dropSession();
    for (versions) |version| {
        var pair: Pair = try .init(certificate);
        defer pair.deinit();
        try pair.setVersion(version);
        try other.use(pair.server_ctx);
        try pair.start(wide);
        try expectEqual(1, c.SSL_set1_groups_list(pair.client, "X25519"));
        try expectEqual(0, pair.run().client);
        try expectEqual(1, c.SSL_is_init_finished(pair.server));
        const shown = c.SSL_get_peer_certificate(pair.client) orelse return error.Failed;
        defer c.X509_free(shown);
        const expected = if (version == c.TLS1_3_VERSION) certificate else other;
        try expectEqual(0, c.X509_cmp(shown, expected.x509));
    }
}

test "a requirement set behind the server's flight still counts" {
    const certificate = try Certificate.create(.{});
    defer certificate.deinit();
    defer dropSession();
    for (versions) |version| for ([_]c_int{ c.SSL_VERIFY_NONE, c.SSL_VERIFY_PEER }) |before| {
        var pair: Pair = try .init(certificate);
        defer pair.deinit();
        try pair.setVersion(version);
        try pair.start(wide);
        c.SSL_set_verify(pair.server, before, null);
        try expectEqual(0, Pair.step(pair.client));
        try expectEqual(0, Pair.step(pair.server));
        c.SSL_set_verify(pair.server, c.SSL_VERIFY_PEER | c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT, null);
        try expectEqual(c.SSL_R_PEER_DID_NOT_RETURN_A_CERTIFICATE, pair.run().server);
        try expectEqual(0, c.SSL_is_init_finished(pair.server));
    };
}

test "a retry uses the certificate and rules of the context switched to" {
    const certificate = try Certificate.create(.{});
    defer certificate.deinit();
    const other = try Certificate.create(.{});
    defer other.deinit();
    defer dropSession();
    for ([_]bool{ false, true }) |trusted| {
        var pair: Pair = try .init(certificate);
        defer pair.deinit();
        try pair.setVersion(c.TLS1_3_VERSION);
        try certificate.use(pair.client_ctx);
        try pair.start(wide);
        try expectEqual(1, c.SSL_set1_groups_list(pair.client, "X25519:P-384"));
        try expectEqual(1, c.SSL_set1_groups_list(pair.server, "P-384"));
        try expectEqual(0, Pair.step(pair.client));
        try expectEqual(0, Pair.step(pair.server));
        try expect(Ssl.from(pair.server).connection.info().used_hello_retry_request);
        const next = Context.create() orelse return error.Failed;
        try other.use(next.handle());
        if (trusted) try trust(next.handle(), certificate.x509);
        _ = c.SSL_set_SSL_CTX(pair.server, next.handle());
        next.release();
        c.SSL_set_verify(pair.server, c.SSL_VERIFY_PEER | c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT, null);
        try expectEqual(if (trusted) 0 else c.SSL_R_CERTIFICATE_VERIFY_FAILED, pair.run().server);
        try expectEqual(trusted, c.SSL_is_init_finished(pair.server) == 1);
        const shown = c.SSL_get_peer_certificate(pair.client) orelse return error.Failed;
        defer c.X509_free(shown);
        try expectEqual(0, c.X509_cmp(shown, other.x509));
    }
}

test "key usage is judged where libssl judges it" {
    // Only RSA certificates come without the right to sign.
    if (backend.zig) return error.SkipZigTest;
    const certificate = try Certificate.create(.{});
    defer certificate.deinit();
    const sealed = try Certificate.create(.{ .rsa = true, .usage = "critical,keyEncipherment", .issuer = &certificate });
    defer sealed.deinit();
    defer dropSession();
    // TLS 1.3, both roles: before the certificate is kept.
    for ([_]bool{ false, true }) |client_presents| {
        var pair: Pair = try .init(if (client_presents) certificate else sealed);
        defer pair.deinit();
        try pair.setVersion(c.TLS1_3_VERSION);
        if (client_presents) try sealed.use(pair.client_ctx);
        try trust(pair.client_ctx, certificate.x509);
        try trust(pair.server_ctx, certificate.x509);
        try pair.start(wide);
        if (client_presents) c.SSL_set_verify(pair.server, c.SSL_VERIFY_PEER, null);
        const out = pair.run();
        try expectEqual(c.SSL_R_KEY_USAGE_BIT_INCORRECT, if (client_presents) out.server else out.client);
        try expectEqual(null, c.SSL_get_peer_certificate(if (client_presents) pair.server else pair.client));
    }
    // A TLS 1.2 server: after the chain, which fails for the same key usage
    // unless someone else has judged it.
    for ([_]bool{ false, true }) |waved| {
        var pair: Pair = try .init(certificate);
        defer pair.deinit();
        try pair.setVersion(c.TLS1_2_VERSION);
        try sealed.use(pair.client_ctx);
        try trust(pair.server_ctx, certificate.x509);
        if (waved) c.SSL_CTX_set_cert_verify_callback(pair.server_ctx, acceptChain, null);
        try pair.start(wide);
        c.SSL_set_verify(pair.server, c.SSL_VERIFY_PEER, null);
        const out = pair.run();
        try expectEqual(if (waved) c.SSL_R_KEY_USAGE_BIT_INCORRECT else c.SSL_R_CERTIFICATE_VERIFY_FAILED, out.server);
        if (!waved) try expectEqual(c.X509_V_ERR_INVALID_PURPOSE, c.SSL_get_verify_result(pair.server));
        const alert: zig_tls.types.AlertDescription = if (waved) .illegal_parameter else .unsupported_certificate;
        try expectEqual(alert, Ssl.from(pair.server).connection.info().alert_sent.?);
        try expectEqual(0, c.SSL_is_init_finished(pair.server));
    }
    const agreement = try Certificate.create(.{ .usage = "critical,keyAgreement" });
    defer agreement.deinit();
    const ctx = Context.create() orelse return error.Failed;
    defer ctx.release();
    c.ERR_clear_error();
    try expectEqual(0, c.SSL_CTX_use_certificate(ctx.handle(), agreement.x509));
    try expectEqual(c.SSL_R_KEY_USAGE_BIT_INCORRECT, c.ERR_GET_REASON(c.ERR_peek_error()));
    c.ERR_clear_error();
}

var accepted: usize = 0;

fn acceptChain(_: ?*c.X509_STORE_CTX, _: ?*anyopaque) callconv(.c) c_int {
    accepted += 1;
    return 1;
}

var reentered: c_int = 0;

fn reenter(ssl: ?*c.SSL, _: [*c]c_int, _: ?*anyopaque) callconv(.c) c_int {
    var byte: [1]u8 = .{0};
    reentered = c.SSL_do_handshake(ssl) + c.SSL_read(ssl, &byte, 1) + c.SSL_write(ssl, &byte, 1) + c.SSL_send_fatal_alert(ssl, 80);
    c.ERR_clear_error();
    return c.SSL_TLSEXT_ERR_OK;
}

test "a callback cannot run the connection that is running it" {
    const certificate = try Certificate.create(.{});
    defer certificate.deinit();
    defer dropSession();
    var pair: Pair = try .init(certificate);
    defer pair.deinit();
    _ = c.SSL_CTX_set_tlsext_servername_callback(pair.server_ctx, reenter);
    try pair.start(wide);
    reentered = 0;
    try pair.connect();
    try expectEqual(-4, reentered);
}

test "a client's ticket ends with its certificate" {
    const certificate = try Certificate.create(.{});
    defer certificate.deinit();
    const brief = try Certificate.create(.{ .seconds = 100 });
    defer brief.deinit();
    defer dropSession();
    const Clock = struct {
        var ahead: i64 = 0;
        fn now() i64 {
            return @import("ssl.zig").nowMs() + ahead;
        }
    };
    for (versions) |version| {
        Clock.ahead = 0;
        var pair: Pair = try .init(certificate);
        defer pair.deinit();
        try pair.setVersion(version);
        try brief.use(pair.client_ctx);
        try trust(pair.server_ctx, brief.x509);
        for ([_]*c.SSL_CTX{ pair.client_ctx, pair.server_ctx }) |ctx| Context.from(ctx).overrides.now_ms = Clock.now;
        var session: ?zig_tls.Session = null;
        defer if (session) |*s| s.free(gpa);
        // Only the ticket's end is under test, not the certificate's.
        c.SSL_CTX_set_cert_verify_callback(pair.server_ctx, acceptChain, null);
        for ([_]i64{ 0, 50_000, 101_000 }) |ahead| {
            Clock.ahead = ahead;
            try pair.start(wide);
            c.SSL_set_verify(pair.server, c.SSL_VERIFY_PEER, null);
            if (session) |*s| pair.offer(s);
            try pair.connect();
            try expectEqual(ahead == 50_000, c.SSL_session_reused(pair.server) == 1);
            if (ahead == 0) {
                try pair.settle();
                session = try latest.?.clone(gpa);
            }
        }
    }
}

test "a renewed ticket keeps the end, the verdict and the scheme of the client's certificate" {
    const certificate = try Certificate.create(.{});
    defer certificate.deinit();
    const brief = try Certificate.create(.{ .seconds = 100 });
    defer brief.deinit();
    defer dropSession();
    const Clock = struct {
        var ahead: i64 = 0;
        fn now() i64 {
            return @import("ssl.zig").nowMs() + ahead;
        }
    };
    // Each connection offers the newest ticket: a full handshake, two that
    // resume, and one that must not. It comes after the certificate's end, or
    // its ticket was made while the verdict was bad.
    for ([_]bool{ false, true }) |spoilt| {
        var pair: Pair = try .init(certificate);
        defer pair.deinit();
        try pair.setVersion(c.TLS1_3_VERSION);
        try brief.use(pair.client_ctx);
        try trust(pair.server_ctx, brief.x509);
        for ([_]*c.SSL_CTX{ pair.client_ctx, pair.server_ctx }) |ctx| Context.from(ctx).overrides.now_ms = Clock.now;
        // Only the ticket's end is under test, not the certificate's.
        c.SSL_CTX_set_cert_verify_callback(pair.server_ctx, acceptChain, null);
        var session: ?zig_tls.Session = null;
        defer if (session) |*s| s.free(gpa);
        for ([_]i64{ 0, 40_000, 80_000, if (spoilt) 90_000 else 101_000 }, 0..) |ahead, generation| {
            errdefer std.debug.print("generation {d}, spoilt {}\n", .{ generation, spoilt });
            Clock.ahead = ahead;
            try pair.start(wide);
            c.SSL_set_verify(pair.server, c.SSL_VERIFY_PEER, null);
            if (session) |*s| pair.offer(s);
            const server = Ssl.from(pair.server);
            if (spoilt and generation == 2) {
                try expectEqual(0, Pair.step(pair.client));
                try expectEqual(0, Pair.step(pair.server));
                server.ticket_verify_result = c.X509_V_ERR_CERT_REVOKED;
            }
            try pair.connect();
            const resumes = generation == 1 or generation == 2;
            try expectEqual(resumes, c.SSL_session_reused(pair.server) == 1);
            try expectEqual(@backingInt(zig_tls.types.SignatureScheme.ecdsa_secp256r1_sha256), server.origin().scheme);
            const verdict: c_long = if (spoilt and generation == 2) c.X509_V_ERR_CERT_REVOKED else c.X509_V_OK;
            try expectEqual(verdict, c.SSL_get_verify_result(pair.server));
            const shown = c.SSL_get_peer_certificate(pair.server) orelse return error.Failed;
            defer c.X509_free(shown);
            try expectEqual(0, c.X509_cmp(shown, brief.x509));
            dropSession();
            try pair.settle();
            const renewed = try latest.?.clone(gpa);
            if (session) |*s| {
                try expect(!std.mem.eql(u8, s.ticket, renewed.ticket));
                s.free(gpa);
            }
            session = renewed;
        }
    }
}

test "the client CA names may grow before a retry is answered" {
    const certificate = try Certificate.create(.{});
    defer certificate.deinit();
    defer dropSession();
    var pair: Pair = try .init(certificate);
    defer pair.deinit();
    try pair.setVersion(c.TLS1_3_VERSION);
    try certificate.use(pair.client_ctx);
    try trust(pair.server_ctx, certificate.x509);
    try expectEqual(1, c.SSL_CTX_add_client_CA(pair.server_ctx, certificate.x509));
    try pair.start(wide);
    try expectEqual(1, c.SSL_set1_groups_list(pair.client, "X25519:P-384"));
    try expectEqual(1, c.SSL_set1_groups_list(pair.server, "P-384"));
    c.SSL_set_verify(pair.server, c.SSL_VERIFY_PEER, null);
    try expectEqual(0, Pair.step(pair.client));
    try expectEqual(0, Pair.step(pair.server));
    for (0..99) |_| try expectEqual(1, c.SSL_CTX_add_client_CA(pair.server_ctx, certificate.x509));
    try pair.connect();
    try expectEqual(100, Ssl.from(pair.server).client_ca_names.len);
    try expectEqual(c.X509_V_OK, c.SSL_get_verify_result(pair.server));
}

test "a write behind a KeyUpdate has to be repeated too" {
    const certificate = try Certificate.create(.{});
    defer certificate.deinit();
    defer dropSession();
    for ([_]bool{ false, true }) |from_server| {
        var pair: Pair = try .init(certificate);
        defer pair.deinit();
        try pair.setVersion(c.TLS1_3_VERSION);
        try pair.start(2048);
        try pair.connect();
        try pair.settle();
        const from = if (from_server) pair.server else pair.client;
        const to = if (from_server) pair.client else pair.server;
        // Room for a part of the KeyUpdate only.
        var filler: [2038]u8 = @splat(0);
        try expectEqual(@as(c_int, filler.len), c.BIO_write(c.SSL_get_wbio(from), &filler, filler.len));
        try Ssl.from(from).connection.requestKeyUpdate(false);
        try expectEqual(-1, c.SSL_write(from, "first", 5));
        try expectEqual(c.SSL_ERROR_WANT_WRITE, c.SSL_get_error(from, -1));
        for ([_][]const u8{ "other", "fir" }) |other| {
            try expectEqual(-1, c.SSL_write(from, other.ptr, @intCast(other.len)));
            try expectEqual(c.SSL_R_BAD_WRITE_RETRY, c.ERR_GET_REASON(c.ERR_peek_error()));
        }
        try expectEqual(@as(c_int, filler.len), c.BIO_read(c.SSL_get_rbio(to), &filler, filler.len));
        try expectEqual(5, c.SSL_write(from, "first", 5));
        var got: [6]u8 = undefined;
        try expectEqual(5, c.SSL_read(to, &got, got.len));
        try std.testing.expectEqualStrings("first", got[0..5]);
    }
}

test "SSL_key_update changes the keys of an open TLS 1.3 connection only" {
    const certificate = try Certificate.create(.{});
    defer certificate.deinit();
    defer dropSession();
    for (versions) |version| {
        var pair: Pair = try .init(certificate);
        defer pair.deinit();
        try pair.setVersion(version);
        try pair.start(wide);
        try expectUpdate(pair.client, c.SSL_KEY_UPDATE_REQUESTED, c.SSL_R_HANDSHAKE_NOT_COMPLETE);
        try pair.connect();
        if (version == c.TLS1_2_VERSION) {
            try expectUpdate(pair.client, c.SSL_KEY_UPDATE_REQUESTED, c.SSL_R_WRONG_SSL_VERSION);
            continue;
        }
        try pair.settle();
        try expectUpdate(pair.client, 2, c.ERR_R_INTERNAL_ERROR);

        const client = &Ssl.from(pair.client).connection;
        const server = &Ssl.from(pair.server).connection;
        var byte: [1]u8 = undefined;
        for ([_]c_int{ c.SSL_KEY_UPDATE_NOT_REQUESTED, c.SSL_KEY_UPDATE_REQUESTED }) |request| {
            const sent = client.write_secret;
            const answered = server.write_secret;
            try expectUpdate(pair.client, request, 0);
            try expect(!std.mem.eql(u8, sent.slice(), client.write_secret.slice()));
            for ([_]*c.SSL{ pair.client, pair.server }, [_]*c.SSL{ pair.server, pair.client }) |from, to| {
                try expectEqual(1, c.SSL_write(from, "k", 1));
                try expectEqual(1, c.SSL_read(to, &byte, 1));
            }
            // Only a request makes the peer change its own keys.
            try expectEqual(request == c.SSL_KEY_UPDATE_NOT_REQUESTED, std.mem.eql(u8, answered.slice(), server.write_secret.slice()));
        }

        try expectEqual(0, c.SSL_shutdown(pair.client));
        try expectUpdate(pair.client, c.SSL_KEY_UPDATE_REQUESTED, c.SSL_R_PROTOCOL_IS_SHUTDOWN);
    }
}

/// Success for no reason.
fn expectUpdate(ssl: *c.SSL, request: c_int, reason: c_int) !void {
    try expectEqual(@intFromBool(reason == 0), c.SSL_key_update(ssl, request));
    try expectEqual(reason, c.ERR_GET_REASON(c.ERR_peek_error()));
}

test "close_notify in the handshake is an end and not a success" {
    const certificate = try Certificate.create(.{});
    defer certificate.deinit();
    for ([_]bool{ false, true }) |to_client| {
        var pair: Pair = try .init(certificate);
        defer pair.deinit();
        try pair.start(wide);
        const victim = if (to_client) pair.client else pair.server;
        if (to_client) try expectEqual(0, Pair.step(pair.client));
        try expectEqual(7, c.BIO_write(c.SSL_get_wbio(if (to_client) pair.server else pair.client), "\x15\x03\x03\x00\x02\x01\x00", 7));
        for (0..2) |_| {
            try expectEqual(0, c.SSL_do_handshake(victim));
            try expectEqual(c.SSL_ERROR_ZERO_RETURN, c.SSL_get_error(victim, 0));
            try expectEqual(0, c.SSL_is_init_finished(victim));
        }
        try expectEqual(c.SSL_RECEIVED_SHUTDOWN, c.SSL_get_shutdown(victim));
        try expect(c.SSL_get_verify_result(victim) != c.X509_V_OK);
        var byte: [1]u8 = .{0};
        try expectEqual(-1, c.SSL_read(victim, &byte, 1));
        try expectEqual(-1, c.SSL_write(victim, &byte, 1));
        try expectEqual(c.SSL_ERROR_SSL, c.SSL_get_error(victim, -1));
        try expectEqual(0, c.SSL_do_handshake(victim));
    }
}

test "only a server that asks for no certificate has nothing left to verify" {
    const certificate = try Certificate.create(.{});
    defer certificate.deinit();
    defer dropSession();
    for (versions) |version| for ([_]c_int{ c.SSL_VERIFY_NONE, c.SSL_VERIFY_PEER }) |mode| {
        var pair: Pair = try .init(certificate);
        defer pair.deinit();
        try pair.setVersion(version);
        try pair.start(wide);
        c.SSL_set_verify(pair.server, mode, null);
        try expectEqual(c.X509_V_ERR_INVALID_CALL, c.SSL_get_verify_result(pair.server));
        try expectEqual(0, Pair.step(pair.client));
        try expectEqual(0, Pair.step(pair.server));
        try expectEqual(@as(c_long, if (mode == c.SSL_VERIFY_NONE) c.X509_V_OK else c.X509_V_ERR_INVALID_CALL), c.SSL_get_verify_result(pair.server));
        try pair.connect();
        try expectEqual(c.X509_V_OK, c.SSL_get_verify_result(pair.server));
    };
}

test "a resumed client judges the names it wants at the end" {
    const certificate = try Certificate.create(.{});
    defer certificate.deinit();
    defer dropSession();
    for (versions) |version| for ([_]?[:0]const u8{ null, "192.0.2.1", "192.0.2.9" }) |late| {
        var pair: Pair = try .init(certificate);
        defer pair.deinit();
        try pair.setVersion(version);
        try trust(pair.client_ctx, certificate.x509);
        c.SSL_CTX_set_verify(pair.client_ctx, c.SSL_VERIFY_PEER, null);
        try pair.start(wide);
        try pair.connect();
        try pair.settle();
        var session = try latest.?.clone(gpa);
        defer session.free(gpa);
        try pair.start(wide);
        pair.offer(&session);
        try expectEqual(0, Pair.step(pair.client));
        if (late) |address| try expectEqual(1, c.X509_VERIFY_PARAM_set1_ip_asc(c.SSL_get0_param(pair.client), address));
        const wrong = late != null and std.mem.eql(u8, late.?, "192.0.2.9");
        try expectEqual(@as(c_int, if (wrong) c.SSL_R_CERTIFICATE_VERIFY_FAILED else 0), pair.run().client);
        try expectEqual(!wrong, c.SSL_is_init_finished(pair.client) == 1);
        try expect(Ssl.from(pair.client).connection.info().resumed);
    };
}

test "a retry after a switch to a certificate that does not suit the client fails" {
    if (backend.zig) return error.SkipZigTest;
    const certificate = try Certificate.create(.{});
    defer certificate.deinit();
    const rsa = try Certificate.create(.{ .rsa = true });
    defer rsa.deinit();
    defer dropSession();
    for ([_]?Certificate{ rsa, null }) |held| {
        var pair: Pair = try .init(certificate);
        defer pair.deinit();
        try pair.setVersion(c.TLS1_3_VERSION);
        Context.from(pair.client_ctx).overrides.verify_schemes = &.{.ecdsa_secp256r1_sha256};
        try pair.start(wide);
        try expectEqual(1, c.SSL_set1_groups_list(pair.client, "X25519:P-384"));
        try expectEqual(1, c.SSL_set1_groups_list(pair.server, "P-384"));
        try expectEqual(0, Pair.step(pair.client));
        try expectEqual(0, Pair.step(pair.server));
        const next = Context.create() orelse return error.Failed;
        defer next.release();
        if (held) |own| try own.use(next.handle());
        _ = c.SSL_set_SSL_CTX(pair.server, next.handle());
        const out = pair.run();
        try expectEqual(if (held == null) c.SSL_R_NO_CERTIFICATE_SET else c.SSL_R_NO_COMMON_SIGNATURE_ALGORITHMS, out.server);
        try expectEqual(c.SSL_R_SSLV3_ALERT_HANDSHAKE_FAILURE, out.client);
        try expectEqual(null, c.SSL_get_peer_certificate(pair.client));
    }
}

test "the Zig cryptography refuses RSA and P-521 keys of our own, with a reason" {
    if (!backend.zig) return error.SkipZigTest;
    const ctx = Context.create() orelse return error.Failed;
    defer ctx.release();
    const rsa = try Certificate.create(.{ .rsa = true });
    defer rsa.deinit();
    const ec = c.EC_KEY_new_by_curve_name(c.NID_secp521r1) orelse return error.Failed;
    defer c.EC_KEY_free(ec);
    const p521 = c.EVP_PKEY_new() orelse return error.Failed;
    defer c.EVP_PKEY_free(p521);
    try expect(c.EC_KEY_generate_key(ec) == 1 and c.EVP_PKEY_set1_EC_KEY(p521, ec) == 1);
    c.ERR_clear_error();
    for ([_]*c.EVP_PKEY{ rsa.key, p521 }) |key| {
        try expectEqual(0, c.SSL_CTX_use_PrivateKey(ctx.handle(), key));
        var text: [*c]const u8 = null;
        var flags: c_int = 0;
        const code = c.ERR_get_error_line_data(null, null, &text, &flags);
        try expectEqual(c.SSL_R_UNKNOWN_CERTIFICATE_TYPE, c.ERR_GET_REASON(code));
        try expect(std.mem.find(u8, std.mem.span(text), "-Dcrypto-backend=zig") != null);
        try expectEqual(0, c.ERR_peek_error());
        // Nothing is left that a handshake could sign with.
        try expectEqual(null, c.SSL_CTX_get0_privatekey(ctx.handle()));
    }
}

test "the Zig cryptography refuses an EC key without a curve" {
    if (!backend.zig) return error.SkipZigTest;
    const ctx = Context.create() orelse return error.Failed;
    defer ctx.release();
    for ([_]bool{ false, true }) |wrapped| {
        const key = c.EVP_PKEY_new() orelse return error.Failed;
        defer c.EVP_PKEY_free(key);
        if (wrapped) {
            const ec = c.EC_KEY_new() orelse return error.Failed;
            defer c.EC_KEY_free(ec);
            try expectEqual(1, c.EVP_PKEY_set1_EC_KEY(key, ec));
        } else try expectEqual(1, c.EVP_PKEY_set_type(key, c.EVP_PKEY_EC));
        try expectEqual(0, c.SSL_CTX_use_PrivateKey(ctx.handle(), key));
        try expectEqual(c.SSL_R_UNKNOWN_CERTIFICATE_TYPE, c.ERR_GET_REASON(c.ERR_get_error()));
        try expectEqual(0, c.ERR_peek_error());
    }
}
