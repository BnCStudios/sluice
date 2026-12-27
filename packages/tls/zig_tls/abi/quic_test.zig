//! QUIC handshakes in memory, through the C interface.

const std = @import("std");
const c = @import("openssl_c");
const Context = @import("context.zig").Context;
const Ssl = @import("ssl.zig").Ssl;

const levels = 4;

/// One endpoint and what its callbacks were told.
const End = struct {
    ssl: *c.SSL,
    /// Handshake bytes for the peer, by level.
    out: [levels]std.ArrayList(u8) = @splat(.empty),
    read_secrets: [levels][48]u8 = @splat(@splat(0)),
    write_secrets: [levels][48]u8 = @splat(@splat(0)),
    alert: ?u8 = null,
    flushes: usize = 0,
    parameters: []const u8,
    /// Set the parameters only once the first secret arrives, as ngtcp2 does.
    late: bool = false,

    fn init(end: *End, ctx: *c.SSL_CTX, parameters: []const u8, server: bool, late: bool) !void {
        end.* = .{ .ssl = c.SSL_new(ctx) orelse return error.Failed, .parameters = parameters, .late = late };
        if (c.SSL_set_ex_data(end.ssl, 0, end) != 1) return error.Failed;
        if (server) c.SSL_set_accept_state(end.ssl) else c.SSL_set_connect_state(end.ssl);
        if (!late and c.SSL_set_quic_transport_params(end.ssl, parameters.ptr, parameters.len) != 1) return error.Failed;
    }

    fn deinit(end: *End) void {
        c.SSL_free(end.ssl);
        for (&end.out) |*list| list.deinit(std.testing.allocator);
    }

    fn of(ssl: ?*c.SSL) *End {
        return @ptrCast(@alignCast(c.SSL_get_ex_data(ssl, 0).?));
    }

    fn keep(store: *[levels][48]u8, level: c.enum_ssl_encryption_level_t, secret: [*c]const u8, length: usize) c_int {
        if (length > 48) return 0;
        @memcpy(store[level][0..length], secret[0..length]);
        return 1;
    }

    fn setRead(ssl: ?*c.SSL, level: c.enum_ssl_encryption_level_t, _: ?*const c.SSL_CIPHER, secret: [*c]const u8, length: usize) callconv(.c) c_int {
        const end = of(ssl);
        // Both sides get the key for sending first.
        if (std.mem.allEqual(u8, &end.write_secrets[level], 0)) return 0;
        // A server's flight is out before the answer can come.
        if (Ssl.from(ssl).role == .server and end.flushes == 0) return 0;
        return keep(&end.read_secrets, level, secret, length);
    }

    fn setWrite(ssl: ?*c.SSL, level: c.enum_ssl_encryption_level_t, cipher: ?*const c.SSL_CIPHER, secret: [*c]const u8, length: usize) callconv(.c) c_int {
        const end = of(ssl);
        if (cipher != c.SSL_get_current_cipher(ssl)) return 0;
        if (end.late) {
            if (c.SSL_set_quic_transport_params(ssl, end.parameters.ptr, end.parameters.len) != 1) return 0;
            end.late = false;
        }
        return keep(&end.write_secrets, level, secret, length);
    }

    fn addData(ssl: ?*c.SSL, level: c.enum_ssl_encryption_level_t, data: [*c]const u8, length: usize) callconv(.c) c_int {
        of(ssl).out[level].appendSlice(std.testing.allocator, data[0..length]) catch return 0;
        return 1;
    }

    fn flush(ssl: ?*c.SSL) callconv(.c) c_int {
        of(ssl).flushes += 1;
        return 1;
    }

    fn setAlert(ssl: ?*c.SSL, _: c.enum_ssl_encryption_level_t, alert: u8) callconv(.c) c_int {
        of(ssl).alert = alert;
        return 1;
    }

    /// Takes what the peer sent and goes on. True once the handshake is done.
    fn step(end: *End, peer: *End) !bool {
        for (&peer.out, 0..) |*list, level| {
            if (list.items.len == 0) continue;
            defer list.clearRetainingCapacity();
            if (c.SSL_provide_quic_data(end.ssl, @intCast(level), list.items.ptr, list.items.len) != 1) return error.Refused;
            if (try end.advance()) if (c.SSL_process_quic_post_handshake(end.ssl) != 1) return error.Refused;
        }
        return end.advance();
    }

    fn advance(end: *End) !bool {
        const result = c.SSL_do_handshake(end.ssl);
        if (result == 1) return true;
        return if (c.SSL_get_error(end.ssl, result) == c.SSL_ERROR_WANT_READ) false else error.Refused;
    }
};

const method: c.SSL_QUIC_METHOD = .{
    .set_read_secret = End.setRead,
    .set_write_secret = End.setWrite,
    .add_handshake_data = End.addData,
    .flush_flight = End.flush,
    .send_alert = End.setAlert,
};

fn chooseFirst(_: ?*c.SSL, out: [*c][*c]const u8, out_length: [*c]u8, in: [*c]const u8, _: c_uint, _: ?*anyopaque) callconv(.c) c_int {
    out.* = in + 1;
    out_length.* = in[0];
    return c.SSL_TLSEXT_ERR_OK;
}

const Pair = struct {
    client_ctx: *c.SSL_CTX,
    server_ctx: *c.SSL_CTX,
    client: End,
    server: End,

    fn init(pair: *Pair) !void {
        pair.client_ctx = (Context.create() orelse return error.Failed).handle();
        pair.server_ctx = (Context.create() orelse return error.Failed).handle();
        for ([_]*c.SSL_CTX{ pair.client_ctx, pair.server_ctx }) |ctx| {
            if (c.SSL_CTX_set_min_proto_version(ctx, c.TLS1_3_VERSION) != 1 or c.SSL_CTX_set_quic_method(ctx, &method) != 1) return error.Failed;
        }
        const key = c.EVP_PKEY_new() orelse return error.Failed;
        defer c.EVP_PKEY_free(key);
        const ec = c.EC_KEY_new_by_curve_name(c.NID_X9_62_prime256v1) orelse return error.Failed;
        defer c.EC_KEY_free(ec);
        if (c.EC_KEY_generate_key(ec) != 1 or c.EVP_PKEY_set1_EC_KEY(key, ec) != 1) return error.Failed;
        const x509 = c.X509_new() orelse return error.Failed;
        defer c.X509_free(x509);
        _ = c.X509_gmtime_adj(c.X509_getm_notBefore(x509), 0);
        _ = c.X509_gmtime_adj(c.X509_getm_notAfter(x509), 3600);
        const names = c.X509V3_EXT_conf_nid(null, null, c.NID_subject_alt_name, "DNS:server.example") orelse return error.Failed;
        defer c.X509_EXTENSION_free(names);
        if (c.X509_set_version(x509, c.X509_VERSION_3) != 1 or c.X509_add_ext(x509, names, -1) != 1) return error.Failed;
        if (c.X509_set_pubkey(x509, key) != 1 or c.X509_sign(x509, key, c.EVP_sha256()) == 0) return error.Failed;
        if (c.SSL_CTX_use_certificate(pair.server_ctx, x509) != 1 or c.SSL_CTX_use_PrivateKey(pair.server_ctx, key) != 1) return error.Failed;
        // QUIC connections need an application protocol.
        if (c.SSL_CTX_set_alpn_protos(pair.client_ctx, "\x02h3", 3) != 0) return error.Failed;
        c.SSL_CTX_set_alpn_select_cb(pair.server_ctx, chooseFirst, null);
        try pair.client.init(pair.client_ctx, "from the client", false, false);
        try pair.server.init(pair.server_ctx, "from the server", true, true);
    }

    fn finish(pair: *Pair) !void {
        for (0..4) |_| {
            const served = try pair.server.step(&pair.client);
            if (try pair.client.step(&pair.server) and served) return;
        }
        return error.Unfinished;
    }

    fn deinit(pair: *Pair) void {
        pair.client.deinit();
        pair.server.deinit();
        c.SSL_CTX_free(pair.client_ctx);
        c.SSL_CTX_free(pair.server_ctx);
        c.ERR_clear_error();
    }
};

fn trust(ctx: *c.SSL_CTX, x509: *c.X509) !void {
    if (c.X509_STORE_add_cert(c.SSL_CTX_get_cert_store(ctx), x509) != 1) return error.Failed;
}

fn peerParameters(ssl: *c.SSL) []const u8 {
    var ptr: [*c]const u8 = null;
    var length: usize = 0;
    c.SSL_get_peer_quic_transport_params(ssl, &ptr, &length);
    return if (ptr == null) "" else ptr[0..length];
}

test "a QUIC handshake hands over the same secrets on both sides" {
    var pair: Pair = undefined;
    try pair.init();
    defer pair.deinit();
    const client, const server = .{ &pair.client, &pair.server };
    errdefer {
        var text: [256]u8 = undefined;
        _ = c.ERR_error_string_n(c.ERR_peek_error(), &text, text.len);
        std.debug.print("{s}\n", .{std.mem.sliceTo(&text, 0)});
    }
    try std.testing.expect(!try client.advance());
    try std.testing.expectEqual(1, client.flushes);
    try std.testing.expect(!try server.step(client));
    // One flight at two levels.
    try std.testing.expectEqual(1, server.flushes);
    try pair.finish();
    try std.testing.expectEqual(2, client.flushes);
    // The tickets.
    try std.testing.expectEqual(2, server.flushes);
    try std.testing.expectEqualStrings("from the client", peerParameters(server.ssl));
    try std.testing.expectEqualStrings("from the server", peerParameters(client.ssl));
    for ([_]usize{ c.ssl_encryption_handshake, c.ssl_encryption_application }) |level| {
        try std.testing.expectEqual(client.write_secrets[level], server.read_secrets[level]);
        try std.testing.expectEqual(server.write_secrets[level], client.read_secrets[level]);
        try std.testing.expect(!std.mem.allEqual(u8, &client.write_secrets[level], 0));
    }
    // Records belong to the other transport.
    var byte: [1]u8 = undefined;
    try std.testing.expectEqual(-1, c.SSL_read(client.ssl, &byte, 1));
    try std.testing.expectEqual(-1, c.SSL_write(client.ssl, &byte, 1));
    // An unknown message after the handshake ends the connection for good.
    try std.testing.expectEqual(1, c.SSL_provide_quic_data(client.ssl, c.ssl_encryption_application, "\xfe\x00\x00\x00", 4));
    for (0..2) |_| {
        try std.testing.expectEqual(0, c.SSL_process_quic_post_handshake(client.ssl));
        try std.testing.expectEqual(c.SSL_ERROR_SSL, c.SSL_get_error(client.ssl, 0));
    }
    try std.testing.expectEqual(c.SSL_AD_UNEXPECTED_MESSAGE, client.alert.?);
}

test "QUIC data at the wrong level and missing parameters are refused" {
    var pair: Pair = undefined;
    try pair.init();
    defer pair.deinit();
    try std.testing.expectEqual(0, c.SSL_process_quic_post_handshake(pair.client.ssl));
    try std.testing.expect(!try pair.client.advance());
    // Too late: they are in the ClientHello.
    try std.testing.expectEqual(0, c.SSL_set_quic_transport_params(pair.client.ssl, "x", 1));
    try std.testing.expectEqual(0, c.SSL_provide_quic_data(pair.client.ssl, 7, "x", 1));
    try std.testing.expectEqual(0, c.SSL_provide_quic_data(pair.client.ssl, c.ssl_encryption_application, "x", 1));
    try std.testing.expectEqual(c.SSL_R_WRONG_ENCRYPTION_LEVEL_RECEIVED, c.ERR_GET_REASON(c.ERR_peek_error()));
    const long: [16 * 1024 + 1]u8 = @splat(2);
    try std.testing.expectEqual(0, c.SSL_provide_quic_data(pair.client.ssl, c.ssl_encryption_initial, &long, long.len));
    try std.testing.expectEqual(c.SSL_R_EXCESSIVE_MESSAGE_SIZE, c.ERR_GET_REASON(c.ERR_peek_error()));
    // Neither says anything to the peer or ends the connection.
    try std.testing.expectEqual(null, pair.client.alert);
    try pair.finish();

    // The server never says what its parameters are.
    pair.deinit();
    try pair.init();
    try std.testing.expect(!try pair.client.advance());
    pair.server.late = false;
    try std.testing.expectError(error.Refused, pair.server.step(&pair.client));
    try std.testing.expectEqual(c.SSL_R_QUIC_TRANSPORT_PARAMETERS_MISCONFIGURED, c.ERR_GET_REASON(c.ERR_peek_error()));
    // Nothing that the client did.
    try std.testing.expectEqual(null, pair.server.alert);
}

test "QUIC data behind the end of a level, and a wrong Finished" {
    for ([_]struct { extra: []const u8 = "", flip: u8 = 0, reason: c_int }{
        .{ .extra = "\x14", .reason = c.SSL_R_EXCESS_HANDSHAKE_DATA },
        .{ .flip = 1, .reason = c.SSL_R_DIGEST_CHECK_FAILED },
    }) |case| {
        var pair: Pair = undefined;
        try pair.init();
        defer pair.deinit();
        _ = try pair.client.advance();
        _ = try pair.server.step(&pair.client);
        const flight = &pair.server.out[c.ssl_encryption_handshake];
        flight.items[flight.items.len - 1] ^= case.flip;
        try flight.appendSlice(std.testing.allocator, case.extra);
        try std.testing.expectError(error.Refused, pair.client.step(&pair.server));
        try std.testing.expectEqual(case.reason, c.ERR_GET_REASON(c.ERR_peek_error()));
        try std.testing.expect(pair.client.alert != null);
    }
}

test "the name, protocols and groups are fixed once the first ClientHello is out" {
    var pair: Pair = undefined;
    try pair.init();
    defer pair.deinit();
    const client, const server = .{ pair.client.ssl, pair.server.ssl };
    try std.testing.expectEqual(1, c.SSL_set_tlsext_host_name(client, "first.example"));
    try std.testing.expectEqual(1, c.SSL_set1_groups_list(client, "X25519:P-256:P-384"));
    try std.testing.expectEqual(1, c.SSL_set1_groups_list(server, "P-384"));
    try std.testing.expect(!try pair.client.advance());
    try std.testing.expect(!try pair.server.step(&pair.client));
    // The HelloRetryRequest is on its way; the second ClientHello is not built.
    try std.testing.expect(pair.server.out[c.ssl_encryption_initial].items.len != 0);
    for ([_]*c.SSL{ client, server }) |ssl| {
        try std.testing.expectEqual(0, c.SSL_set_tlsext_host_name(ssl, "other.example"));
        try std.testing.expectEqual(0, c.SSL_set_tlsext_host_name(ssl, null));
        try std.testing.expect(c.SSL_set_alpn_protos(ssl, "\x05other", 6) != 0);
        try std.testing.expectEqual(0, c.SSL_set1_groups_list(ssl, "P-256"));
        try std.testing.expectEqual(c.ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED, c.ERR_GET_REASON(c.ERR_peek_last_error()));
    }
    try pair.finish();
    for ([_]*c.SSL{ client, server }) |ssl| {
        try std.testing.expect(Ssl.from(ssl).connection.info().used_hello_retry_request);
        var protocol: [*c]const u8 = null;
        var length: c_uint = 0;
        c.SSL_get0_alpn_selected(ssl, &protocol, &length);
        try std.testing.expectEqualStrings("h3", protocol[0..length]);
    }
    try std.testing.expectEqualStrings("first.example", std.mem.span(c.SSL_get_servername(server, c.TLSEXT_NAMETYPE_host_name)));
}

test "the context a handshake started with outlives a switch to another" {
    var pair: Pair = undefined;
    try pair.init();
    defer pair.deinit();
    for ([_]*c.SSL{ pair.client.ssl, pair.server.ssl }) |ssl| {
        // Not the context of the connection's creation, which is kept anyway.
        const first = Context.create() orelse return error.Failed;
        defer first.release();
        const own = c.SSL_get_SSL_CTX(ssl).?;
        _ = c.SSL_set_SSL_CTX(ssl, first.handle());
        const end = if (ssl == pair.client.ssl) &pair.client else &pair.server;
        try std.testing.expect(!try end.advance());
        const other = Context.create() orelse return error.Failed;
        _ = c.SSL_set_SSL_CTX(ssl, other.handle());
        other.release();
        _ = c.SSL_set_SSL_CTX(ssl, own);
        // Ours and the one the engine's lists need.
        try std.testing.expectEqual(2, first.references.load(.monotonic));
    }
    try pair.finish();
}

test "the verdict on the server's certificate decides the client's handshake" {
    const Case = struct { trusted: bool, host: [:0]const u8 = "server.example", verify: bool = true, alert: ?u8 = null };
    for ([_]Case{
        .{ .trusted = true },
        .{ .trusted = false, .alert = c.SSL_AD_UNKNOWN_CA },
        .{ .trusted = true, .host = "other.example", .alert = c.SSL_AD_BAD_CERTIFICATE },
        // Without SSL_VERIFY_PEER the verdict is only reported.
        .{ .trusted = false, .verify = false },
    }) |case| {
        errdefer std.debug.print("{any}\n", .{case});
        var pair: Pair = undefined;
        try pair.init();
        defer pair.deinit();
        const client = pair.client.ssl;
        if (case.trusted) try trust(pair.client_ctx, c.SSL_CTX_get0_certificate(pair.server_ctx).?);
        c.SSL_set_verify(client, if (case.verify) c.SSL_VERIFY_PEER else c.SSL_VERIFY_NONE, null);
        try std.testing.expectEqual(1, c.SSL_set1_host(client, case.host));
        try std.testing.expect(!try pair.client.advance());
        const result = pair.finish();
        try std.testing.expectEqual(case.alert, pair.client.alert);
        try std.testing.expectEqual(case.alert == null, c.SSL_is_init_finished(client) == 1);
        try std.testing.expectEqual(case.trusted and case.alert == null, c.SSL_get_verify_result(client) == c.X509_V_OK);
        if (case.alert == null) try result else try std.testing.expectError(error.Refused, result);
    }
}

test "the verdict on the client's certificate decides the server's handshake" {
    const Case = struct { presented: bool, trusted: bool = false, alert: ?u8 = null };
    for ([_]Case{
        .{ .presented = true, .trusted = true },
        .{ .presented = true, .alert = c.SSL_AD_UNKNOWN_CA },
        .{ .presented = false, .alert = c.SSL_AD_CERTIFICATE_REQUIRED },
    }) |case| {
        errdefer std.debug.print("{any}\n", .{case});
        var pair: Pair = undefined;
        try pair.init();
        defer pair.deinit();
        const own = c.SSL_CTX_get0_certificate(pair.server_ctx).?;
        if (case.presented) {
            const key = c.SSL_CTX_get0_privatekey(pair.server_ctx);
            if (c.SSL_CTX_use_certificate(pair.client_ctx, own) != 1 or c.SSL_CTX_use_PrivateKey(pair.client_ctx, key) != 1) return error.Failed;
            // A connection copies the certificate when it is made.
            pair.client.deinit();
            try pair.client.init(pair.client_ctx, "from the client", false, false);
        }
        if (case.trusted) try trust(pair.server_ctx, own);
        c.SSL_set_verify(pair.server.ssl, c.SSL_VERIFY_PEER | c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT, null);
        try std.testing.expect(!try pair.client.advance());
        const result = pair.finish();
        try std.testing.expectEqual(case.alert, pair.server.alert);
        try std.testing.expectEqual(case.alert == null, c.SSL_is_init_finished(pair.server.ssl) == 1);
        if (case.alert == null) try result else try std.testing.expectError(error.Refused, result);
    }
}
