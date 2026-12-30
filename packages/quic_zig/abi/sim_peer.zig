//! An endpoint for `sim_net.drive` on the C interface, with real TLS. It runs
//! on this engine and on ngtcp2. The keys differ from run to run. An RSA
//! certificate makes the lengths of all datagrams the same every time.

const std = @import("std");
const c = @import("ngtcp2_c");
const quic = @import("quic_zig");
const tls_ctx = @import("tls_ctx");
const sim_net = quic.sim_net;
const Instant = quic.types.Instant;
const second = std.time.ns_per_s;

const secret = "a secret of the server";
const token_lifetime = 60 * second;

pub const Address = struct {
    in: c.struct_sockaddr_in,

    pub fn init(port: u16) Address {
        var in = std.mem.zeroes(c.struct_sockaddr_in);
        in.sin_family = c.AF_INET;
        in.sin_port = std.mem.nativeToBig(u16, port);
        in.sin_addr.s_addr = @bitCast([4]u8{ 192, 0, 2, 1 });
        return .{ .in = in };
    }

    fn get(a: *Address) c.ngtcp2_addr {
        return .{ .addr = @ptrCast(&a.in), .addrlen = @sizeOf(c.struct_sockaddr_in) };
    }
};

/// One endpoint as `sim_net.drive` wants it.
pub const Side = struct {
    server: bool,
    ctx: *c.SSL_CTX,
    ssl: ?*c.SSL = null,
    handle: ?*c.ngtcp2_conn = null,
    ref: c.ngtcp2_crypto_conn_ref = undefined,
    prng: std.Random.DefaultPrng,
    local: Address,
    remote: Address,
    path: c.ngtcp2_path = undefined,
    validates: bool = false,
    /// Flow control window of a stream. The connection has four times that.
    /// Small enough that a sender runs out of it.
    window: u64 = 1 << 14,
    /// Send no datagram above 1200 octets, which the Zig engine never does.
    small: bool = false,
    pending: [256]u8 = undefined,
    pending_len: usize = 0,

    stream: ?i64 = null,
    sends: []const u8,
    expects: []const u8,
    written: usize = 0,
    fin_written: bool = false,
    received: usize = 0,
    fin_received: bool = false,
    acked: usize = 0,
    closed: bool = false,

    const Out = struct { len: usize, ect0: bool };

    pub fn deinit(s: *Side) void {
        s.drop();
        c.SSL_CTX_free(s.ctx);
    }

    fn drop(s: *Side) void {
        c.ngtcp2_conn_del(s.handle);
        c.SSL_free(s.ssl);
        s.handle = null;
        s.ssl = null;
    }

    fn randomId(s: *Side) c.ngtcp2_cid {
        var id: c.ngtcp2_cid = .{ .datalen = 8, .data = @splat(0) };
        s.prng.random().bytes(id.data[0..8]);
        return id;
    }

    /// `initial` is the header of the client's Initial for a server.
    pub fn start(s: *Side, now: Instant, initial: ?*const c.ngtcp2_pkt_hd, original: ?*const c.ngtcp2_cid) !void {
        s.ssl = c.SSL_new(s.ctx) orelse return error.TlsFailed;
        s.ref = .{ .get_conn = getConn, .user_data = s };
        if (c.SSL_set_ex_data(s.ssl, 0, &s.ref) != 1) return error.TlsFailed;
        if (s.server) c.SSL_set_accept_state(s.ssl) else c.SSL_set_connect_state(s.ssl);
        if (!s.server and c.SSL_set_alpn_protos(s.ssl, "\x03sim", 4) != 0) return error.TlsFailed;
        s.path = .{ .local = s.local.get(), .remote = s.remote.get(), .user_data = null };

        var callbacks = std.mem.zeroes(c.ngtcp2_callbacks);
        callbacks.client_initial = c.ngtcp2_crypto_client_initial_cb;
        callbacks.recv_client_initial = c.ngtcp2_crypto_recv_client_initial_cb;
        callbacks.recv_crypto_data = c.ngtcp2_crypto_recv_crypto_data_cb;
        callbacks.encrypt = c.ngtcp2_crypto_encrypt_cb;
        callbacks.decrypt = c.ngtcp2_crypto_decrypt_cb;
        callbacks.hp_mask = c.ngtcp2_crypto_hp_mask_cb;
        callbacks.recv_retry = c.ngtcp2_crypto_recv_retry_cb;
        callbacks.update_key = c.ngtcp2_crypto_update_key_cb;
        callbacks.delete_crypto_aead_ctx = c.ngtcp2_crypto_delete_crypto_aead_ctx_cb;
        callbacks.delete_crypto_cipher_ctx = c.ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
        callbacks.get_path_challenge_data = c.ngtcp2_crypto_get_path_challenge_data_cb;
        callbacks.rand = random;
        callbacks.get_new_connection_id = newConnectionId;
        callbacks.recv_stream_data = streamData;
        callbacks.acked_stream_data_offset = streamAcked;
        callbacks.stream_close = streamClosed;
        var settings: c.ngtcp2_settings = undefined;
        c.ngtcp2_settings_default(&settings);
        settings.initial_ts = now;
        if (@hasField(c.ngtcp2_settings, "no_pmtud") and s.small) settings.no_pmtud = 1;
        var params: c.ngtcp2_transport_params = undefined;
        c.ngtcp2_transport_params_default(&params);
        params.initial_max_streams_bidi = 1;
        params.initial_max_data = s.window * 4;
        params.initial_max_stream_data_bidi_local = s.window;
        params.initial_max_stream_data_bidi_remote = s.window;
        params.active_connection_id_limit = 4;
        params.max_idle_timeout = 30 * c.NGTCP2_SECONDS;
        const scid = s.randomId();
        if (initial) |head| {
            params.original_dcid = if (original) |id| id.* else head.dcid;
            params.original_dcid_present = 1;
            if (original != null) {
                params.retry_scid = head.dcid;
                params.retry_scid_present = 1;
                settings.token = head.token;
                settings.tokenlen = head.tokenlen;
                settings.token_type = c.NGTCP2_TOKEN_TYPE_RETRY;
            }
            try expectOk(c.ngtcp2_conn_server_new(&s.handle, &head.scid, &scid, &s.path, c.NGTCP2_PROTO_VER_V1, &callbacks, &settings, &params, null, s));
        } else {
            const dcid = s.randomId();
            try expectOk(c.ngtcp2_conn_client_new(&s.handle, &dcid, &scid, &s.path, c.NGTCP2_PROTO_VER_V1, &callbacks, &settings, &params, null, s));
        }
        c.ngtcp2_conn_set_tls_native_handle(s.handle, s.ssl);
    }

    pub fn poll(s: *Side, now: Instant, buffer: []u8) !?Out {
        if (s.pending_len > 0) {
            const len = s.pending_len;
            s.pending_len = 0;
            @memcpy(buffer[0..len], s.pending[0..len]);
            return .{ .len = len, .ect0 = false };
        }
        if (s.handle == null) return null;
        if (s.stream) |id| if (!s.fin_written) {
            const rest = s.sends[s.written..];
            const half = rest.len / 2;
            const vectors = [_]c.ngtcp2_vec{
                .{ .base = @constCast(rest.ptr), .len = half },
                .{ .base = @constCast(rest.ptr + half), .len = rest.len - half },
            };
            var consumed: c.ngtcp2_ssize = undefined;
            const n = c.ngtcp2_conn_writev_stream(s.handle, null, null, buffer.ptr, buffer.len, &consumed, c.NGTCP2_WRITE_STREAM_FLAG_FIN, id, &vectors, vectors.len, now);
            if (n != c.NGTCP2_ERR_STREAM_DATA_BLOCKED) {
                if (n < 0) return error.WriteFailed;
                if (consumed >= 0) {
                    s.written += @intCast(consumed);
                    s.fin_written = s.written == s.sends.len;
                }
                return s.sent(now, n);
            }
        };
        const n = c.ngtcp2_conn_write_pkt(s.handle, null, null, buffer.ptr, buffer.len, now);
        if (n < 0) return error.WriteFailed;
        return s.sent(now, n);
    }

    fn sent(s: *Side, now: Instant, n: c.ngtcp2_ssize) ?Out {
        if (n > 0) return .{ .len = @intCast(n), .ect0 = false };
        // ngtcp2 paces from here. The Zig engine does so by itself.
        if (@hasDecl(c, "ngtcp2_conn_update_pkt_tx_time")) c.ngtcp2_conn_update_pkt_tx_time(s.handle, now);
        return null;
    }

    pub fn receive(s: *Side, now: Instant, arrival: sim_net.Arrival) !void {
        const datagram = arrival.datagram;
        const first = s.handle == null;
        if (first and !try s.accept(now, datagram)) return;
        const result = c.ngtcp2_conn_read_pkt(s.handle, &s.path, null, datagram.ptr, datagram.len, now);
        if (result == c.NGTCP2_ERR_DROP_CONN) return s.drop();
        // ngtcp2 wants proof of the address if the start of the ClientHello is
        // missing. Without a Retry the client repeats it.
        if (@hasDecl(c, "NGTCP2_ERR_RETRY") and first and result == c.NGTCP2_ERR_RETRY) return s.drop();
        try expectOk(result);
        if (!s.server and s.stream == null and c.ngtcp2_conn_get_handshake_completed(s.handle) != 0) {
            var id: i64 = undefined;
            try expectOk(c.ngtcp2_conn_open_bidi_stream(s.handle, &id, null));
            s.stream = id;
        }
    }

    fn accept(s: *Side, now: Instant, datagram: []const u8) !bool {
        var head: c.ngtcp2_pkt_hd = undefined;
        if (c.ngtcp2_accept(&head, datagram.ptr, datagram.len) != 0) return false;
        if (!s.validates) {
            try s.start(now, &head, null);
            return true;
        }
        const from = s.remote.get();
        if (head.tokenlen == 0) {
            const chosen = s.randomId();
            var token: [c.NGTCP2_CRYPTO_MAX_RETRY_TOKENLEN2]u8 = undefined;
            const len = c.ngtcp2_crypto_generate_retry_token2(&token, secret, secret.len, head.version, from.addr, from.addrlen, &chosen, &head.dcid, now);
            if (len <= 0) return error.NoToken;
            const written = c.ngtcp2_crypto_write_retry(&s.pending, s.pending.len, head.version, &head.scid, &chosen, &head.dcid, &token, @intCast(len));
            if (written <= 0) return error.NoRetry;
            s.pending_len = @intCast(written);
            return false;
        }
        var original: c.ngtcp2_cid = undefined;
        if (c.ngtcp2_crypto_verify_retry_token2(&original, head.token, head.tokenlen, secret, secret.len, head.version, from.addr, from.addrlen, &head.dcid, token_lifetime, now) != 0) return false;
        try s.start(now, &head, &original);
        return true;
    }

    pub fn deadline(s: *const Side, _: Instant) ?Instant {
        if (s.handle == null) return null;
        const at = c.ngtcp2_conn_get_expiry2(s.handle);
        return if (at == std.math.maxInt(u64)) null else at;
    }

    pub fn onDeadline(s: *Side, now: Instant) !void {
        try expectOk(c.ngtcp2_conn_handle_expiry(s.handle, now));
    }

    pub fn isDone(s: *const Side) bool {
        return s.closed;
    }

    pub fn check(s: *Side) !void {
        if (s.closed and (!s.fin_received or s.received != s.expects.len or s.acked != s.sends.len)) return error.WrongEnd;
    }

    fn of(user_data: ?*anyopaque) *Side {
        return @ptrCast(@alignCast(user_data.?));
    }

    fn getConn(ref: [*c]c.ngtcp2_crypto_conn_ref) callconv(.c) ?*c.ngtcp2_conn {
        return of(ref.*.user_data).handle;
    }

    fn random(dest: [*c]u8, destlen: usize, _: [*c]const c.ngtcp2_rand_ctx) callconv(.c) void {
        // The same skipped packet numbers in every run.
        @memset(dest[0..destlen], 0x5a);
    }

    fn newConnectionId(_: ?*c.ngtcp2_conn, cid: [*c]c.ngtcp2_cid, token: [*c]u8, cidlen: usize, user_data: ?*anyopaque) callconv(.c) c_int {
        const s = of(user_data);
        cid.*.datalen = cidlen;
        s.prng.random().bytes(cid.*.data[0..cidlen]);
        s.prng.random().bytes(token[0..c.NGTCP2_STATELESS_RESET_TOKENLEN]);
        return 0;
    }

    fn streamData(handle: ?*c.ngtcp2_conn, flags: u32, stream_id: i64, offset: u64, data: [*c]const u8, datalen: usize, user_data: ?*anyopaque, _: ?*anyopaque) callconv(.c) c_int {
        const s = of(user_data);
        const end = s.received + datalen;
        if (offset != s.received or end > s.expects.len) return -1;
        if (datalen > 0 and !std.mem.eql(u8, data[0..datalen], s.expects[s.received..end])) return -1;
        s.received = end;
        if (flags & c.NGTCP2_STREAM_DATA_FLAG_FIN != 0) {
            s.fin_received = true;
            if (s.server) s.stream = stream_id;
        }
        c.ngtcp2_conn_extend_max_offset(handle, datalen);
        return c.ngtcp2_conn_extend_max_stream_offset(handle, stream_id, datalen);
    }

    fn streamAcked(_: ?*c.ngtcp2_conn, _: i64, offset: u64, datalen: u64, user_data: ?*anyopaque, _: ?*anyopaque) callconv(.c) c_int {
        const s = of(user_data);
        if (offset != s.acked) return -1;
        s.acked += @intCast(datalen);
        return 0;
    }

    fn streamClosed(_: ?*c.ngtcp2_conn, flags: u32, _: i64, _: u64, user_data: ?*anyopaque, _: ?*anyopaque) callconv(.c) c_int {
        of(user_data).closed = flags == c.NGTCP2_STREAM_CLOSE_FLAG_NONE;
        return 0;
    }
};

fn expectOk(result: c_int) !void {
    if (result == 0) return;
    std.debug.print("error {d}\n", .{result});
    return error.CallFailed;
}

pub const Identity = struct {
    key: *c.EVP_PKEY,
    certificate: *c.X509,

    pub fn init() !Identity {
        const rsa = c.RSA_new() orelse return error.TlsFailed;
        const exponent = c.BN_new() orelse return error.TlsFailed;
        defer c.BN_free(exponent);
        if (c.BN_set_word(exponent, c.RSA_F4) != 1 or c.RSA_generate_key_ex(rsa, 2048, exponent, null) != 1) return error.TlsFailed;
        const key = c.EVP_PKEY_new() orelse return error.TlsFailed;
        if (c.EVP_PKEY_assign_RSA(key, rsa) != 1) return error.TlsFailed;
        const x509 = c.X509_new() orelse return error.TlsFailed;
        if (c.X509_set_version(x509, c.X509_VERSION_3) != 1) return error.TlsFailed;
        _ = c.X509_gmtime_adj(c.X509_getm_notBefore(x509), -60);
        _ = c.X509_gmtime_adj(c.X509_getm_notAfter(x509), 86400);
        if (c.X509_set_pubkey(x509, key) != 1 or c.X509_sign(x509, key, c.EVP_sha256()) == 0) return error.TlsFailed;
        return .{ .key = key, .certificate = x509 };
    }

    pub fn deinit(id: Identity) void {
        c.X509_free(id.certificate);
        c.EVP_PKEY_free(id.key);
    }
};

var signing_key: ?*c.EVP_PKEY = null;
const key_method: c.SSL_PRIVATE_KEY_METHOD = .{ .sign = signPss, .decrypt = null, .complete = null };

fn signPss(_: ?*c.SSL, out: [*c]u8, out_length: [*c]usize, out_max: usize, scheme: u16, in: [*c]const u8, in_length: usize) callconv(.c) c.enum_ssl_private_key_result_t {
    const failed = c.ssl_private_key_failure;
    if (scheme != c.SSL_SIGN_RSA_PSS_RSAE_SHA256) return failed;
    const context_md = c.EVP_MD_CTX_new() orelse return failed;
    defer c.EVP_MD_CTX_free(context_md);
    var key_context: ?*c.EVP_PKEY_CTX = null;
    out_length.* = out_max;
    if (c.EVP_DigestSignInit(context_md, &key_context, c.EVP_sha256(), null, signing_key) != 1 or
        c.EVP_PKEY_CTX_set_rsa_padding(key_context, c.RSA_PKCS1_PSS_PADDING) != 1 or
        c.EVP_PKEY_CTX_set_rsa_pss_saltlen(key_context, -1) != 1 or
        c.EVP_DigestSign(context_md, out, out_length, in, in_length) != 1) return failed;
    return c.ssl_private_key_success;
}

fn selectProtocol(_: ?*c.SSL, out: [*c][*c]const u8, out_length: [*c]u8, in: [*c]const u8, _: c_uint, _: ?*anyopaque) callconv(.c) c_int {
    out.* = in + 1;
    out_length.* = in[0];
    return c.SSL_TLSEXT_ERR_OK;
}

pub fn context(identity: ?Identity) !*c.SSL_CTX {
    const raw = if (identity == null) try tls_ctx.createClientCtx(.{ .verify_peer = false, .insecure_skip_verify = true, .use_default_verify_paths = false }) else try tls_ctx.createServerCtx(.{});
    const ctx: *c.SSL_CTX = @ptrCast(raw);
    errdefer c.SSL_CTX_free(ctx);
    const configured = if (identity == null) c.ngtcp2_crypto_boringssl_configure_client_context(ctx) else c.ngtcp2_crypto_boringssl_configure_server_context(ctx);
    if (configured != 0) return error.TlsFailed;
    if (identity) |id| {
        c.SSL_CTX_set_alpn_select_cb(ctx, selectProtocol, null);
        if (c.SSL_CTX_use_certificate(ctx, id.certificate) != 1) return error.TlsFailed;
        if (signing_key != null or c.SSL_CTX_use_PrivateKey(ctx, id.key) != 1) {
            // The Zig cryptography signs with no RSA key, so this program does.
            c.ERR_clear_error();
            signing_key = id.key;
            c.SSL_CTX_set_private_key_method(ctx, &key_method);
        }
    }
    return ctx;
}
