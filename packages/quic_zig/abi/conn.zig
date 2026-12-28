//! ngtcp2_conn on top of `Connection`, and TLS through SSL_set_quic_method.

const std = @import("std");
const c = @import("ngtcp2_c");
const quic = @import("quic_zig");
const provider = @import("provider.zig").provider;
const packets = @import("packets.zig");

const connection = quic.connection;
const Connection = connection.Connection;
const ConnectionId = quic.packet.ConnectionId;
const Level = quic.protection.Level;
const TransportParams = quic.transport_params.TransportParams;
const gpa = std.heap.c_allocator;
const ms = std.time.ns_per_ms;

/// Room for the transport parameters that this endpoint sends.
const local_params_max = 512;

pub const Conn = struct {
    engine: Connection,
    callbacks: c.ngtcp2_callbacks,
    user_data: ?*anyopaque,
    ssl: ?*c.SSL = null,
    server: bool,
    remote_address: Address,
    /// The engine decrypts in place, and callers keep their datagram.
    received: std.ArrayList(u8) = .empty,
    /// A callback of the application failed, so it knows the reason to close with.
    callback_failed: bool = false,
    params_set: bool = false,
    remote_params: c.ngtcp2_transport_params = undefined,
    peer_reason: c.ngtcp2_ccerr = undefined,

    fn from(conn: ?*const c.ngtcp2_conn) *Conn {
        return @ptrCast(@alignCast(@constCast(conn.?)));
    }

    fn handle(conn: *Conn) *c.ngtcp2_conn {
        return @ptrCast(conn);
    }

    fn of(ptr: *anyopaque) *Conn {
        return @ptrCast(@alignCast(ptr));
    }

    /// Whether the engine ended the connection and has not told the peer yet.
    fn failed(conn: *const Conn) bool {
        return conn.engine.state() == .closing and conn.engine.close_due and !conn.engine.close_sent;
    }

    fn check(conn: *Conn, result: c_int) connection.CallbackError!void {
        if (result == 0) return;
        conn.callback_failed = true;
        return error.CallbackFailed;
    }
};

const Address = struct {
    bytes: [28]u8 = @splat(0),
    len: usize = 0,

    /// Null for an address of a family other than IPv4 and IPv6.
    fn init(address: *const c.ngtcp2_addr) ?Address {
        var a: Address = .{ .len = std.math.cast(usize, address.addrlen) orelse return null };
        if (address.addr == null or a.len > a.bytes.len) return null;
        @memcpy(a.bytes[0..a.len], @as([*]const u8, @ptrCast(address.addr))[0..a.len]);
        return a;
    }

    fn eql(a: *const Address, b: *const Address) bool {
        return std.mem.eql(u8, a.bytes[0..a.len], b.bytes[0..b.len]);
    }
};

const handler_vtable: connection.Handler.VTable = .{
    .random = random,
    .newConnectionId = newConnectionId,
    .receiveCrypto = receiveCrypto,
    .streamData = streamData,
    .streamAcked = streamAcked,
    .streamClosed = streamClosed,
    .streamReset = streamReset,
    .stopSending = stopSending,
    .streamCredit = streamCredit,
};

fn random(ptr: *anyopaque, out: []u8) void {
    const conn = Conn.of(ptr);
    conn.callbacks.rand.?(out.ptr, out.len, &.{ .native_handle = null });
}

fn newConnectionId(ptr: *anyopaque, id: *ConnectionId, reset_token: *[16]u8) connection.CallbackError!void {
    const conn = Conn.of(ptr);
    var cid: c.ngtcp2_cid = .{ .datalen = id.len, .data = @splat(0) };
    try conn.check(conn.callbacks.get_new_connection_id.?(conn.handle(), &cid, reset_token, id.len, conn.user_data));
    if (cid.datalen != id.len) return conn.check(c.NGTCP2_ERR_CALLBACK_FAILURE);
    id.* = packets.fromCid(&cid).?;
}

fn streamData(ptr: *anyopaque, id: u64, offset: u64, data: []const u8, fin: bool) connection.CallbackError!void {
    const conn = Conn.of(ptr);
    const callback = conn.callbacks.recv_stream_data orelse return;
    const flags: u32 = if (fin) c.NGTCP2_STREAM_DATA_FLAG_FIN else c.NGTCP2_STREAM_DATA_FLAG_NONE;
    try conn.check(callback(conn.handle(), flags, @intCast(id), offset, data.ptr, data.len, conn.user_data, null));
}

fn streamAcked(ptr: *anyopaque, id: u64, offset: u64, len: u64) connection.CallbackError!void {
    const conn = Conn.of(ptr);
    const callback = conn.callbacks.acked_stream_data_offset orelse return;
    try conn.check(callback(conn.handle(), @intCast(id), offset, len, conn.user_data, null));
}

fn streamClosed(ptr: *anyopaque, id: u64, code: ?u64) connection.CallbackError!void {
    const conn = Conn.of(ptr);
    const callback = conn.callbacks.stream_close orelse return;
    const flags: u32 = if (code == null) c.NGTCP2_STREAM_CLOSE_FLAG_NONE else c.NGTCP2_STREAM_CLOSE_FLAG_APP_ERROR_CODE_SET;
    try conn.check(callback(conn.handle(), flags, @intCast(id), code orelse 0, conn.user_data, null));
}

fn streamReset(ptr: *anyopaque, id: u64, final_size: u64, code: u64) connection.CallbackError!void {
    const conn = Conn.of(ptr);
    const callback = conn.callbacks.stream_reset orelse return;
    try conn.check(callback(conn.handle(), @intCast(id), final_size, code, conn.user_data, null));
}

fn stopSending(ptr: *anyopaque, id: u64, code: u64) connection.CallbackError!void {
    const conn = Conn.of(ptr);
    const callback = conn.callbacks.recv_stop_sending orelse return;
    try conn.check(callback(conn.handle(), @intCast(id), code, conn.user_data, null));
}

fn streamCredit(ptr: *anyopaque, id: u64, max: u64) connection.CallbackError!void {
    const conn = Conn.of(ptr);
    const callback = conn.callbacks.extend_max_stream_data orelse return;
    try conn.check(callback(conn.handle(), @intCast(id), max, conn.user_data, null));
}

// TLS

fn tlsLevel(level: Level) c.enum_ssl_encryption_level_t {
    return switch (level) {
        .initial => c.ssl_encryption_initial,
        .early_data => c.ssl_encryption_early_data,
        .handshake => c.ssl_encryption_handshake,
        .application => c.ssl_encryption_application,
    };
}

fn engineLevel(level: c.enum_ssl_encryption_level_t) Level {
    return switch (level) {
        c.ssl_encryption_initial => .initial,
        c.ssl_encryption_early_data => .early_data,
        c.ssl_encryption_handshake => .handshake,
        else => .application,
    };
}

fn receiveCrypto(ptr: *anyopaque, level: Level, bytes: []const u8) error{CryptoFailed}!void {
    const conn = Conn.of(ptr);
    const ssl = conn.ssl orelse return error.CryptoFailed;
    // The application must not find an old error after a failure here.
    c.ERR_clear_error();
    if (!conn.params_set) {
        var buffer: [local_params_max]u8 = undefined;
        const params = conn.engine.localParams(&buffer) catch return error.CryptoFailed;
        if (c.SSL_set_quic_transport_params(ssl, params.ptr, params.len) != 1) return error.CryptoFailed;
        conn.params_set = true;
    }
    if (bytes.len > 0 and c.SSL_provide_quic_data(ssl, tlsLevel(level), bytes.ptr, bytes.len) != 1) return error.CryptoFailed;
    if (!conn.engine.handshakeCompleted()) {
        const result = c.SSL_do_handshake(ssl);
        if (result != 1) {
            return switch (c.SSL_get_error(ssl, result)) {
                c.SSL_ERROR_WANT_READ, c.SSL_ERROR_WANT_WRITE => {},
                else => error.CryptoFailed,
            };
        }
        conn.engine.handshakeComplete();
    }
    if (c.SSL_process_quic_post_handshake(ssl) != 1) return error.CryptoFailed;
}

const quic_method: c.SSL_QUIC_METHOD = .{
    .set_read_secret = setReadSecret,
    .set_write_secret = setWriteSecret,
    .add_handshake_data = addHandshakeData,
    .flush_flight = flushFlight,
    .send_alert = sendAlert,
};

fn connOf(ssl: ?*c.SSL) ?*Conn {
    const ref: *c.ngtcp2_crypto_conn_ref = @ptrCast(@alignCast(c.SSL_get_ex_data(ssl, 0) orelse return null));
    return Conn.from(ref.get_conn.?(ref) orelse return null);
}

fn setReadSecret(ssl: ?*c.SSL, level: c.enum_ssl_encryption_level_t, cipher: ?*const c.SSL_CIPHER, secret: [*c]const u8, length: usize) callconv(.c) c_int {
    return @intFromBool(install(ssl, level, .read, cipher, secret[0..length]));
}

fn setWriteSecret(ssl: ?*c.SSL, level: c.enum_ssl_encryption_level_t, cipher: ?*const c.SSL_CIPHER, secret: [*c]const u8, length: usize) callconv(.c) c_int {
    return @intFromBool(install(ssl, level, .write, cipher, secret[0..length]));
}

fn install(ssl: ?*c.SSL, level: c.enum_ssl_encryption_level_t, direction: connection.Direction, cipher: ?*const c.SSL_CIPHER, secret: []const u8) bool {
    const conn = connOf(ssl) orelse return false;
    const suite = std.enums.fromInt(quic.crypto.Suite, c.SSL_CIPHER_get_protocol_id(cipher)) orelse return false;
    // The peer's parameters say what may be sent with 1-RTT keys. TLS has them
    // by the time that it makes these keys, for a server before it has
    // verified the client, as RFC 9001 Section 8.2 describes.
    if (level == c.ssl_encryption_application and conn.engine.remoteParams() == null and !takeRemoteParams(conn, ssl)) return false;
    conn.engine.installSecret(engineLevel(level), direction, suite, secret) catch return false;
    return true;
}

fn takeRemoteParams(conn: *Conn, ssl: ?*c.SSL) bool {
    var params: [*c]const u8 = null;
    var length: usize = 0;
    c.SSL_get_peer_quic_transport_params(ssl, &params, &length);
    if (length == 0) return true; // handshakeComplete reports it.
    conn.engine.setRemoteParams(params[0..length]) catch return false;
    return true;
}

fn addHandshakeData(ssl: ?*c.SSL, level: c.enum_ssl_encryption_level_t, data: [*c]const u8, length: usize) callconv(.c) c_int {
    const conn = connOf(ssl) orelse return 0;
    conn.engine.sendCrypto(engineLevel(level), if (length == 0) "" else data[0..length]) catch return 0;
    return 1;
}

fn flushFlight(_: ?*c.SSL) callconv(.c) c_int {
    return 1;
}

fn sendAlert(ssl: ?*c.SSL, _: c.enum_ssl_encryption_level_t, alert: u8) callconv(.c) c_int {
    const conn = connOf(ssl) orelse return 0;
    conn.engine.setAlert(alert);
    return 1;
}

/// For clients and servers alike.
pub fn configureContext(ctx: ?*c.SSL_CTX) callconv(.c) c_int {
    if (c.SSL_CTX_set_min_proto_version(ctx, c.TLS1_3_VERSION) != 1 or
        c.SSL_CTX_set_max_proto_version(ctx, c.TLS1_3_VERSION) != 1 or
        c.SSL_CTX_set_quic_method(ctx, &quic_method) != 1) return -1;
    return 0;
}

// Settings and parameters

pub fn settingsDefault(settings: [*c]c.ngtcp2_settings) callconv(.c) void {
    settings.* = .{
        .initial_ts = 0,
        .initial_rtt = 0,
        .handshake_timeout = std.math.maxInt(u64),
        .max_tx_udp_payload_size = quic.packet.initial_datagram_min,
        .token = null,
        .tokenlen = 0,
        .token_type = c.NGTCP2_TOKEN_TYPE_UNKNOWN,
    };
}

pub fn paramsDefault(params: [*c]c.ngtcp2_transport_params) callconv(.c) void {
    params.* = fromEngine(&.{});
}

fn fromEngine(p: *const TransportParams) c.ngtcp2_transport_params {
    const original = p.original_destination_connection_id;
    const retry = p.retry_source_connection_id;
    return .{
        .original_dcid = packets.toCid(if (original) |*id| id.slice() else ""),
        .original_dcid_present = @intFromBool(original != null),
        .retry_scid = packets.toCid(if (retry) |*id| id.slice() else ""),
        .retry_scid_present = @intFromBool(retry != null),
        .initial_max_stream_data_bidi_local = p.initial_max_stream_data_bidi_local,
        .initial_max_stream_data_bidi_remote = p.initial_max_stream_data_bidi_remote,
        .initial_max_stream_data_uni = p.initial_max_stream_data_uni,
        .initial_max_data = p.initial_max_data,
        .initial_max_streams_bidi = p.initial_max_streams_bidi,
        .initial_max_streams_uni = p.initial_max_streams_uni,
        .max_idle_timeout = p.max_idle_timeout *| ms,
        .max_udp_payload_size = p.max_udp_payload_size,
        .active_connection_id_limit = p.active_connection_id_limit,
    };
}

/// The engine fills in the connection IDs.
fn toEngine(p: *const c.ngtcp2_transport_params) TransportParams {
    return .{
        .initial_max_stream_data_bidi_local = p.initial_max_stream_data_bidi_local,
        .initial_max_stream_data_bidi_remote = p.initial_max_stream_data_bidi_remote,
        .initial_max_stream_data_uni = p.initial_max_stream_data_uni,
        .initial_max_data = p.initial_max_data,
        .initial_max_streams_bidi = p.initial_max_streams_bidi,
        .initial_max_streams_uni = p.initial_max_streams_uni,
        .max_idle_timeout = p.max_idle_timeout / ms,
        .max_udp_payload_size = p.max_udp_payload_size,
        .active_connection_id_limit = p.active_connection_id_limit,
    };
}

// Connections

pub fn clientNew(
    pconn: [*c]?*c.ngtcp2_conn,
    dcid: [*c]const c.ngtcp2_cid,
    scid: [*c]const c.ngtcp2_cid,
    path: [*c]const c.ngtcp2_path,
    version: u32,
    callbacks: [*c]const c.ngtcp2_callbacks,
    settings: [*c]const c.ngtcp2_settings,
    params: [*c]const c.ngtcp2_transport_params,
    mem: ?*const c.ngtcp2_mem,
    user_data: ?*anyopaque,
) callconv(.c) c_int {
    return create(pconn, .client, dcid, scid, path, version, callbacks, settings, params, mem, user_data) catch |err| errorCode(err);
}

pub fn serverNew(
    pconn: [*c]?*c.ngtcp2_conn,
    dcid: [*c]const c.ngtcp2_cid,
    scid: [*c]const c.ngtcp2_cid,
    path: [*c]const c.ngtcp2_path,
    version: u32,
    callbacks: [*c]const c.ngtcp2_callbacks,
    settings: [*c]const c.ngtcp2_settings,
    params: [*c]const c.ngtcp2_transport_params,
    mem: ?*const c.ngtcp2_mem,
    user_data: ?*anyopaque,
) callconv(.c) c_int {
    return create(pconn, .server, dcid, scid, path, version, callbacks, settings, params, mem, user_data) catch |err| errorCode(err);
}

fn create(
    pconn: [*c]?*c.ngtcp2_conn,
    role: quic.frame.Role,
    dcid: *const c.ngtcp2_cid,
    scid: *const c.ngtcp2_cid,
    path: *const c.ngtcp2_path,
    version: u32,
    callbacks: *const c.ngtcp2_callbacks,
    settings: *const c.ngtcp2_settings,
    params: *const c.ngtcp2_transport_params,
    mem: ?*const c.ngtcp2_mem,
    user_data: ?*anyopaque,
) error{ InvalidArgument, OutOfMemory, CryptoFailed }!c_int {
    if (version != c.NGTCP2_PROTO_VER_V1 or mem != null) return error.InvalidArgument;
    if (callbacks.rand == null or callbacks.get_new_connection_id == null) return error.InvalidArgument;
    const server = role == .server;
    const destination = packets.fromCid(dcid) orelse return error.InvalidArgument;
    if (!server and destination.len < c.NGTCP2_MIN_INITIAL_DCIDLEN) return error.InvalidArgument;
    if (settings.max_tx_udp_payload_size < quic.packet.initial_datagram_min) return error.InvalidArgument;
    const retried = server and params.retry_scid_present != 0;
    if (server and params.original_dcid_present == 0) return error.InvalidArgument;
    const original = packets.fromCid(&params.original_dcid);
    const retry_scid = packets.fromCid(&params.retry_scid);

    const conn = try gpa.create(Conn);
    errdefer gpa.destroy(conn);
    conn.* = .{
        .engine = undefined,
        .callbacks = callbacks.*,
        .user_data = user_data,
        .server = server,
        .remote_address = Address.init(&path.remote) orelse return error.InvalidArgument,
    };
    const token: []const u8 = if (settings.tokenlen == 0) "" else settings.token[0..settings.tokenlen];
    try conn.engine.init(.{
        .allocator = gpa,
        .role = role,
        .now = settings.initial_ts,
        .handler = .{ .ptr = conn, .vtable = &handler_vtable },
        .provider = provider,
        .params = toEngine(params),
        .dcid = destination,
        .scid = packets.fromCid(scid) orelse return error.InvalidArgument,
        .initial_dcid = if (!server) .empty else (if (retried) retry_scid else original) orelse return error.InvalidArgument,
        .retried_from = if (retried) original orelse return error.InvalidArgument else null,
        .address_validated = server and token.len > 0 and settings.token_type != c.NGTCP2_TOKEN_TYPE_UNKNOWN,
        .token = if (server) "" else token,
        .max_datagram_size = std.math.lossyCast(u16, settings.max_tx_udp_payload_size),
        .handshake_timeout = if (settings.handshake_timeout == std.math.maxInt(u64)) null else settings.handshake_timeout,
        .initial_rtt = if (settings.initial_rtt == 0) 333 * ms else settings.initial_rtt,
    });
    pconn.* = conn.handle();
    return 0;
}

pub fn del(conn: ?*c.ngtcp2_conn) callconv(.c) void {
    if (conn == null) return;
    const self = Conn.from(conn);
    self.engine.deinit();
    self.received.deinit(gpa);
    gpa.destroy(self);
}

pub fn setTlsHandle(conn: ?*c.ngtcp2_conn, ssl: ?*anyopaque) callconv(.c) void {
    Conn.from(conn).ssl = @ptrCast(ssl);
}

const AnyError = error{InvalidArgument} || connection.ReadError || connection.StreamWriteError || connection.TimeoutError;

fn errorCode(err: AnyError) c_int {
    return switch (err) {
        error.InvalidArgument => c.NGTCP2_ERR_INVALID_ARGUMENT,
        error.OutOfMemory => c.NGTCP2_ERR_NOMEM,
        error.CryptoFailed => c.NGTCP2_ERR_CRYPTO,
        error.CallbackFailed => c.NGTCP2_ERR_CALLBACK_FAILURE,
        error.Closing, error.Closed => c.NGTCP2_ERR_CLOSING,
        error.Draining => c.NGTCP2_ERR_DRAINING,
        error.BufferTooSmall => c.NGTCP2_ERR_NOBUF,
        error.StreamDataBlocked => c.NGTCP2_ERR_STREAM_DATA_BLOCKED,
        error.StreamShutWrite => c.NGTCP2_ERR_STREAM_SHUT_WR,
        error.StreamNotFound => c.NGTCP2_ERR_STREAM_NOT_FOUND,
        error.IdleTimeout => c.NGTCP2_ERR_IDLE_CLOSE,
        error.HandshakeTimeout => c.NGTCP2_ERR_HANDSHAKE_TIMEOUT,
        else => c.NGTCP2_ERR_PROTO,
    };
}

pub fn readPacket(conn: ?*c.ngtcp2_conn, path: [*c]const c.ngtcp2_path, info: [*c]const c.ngtcp2_pkt_info, pkt: [*c]const u8, pktlen: usize, ts: c.ngtcp2_tstamp) callconv(.c) c_int {
    const self = Conn.from(conn);
    if (pktlen == 0) return 0;
    self.received.clearRetainingCapacity();
    self.received.appendSlice(gpa, pkt[0..pktlen]) catch return c.NGTCP2_ERR_NOMEM;
    const other_path = if (path == null) false else if (Address.init(&path.*.remote)) |address| !address.eql(&self.remote_address) else true;
    const first = self.server and !self.engine.received_packet;
    self.engine.readPacket(self.received.items, .{
        .ecn = if (info == null) .not_ect else @fromBackingInt(@as(u2, @truncate(info.*.ecn))),
        .other_path = other_path,
    }, ts) catch |err| return errorCode(err);
    // Nothing proves yet that this datagram came from a QUIC client.
    if (first and !self.engine.received_packet) return c.NGTCP2_ERR_DROP_CONN;
    return 0;
}

pub fn writePacket(conn: ?*c.ngtcp2_conn, _: [*c]c.ngtcp2_path, info: [*c]c.ngtcp2_pkt_info, dest: [*c]u8, destlen: usize, ts: c.ngtcp2_tstamp) callconv(.c) c.ngtcp2_ssize {
    if (info != null) info.*.ecn = 0;
    const length = Conn.from(conn).engine.writePacket(dest[0..destlen], ts) catch |err| return errorCode(err);
    return @intCast(length);
}

pub fn writeStream(
    conn: ?*c.ngtcp2_conn,
    path: [*c]c.ngtcp2_path,
    info: [*c]c.ngtcp2_pkt_info,
    dest: [*c]u8,
    destlen: usize,
    pdatalen: [*c]c.ngtcp2_ssize,
    flags: u32,
    stream_id: i64,
    datav: [*c]const c.ngtcp2_vec,
    datavcnt: usize,
    ts: c.ngtcp2_tstamp,
) callconv(.c) c.ngtcp2_ssize {
    if (pdatalen != null) pdatalen.* = -1;
    if (stream_id < 0) return writePacket(conn, path, info, dest, destlen, ts);
    if (datavcnt > connection.vectors_max) return c.NGTCP2_ERR_INVALID_ARGUMENT;
    if (info != null) info.*.ecn = 0;
    var data: [connection.vectors_max][]const u8 = undefined;
    for (data[0..datavcnt], 0..) |*piece, i| piece.* = if (datav[i].len == 0) "" else datav[i].base[0..datav[i].len];
    const fin = flags & c.NGTCP2_WRITE_STREAM_FLAG_FIN != 0;
    const written = Conn.from(conn).engine.writeStream(dest[0..destlen], @intCast(stream_id), data[0..datavcnt], fin, ts) catch |err| return errorCode(err);
    if (pdatalen != null) if (written.consumed) |consumed| {
        pdatalen.* = @intCast(consumed);
    };
    return @intCast(written.len);
}

pub fn writeClose(conn: ?*c.ngtcp2_conn, _: [*c]c.ngtcp2_path, info: [*c]c.ngtcp2_pkt_info, dest: [*c]u8, destlen: usize, ccerr: [*c]const c.ngtcp2_ccerr, ts: c.ngtcp2_tstamp) callconv(.c) c.ngtcp2_ssize {
    const self = Conn.from(conn);
    if (info != null) info.*.ecn = 0;
    // The application does not know why the engine ended the connection.
    const reason: ?connection.CloseReason = if (self.failed() and !self.callback_failed) null else if (ccerr == null) null else toReason(ccerr);
    const length = self.engine.writeClose(dest[0..destlen], reason, ts) catch |err| return errorCode(err);
    return if (length == 0) c.NGTCP2_ERR_INVALID_STATE else @intCast(length);
}

fn toReason(ccerr: *const c.ngtcp2_ccerr) connection.CloseReason {
    const text: []const u8 = if (ccerr.reasonlen == 0) "" else ccerr.reason[0..ccerr.reasonlen];
    if (ccerr.type == c.NGTCP2_CCERR_TYPE_APPLICATION) return .{ .application = .{ .code = ccerr.error_code, .reason = text } };
    return .{ .transport = .{ .code = ccerr.error_code, .reason = text } };
}

pub fn getExpiry(conn: ?*const c.ngtcp2_conn) callconv(.c) c.ngtcp2_tstamp {
    const self = Conn.from(conn);
    return if (self.failed()) self.engine.now else self.engine.deadline();
}

/// Also fails once the engine has ended the connection, so that a caller which
/// ignored the error of the packet closes it now.
pub fn handleExpiry(conn: ?*c.ngtcp2_conn, ts: c.ngtcp2_tstamp) callconv(.c) c_int {
    const self = Conn.from(conn);
    if (self.failed()) return c.NGTCP2_ERR_CLOSING;
    self.engine.onTimeout(ts) catch |err| return errorCode(err);
    return if (self.engine.state() == .closed) c.NGTCP2_ERR_IDLE_CLOSE else 0;
}

pub fn getTimestamp(conn: ?*const c.ngtcp2_conn) callconv(.c) c.ngtcp2_tstamp {
    return Conn.from(conn).engine.now;
}

// Streams

pub fn openBidi(conn: ?*c.ngtcp2_conn, pstream_id: [*c]i64, _: ?*anyopaque) callconv(.c) c_int {
    return open(conn, .bidi, pstream_id);
}

pub fn openUni(conn: ?*c.ngtcp2_conn, pstream_id: [*c]i64, _: ?*anyopaque) callconv(.c) c_int {
    return open(conn, .uni, pstream_id);
}

fn open(conn: ?*c.ngtcp2_conn, kind: quic.frame.Directionality, pstream_id: [*c]i64) c_int {
    const id = Conn.from(conn).engine.openStream(kind) catch |err| return switch (err) {
        error.StreamLimit => c.NGTCP2_ERR_STREAM_ID_BLOCKED,
        error.OutOfMemory => c.NGTCP2_ERR_NOMEM,
    };
    pstream_id.* = @intCast(id);
    return 0;
}

pub fn shutdownStream(conn: ?*c.ngtcp2_conn, _: u32, stream_id: i64, code: u64) callconv(.c) c_int {
    Conn.from(conn).engine.shutdownStream(@intCast(stream_id), code);
    return 0;
}

pub fn shutdownStreamRead(conn: ?*c.ngtcp2_conn, _: u32, stream_id: i64, code: u64) callconv(.c) c_int {
    Conn.from(conn).engine.shutdownRead(@intCast(stream_id), code);
    return 0;
}

pub fn extendStream(conn: ?*c.ngtcp2_conn, stream_id: i64, datalen: u64) callconv(.c) c_int {
    Conn.from(conn).engine.extendMaxStreamOffset(@intCast(stream_id), datalen);
    return 0;
}

pub fn extendConnection(conn: ?*c.ngtcp2_conn, datalen: u64) callconv(.c) void {
    Conn.from(conn).engine.extendMaxOffset(datalen);
}

pub fn extendStreams(conn: ?*c.ngtcp2_conn, n: usize) callconv(.c) void {
    Conn.from(conn).engine.extendMaxStreams(.bidi, n);
}

pub fn maxDataLeft(conn: ?*const c.ngtcp2_conn) callconv(.c) u64 {
    return Conn.from(conn).engine.maxDataLeft();
}

pub fn initiateKeyUpdate(conn: ?*c.ngtcp2_conn, _: c.ngtcp2_tstamp) callconv(.c) c_int {
    Conn.from(conn).engine.initiateKeyUpdate() catch |err| return switch (err) {
        error.NotAllowed => c.NGTCP2_ERR_INVALID_STATE,
        else => |other| errorCode(other),
    };
    return 0;
}

// State

pub fn handshakeCompleted(conn: ?*c.ngtcp2_conn) callconv(.c) c_int {
    return @intFromBool(Conn.from(conn).engine.handshakeCompleted());
}

pub fn remoteParams(conn: ?*c.ngtcp2_conn) callconv(.c) [*c]const c.ngtcp2_transport_params {
    const self = Conn.from(conn);
    self.remote_params = fromEngine(self.engine.remoteParams() orelse return null);
    return &self.remote_params;
}

pub fn sourceIds(conn: ?*c.ngtcp2_conn, dest: [*c]c.ngtcp2_cid) callconv(.c) usize {
    var ids: [32]ConnectionId = undefined;
    const count = @min(Conn.from(conn).engine.sourceIds(&ids), ids.len);
    if (dest != null) for (ids[0..count], 0..) |*id, i| {
        dest[i] = packets.toCid(id.slice());
    };
    return count;
}

pub fn tlsAlert(conn: ?*c.ngtcp2_conn) callconv(.c) u8 {
    return Conn.from(conn).engine.tlsAlert() orelse 0;
}

pub fn peerReason(conn: ?*c.ngtcp2_conn) callconv(.c) [*c]const c.ngtcp2_ccerr {
    const self = Conn.from(conn);
    const none: connection.CloseReason = .{ .transport = .{ .code = 0 } };
    self.peer_reason = switch (self.engine.peerClose() orelse none) {
        .transport => |t| ccerrOf(c.NGTCP2_CCERR_TYPE_TRANSPORT, t.code, t.reason),
        .application => |a| ccerrOf(c.NGTCP2_CCERR_TYPE_APPLICATION, a.code, a.reason),
        .tls_alert => |alert| ccerrOf(c.NGTCP2_CCERR_TYPE_TRANSPORT, quic.errors.crypto_error_base + alert, ""),
    };
    return &self.peer_reason;
}

// Reasons to close with

fn ccerrOf(kind: c.ngtcp2_ccerr_type, code: u64, reason: []const u8) c.ngtcp2_ccerr {
    return .{ .type = kind, .error_code = code, .reason = if (reason.len == 0) null else reason.ptr, .reasonlen = reason.len };
}

pub fn ccerrDefault(ccerr: [*c]c.ngtcp2_ccerr) callconv(.c) void {
    ccerr.* = ccerrOf(c.NGTCP2_CCERR_TYPE_TRANSPORT, 0, "");
}

pub fn ccerrTransport(ccerr: [*c]c.ngtcp2_ccerr, code: u64, reason: [*c]const u8, reasonlen: usize) callconv(.c) void {
    ccerr.* = .{ .type = c.NGTCP2_CCERR_TYPE_TRANSPORT, .error_code = code, .reason = reason, .reasonlen = reasonlen };
}

pub fn ccerrTlsAlert(ccerr: [*c]c.ngtcp2_ccerr, alert: u8, reason: [*c]const u8, reasonlen: usize) callconv(.c) void {
    ccerrTransport(ccerr, quic.errors.crypto_error_base + alert, reason, reasonlen);
}

pub fn ccerrApplication(ccerr: [*c]c.ngtcp2_ccerr, code: u64, reason: [*c]const u8, reasonlen: usize) callconv(.c) void {
    ccerr.* = .{ .type = c.NGTCP2_CCERR_TYPE_APPLICATION, .error_code = code, .reason = reason, .reasonlen = reasonlen };
}
