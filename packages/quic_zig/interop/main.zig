//! A QUIC server and client for interoperability tests and measurements. Both
//! speak HTTP/3 and hq-interop, the HTTP/0.9 of the QUIC Interop Runner. They
//! call the ngtcp2 API, so the same program runs on either -Dquic-backend.
//!
//! usage: quic-interop server|client [flags] [URL...]
//! The server sends the files below --www. The client fetches the URLs, stores
//! them in --downloads or drops them, and prints how much came how fast.
//! Neither checks certificates: this is a test program.

const std = @import("std");
const c = @import("interop_c");
const h3 = @import("http_framing").h3_session;
const tls_ctx = @import("tls_ctx");

const linux = std.os.linux;
const gpa = std.heap.c_allocator;

const scid_len = 8;
const stream_window = 6 * 1024 * 1024;
const connection_window = 15 * 1024 * 1024;
const packets_per_turn = 64;
/// Requests of one HTTP/3 connection at a time.
const requests_max = 128;
const token_lifetime = 10 * c.NGTCP2_SECONDS;

/// One field per flag, with '-' for '_'.
const Config = struct {
    port: u16 = 443,
    /// Serve 127.0.0.1 alone instead of every address.
    loopback: bool = false,
    cert: ?[:0]const u8 = null,
    key: ?[:0]const u8 = null,
    www: []const u8 = ".",
    /// Make every client prove its address.
    retry: bool = false,
    downloads: ?[]const u8 = null,
    /// Ask for HTTP/3 instead of hq-interop.
    h3: bool = false,
    chacha20: bool = false,
    /// Update the keys once, when the first data arrives. A peer may do so on
    /// its own later, and then a client that only acknowledges may not.
    key_update: bool = false,
    connection_per_request: bool = false,
    /// Seconds that the client takes at most.
    timeout: u32 = 300,
    /// Send no datagram above 1200 octets.
    no_pmtud: bool = false,
    urls: std.ArrayList([:0]const u8) = .empty,

    fn parse(arguments: []const [*:0]const u8) Config {
        var config: Config = .{};
        var i: usize = 0;
        next: while (i < arguments.len) : (i += 1) {
            const text = std.mem.span(arguments[i]);
            if (!std.mem.startsWith(u8, text, "--")) {
                config.urls.append(gpa, text) catch outOfMemory();
                continue;
            }
            inline for (@typeInfo(Config).@"struct".field_names) |field| {
                const name = comptime blk: {
                    var flag = ("--" ++ field[0..field.len]).*;
                    std.mem.replaceScalar(u8, &flag, '_', '-');
                    break :blk flag;
                };
                const target = &@field(config, field);
                if (@TypeOf(target.*) != std.ArrayList([:0]const u8) and std.mem.eql(u8, text, &name)) {
                    if (@TypeOf(target.*) == bool) {
                        target.* = true;
                        continue :next;
                    }
                    i += 1;
                    if (i == arguments.len) fatal("{s} needs a value", .{text});
                    const value = std.mem.span(arguments[i]);
                    switch (@TypeOf(target.*)) {
                        []const u8, ?[]const u8, ?[:0]const u8 => target.* = value,
                        else => |T| target.* = std.fmt.parseInt(T, value, 10) catch fatal("bad number: {s}", .{value}),
                    }
                    continue :next;
                }
            }
            fatal("unknown flag: {s}", .{text});
        }
        return config;
    }
};

fn fatal(comptime format: []const u8, arguments: anytype) noreturn {
    c.ERR_print_errors_cb(printError, null);
    std.debug.print("quic-interop: " ++ format ++ "\n", arguments);
    std.process.exit(1);
}

fn printError(text: [*c]const u8, len: usize, _: ?*anyopaque) callconv(.c) c_int {
    std.debug.print("{s}", .{text[0..len]});
    return 1;
}

fn outOfMemory() noreturn {
    fatal("no memory", .{});
}

fn clock() u64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}

/// A socket address of either family.
const Address = struct {
    storage: linux.sockaddr.storage align(8) = std.mem.zeroes(linux.sockaddr.storage),
    len: linux.socklen_t = 0,

    fn ngtcp2(a: *Address) c.ngtcp2_addr {
        return .{ .addr = @ptrCast(&a.storage), .addrlen = @intCast(a.len) };
    }
};

/// A file or another body, on its way out or in.
const Stream = struct {
    /// What came in: a request line, or a response body for the client.
    in: std.ArrayList(u8) = .empty,
    /// What hq-interop sends, borrowed. HTTP/3 keeps its own account.
    out: []const u8 = "",
    /// The request line of an hq-interop client.
    line: []const u8 = "",
    sent: usize = 0,
    answered: bool = false,
    fin_sent: bool = false,
    blocked: bool = false,
    status_ok: bool = false,
    request: usize = 0,

    fn wantsToSend(s: *const Stream) bool {
        return s.answered and !s.fin_sent and !s.blocked;
    }
};

const Conn = struct {
    endpoint: *Endpoint,
    quic: ?*c.ngtcp2_conn = null,
    ssl: *c.SSL,
    ref: c.ngtcp2_crypto_conn_ref = undefined,
    local: Address = .{},
    remote: Address,
    session: ?*h3.Connection = null,
    /// Whether the peer agreed on hq-interop or h3.
    protocol_known: bool = false,
    bound: bool = false,
    streams: std.AutoArrayHashMapUnmanaged(i64, *Stream) = .empty,
    turn: usize = 0,
    /// The peer's connection window is used up.
    connection_blocked: bool = false,
    more: bool = false,
    over: bool = false,
    received: u64 = 0,
    keys_updated: bool = false,
    /// The requests of a client: those before `next` have a stream.
    next: usize = 0,
    last: usize = 0,
    complete: usize = 0,

    fn destroy(conn: *Conn) void {
        c.ngtcp2_conn_del(conn.quic);
        c.SSL_free(conn.ssl);
        if (conn.session) |session| session.destroy();
        for (conn.streams.values()) |stream| destroyStream(stream);
        conn.streams.deinit(gpa);
        const ids = &conn.endpoint.ids;
        var i: usize = 0;
        while (i < ids.count()) {
            if (ids.values()[i] == conn) ids.swapRemoveAt(i) else i += 1;
        }
        gpa.destroy(conn);
    }

    /// Chooses the protocol once TLS has. Data may come with the last
    /// handshake packet, so callbacks ask too.
    fn application(conn: *Conn) !void {
        if (conn.protocol_known) return;
        var name: [*c]const u8 = null;
        var len: c_uint = 0;
        c.SSL_get0_alpn_selected(conn.ssl, &name, &len);
        if (len == 0) return error.NoProtocol;
        conn.protocol_known = true;
        if (std.mem.eql(u8, name[0..len], "h3")) {
            conn.session = try h3.Connection.create(gpa, if (conn.endpoint.server) .server else .client, .{ .request_streams_max = requests_max });
        }
    }

    fn openRequests(conn: *Conn) !void {
        while (conn.next < conn.last and (conn.session == null or conn.streams.count() < requests_max)) {
            var id: i64 = undefined;
            switch (c.ngtcp2_conn_open_bidi_stream(conn.quic, &id, null)) {
                0 => {},
                c.NGTCP2_ERR_STREAM_ID_BLOCKED => return,
                else => return error.Quic,
            }
            const stream = try conn.addStream(id);
            stream.request = conn.next;
            const url = conn.endpoint.urls[conn.next];
            conn.next += 1;
            if (conn.session) |session| {
                try session.sendRequest(@intCast(id), &.{
                    .{ .name = ":method", .value = "GET" },
                    .{ .name = ":scheme", .value = "https" },
                    .{ .name = ":authority", .value = url.authority },
                    .{ .name = ":path", .value = url.path },
                }, true);
            } else {
                stream.line = try std.fmt.allocPrint(gpa, "GET {s}\r\n", .{url.path});
                stream.out = stream.line;
                stream.answered = true;
            }
        }
    }

    fn addStream(conn: *Conn, id: i64) !*Stream {
        if (conn.streams.get(id)) |known| return known;
        const stream = try gpa.create(Stream);
        errdefer gpa.destroy(stream);
        stream.* = .{};
        try conn.streams.put(gpa, id, stream);
        return stream;
    }

    /// The path of a request is complete.
    fn answer(conn: *Conn, id: i64, stream: *Stream, path: []const u8) !void {
        const file: ?[]const u8, const failure = if (conn.endpoint.file(path)) |bytes| .{ bytes, "" } else |err| blk: {
            std.debug.print("cannot send {s}: {t}\n", .{ path, err });
            break :blk .{ null, if (err == error.FileNotFound) "404" else "500" };
        };
        if (conn.session) |session| {
            var buffer: [20]u8 = undefined;
            const length = std.fmt.bufPrint(&buffer, "{d}", .{if (file) |bytes| bytes.len else 0}) catch unreachable;
            try session.sendResponse(@intCast(id), &.{
                .{ .name = ":status", .value = if (file == null) failure else "200" },
                .{ .name = "content-length", .value = length },
            }, file == null);
            if (file) |bytes| try session.sendBody(@intCast(id), bytes, true);
            return;
        }
        // HTTP/0.9 has no other way to say that there is no file.
        stream.out = file orelse {
            _ = c.ngtcp2_conn_shutdown_stream(conn.quic, 0, id, 1);
            return;
        };
        stream.answered = true;
    }

    fn receive(conn: *Conn, id: i64, bytes: []const u8, fin: bool) !void {
        try conn.application();
        conn.received += bytes.len;
        if (conn.session) |session| {
            var incoming = session.receive(c.ngtcp2_conn_get_timestamp(conn.quic), @intCast(id), bytes, fin);
            while (try incoming.next()) |event| try conn.http3(event);
            return conn.returnCredit(id, bytes.len);
        }
        const stream = try conn.addStream(id);
        const server = conn.endpoint.server;
        if (server and stream.in.items.len + bytes.len > 4096) return error.LongRequest;
        try stream.in.appendSlice(gpa, bytes);
        try conn.returnCredit(id, bytes.len);
        if (!fin) return;
        if (!server) return conn.finish(stream);
        const line = std.mem.trimEnd(u8, stream.in.items, "\r\n ");
        if (!std.mem.startsWith(u8, line, "GET /")) return error.BadRequest;
        try conn.answer(id, stream, line["GET ".len..]);
    }

    fn http3(conn: *Conn, event: h3.Event) !void {
        const server = conn.endpoint.server;
        switch (event) {
            .field => |field| {
                const stream = try conn.addStream(@intCast(field.stream));
                if (server and std.mem.eql(u8, field.name, ":path")) try stream.in.appendSlice(gpa, field.value);
                if (!server and std.mem.eql(u8, field.name, ":status")) stream.status_ok = std.mem.eql(u8, field.value, "200");
            },
            .data => |data| if (!server) try (try conn.addStream(@intCast(data.stream))).in.appendSlice(gpa, data.bytes),
            .end => |end| {
                const id: i64 = @intCast(end.stream);
                const stream = try conn.addStream(id);
                if (server) return conn.answer(id, stream, stream.in.items);
                if (!stream.status_ok) return error.Refused;
                conn.finish(stream);
            },
            .stream_error, .section_too_large, .stop_sending => return error.Http3,
            .goaway, .settings, .section_end => {},
        }
    }

    fn returnCredit(conn: *Conn, id: i64, len: usize) !void {
        if (c.ngtcp2_conn_extend_max_stream_offset(conn.quic, id, len) != 0) return error.Quic;
        c.ngtcp2_conn_extend_max_offset(conn.quic, len);
    }

    fn finish(conn: *Conn, stream: *Stream) void {
        conn.endpoint.store(stream.request, stream.in.items);
        stream.in.clearAndFree(gpa);
        conn.complete += 1;
    }

    /// Writes one packet. Null means that a stream could not be written and
    /// the caller should try again.
    fn writePacket(conn: *Conn, out: []u8, now: u64) !?usize {
        var info = std.mem.zeroes(c.ngtcp2_pkt_info);
        var vectors: [4]c.ngtcp2_vec = undefined;
        var count: usize = 0;
        var id: i64 = -1;
        var fin = false;
        if (conn.connection_blocked) {
            // Nothing but control frames.
        } else if (conn.session) |session| {
            var slices: [vectors.len][]const u8 = undefined;
            if (conn.bound) if (session.nextWrite(&slices)) |write| {
                for (vectors[0..write.count], slices[0..write.count]) |*vector, slice| vector.* = vec(slice);
                id = @intCast(write.stream);
                count = write.count;
                fin = write.fin;
            };
        } else if (conn.nextStream()) |stream| {
            id = conn.streams.keys()[stream];
            vectors[0] = vec(conn.streams.values()[stream].out[conn.streams.values()[stream].sent..]);
            count = 1;
            fin = true;
        }
        var consumed: c.ngtcp2_ssize = -1;
        const n = if (id < 0)
            c.ngtcp2_conn_write_pkt(conn.quic, null, &info, out.ptr, out.len, now)
        else
            c.ngtcp2_conn_writev_stream(conn.quic, null, &info, out.ptr, out.len, &consumed, if (fin) c.NGTCP2_WRITE_STREAM_FLAG_FIN else 0, id, &vectors, count, now);
        if (id >= 0) switch (n) {
            c.NGTCP2_ERR_STREAM_DATA_BLOCKED => {
                if (c.ngtcp2_conn_get_max_data_left2(conn.quic) == 0) {
                    conn.connection_blocked = true;
                } else if (conn.session) |session| {
                    session.blocked(@intCast(id));
                } else conn.streams.get(id).?.blocked = true;
                return null;
            },
            c.NGTCP2_ERR_STREAM_SHUT_WR, c.NGTCP2_ERR_STREAM_NOT_FOUND => {
                if (conn.session) |session| try session.writeShut(@intCast(id)) else conn.streams.get(id).?.fin_sent = true;
                return null;
            },
            else => {},
        };
        if (n < 0) return error.Quic;
        if (n > 0 and consumed >= 0) {
            if (conn.session) |session| {
                session.wrote(@intCast(id), @intCast(consumed));
            } else {
                const stream = conn.streams.get(id).?;
                stream.sent += @intCast(consumed);
                stream.fin_sent = stream.sent == stream.out.len;
            }
        }
        return @intCast(n);
    }

    /// Streams take turns, one packet each.
    fn nextStream(conn: *Conn) ?usize {
        const streams = conn.streams.values();
        for (0..streams.len) |_| {
            conn.turn = if (conn.turn + 1 >= streams.len) 0 else conn.turn + 1;
            if (streams[conn.turn].wantsToSend()) return conn.turn;
        }
        return null;
    }

    fn flush(conn: *Conn, now: u64) !void {
        var packet: [1500]u8 = undefined;
        var sent: usize = 0;
        conn.connection_blocked = false;
        conn.more = false;
        while (sent < packets_per_turn) {
            const len = try conn.writePacket(&packet, now) orelse continue;
            if (len == 0) break;
            conn.endpoint.send(&conn.remote, packet[0..len]);
            sent += 1;
        } else conn.more = true;
        // The Zig engine paces by itself.
        if (@hasDecl(c, "ngtcp2_conn_update_pkt_tx_time") and sent > 0) c.ngtcp2_conn_update_pkt_tx_time(conn.quic, now);
    }

    fn close(conn: *Conn, now: u64) void {
        var reason: c.ngtcp2_ccerr = undefined;
        c.ngtcp2_ccerr_default(&reason);
        const alert = c.ngtcp2_conn_get_tls_alert(conn.quic);
        if (alert != 0) {
            c.ngtcp2_ccerr_set_tls_alert(&reason, alert, null, 0);
        } else if (conn.session) |session| {
            c.ngtcp2_ccerr_set_application_error(&reason, @backingInt(session.failure orelse h3.ErrorCode.no_error), null, 0);
        }
        var packet: [1500]u8 = undefined;
        const len = c.ngtcp2_conn_write_connection_close(conn.quic, null, null, &packet, packet.len, &reason, now);
        if (len > 0) conn.endpoint.send(&conn.remote, packet[0..@intCast(len)]);
        conn.over = true;
    }

    fn step(conn: *Conn, now: u64) !void {
        if (c.ngtcp2_conn_get_handshake_completed(conn.quic) != 0) {
            try conn.application();
            if (conn.session) |session| if (!conn.bound) {
                var ids: [3]i64 = undefined;
                for (&ids) |*id| if (c.ngtcp2_conn_open_uni_stream(conn.quic, id, null) != 0) return error.Quic;
                session.bind(@intCast(ids[0]), @intCast(ids[1]), @intCast(ids[2]));
                conn.bound = true;
            };
            if (!conn.endpoint.server) {
                try conn.openRequests();
                if (conn.endpoint.config.key_update and !conn.keys_updated and conn.received > 0) {
                    conn.keys_updated = c.ngtcp2_conn_initiate_key_update(conn.quic, now) == 0;
                }
            }
        }
        try conn.flush(now);
    }
};

fn vec(bytes: []const u8) c.ngtcp2_vec {
    return .{ .base = @constCast(bytes.ptr), .len = bytes.len };
}

fn destroyStream(stream: *Stream) void {
    stream.in.deinit(gpa);
    gpa.free(stream.line);
    gpa.destroy(stream);
}

// Callbacks

fn connection(user_data: ?*anyopaque) *Conn {
    return @ptrCast(@alignCast(user_data.?));
}

fn getConn(ref: [*c]c.ngtcp2_crypto_conn_ref) callconv(.c) ?*c.ngtcp2_conn {
    return connection(ref.*.user_data).quic;
}

fn random(dest: [*c]u8, len: usize, _: [*c]const c.ngtcp2_rand_ctx) callconv(.c) void {
    if (len > 0) _ = c.RAND_bytes(dest, len);
}

fn newId(_: ?*c.ngtcp2_conn, cid: [*c]c.ngtcp2_cid, token: [*c]u8, len: usize, user_data: ?*anyopaque) callconv(.c) c_int {
    const conn = connection(user_data);
    cid.*.datalen = len;
    random(&cid.*.data, len, null);
    random(token, c.NGTCP2_STATELESS_RESET_TOKENLEN, null);
    conn.endpoint.ids.put(gpa, idHash(cid.*.data[0..len]), conn) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
    return 0;
}

fn streamData(_: ?*c.ngtcp2_conn, flags: u32, id: i64, _: u64, data: [*c]const u8, len: usize, user_data: ?*anyopaque, _: ?*anyopaque) callconv(.c) c_int {
    const conn = connection(user_data);
    conn.receive(id, if (len == 0) "" else data[0..len], flags & c.NGTCP2_STREAM_DATA_FLAG_FIN != 0) catch |err| {
        std.debug.print("stream {d}: {t}\n", .{ id, err });
        return c.NGTCP2_ERR_CALLBACK_FAILURE;
    };
    return 0;
}

fn streamAcked(_: ?*c.ngtcp2_conn, id: i64, _: u64, len: u64, user_data: ?*anyopaque, _: ?*anyopaque) callconv(.c) c_int {
    if (connection(user_data).session) |session| _ = session.acknowledged(@intCast(id), len);
    return 0;
}

fn streamClosed(quic: ?*c.ngtcp2_conn, _: u32, id: i64, _: u64, user_data: ?*anyopaque, _: ?*anyopaque) callconv(.c) c_int {
    const conn = connection(user_data);
    if (conn.session) |session| session.streamClosed(@intCast(id)) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
    if (conn.streams.fetchSwapRemove(id)) |entry| destroyStream(entry.value);
    if (conn.endpoint.server and id & 3 == 0) c.ngtcp2_conn_extend_max_streams_bidi(quic, 1);
    return 0;
}

fn streamReset(_: ?*c.ngtcp2_conn, id: i64, _: u64, code: u64, user_data: ?*anyopaque, _: ?*anyopaque) callconv(.c) c_int {
    const conn = connection(user_data);
    if (conn.session) |session| _ = session.peerReset(@intCast(id)) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
    if (conn.endpoint.server) return 0;
    std.debug.print("the server reset stream {d} with code {d}\n", .{ id, code });
    return c.NGTCP2_ERR_CALLBACK_FAILURE;
}

fn stopSending(_: ?*c.ngtcp2_conn, id: i64, _: u64, user_data: ?*anyopaque, _: ?*anyopaque) callconv(.c) c_int {
    if (connection(user_data).session) |session| session.writeShut(@intCast(id)) catch return c.NGTCP2_ERR_CALLBACK_FAILURE;
    return 0;
}

fn streamCredit(_: ?*c.ngtcp2_conn, id: i64, _: u64, user_data: ?*anyopaque, _: ?*anyopaque) callconv(.c) c_int {
    const conn = connection(user_data);
    if (conn.session) |session| session.unblocked(@intCast(id)) else if (conn.streams.get(id)) |stream| stream.blocked = false;
    return 0;
}

fn callbacks(server: bool) c.ngtcp2_callbacks {
    var cbs = std.mem.zeroes(c.ngtcp2_callbacks);
    if (server) {
        cbs.recv_client_initial = c.ngtcp2_crypto_recv_client_initial_cb;
    } else {
        cbs.client_initial = c.ngtcp2_crypto_client_initial_cb;
        cbs.recv_retry = c.ngtcp2_crypto_recv_retry_cb;
    }
    cbs.recv_crypto_data = c.ngtcp2_crypto_recv_crypto_data_cb;
    cbs.encrypt = c.ngtcp2_crypto_encrypt_cb;
    cbs.decrypt = c.ngtcp2_crypto_decrypt_cb;
    cbs.hp_mask = c.ngtcp2_crypto_hp_mask_cb;
    cbs.update_key = c.ngtcp2_crypto_update_key_cb;
    cbs.delete_crypto_aead_ctx = c.ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    cbs.delete_crypto_cipher_ctx = c.ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    cbs.get_path_challenge_data = c.ngtcp2_crypto_get_path_challenge_data_cb;
    cbs.rand = random;
    cbs.get_new_connection_id = newId;
    cbs.recv_stream_data = streamData;
    cbs.acked_stream_data_offset = streamAcked;
    cbs.stream_close = streamClosed;
    cbs.stream_reset = streamReset;
    cbs.recv_stop_sending = stopSending;
    cbs.extend_max_stream_data = streamCredit;
    return cbs;
}

// The endpoint

fn idHash(id: []const u8) u64 {
    return std.hash.Wyhash.hash(0, id);
}

const Url = struct { authority: []const u8, host: [:0]const u8, port: u16, path: []const u8 };

fn parseUrl(text: []const u8) !Url {
    const uri = try std.Uri.parse(text);
    const after = text[(std.mem.find(u8, text, "://") orelse return error.InvalidFormat) + 3 ..];
    const slash = std.mem.findScalar(u8, after, '/') orelse return error.InvalidFormat;
    const host = (uri.host orelse return error.InvalidFormat).percent_encoded;
    return .{
        .authority = after[0..slash],
        .host = try gpa.dupeSentinel(u8, std.mem.trim(u8, host, "[]"), 0),
        .port = uri.port orelse 443,
        .path = after[slash..],
    };
}

const Endpoint = struct {
    config: *const Config,
    server: bool,
    io: std.Io,
    fd: linux.fd_t = -1,
    tls: *c.SSL_CTX,
    secret: [32]u8 = undefined,
    conns: std.ArrayList(*Conn) = .empty,
    ids: std.AutoArrayHashMapUnmanaged(u64, *Conn) = .empty,
    files: std.StringHashMapUnmanaged([]const u8) = .empty,
    urls: []const Url = &.{},
    stored: u64 = 0,

    /// An IPv6 socket takes IPv4 too.
    fn open(ep: *Endpoint, address: std.Io.net.IpAddress) void {
        const bound = address.bind(ep.io, .{ .mode = .dgram }) catch |err| fatal("cannot bind: {t}", .{err});
        ep.fd = bound.handle;
        const size: c_int = 4 * 1024 * 1024;
        for ([_]u32{ linux.SO.RCVBUF, linux.SO.SNDBUF }) |option| {
            _ = linux.setsockopt(ep.fd, linux.SOL.SOCKET, option, @ptrCast(&size), @sizeOf(c_int));
        }
    }

    /// A datagram that does not go out is as good as lost.
    fn send(ep: *Endpoint, to: *const Address, bytes: []const u8) void {
        while (linux.errno(linux.sendto(ep.fd, bytes.ptr, bytes.len, 0, @ptrCast(&to.storage), to.len)) == .INTR) {}
    }

    fn file(ep: *Endpoint, path: []const u8) ![]const u8 {
        if (ep.files.get(path)) |bytes| return bytes;
        // HTTP/3 allows other paths with schemes that nobody uses here.
        if (!std.mem.startsWith(u8, path, "/") or std.mem.find(u8, path, "..") != null) return error.FileNotFound;
        const name = try std.mem.concat(gpa, u8, &.{ ep.config.www, path });
        defer gpa.free(name);
        const bytes = try std.Io.Dir.cwd().readFileAlloc(ep.io, name, gpa, .limited(1 << 30));
        ep.files.put(gpa, gpa.dupe(u8, path) catch outOfMemory(), bytes) catch outOfMemory();
        return bytes;
    }

    fn store(ep: *Endpoint, request: usize, bytes: []const u8) void {
        ep.stored += bytes.len;
        const dir = ep.config.downloads orelse return;
        const path = ep.urls[request].path;
        const name = std.fmt.allocPrint(gpa, "{s}/{s}", .{ dir, std.fs.path.basename(path) }) catch outOfMemory();
        defer gpa.free(name);
        std.Io.Dir.cwd().writeFile(ep.io, .{ .sub_path = name, .data = bytes }) catch |err| fatal("cannot write {s}: {t}", .{ name, err });
    }

    fn create(ep: *Endpoint, remote: *const Address, dcid: *const c.ngtcp2_cid, scid: *const c.ngtcp2_cid, original: ?*const c.ngtcp2_cid, token: []const u8, now: u64) !*Conn {
        const conn = try gpa.create(Conn);
        conn.* = .{ .endpoint = ep, .ssl = c.SSL_new(ep.tls) orelse outOfMemory(), .remote = remote.* };
        errdefer conn.destroy();
        conn.ref = .{ .get_conn = getConn, .user_data = conn };
        _ = c.SSL_set_ex_data(conn.ssl, 0, &conn.ref);
        // The socket has one address, which is all that the library compares.
        conn.local = .{ .len = remote.len };
        conn.local.storage.family = remote.storage.family;

        var settings: c.ngtcp2_settings = undefined;
        c.ngtcp2_settings_default(&settings);
        settings.initial_ts = now;
        // The QUIC Interop Runner drops three datagrams in ten and counts 50
        // handshakes. From the default of 333 ms the probes of one side come
        // 1, 2, 4, 8 and 16 s apart, so a few losses in a row outlast the idle
        // timeout, or the peer's memory of the handshake. Its network has a
        // round trip of 30 ms.
        settings.initial_rtt = c.NGTCP2_SECONDS / 10;
        if (@hasField(c.ngtcp2_settings, "no_pmtud") and ep.config.no_pmtud) settings.no_pmtud = 1;
        var params: c.ngtcp2_transport_params = undefined;
        c.ngtcp2_transport_params_default(&params);
        params.initial_max_streams_bidi = if (ep.server) 100 else 0;
        params.initial_max_streams_uni = 10;
        params.initial_max_data = connection_window;
        params.initial_max_stream_data_bidi_local = stream_window;
        params.initial_max_stream_data_bidi_remote = stream_window;
        params.initial_max_stream_data_uni = stream_window;
        params.max_idle_timeout = 120 * c.NGTCP2_SECONDS;
        params.active_connection_id_limit = 7;
        const path: c.ngtcp2_path = .{ .local = conn.local.ngtcp2(), .remote = conn.remote.ngtcp2(), .user_data = null };
        const cbs = callbacks(ep.server);
        const result = if (ep.server) blk: {
            params.original_dcid = if (original) |id| id.* else dcid.*;
            params.original_dcid_present = 1;
            if (original != null) {
                params.retry_scid = dcid.*;
                params.retry_scid_present = 1;
                settings.token = token.ptr;
                settings.tokenlen = token.len;
                settings.token_type = c.NGTCP2_TOKEN_TYPE_RETRY;
            }
            var own: c.ngtcp2_cid = .{ .datalen = scid_len, .data = @splat(0) };
            random(&own.data, scid_len, null);
            try ep.ids.put(gpa, idHash(own.data[0..scid_len]), conn);
            // The client uses the ID that it chose until it has ours.
            try ep.ids.put(gpa, idHash(dcid.data[0..dcid.datalen]), conn);
            break :blk c.ngtcp2_conn_server_new(&conn.quic, scid, &own, &path, c.NGTCP2_PROTO_VER_V1, &cbs, &settings, &params, null, conn);
        } else c.ngtcp2_conn_client_new(&conn.quic, dcid, scid, &path, c.NGTCP2_PROTO_VER_V1, &cbs, &settings, &params, null, conn);
        if (result != 0) return error.Quic;
        c.ngtcp2_conn_set_tls_native_handle(conn.quic, conn.ssl);
        if (ep.server) c.SSL_set_accept_state(conn.ssl) else c.SSL_set_connect_state(conn.ssl);
        try ep.conns.append(gpa, conn);
        return conn;
    }

    fn accept(ep: *Endpoint, remote: *Address, packet: []const u8, now: u64) !?*Conn {
        var header: c.ngtcp2_pkt_hd = undefined;
        if (c.ngtcp2_accept(&header, packet.ptr, packet.len) != 0) return null;
        if (!ep.config.retry) return try ep.create(remote, &header.dcid, &header.scid, null, "", now);
        if (header.tokenlen > 0) {
            var original: c.ngtcp2_cid = undefined;
            const token = header.token[0..header.tokenlen];
            if (c.ngtcp2_crypto_verify_retry_token2(&original, token.ptr, token.len, &ep.secret, ep.secret.len, header.version, @ptrCast(&remote.storage), @intCast(remote.len), &header.dcid, token_lifetime, now) == 0) {
                return try ep.create(remote, &header.dcid, &header.scid, &original, token, now);
            }
        }
        var id: c.ngtcp2_cid = .{ .datalen = scid_len, .data = @splat(0) };
        random(&id.data, scid_len, null);
        var token: [c.NGTCP2_CRYPTO_MAX_RETRY_TOKENLEN2]u8 = undefined;
        const token_len = c.ngtcp2_crypto_generate_retry_token2(&token, &ep.secret, ep.secret.len, header.version, @ptrCast(&remote.storage), @intCast(remote.len), &id, &header.dcid, now);
        if (token_len <= 0) return error.Quic;
        var out: [512]u8 = undefined;
        const len = c.ngtcp2_crypto_write_retry(&out, out.len, header.version, &header.scid, &id, &header.dcid, &token, @intCast(token_len));
        if (len > 0) ep.send(remote, out[0..@intCast(len)]);
        return null;
    }

    /// Answers a client that wants another version, as RFC 9000 Section 6
    /// describes. The runner's simulator waits for the server this way.
    fn negotiateVersion(ep: *Endpoint, remote: *const Address, packet: []const u8) !bool {
        if (packet.len < 7 or packet[0] & 0x80 == 0) return false;
        const version = std.mem.readInt(u32, packet[1..5], .big);
        if (version == c.NGTCP2_PROTO_VER_V1 or version == 0) return false;
        if (packet.len < 1200) return true;
        const dcid_len: usize = packet[5];
        const dcid = packet[6..][0..dcid_len];
        const scid_len_at = 6 + dcid_len;
        const scid = packet[scid_len_at + 1 ..][0..packet[scid_len_at]];
        var out: [600]u8 = undefined;
        var w = std.Io.Writer.fixed(&out);
        try w.writeAll(&.{ 0xc0, 0, 0, 0, 0, @intCast(scid.len) });
        try w.writeAll(scid);
        try w.writeByte(@intCast(dcid.len));
        try w.writeAll(dcid);
        try w.writeInt(u32, c.NGTCP2_PROTO_VER_V1, .big);
        ep.send(remote, w.buffered());
        return true;
    }

    fn receive(ep: *Endpoint, remote: *Address, packet: []const u8, now: u64) !void {
        const conn = if (ep.server) blk: {
            if (try ep.negotiateVersion(remote, packet)) return;
            var ids: c.ngtcp2_version_cid = undefined;
            if (c.ngtcp2_pkt_decode_version_cid(&ids, packet.ptr, packet.len, scid_len) != 0) return;
            if (ep.ids.get(idHash(ids.dcid[0..ids.dcidlen]))) |known| break :blk known;
            break :blk try ep.accept(remote, packet, now) orelse return;
        } else ep.conns.items[0];
        if (conn.over) return;
        const info = std.mem.zeroes(c.ngtcp2_pkt_info);
        const path: c.ngtcp2_path = .{ .local = conn.local.ngtcp2(), .remote = remote.ngtcp2(), .user_data = null };
        switch (c.ngtcp2_conn_read_pkt(conn.quic, &path, &info, packet.ptr, packet.len, now)) {
            0 => {},
            c.NGTCP2_ERR_DRAINING, c.NGTCP2_ERR_DROP_CONN => {
                const reason = c.ngtcp2_conn_get_ccerr(conn.quic);
                if (!ep.server) std.debug.print("the server closed the connection with code {d}\n", .{reason.*.error_code});
                conn.over = true;
            },
            else => |code| {
                std.debug.print("read_pkt: {d}\n", .{code});
                conn.close(now);
            },
        }
    }

    /// Waits for datagrams until the next timer and handles all of them.
    fn turn(ep: *Endpoint, limit: u64) !void {
        var deadline = limit;
        for (ep.conns.items) |conn| deadline = if (conn.more) 0 else @min(deadline, c.ngtcp2_conn_get_expiry2(conn.quic));
        const wait = @min(deadline -| clock(), std.time.ns_per_s);
        var fds = [_]linux.pollfd{.{ .fd = ep.fd, .events = linux.POLL.IN, .revents = 0 }};
        var ts: linux.timespec = .{ .sec = @intCast(wait / std.time.ns_per_s), .nsec = @intCast(wait % std.time.ns_per_s) };
        _ = linux.ppoll(&fds, 1, &ts, null);

        var buffer: [65536]u8 = undefined;
        for (0..packets_per_turn) |_| {
            var remote: Address = .{ .len = @sizeOf(linux.sockaddr.storage) };
            const rc = linux.recvfrom(ep.fd, &buffer, buffer.len, linux.MSG.DONTWAIT, @ptrCast(&remote.storage), &remote.len);
            switch (linux.errno(rc)) {
                .SUCCESS => try ep.receive(&remote, buffer[0..rc], clock()),
                .AGAIN => break,
                else => {},
            }
        }

        var i: usize = 0;
        while (i < ep.conns.items.len) {
            const conn = ep.conns.items[i];
            const now = clock();
            if (!conn.over and c.ngtcp2_conn_get_expiry2(conn.quic) <= now) switch (c.ngtcp2_conn_handle_expiry(conn.quic, now)) {
                0 => {},
                c.NGTCP2_ERR_IDLE_CLOSE => {
                    std.debug.print("idle timeout\n", .{});
                    conn.over = true;
                },
                else => conn.close(now),
            };
            if (!conn.over) conn.step(now) catch |err| {
                std.debug.print("connection failed: {t}\n", .{err});
                conn.close(now);
            };
            if (ep.server and conn.over) {
                _ = ep.conns.swapRemove(i);
                conn.destroy();
            } else i += 1;
        }
    }
};

// Setup

fn check(result: anytype) void {
    if (result != 1) fatal("setup failed", .{});
}

var key_log: ?linux.fd_t = null;

fn logKeys(_: ?*const c.SSL, line: [*c]const u8) callconv(.c) void {
    const text = std.mem.span(@as([*:0]const u8, @ptrCast(line)));
    const parts = [_]std.posix.iovec_const{ .{ .base = text.ptr, .len = text.len }, .{ .base = "\n", .len = 1 } };
    _ = linux.writev(key_log.?, &parts, parts.len);
}

fn selectProtocol(_: ?*c.SSL, out: [*c][*c]const u8, out_len: [*c]u8, in: [*c]const u8, in_len: c_uint, _: ?*anyopaque) callconv(.c) c_int {
    const known = "\x02h3\x0ahq-interop";
    if (c.SSL_select_next_proto(@ptrCast(out), out_len, known, known.len, in, in_len) != c.OPENSSL_NPN_NEGOTIATED) return c.SSL_TLSEXT_ERR_ALERT_FATAL;
    return c.SSL_TLSEXT_ERR_OK;
}

fn tlsContext(config: *const Config, server: bool, key_log_path: ?[]const u8) *c.SSL_CTX {
    const raw = if (server)
        tls_ctx.createServerCtx(.{})
    else
        tls_ctx.createClientCtx(.{ .verify_peer = false, .insecure_skip_verify = true, .use_default_verify_paths = false });
    const ctx: *c.SSL_CTX = @ptrCast(raw catch |err| fatal("no context: {t}", .{err}));
    if (server) {
        if (c.ngtcp2_crypto_boringssl_configure_server_context(ctx) != 0) fatal("setup failed", .{});
        useFiles(ctx, config.cert orelse fatal("--cert is needed", .{}), config.key orelse fatal("--key is needed", .{}));
        c.SSL_CTX_set_alpn_select_cb(ctx, selectProtocol, null);
    } else {
        if (c.ngtcp2_crypto_boringssl_configure_client_context(ctx) != 0) fatal("setup failed", .{});
        const protocol: []const u8 = if (config.h3) "\x02h3" else "\x0ahq-interop";
        if (c.SSL_CTX_set_alpn_protos(ctx, protocol.ptr, @intCast(protocol.len)) != 0) fatal("setup failed", .{});
    }
    if (config.chacha20) check(c.SSL_CTX_set_ciphersuites(ctx, "TLS_CHACHA20_POLY1305_SHA256"));
    if (key_log_path) |path| {
        const name = gpa.dupeSentinel(u8, path, 0) catch outOfMemory();
        const rc = linux.open(name, .{ .ACCMODE = .WRONLY, .CREAT = true, .APPEND = true, .CLOEXEC = true }, 0o644);
        if (linux.errno(rc) != .SUCCESS) fatal("cannot open {s}", .{path});
        key_log = @intCast(rc);
        c.SSL_CTX_set_keylog_callback(ctx, logKeys);
    }
    return ctx;
}

fn useFiles(ctx: *c.SSL_CTX, cert_path: [:0]const u8, key_path: [:0]const u8) void {
    const cert_file = c.BIO_new_file(cert_path.ptr, "r") orelse fatal("cannot open {s}", .{cert_path});
    defer _ = c.BIO_free(cert_file);
    const leaf = c.PEM_read_bio_X509(cert_file, null, null, null) orelse fatal("no certificate in {s}", .{cert_path});
    check(c.SSL_CTX_use_certificate(ctx, leaf));
    c.X509_free(leaf);
    const chain = c.sk_X509_new_null();
    defer c.sk_X509_pop_free(chain, c.X509_free);
    while (c.PEM_read_bio_X509(cert_file, null, null, null)) |issuer| _ = c.sk_X509_push(chain, issuer);
    c.ERR_clear_error();
    check(c.SSL_CTX_set1_chain(ctx, chain));
    const key_file = c.BIO_new_file(key_path.ptr, "r") orelse fatal("cannot open {s}", .{key_path});
    defer _ = c.BIO_free(key_file);
    const key = c.PEM_read_bio_PrivateKey(key_file, null, null, null) orelse fatal("no key in {s}", .{key_path});
    defer c.EVP_PKEY_free(key);
    check(c.SSL_CTX_use_PrivateKey(ctx, key));
}

fn serve(ep: *Endpoint) !void {
    ep.open(if (ep.config.loopback) .{ .ip4 = .loopback(ep.config.port) } else .{ .ip6 = .unspecified(ep.config.port) });
    std.debug.print("serving {s} on port {d}\n", .{ ep.config.www, ep.config.port });
    while (true) try ep.turn(std.math.maxInt(u64));
}

fn fetch(ep: *Endpoint) !void {
    const urls = try gpa.alloc(Url, ep.config.urls.items.len);
    for (urls, ep.config.urls.items) |*url, text| url.* = parseUrl(text) catch fatal("bad URL: {s}", .{text});
    if (urls.len == 0) fatal("no URL", .{});
    var names: std.StringHashMapUnmanaged(void) = .empty;
    defer names.deinit(gpa);
    for (urls) |*url| {
        if (!std.mem.eql(u8, url.authority, urls[0].authority)) fatal("all URLs must name the same server", .{});
        const entry = try names.getOrPut(gpa, std.fs.path.basename(url.path));
        if (entry.found_existing and ep.config.downloads != null) fatal("two files would be stored as {s}", .{entry.key_ptr.*});
    }
    ep.urls = urls;
    const remote = resolve(&urls[0]);
    ep.open(if (remote.storage.family == linux.AF.INET6) .{ .ip6 = .unspecified(0) } else .{ .ip4 = .unspecified(0) });
    const started = clock();
    const limit = started + @as(u64, ep.config.timeout) * std.time.ns_per_s;
    var first: usize = 0;
    while (first < urls.len) {
        var ids: [2]c.ngtcp2_cid = @splat(.{ .datalen = scid_len, .data = @splat(0) });
        for (&ids) |*id| random(&id.data, scid_len, null);
        const conn = try ep.create(&remote, &ids[0], &ids[1], null, "", clock());
        conn.next = first;
        conn.last = if (ep.config.connection_per_request) first + 1 else urls.len;
        try conn.step(clock());
        while (conn.complete < conn.last - first) {
            try ep.turn(limit);
            if (conn.over) fatal("connection ended with {d} of {d} files", .{ conn.complete, conn.last - first });
            if (clock() >= limit) fatal("too slow: {d} of {d} files", .{ conn.complete, conn.last - first });
        }
        if (ep.config.key_update and !conn.keys_updated) fatal("no key update", .{});
        first = conn.last;
        conn.close(clock());
        _ = ep.conns.pop();
        conn.destroy();
    }
    const elapsed = clock() - started;
    std.debug.print("files={d} bytes={d} us={d} mbps={d:.1}\n", .{ urls.len, ep.stored, elapsed / 1000, @as(f64, @floatFromInt(ep.stored)) * 8000 / @as(f64, @floatFromInt(elapsed)) });
}

fn resolve(url: *const Url) Address {
    var found: ?*std.c.addrinfo = null;
    const hints: std.c.addrinfo = .{ .flags = .{}, .family = std.c.AF.UNSPEC, .socktype = std.c.SOCK.DGRAM, .protocol = 0, .canonname = null, .addr = null, .addrlen = 0, .next = null };
    var port: [6]u8 = undefined;
    const service = std.fmt.bufPrintSentinel(&port, "{d}", .{url.port}, 0) catch unreachable;
    if (@backingInt(std.c.getaddrinfo(url.host, service, &hints, &found)) != 0) fatal("cannot resolve {s}", .{url.host});
    defer std.c.freeaddrinfo(found.?);
    var address: Address = .{ .len = found.?.addrlen };
    @memcpy(std.mem.asBytes(&address.storage)[0..address.len], @as([*]const u8, @ptrCast(found.?.addr.?))[0..address.len]);
    return address;
}

pub fn main(init: std.process.Init) !void {
    const arguments = init.minimal.args.vector;
    const roles = std.StaticStringMap(bool).initComptime(.{ .{ "server", true }, .{ "client", false } });
    const server = roles.get(if (arguments.len > 1) std.mem.span(arguments[1]) else "") orelse
        fatal("usage: quic-interop server|client [flags] [URL...]", .{});
    const config = Config.parse(arguments[2..]);
    const key_log_path = init.environ_map.get("SSLKEYLOGFILE");
    var ep: Endpoint = .{ .config = &config, .server = server, .io = init.io, .tls = tlsContext(&config, server, key_log_path) };
    random(&ep.secret, ep.secret.len, null);
    if (server) try serve(&ep) else try fetch(&ep);
}
