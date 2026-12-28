//! A small TLS server and client for test suites and other TLS libraries to
//! talk to. It listens and connects on loopback only.
//!
//! usage: zig-tls-peer server|client [flags]
//! The server prints its port, answers "GET /N" with N bytes and stays open;
//! with -echo it returns what it gets. The client sends -echo N bytes and
//! checks what comes back, or sends one GET. Both print one line for each
//! finished handshake, and for each failure one with its stage, OpenSSL's name
//! for the reason and the result of the certificate check. The client's exit
//! status is that of the stage.

const std = @import("std");
const c = @import("harness_c");
const tls_ctx = @import("tls_ctx");
const core_io = @import("core_io");

const gpa = std.heap.c_allocator;

const Texts = std.ArrayList([:0]const u8);

/// One field per flag, with '-' for '_'.
const Config = struct {
    port: u16 = 0,
    /// Pairs of files; the server picks one that fits the client.
    cert: Texts = .empty,
    key: Texts = .empty,
    ca: ?[:0]const u8 = null,
    name: [:0]const u8 = "localhost",
    request_cert: bool = false,
    require_cert: bool = false,
    min: u8 = 12,
    max: u8 = 13,
    groups: ?[:0]const u8 = null,
    ciphers: ?[:0]const u8 = null,
    suites: ?[:0]const u8 = null,
    alpn: ?[:0]const u8 = null,
    echo: usize = 0,
    key_update: bool = false,
    /// Connect twice; the second handshake must resume the first.
    @"resume": bool = false,
    expect_hrr: bool = false,

    fn parse(arguments: []const [*:0]const u8) Config {
        var config: Config = .{};
        var i: usize = 0;
        next: while (i < arguments.len) : (i += 1) {
            const flag = std.mem.span(arguments[i]);
            inline for (@typeInfo(Config).@"struct".field_names) |field| {
                const name = comptime blk: {
                    var text = ("-" ++ field[0..field.len]).*;
                    std.mem.replaceScalar(u8, &text, '_', '-');
                    break :blk text;
                };
                if (std.mem.eql(u8, flag, &name)) {
                    const target = &@field(config, field);
                    if (@TypeOf(target.*) == bool) {
                        target.* = true;
                        continue :next;
                    }
                    i += 1;
                    if (i == arguments.len) fatal("{s} needs a value", .{flag});
                    const value = std.mem.span(arguments[i]);
                    switch (@TypeOf(target.*)) {
                        [:0]const u8, ?[:0]const u8 => target.* = value,
                        Texts => target.append(gpa, value) catch fatal("no memory", .{}),
                        else => |T| target.* = std.fmt.parseInt(T, value, 10) catch fatal("bad number: {s}", .{value}),
                    }
                    continue :next;
                }
            }
            fatal("unknown flag: {s}", .{flag});
        }
        return config;
    }
};

/// Where something failed. A test that expects a refusal must not take a wrong
/// flag or a missing server for it.
const Stage = enum(u8) {
    setup = 1,
    connect,
    handshake,
    /// Later, where TLS 1.3 tells a client that its certificate is refused.
    data,
    /// The connection works but is not what the flags ask for.
    check,
};

fn report(stage: Stage, ssl: ?*c.SSL) void {
    const first = c.ERR_peek_error();
    const reason: [*c]const u8 = if (first == 0) null else c.ERR_reason_error_string(first);
    _ = c.printf("failed stage=%s reason=%s verify=%d\n", @tagName(stage).ptr, if (reason == null) @as([*c]const u8, "none") else reason, if (ssl) |s| @as(c_int, @intCast(c.SSL_get_verify_result(s))) else 0);
    _ = c.fflush(null);
    c.printErrors();
}

fn fatal(comptime format: []const u8, arguments: anytype) noreturn {
    failed(.setup, null, format, arguments);
}

fn failed(stage: Stage, ssl: ?*c.SSL, comptime format: []const u8, arguments: anytype) noreturn {
    report(stage, ssl);
    std.debug.print("peer: " ++ format ++ "\n", arguments);
    std.process.exit(@backingInt(stage));
}

fn check(result: anytype) void {
    if (result != 1) fatal("setup call failed", .{});
}

fn setUp(config: *const Config, server: bool) *c.SSL_CTX {
    const raw = if (server)
        tls_ctx.createServerCtx(.{ .min_version = .tls1_2 })
    else
        tls_ctx.createClientCtx(.{
            .min_version = .tls1_2,
            .verify_peer = config.ca != null,
            .insecure_skip_verify = config.ca == null,
            .use_default_verify_paths = false,
        });
    const ctx: *c.SSL_CTX = @ptrCast(raw catch |err| fatal("no context: {t}", .{err}));
    if (config.groups) |list| check(c.SSL_CTX_set1_groups_list(ctx, list.ptr));
    if (config.ciphers) |list| check(c.SSL_CTX_set_cipher_list(ctx, list.ptr));
    if (config.suites) |list| check(c.SSL_CTX_set_ciphersuites(ctx, list.ptr));
    if (config.ca) |path| check(c.SSL_CTX_load_verify_locations(ctx, path.ptr, null));
    if (config.cert.items.len != config.key.items.len) fatal("every -cert needs a -key", .{});
    for (config.cert.items, config.key.items) |cert, key| useFiles(ctx, cert, key);
    check(c.SSL_CTX_set_session_id_context(ctx, "peer", 4));
    if (server) {
        if (config.require_cert) {
            c.SSL_CTX_set_verify(ctx, c.SSL_VERIFY_PEER | c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT, null);
        } else if (config.request_cert) {
            c.SSL_CTX_set_verify(ctx, c.SSL_VERIFY_PEER, null);
        }
        // Suites present throwaway certificates; what counts is the proof of
        // possession, which the library checks on its own.
        if (config.ca == null) c.SSL_CTX_set_cert_verify_callback(ctx, acceptAny, null);
        if (config.alpn != null) c.SSL_CTX_set_alpn_select_cb(ctx, selectAlpn, @ptrCast(@constCast(config)));
    } else {
        _ = c.SSL_CTX_set_session_cache_mode(ctx, c.SSL_SESS_CACHE_CLIENT);
        c.SSL_CTX_sess_set_new_cb(ctx, keepSession);
        if (config.alpn) |list| {
            const wire = alpnWire(list);
            if (c.SSL_CTX_set_alpn_protos(ctx, wire.ptr, @intCast(wire.len)) != 0) fatal("bad protocol list", .{});
        }
    }
    return ctx;
}

fn acceptAny(store_ctx: ?*c.X509_STORE_CTX, _: ?*anyopaque) callconv(.c) c_int {
    c.X509_STORE_CTX_set_error(store_ctx, c.X509_V_OK);
    return 1;
}

/// "a,b" as the length-prefixed list of the extension.
fn alpnWire(list: []const u8) []u8 {
    const wire = std.mem.concat(gpa, u8, &.{ ",", list }) catch fatal("no memory", .{});
    var end = wire.len;
    while (std.mem.findScalarLast(u8, wire[0..end], ',')) |at| : (end = at) {
        wire[at] = std.math.cast(u8, end - at - 1) orelse fatal("long protocol name", .{});
    }
    return wire;
}

fn selectAlpn(_: ?*c.SSL, out: [*c][*c]const u8, out_length: [*c]u8, in: [*c]const u8, in_length: c_uint, argument: ?*anyopaque) callconv(.c) c_int {
    const config: *const Config = @ptrCast(@alignCast(argument.?));
    var names = std.mem.splitScalar(u8, config.alpn.?, ',');
    while (names.next()) |name| {
        var at: usize = 0;
        while (at < in_length) : (at += @as(usize, 1) + in[at]) {
            if (!std.mem.eql(u8, in[at + 1 ..][0..in[at]], name)) continue;
            out.* = in + at + 1;
            out_length.* = in[at];
            return c.SSL_TLSEXT_ERR_OK;
        }
    }
    return c.SSL_TLSEXT_ERR_ALERT_FATAL;
}

fn useFiles(ctx: *c.SSL_CTX, cert_path: [:0]const u8, key_path: [:0]const u8) void {
    const file = c.BIO_new_file(cert_path.ptr, "r") orelse fatal("cannot open {s}", .{cert_path});
    defer _ = c.BIO_free(file);
    const leaf = c.PEM_read_bio_X509(file, null, null, null) orelse fatal("no certificate in {s}", .{cert_path});
    check(c.SSL_CTX_use_certificate(ctx, leaf));
    c.X509_free(leaf);
    const chain = c.sk_X509_new_null();
    while (c.PEM_read_bio_X509(file, null, null, null)) |link| {
        if (c.sk_X509_push(chain, link) == 0) fatal("no memory", .{});
    }
    c.ERR_clear_error();
    if (c.sk_X509_num(chain) != 0) check(c.SSL_CTX_set1_chain(ctx, chain));
    c.sk_X509_pop_free(chain, c.X509_free);
    const key_file = c.BIO_new_file(key_path.ptr, "r") orelse fatal("cannot open {s}", .{key_path});
    defer _ = c.BIO_free(key_file);
    const key = c.PEM_read_bio_PrivateKey(key_file, null, null, null) orelse fatal("no key in {s}", .{key_path});
    check(c.SSL_CTX_use_PrivateKey(ctx, key));
    c.EVP_PKEY_free(key);
}

var session: ?*c.SSL_SESSION = null;

fn keepSession(_: ?*c.SSL, new: ?*c.SSL_SESSION) callconv(.c) c_int {
    c.SSL_SESSION_free(session);
    session = new;
    return 1;
}

fn newConnection(config: *const Config, ctx: *c.SSL_CTX, bio: ?*c.BIO) *c.SSL {
    const ssl = c.SSL_new(ctx) orelse fatal("no connection", .{});
    check(c.SSL_set_min_proto_version(ssl, version(config.min)));
    check(c.SSL_set_max_proto_version(ssl, version(config.max)));
    c.SSL_set_bio(ssl, bio orelse fatal("no BIO", .{}), bio);
    return ssl;
}

fn version(number: u8) u16 {
    return switch (number) {
        12 => c.TLS1_2_VERSION,
        13 => c.TLS1_3_VERSION,
        else => fatal("versions are 12 and 13", .{}),
    };
}

fn describe(ssl: *c.SSL) void {
    const group = c.SSL_get_group_name(c.SSL_get_group_id(ssl));
    var protocol: [*c]const u8 = null;
    var length: c_uint = 0;
    c.SSL_get0_alpn_selected(ssl, &protocol, &length);
    const peer = c.SSL_get_peer_certificate(ssl);
    defer c.X509_free(peer);
    const no_text: [*c]const u8 = "";
    _ = c.printf(
        "version=%x cipher=%s group=%s resumed=%d hrr=%d alpn=%.*s peer-certificate=%d\n",
        @as(c_int, c.SSL_version(ssl)),
        c.SSL_CIPHER_get_name(c.SSL_get_current_cipher(ssl)),
        if (group == null) no_text else group,
        c.SSL_session_reused(ssl),
        c.SSL_used_hello_retry_request(ssl),
        @as(c_int, @intCast(length)),
        if (length == 0) no_text else protocol,
        @as(c_int, @intFromBool(peer != null)),
    );
    _ = c.fflush(null);
}

fn writeAll(ssl: *c.SSL, bytes: []const u8) bool {
    var rest = bytes;
    while (rest.len != 0) {
        const sent = c.SSL_write(ssl, rest.ptr, @intCast(@min(rest.len, 1 << 20)));
        if (sent <= 0) return false;
        rest = rest[@intCast(sent)..];
    }
    return true;
}

const Serve = struct {
    config: *const Config,
    ctx: *c.SSL_CTX,
    stream: core_io.os_driver.TcpStream,

    fn run(serve: Serve) void {
        var stream = serve.stream;
        stream.setTimeouts(20_000, 20_000);
        const fd = stream.stream.socket.handle;
        const ssl = newConnection(serve.config, serve.ctx, c.BIO_new_socket(fd, c.BIO_NOCLOSE));
        defer stream.close(blocking_io);
        c.SSL_set_accept_state(ssl);
        if (c.SSL_do_handshake(ssl) == 1) {
            describe(ssl);
            serve.respond(ssl);
        } else {
            report(.handshake, ssl);
        }
        c.ERR_clear_error();
        c.SSL_free(ssl);
        // Unread data would turn our close into a reset, which can overtake
        // the alert.
        stream.setTimeouts(1000, 1000);
        _ = c.shutdown(fd, c.SHUT_WR);
        var rest: [4096]u8 = undefined;
        while (c.recv(fd, &rest, rest.len, 0) > 0) {}
    }

    fn respond(serve: Serve, ssl: *c.SSL) void {
        // After the first answer, when libssl has also sent its tickets.
        var update_keys = serve.config.key_update;
        var request: [1 << 16]u8 = undefined;
        var used: usize = 0;
        while (true) {
            const got = c.SSL_read(ssl, request[used..].ptr, @intCast(request.len - used));
            if (got <= 0) {
                if (c.SSL_get_error(ssl, got) == c.SSL_ERROR_ZERO_RETURN) {
                    _ = c.SSL_shutdown(ssl);
                } else report(.data, ssl);
                return;
            }
            if (serve.config.echo != 0) {
                if (!writeAll(ssl, request[0..@intCast(got)])) return;
                if (update_keys and !askForUpdate(ssl)) return;
                update_keys = false;
                continue;
            }
            used += @intCast(got);
            const end = std.mem.find(u8, request[0..used], "\r\n\r\n") orelse std.mem.find(u8, request[0..used], "\n\n") orelse {
                if (used == request.len) used = 0;
                continue;
            };
            const length = bodyLength(request[0..end]);
            used = 0;
            // Test suites expect a short answer in one record.
            var answer: [16384]u8 = @splat('z');
            const head = std.fmt.bufPrint(&answer, "HTTP/1.0 200 OK\r\nContent-Length: {d}\r\n\r\n", .{length}) catch return;
            var left = length;
            var start = head.len;
            while (true) {
                const part = @min(left, answer.len - start);
                if (!writeAll(ssl, answer[0 .. start + part])) return;
                left -= part;
                if (left == 0) break;
                @memset(answer[0..start], 'z');
                start = 0;
            }
            if (update_keys and !askForUpdate(ssl)) return;
            update_keys = false;
        }
    }

    /// Without an update the connection ends, which the client notices.
    fn askForUpdate(ssl: *c.SSL) bool {
        if (c.SSL_key_update(ssl, c.SSL_KEY_UPDATE_REQUESTED) == 1) return true;
        std.debug.print("no key update\n", .{});
        c.printErrors();
        return false;
    }

    fn bodyLength(request: []const u8) usize {
        const rest = std.mem.cutPrefix(u8, request, "GET /") orelse return 3;
        const digits = rest[0 .. std.mem.findNone(u8, rest, "0123456789") orelse rest.len];
        return @min(std.fmt.parseInt(usize, digits, 10) catch 3, 1 << 28);
    }
};

/// Every connection has a thread, so blocking calls suffice.
const blocking_io = std.Io.Threaded.global_single_threaded.io();

fn serveForever(config: *const Config, ctx: *c.SSL_CTX) noreturn {
    var listener = core_io.os_driver.TcpListener.bind(blocking_io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = config.port }, 128) catch |err| fatal("cannot listen: {t}", .{err});
    _ = c.printf("listening on %d\n", @as(c_int, listener.bound_addr.port));
    _ = c.fflush(null);
    while (true) {
        const stream = listener.accept(blocking_io) catch |err| fatal("cannot accept: {t}", .{err});
        const thread = std.Thread.spawn(.{}, Serve.run, .{Serve{ .config = config, .ctx = ctx, .stream = stream }}) catch fatal("no thread", .{});
        thread.detach();
    }
}

fn connectOnce(config: *const Config, ctx: *c.SSL_CTX, again: bool) void {
    var buffer: [32]u8 = undefined;
    const address = std.fmt.bufPrintSentinel(&buffer, "127.0.0.1:{d}", .{config.port}, 0) catch unreachable;
    const bio = c.BIO_new_connect(address.ptr) orelse fatal("no memory", .{});
    if (c.BIO_do_connect(bio) != 1) failed(.connect, null, "cannot connect", .{});
    const ssl = newConnection(config, ctx, bio);
    defer c.SSL_free(ssl);
    tls_ctx.bindPeerIdentity(ssl, config.name, config.ca != null) catch fatal("bad name", .{});
    if (again) check(c.SSL_set_session(ssl, session orelse fatal("no session to resume", .{})));
    c.SSL_set_connect_state(ssl);
    if (c.SSL_do_handshake(ssl) != 1) failed(.handshake, ssl, "handshake failed", .{});
    describe(ssl);
    if (again and c.SSL_session_reused(ssl) != 1) failed(.check, ssl, "the session was not resumed", .{});
    if (config.expect_hrr and !again and c.SSL_used_hello_retry_request(ssl) != 1) failed(.check, ssl, "no HelloRetryRequest", .{});
    if (config.key_update and c.SSL_key_update(ssl, c.SSL_KEY_UPDATE_REQUESTED) != 1) failed(.data, ssl, "no key update", .{});
    var bytes: [16384]u8 = undefined;
    if (config.echo == 0) {
        if (!writeAll(ssl, "GET / HTTP/1.0\r\n\r\n")) failed(.data, ssl, "cannot write", .{});
        var total: usize = 0;
        // s_server closes when it is done, others wait for us.
        while (true) {
            const got = c.SSL_read(ssl, &bytes, bytes.len);
            if (got <= 0) {
                if (c.SSL_get_error(ssl, got) != c.SSL_ERROR_ZERO_RETURN) failed(.data, ssl, "cannot read", .{});
                break;
            }
            total += @intCast(got);
        }
        if (total == 0) failed(.check, ssl, "an empty answer", .{});
    } else {
        var sent: usize = 0;
        while (sent < config.echo) {
            const block = bytes[0..@min(bytes.len, config.echo - sent)];
            for (block, sent..) |*byte, i| byte.* = @truncate(i *% 31 +% (i >> 8));
            if (!writeAll(ssl, block)) failed(.data, ssl, "cannot write", .{});
            var received: usize = 0;
            while (received < block.len) {
                var back: [16384]u8 = undefined;
                const got = c.SSL_read(ssl, &back, @intCast(block.len - received));
                if (got <= 0) failed(.data, ssl, "cannot read", .{});
                if (!std.mem.eql(u8, back[0..@intCast(got)], block[received..][0..@intCast(got)])) failed(.check, ssl, "the echo differs", .{});
                received += @intCast(got);
            }
            sent += block.len;
        }
    }
    if (c.SSL_shutdown(ssl) < 0) failed(.data, ssl, "cannot shut down", .{});
}

pub export fn main(argc: c_int, argv: [*]const [*:0]const u8) c_int {
    c.ignorePipeSignal();
    if (argc < 2) fatal("usage: zig-tls-peer server|client [flags]", .{});
    const role = std.mem.span(argv[1]);
    if (std.mem.eql(u8, role, "oracle")) return @import("oracle.zig").run(argv[2..@intCast(argc)]);
    const config = Config.parse(argv[2..@intCast(argc)]);
    if (std.mem.eql(u8, role, "server")) serveForever(&config, setUp(&config, true));
    if (!std.mem.eql(u8, role, "client")) fatal("not a role: {s}", .{role});
    const ctx = setUp(&config, false);
    connectOnce(&config, ctx, false);
    if (config.@"resume") connectOnce(&config, ctx, true);
    c.SSL_SESSION_free(session);
    c.SSL_CTX_free(ctx);
    return 0;
}
