//! What a QUIC transport is told, and in which order.

const std = @import("std");
const c = @import("harness_c");
const oracle = @import("oracle.zig");

const Outcome = oracle.Outcome;
const Role = oracle.Role;
const Trace = oracle.Trace;
const gpa = oracle.gpa;

const Level = c.enum_ssl_encryption_level_t;
const levels = 4;

fn levelName(level: Level) []const u8 {
    return switch (level) {
        c.ssl_encryption_initial => "initial",
        c.ssl_encryption_early_data => "early",
        c.ssl_encryption_handshake => "handshake",
        c.ssl_encryption_application => "application",
        else => "unknown",
    };
}

fn messageName(kind: u8) []const u8 {
    return switch (kind) {
        1 => "client_hello",
        2 => "server_hello",
        4 => "ticket",
        8 => "encrypted_extensions",
        11 => "certificate",
        13 => "certificate_request",
        15 => "certificate_verify",
        20 => "finished",
        else => "unknown",
    };
}

const Secret = struct {
    bytes: [48]u8 = @splat(0),
    length: usize = 0,
    suite: u16 = 0,

    fn same(a: *const Secret, b: *const Secret) bool {
        return a.length != 0 and a.suite == b.suite and std.mem.eql(u8, a.bytes[0..a.length], b.bytes[0..b.length]);
    }
};

const End = struct {
    trace: *Trace,
    role: Role,
    ssl: *c.SSL,
    parameters: []const u8,
    /// ngtcp2 sets a server's parameters when the first secret arrives.
    late: bool = false,
    /// Handshake bytes for the peer.
    out: [levels]std.ArrayList(u8) = @splat(.empty),
    /// Of those, how many have been written down.
    named: [levels]usize = @splat(0),
    read_secrets: [levels]Secret = @splat(.{}),
    write_secrets: [levels]Secret = @splat(.{}),
    result: ?Outcome = null,

    fn init(end: *End, trace: *Trace, role: Role, ctx: *c.SSL_CTX) void {
        end.* = .{
            .trace = trace,
            .role = role,
            .ssl = c.SSL_new(ctx) orelse oracle.fatal("no memory", .{}),
            .parameters = if (role == .client) "from the client" else "from the server",
        };
        oracle.check(c.SSL_set_ex_data(end.ssl, 0, end));
        if (role == .client) {
            c.SSL_set_connect_state(end.ssl);
            oracle.setName(end.ssl, "one.test");
        } else c.SSL_set_accept_state(end.ssl);
    }

    fn deinit(end: *End) void {
        c.SSL_free(end.ssl);
        for (&end.out) |*list| list.deinit(gpa);
        c.ERR_clear_error();
    }

    fn of(ssl: ?*c.SSL) *End {
        return @ptrCast(@alignCast(c.SSL_get_ex_data(ssl, 0).?));
    }

    fn setParameters(end: *End) c_int {
        const result = c.SSL_set_quic_transport_params(end.ssl, end.parameters.ptr, end.parameters.len);
        end.trace.line("{t} sets parameters {d}", .{ end.role, result });
        return result;
    }

    fn keep(end: *End, store: *[levels]Secret, what: []const u8, level: Level, cipher: ?*const c.SSL_CIPHER, secret: [*c]const u8, length: usize) c_int {
        if (level >= levels or length > 48) return 0;
        const slot = &store[level];
        end.trace.line("{t} {s} secret {s} suite {x} length {d}{s}", .{ end.role, what, levelName(level), c.SSL_CIPHER_get_protocol_id(cipher), length, if (slot.length != 0) " AGAIN" else "" });
        @memcpy(slot.bytes[0..length], secret[0..length]);
        slot.length = length;
        slot.suite = c.SSL_CIPHER_get_protocol_id(cipher);
        return 1;
    }

    fn setRead(ssl: ?*c.SSL, level: Level, cipher: ?*const c.SSL_CIPHER, secret: [*c]const u8, length: usize) callconv(.c) c_int {
        const end = of(ssl);
        return end.keep(&end.read_secrets, "read", level, cipher, secret, length);
    }

    fn setWrite(ssl: ?*c.SSL, level: Level, cipher: ?*const c.SSL_CIPHER, secret: [*c]const u8, length: usize) callconv(.c) c_int {
        const end = of(ssl);
        if (end.keep(&end.write_secrets, "write", level, cipher, secret, length) != 1) return 0;
        if (!end.late) return 1;
        end.late = false;
        return end.setParameters();
    }

    /// Names the messages that are complete; how they were cut is not compared.
    fn addData(ssl: ?*c.SSL, level: Level, data: [*c]const u8, length: usize) callconv(.c) c_int {
        const end = of(ssl);
        if (level >= levels) return 0;
        const list = &end.out[level];
        list.appendSlice(gpa, data[0..length]) catch return 0;
        while (true) {
            const rest = list.items[end.named[level]..];
            if (rest.len < 4) return 1;
            const total = 4 + @as(usize, std.mem.readInt(u24, rest[1..4], .big));
            if (rest.len < total) return 1;
            end.trace.line("{t} data {s} {s}", .{ end.role, levelName(level), messageName(rest[0]) });
            end.named[level] += total;
        }
    }

    fn flush(ssl: ?*c.SSL) callconv(.c) c_int {
        const end = of(ssl);
        end.trace.line("{t} flush", .{end.role});
        return 1;
    }

    fn sendAlert(ssl: ?*c.SSL, level: Level, alert: u8) callconv(.c) c_int {
        const end = of(ssl);
        end.trace.line("{t} alert {s} {d}", .{ end.role, levelName(level), alert });
        return 1;
    }

    fn provide(end: *End, level: Level, bytes: []const u8) bool {
        const result = c.SSL_provide_quic_data(end.ssl, level, bytes.ptr, bytes.len);
        if (result == 1) return true;
        end.trace.line("{t} takes no {s} data: {f}", .{ end.role, levelName(level), Outcome.of(end.ssl, result) });
        return false;
    }

    fn advance(end: *End) void {
        if (end.result) |result| {
            if (result.result != 1) return;
            const processed = c.SSL_process_quic_post_handshake(end.ssl);
            if (processed != 1) {
                end.result = .of(end.ssl, processed);
                end.trace.line("{t} after the handshake {f}", .{ end.role, end.result.? });
            }
            return;
        }
        const outcome: Outcome = .of(end.ssl, c.SSL_do_handshake(end.ssl));
        if (outcome.code == c.SSL_ERROR_WANT_READ) return;
        end.result = outcome;
        end.trace.line("{t} handshake {f}", .{ end.role, outcome });
    }

    /// Takes what the peer has sent, in pieces of `piece` bytes.
    fn take(end: *End, peer: *End, piece: usize) bool {
        var any = false;
        for (&peer.out, &peer.named, 0..) |*list, *named, level| {
            var rest = list.items;
            while (rest.len != 0) {
                any = true;
                const part = rest[0..@min(piece, rest.len)];
                rest = rest[part.len..];
                if (!end.provide(@intCast(level), part)) break;
                end.advance();
            }
            list.clearRetainingCapacity();
            named.* = 0;
        }
        return any;
    }
};

const method: c.SSL_QUIC_METHOD = .{
    .set_read_secret = End.setRead,
    .set_write_secret = End.setWrite,
    .add_handshake_data = End.addData,
    .flush_flight = End.flush,
    .send_alert = End.sendAlert,
};

fn chooseH3(_: ?*c.SSL, out: [*c][*c]const u8, out_length: [*c]u8, in: [*c]const u8, in_length: c_uint, _: ?*anyopaque) callconv(.c) c_int {
    if (!std.mem.eql(u8, in[0..in_length], "\x02h3")) return c.SSL_TLSEXT_ERR_ALERT_FATAL;
    out.* = in + 1;
    out_length.* = 2;
    return c.SSL_TLSEXT_ERR_OK;
}

var session: ?*c.SSL_SESSION = null;

fn keepSession(_: ?*c.SSL, new: ?*c.SSL_SESSION) callconv(.c) c_int {
    c.SSL_SESSION_free(session);
    session = new;
    return 1;
}

const Setup = struct {
    name: []const u8,
    retry: bool = false,
    resumed: bool = false,
    /// What the server wants of a client certificate.
    verify: enum { nothing, request, require } = .nothing,
    caller: enum { nobody, one, two } = .nobody,
    trusted: bool = true,
    protocol: [:0]const u8 = "\x02h3",
    client_parameters: bool = true,
    server_parameters: enum { early, late, never } = .late,
    piece: usize = std.math.maxInt(usize),
};

const setups = [_]Setup{
    .{ .name = "full" },
    .{ .name = "full-byte-by-byte", .piece = 1 },
    .{ .name = "full-in-pieces", .piece = 100 },
    .{ .name = "parameters-early", .server_parameters = .early },
    .{ .name = "retry", .retry = true },
    .{ .name = "resumed", .resumed = true },
    .{ .name = "resumed-byte-by-byte", .resumed = true, .piece = 1 },
    .{ .name = "resumed-retry", .resumed = true, .retry = true },
    .{ .name = "client-certificate", .verify = .require, .caller = .one },
    .{ .name = "client-certificate-resumed", .verify = .require, .caller = .one, .resumed = true },
    .{ .name = "client-certificate-retry", .verify = .require, .caller = .one, .retry = true },
    .{ .name = "client-certificate-refused", .verify = .require, .caller = .two },
    .{ .name = "client-certificate-missing", .verify = .require },
    .{ .name = "client-certificate-optional", .verify = .request },
    .{ .name = "server-certificate-refused", .trusted = false },
    .{ .name = "no-common-protocol", .protocol = "\x02h4" },
    .{ .name = "no-client-parameters", .client_parameters = false },
    .{ .name = "no-server-parameters", .server_parameters = .never },
};

const Contexts = struct {
    client: *c.SSL_CTX,
    server: *c.SSL_CTX,

    fn init(files: *const oracle.Files, setup: *const Setup) Contexts {
        const contexts: Contexts = .{
            .client = files.clientContext(if (setup.trusted) "ca-one.pem" else "ca-two.pem"),
            .server = oracle.serverContext(),
        };
        for ([_]*c.SSL_CTX{ contexts.client, contexts.server }) |ctx| {
            oracle.check(c.SSL_CTX_set_min_proto_version(ctx, c.TLS1_3_VERSION));
            oracle.check(c.SSL_CTX_set_quic_method(ctx, &method));
        }
        if (!files.server_one.use(contexts.server)) oracle.fatal("no server certificate", .{});
        files.trust(contexts.server, "ca-one.pem");
        switch (setup.verify) {
            .nothing => {}, // as in every new context
            .request => c.SSL_CTX_set_verify(contexts.server, c.SSL_VERIFY_PEER, null),
            .require => c.SSL_CTX_set_verify(contexts.server, c.SSL_VERIFY_PEER | c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT, null),
        }
        oracle.check(c.SSL_CTX_set_session_id_context(contexts.server, "quic", 4));
        c.SSL_CTX_set_alpn_select_cb(contexts.server, chooseH3, null);
        // Without its certificate the client would test something else, on
        // both backends alike.
        const held = switch (setup.caller) {
            .nobody => true,
            .one => files.client_one.use(contexts.client),
            .two => files.client_two.use(contexts.client),
        };
        if (!held) oracle.fatal("no client certificate", .{});
        if (c.SSL_CTX_set_alpn_protos(contexts.client, setup.protocol.ptr, setup.protocol.len) != 0) oracle.fatal("bad protocol", .{});
        _ = c.SSL_CTX_set_session_cache_mode(contexts.client, c.SSL_SESS_CACHE_CLIENT);
        c.SSL_CTX_sess_set_new_cb(contexts.client, keepSession);
        oracle.check(c.SSL_CTX_set1_groups_list(contexts.client, if (setup.retry) "X25519:P-384" else "X25519"));
        oracle.check(c.SSL_CTX_set1_groups_list(contexts.server, if (setup.retry) "P-384" else "X25519"));
        return contexts;
    }

    fn deinit(contexts: *const Contexts) void {
        c.SSL_CTX_free(contexts.client);
        c.SSL_CTX_free(contexts.server);
        c.ERR_clear_error();
    }
};

const Pair = struct {
    client: End,
    server: End,

    fn init(pair: *Pair, trace: *Trace, contexts: *const Contexts, setup: *const Setup) void {
        pair.client.init(trace, .client, contexts.client);
        pair.server.init(trace, .server, contexts.server);
        if (setup.client_parameters) _ = pair.client.setParameters();
        switch (setup.server_parameters) {
            .early => _ = pair.server.setParameters(),
            .late => pair.server.late = true,
            .never => {},
        }
    }

    fn deinit(pair: *Pair) void {
        pair.client.deinit();
        pair.server.deinit();
    }

    fn finish(pair: *Pair, piece: usize) void {
        while (true) {
            const served = pair.server.take(&pair.client, piece);
            const answered = pair.client.take(&pair.server, piece);
            if (!served and !answered) return;
        }
    }

    fn report(pair: *Pair, trace: *Trace) void {
        for ([_]*End{ &pair.client, &pair.server }) |end| {
            if (end.result == null) trace.line("{t} handshake unfinished", .{end.role});
            const peer = c.SSL_get_peer_certificate(end.ssl);
            defer c.X509_free(peer);
            var parameters: [*c]const u8 = null;
            var length: usize = 0;
            c.SSL_get_peer_quic_transport_params(end.ssl, &parameters, &length);
            trace.line("{t} peer={f} verdict={d} resumed={d} parameters={s}", .{
                end.role,
                oracle.Subject{ .x509 = peer },
                c.SSL_get_verify_result(end.ssl),
                c.SSL_session_reused(end.ssl),
                if (length == 0) "" else parameters[0..length],
            });
        }
        for ([_]Level{ c.ssl_encryption_handshake, c.ssl_encryption_application }) |level| {
            trace.line("secrets {s} up={} down={}", .{
                levelName(level),
                pair.client.write_secrets[level].same(&pair.server.read_secrets[level]),
                pair.server.write_secrets[level].same(&pair.client.read_secrets[level]),
            });
        }
    }
};

pub fn run(trace: *Trace, files: *const oracle.Files) void {
    for (&setups) |*setup| {
        if (!trace.begin("quic/{s}", .{setup.name})) continue;
        const contexts: Contexts = .init(files, setup);
        defer contexts.deinit();
        defer {
            c.SSL_SESSION_free(session);
            session = null;
        }
        if (setup.resumed) {
            var pair: Pair = undefined;
            pair.init(trace, &contexts, setup);
            defer pair.deinit();
            pair.client.advance();
            pair.finish(std.math.maxInt(usize));
            trace.line("again, with a session: {}", .{session != null});
        }
        const offered = session;
        session = null;
        defer c.SSL_SESSION_free(offered);
        var pair: Pair = undefined;
        pair.init(trace, &contexts, setup);
        defer pair.deinit();
        if (offered) |s| oracle.check(c.SSL_set_session(pair.client.ssl, s));
        pair.client.advance();
        pair.finish(setup.piece);
        pair.report(trace);
    }
    for (std.enums.values(Role)) |role| for (std.enums.values(Stage)) |stage| for (std.enums.values(Wrong)) |wrong| {
        if (!trace.begin("quic/{t}/{t}/{t}", .{ role, stage, wrong })) continue;
        misuse(trace, files, role, stage, wrong);
    };
}

/// When the wrong data arrives.
const Stage = enum { start, handshake, connected };

const Wrong = enum {
    initial_level,
    early_level,
    handshake_level,
    application_level,
    unknown_message,
    key_update,
    finished_again,
    long_message,
    long_flight,
    longest_flight,
    leftover,
};

fn misuse(trace: *Trace, files: *const oracle.Files, role: Role, stage: Stage, wrong: Wrong) void {
    const setup: Setup = .{ .name = "" };
    const contexts: Contexts = .init(files, &setup);
    defer contexts.deinit();
    defer {
        c.SSL_SESSION_free(session);
        session = null;
    }
    var pair: Pair = undefined;
    pair.init(trace, &contexts, &setup);
    defer pair.deinit();
    const end = if (role == .client) &pair.client else &pair.server;
    pair.client.advance();
    switch (stage) {
        .start => {},
        .handshake => {
            _ = pair.server.take(&pair.client, unlimited);
            // The client has read the server's hello but not the rest.
            if (role == .client) {
                _ = pair.client.provide(c.ssl_encryption_initial, pair.server.out[c.ssl_encryption_initial].items);
                pair.client.advance();
            }
        },
        .connected => pair.finish(unlimited),
    }
    trace.line("wrong", .{});
    const level: Level = switch (stage) {
        .start => c.ssl_encryption_initial,
        .handshake => c.ssl_encryption_handshake,
        .connected => c.ssl_encryption_application,
    };
    // The header of a message that is not due, without its body.
    const head = "\x0b\x00\x00\x10";
    var long: [140_000]u8 = @splat(0);
    const accepted = switch (wrong) {
        .initial_level => end.provide(c.ssl_encryption_initial, head),
        .early_level => end.provide(c.ssl_encryption_early_data, head),
        .handshake_level => end.provide(c.ssl_encryption_handshake, head),
        .application_level => end.provide(c.ssl_encryption_application, head),
        .unknown_message => end.provide(level, "\xfe\x00\x00\x00"),
        .key_update => end.provide(level, "\x18\x00\x00\x01\x00"),
        .finished_again => end.provide(level, "\x14\x00\x00\x20" ++ @as([32]u8, @splat(0))),
        .long_message => end.provide(level, "\x0b\xff\xff\xff"),
        .long_flight => end.provide(level, long[0..16_385]),
        .longest_flight => end.provide(level, &long),
        .leftover => blk: {
            if (stage == .connected) break :blk end.provide(level, "\x04\x00");
            // More than the message that ends the level.
            const peer = if (role == .client) &pair.server else &pair.client;
            const at: Level = if (stage == .start) c.ssl_encryption_initial else c.ssl_encryption_handshake;
            if (role == .client and stage == .start) _ = pair.server.take(&pair.client, unlimited);
            // The client answers with its Finished.
            if (role == .server and stage == .handshake) _ = pair.client.take(&pair.server, unlimited);
            peer.out[at].appendSlice(gpa, "\x04\x00") catch oracle.fatal("no memory", .{});
            break :blk end.provide(at, peer.out[at].items);
        },
    };
    trace.line("provided {}", .{accepted});
    for (0..2) |_| {
        const result = if (stage == .connected) c.SSL_process_quic_post_handshake(end.ssl) else c.SSL_do_handshake(end.ssl);
        trace.line("{t} goes on {f}", .{ role, Outcome.of(end.ssl, result) });
    }
}

const unlimited = std.math.maxInt(usize);
