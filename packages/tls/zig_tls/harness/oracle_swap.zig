//! Changes one of the server's settings between two connections or in the
//! middle of one, and asks who was let in and as whom.

const std = @import("std");
const c = @import("harness_c");
const oracle = @import("oracle.zig");

const Pair = oracle.Pair;
const Trace = oracle.Trace;
const Version = oracle.Version;
const Files = oracle.Files;

const Roots = enum {
    one,
    two,
    both,

    fn file(roots: Roots) []const u8 {
        return switch (roots) {
            .one => "ca-one.pem",
            .two => "ca-two.pem",
            .both => "ca-both.pem",
        };
    }
};

const Policy = struct {
    second_cert: bool = false,
    roots: Roots = .one,
    verify: enum { none, request, require } = .require,
    context: []const u8 = "first",
    host: []const u8 = "one.test",

    fn verifyMode(policy: *const Policy) c_int {
        return switch (policy.verify) {
            .none => c.SSL_VERIFY_NONE,
            .request => c.SSL_VERIFY_PEER,
            .require => c.SSL_VERIFY_PEER | c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
        };
    }

    fn apply(policy: *const Policy, files: *const Files, ctx: *c.SSL_CTX) void {
        if (!(if (policy.second_cert) &files.server_two else &files.server_one).use(ctx)) oracle.fatal("no server certificate", .{});
        files.trust(ctx, policy.roots.file());
        c.SSL_CTX_set_verify(ctx, policy.verifyMode(), null);
        oracle.check(c.SSL_CTX_set_session_id_context(ctx, policy.context.ptr, policy.context.len));
    }
};

const Change = struct { name: []const u8, from: Policy = .{}, to: Policy };

const changes = [_]Change{
    .{ .name = "nothing", .to = .{} },
    .{ .name = "roots-replaced", .to = .{ .roots = .two } },
    .{ .name = "roots-added", .to = .{ .roots = .both } },
    .{ .name = "roots-removed", .from = .{ .roots = .both }, .to = .{ .roots = .one } },
    .{ .name = "roots-replaced-optional", .from = .{ .verify = .request }, .to = .{ .verify = .request, .roots = .two } },
    .{ .name = "none-to-request", .from = .{ .verify = .none }, .to = .{ .verify = .request } },
    .{ .name = "none-to-require", .from = .{ .verify = .none }, .to = .{ .verify = .require } },
    .{ .name = "request-to-require", .from = .{ .verify = .request }, .to = .{ .verify = .require } },
    .{ .name = "request-to-none", .from = .{ .verify = .request }, .to = .{ .verify = .none } },
    .{ .name = "require-to-request", .from = .{ .verify = .require }, .to = .{ .verify = .request } },
    .{ .name = "require-to-none", .from = .{ .verify = .require }, .to = .{ .verify = .none } },
    .{ .name = "context", .to = .{ .context = "second" } },
    .{ .name = "certificate", .to = .{ .second_cert = true } },
    .{ .name = "host", .to = .{ .host = "two.test" } },
    .{ .name = "everything", .to = .{ .second_cert = true, .roots = .two, .context = "second", .host = "two.test" } },
};

/// How the server gets its new settings.
const Style = enum {
    /// The context itself is changed.
    in_place,
    /// Another context with the same ticket keys takes over.
    another_context,
    /// The server name callback of an unchanged context hands out the new one,
    /// as the product does.
    by_name,
};

const When = enum {
    between,
    after_hello,
    after_hello_resuming,
    after_retry,
    after_retry_resuming,

    fn retries(when: When) bool {
        return when == .after_retry or when == .after_retry_resuming;
    }

    fn resumes(when: When) bool {
        return when != .after_hello and when != .after_retry;
    }
};

const Caller = enum { nobody, one, two };

pub fn run(trace: *Trace, files: *const Files) void {
    for (std.enums.values(Version)) |version| for (std.enums.values(When)) |when| {
        if (version == .tls12 and when.retries()) continue;
        for (std.enums.values(Style)) |style| for (&changes) |*change| for (std.enums.values(Caller)) |caller| {
            if (!trace.begin("swap/{t}/{t}/{t}/{s}/{t}", .{ version, when, style, change.name, caller })) continue;
            one(trace, files, version, when, style, change, caller);
        };
    };
    selection(trace, files);
}

/// Where the server name callback sends every connection.
var current: *c.SSL_CTX = undefined;
var current_policy: *const Policy = undefined;

fn chooseCurrent(ssl: ?*c.SSL, _: [*c]c_int, _: ?*anyopaque) callconv(.c) c_int {
    handOver(ssl.?, current, current_policy);
    return c.SSL_TLSEXT_ERR_OK;
}

fn handOver(ssl: *c.SSL, ctx: *c.SSL_CTX, policy: *const Policy) void {
    _ = c.SSL_set_SSL_CTX(ssl, ctx);
    c.SSL_set_verify(ssl, c.SSL_CTX_get_verify_mode(ctx), c.SSL_CTX_get_verify_callback(ctx));
    oracle.check(c.SSL_set_session_id_context(ssl, policy.context.ptr, policy.context.len));
}

/// The newest ticket the client got.
var session: ?*c.SSL_SESSION = null;

fn keepSession(_: ?*c.SSL, new: ?*c.SSL_SESSION) callconv(.c) c_int {
    c.SSL_SESSION_free(session);
    session = new;
    return 1;
}

fn one(trace: *Trace, files: *const Files, version: Version, when: When, style: Style, change: *const Change, caller: Caller) void {
    const client_ctx = files.clientContext("ca-one.pem");
    defer c.SSL_CTX_free(client_ctx);
    _ = c.SSL_CTX_set_session_cache_mode(client_ctx, c.SSL_SESS_CACHE_CLIENT);
    c.SSL_CTX_sess_set_new_cb(client_ctx, keepSession);
    const identity: ?*const oracle.Identity = switch (caller) {
        .nobody => null,
        .one => &files.client_one,
        .two => &files.client_two,
    };
    if (identity) |id| if (!id.use(client_ctx)) oracle.fatal("no client certificate", .{});
    const groups = if (when.retries()) "X25519:P-384" else "X25519:P-256";
    oracle.check(c.SSL_CTX_set1_groups_list(client_ctx, groups));

    const first = oracle.serverContext();
    defer c.SSL_CTX_free(first);
    const second = oracle.serverContext();
    defer c.SSL_CTX_free(second);
    const listener = oracle.serverContext();
    defer c.SSL_CTX_free(listener);
    change.from.apply(files, first);
    change.to.apply(files, second);
    change.from.apply(files, listener);
    var keys: [48]u8 = undefined;
    oracle.check(c.SSL_CTX_get_tlsext_ticket_keys(first, &keys, keys.len));
    oracle.check(c.SSL_CTX_set_tlsext_ticket_keys(second, &keys, keys.len));
    for ([_]*c.SSL_CTX{ first, second, listener }) |ctx| {
        oracle.check(c.SSL_CTX_set1_groups_list(ctx, if (when.retries()) "P-384" else "X25519:P-256"));
    }
    oracle.check(c.SSL_CTX_set_tlsext_servername_callback(listener, chooseCurrent));
    current = first;
    current_policy = &change.from;
    const entry = if (style == .by_name) listener else first;

    defer {
        c.SSL_SESSION_free(session);
        session = null;
    }
    if (when.resumes()) {
        var pair: Pair = undefined;
        pair.init(client_ctx, entry, version);
        defer pair.deinit();
        oracle.setName(pair.client.ssl, change.from.host);
        pair.handshake();
        report(trace, &pair);
    }
    if (when == .between) switch (style) {
        .in_place => change.to.apply(files, first),
        .another_context, .by_name => {
            current = second;
            current_policy = &change.to;
        },
    };
    var pair: Pair = undefined;
    pair.init(client_ctx, if (when == .between and style == .another_context) second else entry, version);
    defer pair.deinit();
    // The engine borrows the session, so it must outlive the connection.
    const offered = session;
    session = null;
    defer c.SSL_SESSION_free(offered);
    if (when.resumes()) {
        if (offered) |s| oracle.check(c.SSL_set_session(pair.client.ssl, s)) else trace.line("nothing to resume", .{});
    }
    oracle.setName(pair.client.ssl, change.to.host);
    if (when != .between) {
        // The server has answered the first hello.
        pair.client.step();
        pair.server.step();
        switch (style) {
            .in_place => change.to.apply(files, first),
            .another_context => handOver(pair.server.ssl, second, &change.to),
            .by_name => {
                current = second;
                current_policy = &change.to;
            },
        }
    }
    pair.handshake();
    report(trace, &pair);
}

fn report(trace: *Trace, pair: *Pair) void {
    const last = pair.exchange();
    for ([_]oracle.Role{ .client, .server }) |role| {
        const end = pair.side(role);
        oracle.describeOptional(trace, role, "handshake", end.result);
        if (end.done()) {
            oracle.describePeer(trace, role, end);
            oracle.describeOptional(trace, role, "read", if (role == .client) last.client else last.server);
        }
    }
    trace.line("retried={d}", .{c.SSL_used_hello_retry_request(pair.server.ssl)});
}

/// Several certificates at once: which one does each client get?
fn selection(trace: *Trace, files: *const Files) void {
    const Held = enum { p256_rsa, rsa_p256, p384_rsa, rsa_p384, rsa, p384 };
    const suites12 = [_][:0]const u8{
        "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256",
        "ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES128-GCM-SHA256",
        "ECDHE-RSA-AES256-GCM-SHA384",
        "ECDHE-ECDSA-CHACHA20-POLY1305",
    };
    const schemes = [_]struct { name: []const u8, list: []const u16 }{
        .{ .name = "all", .list = &.{ 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501 } },
        .{ .name = "rsa-first", .list = &.{ 0x0804, 0x0401, 0x0403, 0x0503 } },
        .{ .name = "rsa", .list = &.{ 0x0804, 0x0401 } },
        .{ .name = "pkcs1", .list = &.{0x0401} },
        .{ .name = "p256", .list = &.{0x0403} },
        .{ .name = "p384", .list = &.{0x0503} },
    };
    const groups = [_][:0]const u8{ "X25519", "X25519:P-256", "X25519:P-384", "X25519:P-256:P-384" };
    for (std.enums.values(Held)) |held| {
        const server_ctx = oracle.serverContext();
        defer c.SSL_CTX_free(server_ctx);
        const identities: []const *const oracle.Identity = switch (held) {
            .p256_rsa => &.{ &files.server_one, &files.server_rsa },
            .rsa_p256 => &.{ &files.server_rsa, &files.server_one },
            .p384_rsa => &.{ &files.server_p384, &files.server_rsa },
            .rsa_p384 => &.{ &files.server_rsa, &files.server_p384 },
            .rsa => &.{&files.server_rsa},
            .p384 => &.{&files.server_p384},
        };
        for (identities) |identity| if (!identity.use(server_ctx)) oracle.fatal("no server certificate", .{});
        for (std.enums.values(Version)) |version| for (suites12, 0..) |suites, number| {
            if (version == .tls13 and number != 0) continue;
            for (schemes) |accepted| for (groups) |list| {
                if (!trace.begin("select/{t}/{t}/suites-{d}/{s}/{s}", .{ version, held, number, accepted.name, list })) continue;
                const client_ctx = files.clientContext("ca-one.pem");
                defer c.SSL_CTX_free(client_ctx);
                oracle.check(c.SSL_CTX_set_cipher_list(client_ctx, suites));
                oracle.check(c.SSL_CTX_set1_groups_list(client_ctx, list));
                oracle.check(c.SSL_CTX_set_verify_algorithm_prefs(client_ctx, accepted.list.ptr, accepted.list.len));
                var pair: Pair = undefined;
                pair.init(client_ctx, server_ctx, version);
                defer pair.deinit();
                oracle.setName(pair.client.ssl, "one.test");
                pair.handshake();
                report(trace, &pair);
                if (!pair.client.done()) continue;
                const cipher = c.SSL_get_current_cipher(pair.client.ssl);
                trace.line("suite {x} group {d} scheme {x}", .{ c.SSL_CIPHER_get_protocol_id(cipher), c.SSL_get_group_id(pair.client.ssl), c.SSL_get_peer_signature_algorithm(pair.client.ssl) });
            };
        };
    }
}
