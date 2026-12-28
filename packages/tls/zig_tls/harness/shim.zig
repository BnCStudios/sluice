//! The shim that BoringSSL's protocol test runner drives. It uses only the
//! C interface of libssl, so one source tests AWS-LC and the Zig engine.
//! The runner reads exit status 89 as "not implemented" and 90 as "failed,
//! whatever was expected". A crash becomes 90 too, or it would pass for the
//! failure that many tests expect.

const std = @import("std");
const c = @import("harness_c");
const tls_ctx = @import("tls_ctx");
const Transport = @import("quic.zig").Transport;

const gpa = std.heap.c_allocator;

const Numbers = std.ArrayList(u16);
const Texts = std.ArrayList([:0]const u8);

/// One field per flag, with '-' for '_'. A flag without a field is not
/// implemented.
const Config = struct {
    port: u16 = 0,
    ipv6: bool = false,
    shim_id: u64 = 0,
    server: bool = false,
    resume_count: u32 = 0,
    is_handshaker_supported: bool = false,

    key_file: ?[:0]const u8 = null,
    cert_file: ?[:0]const u8 = null,
    /// The roots of the runner, split by ','. They matter only with
    /// -verify-with-store; otherwise the callback judges certificates.
    trust_cert: ?[:0]const u8 = null,
    /// Not a flag of the runner: leaves certificates to the X509_STORE of the
    /// context, and makes clients insist on a good one.
    verify_with_store: bool = false,
    /// "chain file,key file", one for each kind of key.
    multiple_certs_slot: Texts = .empty,
    signing_prefs: Numbers = .empty,
    verify_prefs: Numbers = .empty,
    curves: Numbers = .empty,
    cipher: ?[:0]const u8 = null,
    tls13_ciphersuites: ?[:0]const u8 = null,
    server_preference: bool = false,
    min_version: u16 = 0,
    max_version: u16 = 0,
    no_tls13: bool = false,
    no_tls12: bool = false,
    no_tls11: bool = false,
    no_tls1: bool = false,
    no_ticket: bool = false,

    host_name: ?[:0]const u8 = null,
    advertise_alpn: ?[:0]const u8 = null,
    select_alpn: ?[:0]const u8 = null,
    decline_alpn: bool = false,
    reject_alpn: bool = false,
    select_empty_alpn: bool = false,
    require_any_client_certificate: bool = false,
    verify_peer: bool = false,
    verify_fail: bool = false,
    /// Answers at once, also with -async: the engine cannot wait for it.
    use_custom_verify_callback: bool = false,
    enforce_rsa_key_usage: bool = false,
    use_client_ca_list: ?[:0]const u8 = null,
    use_early_callback: bool = false,
    fail_early_callback: bool = false,
    /// The library cannot offer 0-RTT, which only the expectations show.
    expect_no_offer_early_data: bool = false,

    async: bool = false,
    partial_write: bool = false,
    implicit_handshake: bool = false,
    handshake_twice: bool = false,
    no_op_extra_handshake: bool = false,
    shim_writes_first: bool = false,
    shim_shuts_down: bool = false,
    check_close_notify: bool = false,
    write_different_record_sizes: bool = false,
    read_with_unfinished_write: bool = false,
    read_size: u32 = 0,
    peek_then_read: bool = false,
    key_update: bool = false,
    send_alert: bool = false,
    resumption_delay: u32 = 0,
    export_keying_material: u32 = 0,
    export_label: ?[:0]const u8 = null,
    export_context: ?[:0]const u8 = null,
    use_export_context: bool = false,
    use_exporter_between_reads: bool = false,

    quic: bool = false,
    quic_transport_params: ?[:0]const u8 = null,
    expect_quic_transport_params: ?[:0]const u8 = null,
    quic_use_legacy_codepoint: u8 = 0,

    handshake_never_done: bool = false,
    expect_server_name: ?[:0]const u8 = null,
    expect_alpn: ?[:0]const u8 = null,
    expect_advertised_alpn: ?[:0]const u8 = null,
    expect_session_miss: bool = false,
    expect_no_session: bool = false,
    expect_session_id: bool = false,
    expect_no_session_id: bool = false,
    expect_ticket_renewal: bool = false,
    expect_extended_master_secret: bool = false,
    expect_version: u16 = 0,
    expect_verify_result: bool = false,
    expect_peer_signature_algorithm: u16 = 0,
    expect_curve_id: u16 = 0,
    expect_cipher: u16 = 0,
    expect_cipher_aes: u16 = 0,
    expect_cipher_no_aes: u16 = 0,
    expect_peer_cert_file: ?[:0]const u8 = null,
    expect_hrr: bool = false,
    expect_no_hrr: bool = false,

    fn set(config: *Config, name: []const u8, arguments: *Arguments) void {
        @setEvalBranchQuota(20_000);
        inline for (@typeInfo(Config).@"struct".field_names) |field| {
            const flag = comptime blk: {
                var text = field[0..field.len].*;
                std.mem.replaceScalar(u8, &text, '_', '-');
                break :blk text;
            };
            if (std.mem.eql(u8, name, &flag)) {
                const target = &@field(config, field);
                switch (@TypeOf(target.*)) {
                    bool => target.* = true,
                    ?[:0]const u8 => target.* = arguments.value(name),
                    Numbers => target.append(gpa, number(u16, arguments.value(name))) catch fatal("out of memory", .{}),
                    Texts => target.append(gpa, arguments.value(name)) catch fatal("out of memory", .{}),
                    else => |T| target.* = number(T, arguments.value(name)),
                }
                return;
            }
        }
        std.debug.print("not implemented: -{s}\n", .{name});
        std.process.exit(89);
    }
};

const Arguments = struct {
    rest: []const [*:0]const u8,
    /// Set while the same flag is applied to a second configuration.
    repeat: ?[:0]const u8 = null,

    fn next(a: *Arguments) ?[:0]const u8 {
        if (a.rest.len == 0) return null;
        defer a.rest = a.rest[1..];
        return std.mem.span(a.rest[0]);
    }

    fn value(a: *Arguments, name: []const u8) [:0]const u8 {
        if (a.repeat) |text| return text;
        a.repeat = a.next() orelse fatal("-{s} needs a value", .{name});
        return a.repeat.?;
    }
};

fn number(comptime T: type, text: []const u8) T {
    return std.fmt.parseInt(T, text, 10) catch fatal("bad number: {s}", .{text});
}

/// Something is wrong with the harness itself, not with the protocol.
fn fatal(comptime format: []const u8, arguments: anytype) noreturn {
    std.debug.print("shim: " ++ format ++ "\n", arguments);
    std.process.exit(90);
}

const Failure = error{Failed};

fn failed(comptime format: []const u8, arguments: anytype) Failure {
    std.debug.print(format ++ "\n", arguments);
    return error.Failed;
}

fn check(result: anytype) void {
    if (result != 1) {
        c.printErrors();
        fatal("setup call failed", .{});
    }
}

/// Everything callbacks need to know about the connection under test.
const State = struct {
    config: *const Config,
    is_resume: bool,
    got_session: ?*c.SSL_SESSION = null,
    hello_seen: bool = false,
    alpn_selected: bool = false,
    verified: bool = false,
    /// `checkConnection` ran, which it does once.
    checked: bool = false,
    throttle: ?*Throttle = null,
};

var state: *State = undefined;
var clock: c.struct_timeval = .{ .tv_sec = 1234, .tv_usec = 1234 };

fn currentTime(_: ?*const c.SSL, out: ?*c.struct_timeval) callconv(.c) void {
    out.?.* = clock;
}

fn onNewSession(ssl: ?*c.SSL, session: ?*c.SSL_SESSION) callconv(.c) c_int {
    _ = ssl;
    c.SSL_SESSION_free(state.got_session);
    state.got_session = session;
    return 1;
}

fn onClientHello(ssl: ?*c.SSL, alert: [*c]c_int, _: ?*anyopaque) callconv(.c) c_int {
    state.hello_seen = true;
    if (state.config.fail_early_callback) {
        alert.* = c.SSL_AD_HANDSHAKE_FAILURE;
        return 0;
    }
    if (state.config.use_early_callback) {
        // Every ClientHello of the runner has this extension.
        var body: [*c]const u8 = null;
        var length: usize = 0;
        if (c.SSL_client_hello_get0_ext(ssl, c.TLSEXT_TYPE_signature_algorithms, &body, &length) == 1 and length == 0) return 0;
    }
    return 1;
}

fn onServerName(ssl: ?*c.SSL, _: [*c]c_int, _: ?*anyopaque) callconv(.c) c_int {
    const name = c.SSL_get_servername(ssl, c.TLSEXT_NAMETYPE_host_name);
    const same = name != null and std.mem.eql(u8, std.mem.span(@as([*:0]const u8, @ptrCast(name))), state.config.expect_server_name.?);
    return if (same) c.SSL_TLSEXT_ERR_OK else c.SSL_TLSEXT_ERR_ALERT_FATAL;
}

fn onAlpn(_: ?*c.SSL, out: [*c][*c]const u8, out_length: [*c]u8, in: [*c]const u8, in_length: c_uint, _: ?*anyopaque) callconv(.c) c_int {
    const config = state.config;
    if (state.alpn_selected) fatal("protocol selected twice", .{});
    state.alpn_selected = true;
    if (config.decline_alpn) return c.SSL_TLSEXT_ERR_NOACK;
    if (config.reject_alpn) return c.SSL_TLSEXT_ERR_ALERT_FATAL;
    if (config.expect_advertised_alpn) |expected| {
        if (!std.mem.eql(u8, expected, in[0..in_length])) fatal("wrong protocol list", .{});
    }
    const choice = config.select_alpn orelse "";
    out.* = choice.ptr;
    out_length.* = @intCast(choice.len);
    return c.SSL_TLSEXT_ERR_OK;
}

fn onVerify(store_ctx: ?*c.X509_STORE_CTX, _: ?*anyopaque) callconv(.c) c_int {
    if (state.verified) fatal("certificate verified twice", .{});
    state.verified = true;
    if (!state.config.verify_fail) {
        c.X509_STORE_CTX_set_error(store_ctx, c.X509_V_OK);
        return 1;
    }
    c.X509_STORE_CTX_set_error(store_ctx, c.X509_V_ERR_APPLICATION_VERIFICATION);
    return 0;
}

fn onCustomVerify(_: ?*c.SSL, _: [*c]u8) callconv(.c) c.enum_ssl_verify_result_t {
    if (state.verified) fatal("certificate verified twice", .{});
    state.verified = true;
    return if (state.config.verify_fail) c.ssl_verify_invalid else c.ssl_verify_ok;
}

/// A filter that lets through only as many bytes as it was granted, to stop
/// the library at every possible point.
const Throttle = struct {
    reads: usize = 0,
    writes: usize = 0,

    var method: ?*c.BIO_METHOD = null;

    fn push(inner: *c.BIO) *c.BIO {
        if (method == null) {
            method = c.BIO_meth_new(c.BIO_get_new_index() | c.BIO_TYPE_FILTER, "throttle");
            check(c.BIO_meth_set_write(method, write));
            check(c.BIO_meth_set_read(method, read));
            check(c.BIO_meth_set_ctrl(method, control));
        }
        const bio = c.BIO_new(method) orelse fatal("no memory", .{});
        const throttle = gpa.create(Throttle) catch fatal("no memory", .{});
        throttle.* = .{};
        c.BIO_set_data(bio, throttle);
        c.BIO_set_init(bio, 1);
        state.throttle = throttle;
        return c.BIO_push(bio, inner).?;
    }

    fn of(bio: ?*c.BIO) *Throttle {
        return @ptrCast(@alignCast(c.BIO_get_data(bio).?));
    }

    fn write(bio: ?*c.BIO, bytes: [*c]const u8, length: c_int) callconv(.c) c_int {
        c.BIO_clear_retry_flags(bio);
        const count = @min(of(bio).writes, @as(usize, @intCast(length)));
        if (count == 0) {
            c.BIO_set_retry_write(bio);
            return -1;
        }
        const sent = c.BIO_write(c.BIO_next(bio), bytes, @intCast(count));
        if (sent <= 0) c.BIO_copy_next_retry(bio) else of(bio).writes -= @intCast(sent);
        return sent;
    }

    fn read(bio: ?*c.BIO, bytes: [*c]u8, length: c_int) callconv(.c) c_int {
        c.BIO_clear_retry_flags(bio);
        const count = @min(of(bio).reads, @as(usize, @intCast(length)));
        if (count == 0) {
            c.BIO_set_retry_read(bio);
            return -1;
        }
        const received = c.BIO_read(c.BIO_next(bio), bytes, @intCast(count));
        if (received <= 0) c.BIO_copy_next_retry(bio) else of(bio).reads -= @intCast(received);
        return received;
    }

    fn control(bio: ?*c.BIO, command: c_int, value: c_long, ptr: ?*anyopaque) callconv(.c) c_long {
        return c.BIO_ctrl(c.BIO_next(bio), command, value, ptr);
    }
};

/// True when the call should be made again, after granting it one more byte.
fn again(ssl: *c.SSL, result: c_int) bool {
    const throttle = state.throttle orelse return false;
    if (result >= 0) return false;
    switch (c.SSL_get_error(ssl, result)) {
        c.SSL_ERROR_WANT_READ => throttle.reads += 1,
        c.SSL_ERROR_WANT_WRITE => throttle.writes += 1,
        else => return false,
    }
    return true;
}

/// A failed call must fail the same way when repeated.
fn repeatable(ssl: *c.SSL, comptime call: anytype, arguments: anytype) c_int {
    const result = @call(.auto, call, .{ssl} ++ arguments);
    const kind = c.SSL_get_error(ssl, result);
    const code = c.ERR_peek_error();
    if (kind == c.SSL_ERROR_SSL or kind == c.SSL_ERROR_ZERO_RETURN) {
        const second = @call(.auto, call, .{ssl} ++ arguments);
        if (second != result or c.SSL_get_error(ssl, second) != kind or c.ERR_peek_error() != code) {
            fatal("a repeated call did not replay its error: {d}/{d}/{x}, then {d}/{d}/{x}", .{ result, kind, code, second, c.SSL_get_error(ssl, second), c.ERR_peek_error() });
        }
    }
    return result;
}

/// Looks at the connection as soon as a call has completed the handshake,
/// whichever call that was.
fn observe(ssl: *c.SSL) Failure!void {
    if (state.checked or c.SSL_in_init(ssl) != 0) return;
    state.checked = true;
    try checkConnection(ssl);
}

/// The runner would take some of these for the failure it expects.
fn transportFailed(err: Transport.Error) Failure {
    return switch (err) {
        error.Record => fatal("a QUIC record is cut off, malformed or under other keys", .{}),
        error.Transport => failed("the QUIC transport failed", .{}),
        error.Handshake => error.Failed,
    };
}

fn finishHandshake(ssl: *c.SSL) Failure!void {
    while (true) {
        const result = repeatable(ssl, c.SSL_do_handshake, .{});
        if (Transport.current) |transport| {
            const waiting = result < 0 and c.SSL_get_error(ssl, result) == c.SSL_ERROR_WANT_READ;
            if (transport.unflushed and (waiting or result == 1)) fatal("the library left its flight unflushed", .{});
            if (waiting) {
                if (transport.readHandshake() catch |err| return transportFailed(err)) continue;
                return failed("the stream ended during the handshake", .{});
            }
        } else if (again(ssl, result)) continue;
        if (result != 1) return error.Failed;
        try observe(ssl);
        return if (state.checked) {} else failed("the handshake returned early", .{});
    }
}

fn readSome(ssl: *c.SSL, out: []u8) Failure!c_int {
    if (Transport.current) |transport| {
        const result = transport.read(out) catch |err| return transportFailed(err);
        if (transport.unflushed) fatal("the library left its flight unflushed", .{});
        try observe(ssl);
        return result;
    }
    const length: c_int = @intCast(out.len);
    const result = while (true) {
        const result = if (state.config.peek_then_read)
            repeatable(ssl, c.SSL_peek, .{ out.ptr, length })
        else
            repeatable(ssl, c.SSL_read, .{ out.ptr, length });
        try observe(ssl);
        if (state.config.use_exporter_between_reads) {
            var byte: [1]u8 = undefined;
            if (c.SSL_export_keying_material(ssl, &byte, 1, null, 0, null, 0, 0) != 1) return failed("exporter failed between reads", .{});
        }
        if (!again(ssl, result)) break result;
    };
    if (state.config.peek_then_read and result > 0) {
        const count: usize = @intCast(result);
        const copy = gpa.alloc(u8, count) catch fatal("no memory", .{});
        defer gpa.free(copy);
        if (c.SSL_peek(ssl, copy.ptr, result) != result or !std.mem.eql(u8, copy, out[0..count])) fatal("SSL_peek is not repeatable", .{});
        if (c.SSL_read(ssl, copy.ptr, result) != result or !std.mem.eql(u8, copy, out[0..count])) fatal("SSL_read differs from SSL_peek", .{});
    }
    return result;
}

fn writeAll(ssl: *c.SSL, bytes: []const u8) Failure!void {
    var rest = bytes;
    while (true) {
        const result = if (Transport.current) |transport| transport.write(rest) else c.SSL_write(ssl, rest.ptr, @intCast(rest.len));
        try observe(ssl);
        if (result > 0) rest = rest[@intCast(result)..];
        if (again(ssl, result) or (result > 0 and rest.len != 0)) continue;
        return if (result < 0 or rest.len != 0) failed("SSL_write returned {d}", .{result}) else {};
    }
}

fn shutDown(ssl: *c.SSL) c_int {
    while (true) {
        const result = c.SSL_shutdown(ssl);
        if (!again(ssl, result)) return result;
    }
}

fn loadCertificates(path: [:0]const u8, leaf: *?*c.X509, chain: *?*c.struct_stack_st_X509) void {
    const bio = c.BIO_new_file(path.ptr, "r") orelse fatal("cannot open {s}", .{path});
    defer _ = c.BIO_free(bio);
    leaf.* = c.PEM_read_bio_X509(bio, null, null, null) orelse fatal("no certificate in {s}", .{path});
    chain.* = c.sk_X509_new_null();
    while (c.PEM_read_bio_X509(bio, null, null, null)) |x509| {
        if (c.sk_X509_push(chain.*, x509) == 0) fatal("no memory", .{});
    }
    c.ERR_clear_error();
}

fn useCertificate(ctx: *c.SSL_CTX, path: [:0]const u8) void {
    var leaf: ?*c.X509 = null;
    var chain: ?*c.struct_stack_st_X509 = null;
    loadCertificates(path, &leaf, &chain);
    check(c.SSL_CTX_use_certificate(ctx, leaf));
    if (c.sk_X509_num(chain) != 0) check(c.SSL_CTX_set1_chain(ctx, chain));
    c.X509_free(leaf);
    c.sk_X509_pop_free(chain, c.X509_free);
}

fn useKey(ctx: *c.SSL_CTX, path: [:0]const u8) void {
    const bio = c.BIO_new_file(path.ptr, "r") orelse fatal("cannot open {s}", .{path});
    defer _ = c.BIO_free(bio);
    const key = c.PEM_read_bio_PrivateKey(bio, null, null, null) orelse fatal("no key in {s}", .{path});
    check(c.SSL_CTX_use_PrivateKey(ctx, key));
    c.EVP_PKEY_free(key);
}

fn trust(ctx: *c.SSL_CTX, path: [:0]const u8) void {
    var root: ?*c.X509 = null;
    var chain: ?*c.struct_stack_st_X509 = null;
    loadCertificates(path, &root, &chain);
    check(c.X509_STORE_add_cert(c.SSL_CTX_get_cert_store(ctx), root));
    c.X509_free(root);
    c.sk_X509_pop_free(chain, c.X509_free);
}

/// Good chains lead to a root in the store. The runner names the roots of its
/// servers only; the certificate that its clients use most is the default one
/// of the shim. -verify-fail asks for a bad chain, so the store stays empty.
fn fillStore(ctx: *c.SSL_CTX, config: *const Config) void {
    if (config.verify_fail) return;
    if (config.trust_cert) |list| {
        var paths = std.mem.splitScalar(u8, list, ',');
        while (paths.next()) |path| {
            // Empty for a certificate that the runner made for one test.
            if (path.len != 0) trust(ctx, gpa.dupeSentinel(u8, path, 0) catch fatal("no memory", .{}));
        }
    }
    if (config.server) for ([_]?[:0]const u8{ config.cert_file, config.expect_peer_cert_file }) |path| {
        if (path) |file| trust(ctx, file);
    };
}

/// The runner assumes the library's own defaults, so whatever the factory
/// chose for the product is taken back.
fn newContext(server: bool) *c.SSL_CTX {
    const raw = if (server)
        tls_ctx.createServerCtx(.{ .min_version = .tls1_2 })
    else
        tls_ctx.createClientCtx(.{
            .min_version = .tls1_2,
            .verify_peer = false,
            .insecure_skip_verify = true,
            .use_default_verify_paths = false,
        });
    const ctx: *c.SSL_CTX = @ptrCast(raw catch |err| fatal("no context: {t}", .{err}));
    check(c.SSL_CTX_set_min_proto_version(ctx, 0));
    check(c.SSL_CTX_set1_groups(ctx, null, 0));
    _ = c.SSL_CTX_clear_options(ctx, c.SSL_OP_CIPHER_SERVER_PREFERENCE);
    _ = c.SSL_CTX_clear_mode(ctx, c.SSL_MODE_ENABLE_PARTIAL_WRITE);
    return ctx;
}

fn setUpContext(config: *const Config, old: ?*c.SSL_CTX) *c.SSL_CTX {
    const ctx = newContext(config.server);
    check(c.SSL_CTX_set_cipher_list(ctx, if (config.cipher) |list| list.ptr else "ALL"));
    if (config.cipher != null or config.server_preference) _ = c.SSL_CTX_set_options(ctx, c.SSL_OP_CIPHER_SERVER_PREFERENCE);
    if (config.quic) check(c.SSL_CTX_set_quic_method(ctx, &Transport.method));
    if (config.tls13_ciphersuites) |list| check(c.SSL_CTX_set_ciphersuites(ctx, list.ptr));
    _ = c.SSL_CTX_set_session_cache_mode(ctx, c.SSL_SESS_CACHE_BOTH);
    c.SSL_CTX_sess_set_new_cb(ctx, onNewSession);
    c.SSL_CTX_set_current_time_cb(ctx, currentTime);
    c.SSL_CTX_set_client_hello_cb(ctx, onClientHello, null);
    if (config.verify_with_store) {
        fillStore(ctx, config);
    } else if (!config.use_custom_verify_callback) c.SSL_CTX_set_cert_verify_callback(ctx, onVerify, null);
    if (config.expect_server_name != null) _ = c.SSL_CTX_set_tlsext_servername_callback(ctx, onServerName);
    if (config.select_alpn != null or config.decline_alpn or config.reject_alpn or config.select_empty_alpn) {
        c.SSL_CTX_set_alpn_select_cb(ctx, onAlpn, null);
    }
    if (config.verify_prefs.items.len != 0) check(c.SSL_CTX_set_verify_algorithm_prefs(ctx, config.verify_prefs.items.ptr, config.verify_prefs.items.len));
    if (config.signing_prefs.items.len != 0) check(c.SSL_CTX_set_signing_algorithm_prefs(ctx, config.signing_prefs.items.ptr, config.signing_prefs.items.len));
    if (config.use_client_ca_list) |list| setClientCas(ctx, list);
    for (config.multiple_certs_slot.items) |pair| {
        const cut = std.mem.findScalar(u8, pair, ',') orelse fatal("bad certificate slot: {s}", .{pair});
        const cert_file = gpa.dupeSentinel(u8, pair[0..cut], 0) catch fatal("no memory", .{});
        useKey(ctx, pair[cut + 1 ..]);
        useCertificate(ctx, cert_file);
    }
    // The runner always names a default certificate too.
    if (config.multiple_certs_slot.items.len == 0) {
        if (config.cert_file) |path| useCertificate(ctx, path);
        if (config.key_file) |path| useKey(ctx, path);
    }
    if (old) |previous| {
        var keys: [48]u8 = undefined;
        check(c.SSL_CTX_get_tlsext_ticket_keys(previous, &keys, keys.len));
        check(c.SSL_CTX_set_tlsext_ticket_keys(ctx, &keys, keys.len));
    }
    return ctx;
}

fn setClientCas(ctx: *c.SSL_CTX, list: []const u8) void {
    if (list[0] == '<') return c.SSL_CTX_set_client_CA_list(ctx, null);
    const names = c.sk_X509_NAME_new_null();
    var parts = std.mem.splitScalar(u8, list, ',');
    while (parts.next()) |hex| {
        var buffer: [1024]u8 = undefined;
        const der = std.fmt.hexToBytes(&buffer, hex) catch fatal("bad name: {s}", .{hex});
        var next: [*c]const u8 = der.ptr;
        const name = c.d2i_X509_NAME(null, &next, @intCast(der.len)) orelse fatal("bad name: {s}", .{hex});
        if (c.sk_X509_NAME_push(names, name) == 0) fatal("no memory", .{});
    }
    c.SSL_CTX_set_client_CA_list(ctx, names);
}

fn setUpConnection(config: *const Config, ctx: *c.SSL_CTX, offered: ?*c.SSL_SESSION) *c.SSL {
    const ssl = c.SSL_new(ctx) orelse fatal("no connection", .{});
    if (config.verify_peer or (config.verify_with_store and !config.server and !config.verify_fail)) {
        c.SSL_set_verify(ssl, c.SSL_VERIFY_PEER, null);
    } else if (config.require_any_client_certificate) {
        c.SSL_set_verify(ssl, c.SSL_VERIFY_PEER | c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT, null);
    }
    if (config.use_custom_verify_callback and !config.verify_with_store) c.SSL_set_custom_verify(ssl, c.SSL_get_verify_mode(ssl), onCustomVerify);
    if (config.enforce_rsa_key_usage) c.SSL_set_enforce_rsa_key_usage(ssl, 1);
    if (config.partial_write) _ = c.SSL_set_mode(ssl, c.SSL_MODE_ENABLE_PARTIAL_WRITE);
    var options: u32 = 0;
    if (config.no_tls13) options |= c.SSL_OP_NO_TLSv1_3;
    if (config.no_tls12) options |= c.SSL_OP_NO_TLSv1_2;
    if (config.no_tls11) options |= c.SSL_OP_NO_TLSv1_1;
    if (config.no_tls1) options |= c.SSL_OP_NO_TLSv1;
    if (config.no_ticket) options |= c.SSL_OP_NO_TICKET;
    _ = c.SSL_set_options(ssl, options);
    if (config.min_version != 0) check(c.SSL_set_min_proto_version(ssl, config.min_version));
    if (config.max_version != 0) {
        if (c.SSL_set_max_proto_version(ssl, config.max_version) != 1) {
            std.debug.print("not implemented: version {x}\n", .{config.max_version});
            std.process.exit(89);
        }
    }
    if (config.quic_use_legacy_codepoint != 0) {
        std.debug.print("not implemented: the extension number of QUIC drafts\n", .{});
        std.process.exit(89);
    }
    if (config.quic_transport_params) |text| {
        const bytes = fromBase64(text);
        check(c.SSL_set_quic_transport_params(ssl, bytes.ptr, bytes.len));
    }
    if (config.host_name) |name| check(c.SSL_set_tlsext_host_name(ssl, name.ptr));
    if (config.advertise_alpn) |list| {
        if (c.SSL_set_alpn_protos(ssl, list.ptr, list.len) != 0) fatal("bad protocol list", .{});
    }
    if (config.curves.items.len != 0) {
        var names: std.ArrayList(u8) = .empty;
        for (config.curves.items) |curve| {
            const name = c.SSL_get_group_name(curve);
            if (name == null) fatal("unknown group {d}", .{curve});
            if (names.items.len != 0) names.append(gpa, ':') catch fatal("no memory", .{});
            names.appendSlice(gpa, std.mem.span(@as([*:0]const u8, @ptrCast(name)))) catch fatal("no memory", .{});
        }
        names.append(gpa, 0) catch fatal("no memory", .{});
        if (c.SSL_set1_groups_list(ssl, names.items.ptr) != 1) {
            std.debug.print("not implemented: groups {s}\n", .{names.items});
            std.process.exit(89);
        }
    }
    if (!config.check_close_notify) c.SSL_set_quiet_shutdown(ssl, 1);
    if (offered) |session| {
        if (!config.server) check(c.SSL_set_session(ssl, session));
    }
    if (config.server) c.SSL_set_accept_state(ssl) else c.SSL_set_connect_state(ssl);
    return ssl;
}

fn fromBase64(text: []const u8) []u8 {
    const decoder = std.base64.standard.Decoder;
    const bytes = gpa.alloc(u8, decoder.calcSizeForSlice(text) catch fatal("bad base64", .{})) catch fatal("no memory", .{});
    decoder.decode(bytes, text) catch fatal("bad base64", .{});
    return bytes;
}

fn connectToRunner(config: *const Config) c_int {
    var buffer: [32]u8 = undefined;
    const host = if (config.ipv6) "[::1]" else "127.0.0.1";
    const address = std.fmt.bufPrintSentinel(&buffer, "{s}:{d}", .{ host, config.port }, 0) catch unreachable;
    const bio = c.BIO_new_connect(address.ptr) orelse fatal("no memory", .{});
    defer _ = c.BIO_free(bio);
    if (c.BIO_do_connect(bio) != 1) fatal("cannot connect to the runner", .{});
    var fd: c_int = -1;
    if (c.BIO_get_fd(bio, &fd) < 0) fatal("no socket", .{});
    // The connection outlives this BIO, see drainAndClose.
    _ = c.BIO_set_close(bio, c.BIO_NOCLOSE);
    const one: c_int = 1;
    _ = c.setsockopt(fd, c.IPPROTO_TCP, c.TCP_NODELAY, &one, @sizeOf(c_int));
    return fd;
}

/// Leaves nothing unread, so that closing does not reset the connection under
/// data the runner has yet to read.
fn drainAndClose(fd: c_int) void {
    _ = c.shutdown(fd, c.SHUT_WR);
    var buffer: [1024]u8 = undefined;
    while (c.recv(fd, &buffer, buffer.len, 0) > 0) {}
    _ = c.close(fd);
}

fn checkConnection(ssl: *c.SSL) Failure!void {
    const config = state.config;
    const tls13 = c.SSL_version(ssl) == c.TLS1_3_VERSION;
    if (config.handshake_never_done) fatal("the handshake completed", .{});
    if (config.expect_version != 0 and c.SSL_version(ssl) != config.expect_version) {
        return failed("version is {x}", .{c.SSL_version(ssl)});
    }
    const reused = c.SSL_session_reused(ssl) != 0;
    if (reused != (state.is_resume and !config.expect_session_miss)) return failed("session reused: {}", .{reused});
    if (!config.server and !tls13) {
        const expected = !config.expect_no_session and (!reused or config.expect_ticket_renewal);
        if (expected != (state.got_session != null)) return failed("new session: {}", .{!expected});
    }
    if (!state.is_resume) {
        if (config.expect_session_id and state.got_session == null) return failed("session was not cached on the server", .{});
        if (config.expect_no_session_id and state.got_session != null) return failed("session was cached on the server", .{});
    }
    if (config.server and !state.hello_seen) return failed("ClientHello callback was not called", .{});
    if (config.expect_server_name) |expected| {
        const name = c.SSL_get_servername(ssl, c.TLSEXT_NAMETYPE_host_name);
        if (name == null or !std.mem.eql(u8, std.mem.span(@as([*:0]const u8, @ptrCast(name))), expected)) return failed("wrong server name", .{});
    }
    var protocol: [*c]const u8 = null;
    var protocol_length: c_uint = 0;
    c.SSL_get0_alpn_selected(ssl, &protocol, &protocol_length);
    const got: []const u8 = if (protocol_length == 0) "" else protocol[0..protocol_length];
    const wanted = (if (config.server) config.select_alpn else config.expect_alpn) orelse "";
    if (!std.mem.eql(u8, got, wanted)) return failed("wrong protocol: {s}", .{got});
    if (config.expect_quic_transport_params) |text| {
        var ptr: [*c]const u8 = null;
        var length: usize = 0;
        c.SSL_get_peer_quic_transport_params(ssl, &ptr, &length);
        const parameters: []const u8 = if (length == 0) "" else ptr[0..length];
        if (!std.mem.eql(u8, parameters, fromBase64(text))) return failed("wrong transport parameters", .{});
    }
    if (config.expect_verify_result) {
        const failure: c_long = if (config.verify_with_store) c.X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT else c.X509_V_ERR_APPLICATION_VERIFICATION;
        if (c.SSL_get_verify_result(ssl) != if (config.verify_fail) failure else c.X509_V_OK) return failed("verify result {d}", .{c.SSL_get_verify_result(ssl)});
    }
    if (config.expect_extended_master_secret and c.SSL_get_extms_support(ssl) != 1) return failed("no extended master secret", .{});
    const scheme = c.SSL_get_peer_signature_algorithm(ssl);
    if (config.expect_peer_signature_algorithm != 0 and scheme != config.expect_peer_signature_algorithm) return failed("signature scheme {x}", .{scheme});
    if (config.expect_curve_id != 0 and c.SSL_get_group_id(ssl) != config.expect_curve_id) return failed("group {x}", .{c.SSL_get_group_id(ssl)});
    const cipher = c.SSL_CIPHER_get_protocol_id(c.SSL_get_current_cipher(ssl) orelse return failed("no cipher", .{}));
    const by_hardware = if (c.EVP_has_aes_hardware() == 1) config.expect_cipher_aes else config.expect_cipher_no_aes;
    for ([_]u16{ config.expect_cipher, by_hardware }) |expected| {
        if (expected != 0 and cipher != expected) return failed("cipher {x}", .{cipher});
    }
    const hrr = c.SSL_used_hello_retry_request(ssl) != 0;
    if ((config.expect_hrr and !hrr) or (config.expect_no_hrr and hrr)) return failed("HelloRetryRequest: {}", .{hrr});
    const peer = c.SSL_get_peer_certificate(ssl);
    defer c.X509_free(peer);
    if (peer == null and (!config.server or config.require_any_client_certificate)) return failed("no peer certificate", .{});
    if (config.expect_peer_cert_file) |path| {
        var leaf: ?*c.X509 = null;
        var chain: ?*c.struct_stack_st_X509 = null;
        loadCertificates(path, &leaf, &chain);
        defer c.X509_free(leaf);
        defer c.sk_X509_pop_free(chain, c.X509_free);
        if (peer == null or c.X509_cmp(peer, leaf) != 0) return failed("wrong peer certificate", .{});
    }
}

fn exchange(ssl: *c.SSL) Failure!void {
    const config = state.config;
    if (!config.implicit_handshake) {
        try finishHandshake(ssl);
        if (config.handshake_twice) try finishHandshake(ssl);
        if (config.no_op_extra_handshake and c.SSL_do_handshake(ssl) != 1) return failed("a second handshake was not a no-op", .{});
    }
    if (config.export_keying_material != 0) {
        const out = gpa.alloc(u8, config.export_keying_material) catch fatal("no memory", .{});
        defer gpa.free(out);
        const label = config.export_label orelse "";
        const context = config.export_context orelse "";
        if (c.SSL_export_keying_material(ssl, out.ptr, out.len, label.ptr, label.len, context.ptr, context.len, @intFromBool(config.use_export_context)) != 1) return failed("failed to export keying material", .{});
        try writeAll(ssl, out);
    }
    if (config.send_alert) {
        while (true) {
            const result = c.SSL_send_fatal_alert(ssl, c.SSL_AD_DECOMPRESSION_FAILURE);
            if (again(ssl, result)) continue;
            return if (result < 0) error.Failed else {};
        }
    }
    if (config.write_different_record_sizes) {
        const bytes: [32769]u8 = @splat(0x42);
        for ([_]usize{ 0, 1, 255, 256, 257, 16383, 16384, 16385, 32767, 32768, 32769 }) |length| try writeAll(ssl, bytes[0..length]);
    } else {
        const greeting = "hello";
        var unfinished = false;
        if (config.read_with_unfinished_write) {
            const throttle = state.throttle orelse fatal("-read-with-unfinished-write needs -async", .{});
            throttle.writes += 1;
            const result = c.SSL_write(ssl, greeting, greeting.len);
            if (c.SSL_get_error(ssl, result) != c.SSL_ERROR_WANT_WRITE) return failed("the write finished", .{});
            unfinished = true;
        } else if (config.shim_writes_first) try writeAll(ssl, greeting);
        if (!config.shim_shuts_down) try echo(ssl, if (unfinished) greeting else null);
    }
    if (!config.server and c.SSL_version(ssl) == c.TLS1_3_VERSION) {
        const expected = !config.expect_no_session and !config.shim_shuts_down;
        if (expected != (state.got_session != null)) return failed("new TLS 1.3 session: {}", .{!expected});
    }
    var result = shutDown(ssl);
    if (config.shim_shuts_down and config.check_close_notify) {
        // Ours goes out first, then the peer's comes in.
        if (result != 0) return failed("Unexpected SSL_shutdown result: {d} != 0", .{result});
        result = shutDown(ssl);
    }
    if (result != 1) return failed("Unexpected SSL_shutdown result: {d} != 1", .{result});
}

/// Sends everything back inverted until the peer closes.
fn echo(ssl: *c.SSL, unfinished: ?[]const u8) Failure!void {
    const config = state.config;
    // Small, so that a record takes several reads.
    const buffer = gpa.alloc(u8, if (config.read_size != 0) config.read_size else 512) catch fatal("no memory", .{});
    defer gpa.free(buffer);
    var left = unfinished;
    while (true) {
        const result = try readSome(ssl, buffer);
        const kind = c.SSL_get_error(ssl, result);
        const code = c.ERR_peek_error();
        const cut_off = kind == c.SSL_ERROR_SSL and c.ERR_GET_LIB(code) == c.ERR_LIB_SSL and c.ERR_GET_REASON(code) == c.SSL_R_UNEXPECTED_EOF_WHILE_READING;
        if (kind == c.SSL_ERROR_ZERO_RETURN or (result == 0 and kind == c.SSL_ERROR_SYSCALL) or cut_off) {
            return if (result != 0) failed("the end of the stream returned {d}", .{result}) else {};
        }
        if (kind != c.SSL_ERROR_NONE) return if (result > 0) failed("data with error {d}", .{kind}) else error.Failed;
        if (result <= 0) return failed("no data without an error", .{});
        if (c.SSL_in_init(ssl) != 0) return failed("data before the handshake finished", .{});
        if (left) |bytes| try writeAll(ssl, bytes);
        left = null;
        if (config.key_update and c.SSL_key_update(ssl, c.SSL_KEY_UPDATE_NOT_REQUESTED) != 1) return failed("SSL_key_update failed", .{});
        const data = buffer[0..@intCast(result)];
        for (data) |*byte| byte.* ^= 0xff;
        try writeAll(ssl, data);
    }
}

fn runConnection(config: *const Config, ctx: *c.SSL_CTX, is_resume: bool, offered: ?*c.SSL_SESSION) Failure!?*c.SSL_SESSION {
    var current: State = .{ .config = config, .is_resume = is_resume };
    state = &current;
    const ssl = setUpConnection(config, ctx, offered);
    const fd = connectToRunner(config);
    defer drainAndClose(fd);
    defer c.SSL_free(ssl);
    var bio = c.BIO_new_socket(fd, c.BIO_NOCLOSE) orelse fatal("no memory", .{});
    var id: [8]u8 = undefined;
    std.mem.writeInt(u64, &id, config.shim_id, .little);
    check(c.BIO_write_all(bio, &id, id.len));
    var transport: Transport = .{ .ssl = ssl, .bio = bio };
    Transport.current = if (config.quic) &transport else null;
    defer Transport.current = null;
    if (config.quic) {
        defer transport.deinit();
        defer _ = c.BIO_free(bio);
        try exchangeOrReport(ssl);
        return current.got_session;
    }
    if (config.async) bio = Throttle.push(bio);
    c.SSL_set_bio(ssl, bio, bio);
    try exchangeOrReport(ssl);
    return current.got_session;
}

fn exchangeOrReport(ssl: *c.SSL) Failure!void {
    exchange(ssl) catch |err| {
        std.debug.print("SSL error: {d}\n", .{c.SSL_get_error(ssl, -1)});
        c.printErrors();
        return err;
    };
    if (!state.checked) return failed("the handshake was never complete", .{});
}

pub export fn main(argc: c_int, argv: [*]const [*:0]const u8) c_int {
    c.ignorePipeSignal();
    c.reportCrashes();
    var first: Config = .{};
    var later: Config = .{};
    var arguments: Arguments = .{ .rest = argv[1..@intCast(argc)] };
    while (arguments.next()) |argument| {
        arguments.repeat = null;
        if (argument.len < 2 or argument[0] != '-') fatal("not a flag: {s}", .{argument});
        var name: []const u8 = argument[1..];
        if (std.mem.cutPrefix(u8, name, "on-shim-")) |rest| name = rest;
        if (std.mem.cutPrefix(u8, name, "on-initial-")) |rest| {
            first.set(rest, &arguments);
        } else if (std.mem.cutPrefix(u8, name, "on-resume-")) |rest| {
            later.set(rest, &arguments);
        } else if (std.mem.cutPrefix(u8, name, "on-retry-")) |rest| {
            // Only a refused 0-RTT attempt is retried.
            var unused: Config = .{};
            unused.set(rest, &arguments);
        } else {
            first.set(name, &arguments);
            later.set(name, &arguments);
        }
    }
    if (first.is_handshaker_supported) {
        _ = c.puts("No");
        return 0;
    }
    // Anything after this line would come from a sanitizer.
    defer std.debug.print("--- DONE ---\n", .{});
    var ctx: ?*c.SSL_CTX = null;
    var session: ?*c.SSL_SESSION = null;
    for (0..first.resume_count + 1) |i| {
        const config = if (i == 0) &first else &later;
        const next = setUpContext(config, ctx);
        c.SSL_CTX_free(ctx);
        ctx = next;
        if (i != 0 and !config.server and session == null) {
            std.debug.print("no session to offer\n", .{});
            return 1;
        }
        const offered = session;
        session = runConnection(config, next, i != 0, offered) catch {
            std.debug.print("connection {d} failed\n", .{i + 1});
            return 1;
        };
        c.SSL_SESSION_free(offered);
        clock.tv_sec += config.resumption_delay;
    }
    c.SSL_SESSION_free(session);
    c.SSL_CTX_free(ctx);
    return 0;
}
