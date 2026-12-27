//! libssl functions that only the test programs need. They are linked into
//! the harness library alone, so the product cannot come to depend on them.

const std = @import("std");
const c = @import("openssl_c");
const zig_tls = @import("zig_tls");
const abi = @import("abi");

const Context = abi.context.Context;
const Ssl = abi.ssl.Ssl;
const SignatureScheme = zig_tls.types.SignatureScheme;

const gpa = std.heap.c_allocator;

comptime {
    abi.exports.exportAll(.{
        .{ "SSL_peek", peek },
        .{ "SSL_key_update", keyUpdate },
        .{ "SSL_export_keying_material", exportKeyingMaterial },
        .{ "SSL_set_quiet_shutdown", setQuietShutdown },
        .{ "SSL_set_min_proto_version", setMinVersion },
        .{ "SSL_set_max_proto_version", setMaxVersion },
        .{ "SSL_CTX_set1_groups", setDefaultGroups },
        .{ "SSL_CTX_clear_mode", contextClearMode },
        .{ "SSL_set_options", setOptions },
        .{ "SSL_get_verify_mode", getVerifyMode },
        .{ "SSL_set_custom_verify", setCustomVerify },
        .{ "SSL_set_enforce_rsa_key_usage", setEnforceRsaKeyUsage },
        .{ "SSL_set_mode", setMode },
        .{ "SSL_set_session", setSession },
        .{ "SSL_SESSION_free", sessionFree },
        .{ "SSL_CTX_sess_set_new_cb", setNewSessionCallback },
        .{ "SSL_CTX_set_current_time_cb", setTimeCallback },
        .{ "SSL_CTX_get_tlsext_ticket_keys", getTicketKeys },
        .{ "SSL_CTX_set_tlsext_ticket_keys", setTicketKeys },
        .{ "SSL_CTX_set_ciphersuites", setCiphersuites },
        .{ "SSL_CTX_set_verify_algorithm_prefs", setVerifySchemes },
        .{ "SSL_CTX_set_signing_algorithm_prefs", setSigningSchemes },
        .{ "SSL_CTX_set_client_CA_list", setClientCaList },
        .{ "SSL_CTX_set_keylog_callback", setKeyLog },
        .{ "SSL_get_peer_signature_algorithm", peerSignatureScheme },
        .{ "SSL_used_hello_retry_request", usedHelloRetryRequest },
        .{ "SSL_get_extms_support", extendedMasterSecret },
        .{ "SSL_CIPHER_get_name", cipherName },
    });
}

/// What an `SSL_SESSION` pointer points to.
const Offer = struct { session: zig_tls.Session, verify_result: c_long, origin: Ssl.Origin };

fn offerFrom(pointer: ?*c.SSL_SESSION) *Offer {
    return @ptrCast(@alignCast(pointer.?));
}

fn reportSession(ssl: *Ssl, session: *const zig_tls.Session) void {
    const callback = ssl.ctx.overrides.new_session orelse return;
    const offer = gpa.create(Offer) catch return;
    offer.* = .{ .session = session.clone(gpa) catch return gpa.destroy(offer), .verify_result = ssl.verify_result, .origin = ssl.origin() };
    if (callback(ssl.handle(), @ptrCast(offer)) != 1) sessionFree(@ptrCast(offer));
}

fn setNewSessionCallback(ctx: ?*c.SSL_CTX, callback: ?*const fn (?*c.SSL, ?*c.SSL_SESSION) callconv(.c) c_int) callconv(.c) void {
    Context.from(ctx).overrides.new_session = callback;
    Context.from(ctx).new_session = if (callback != null) reportSession else null;
}

fn sessionFree(session: ?*c.SSL_SESSION) callconv(.c) void {
    if (session == null) return;
    const offer = offerFrom(session);
    offer.session.free(gpa);
    gpa.destroy(offer);
}

/// The caller keeps `session` alive until the connection is freed.
fn setSession(ssl: ?*c.SSL, session: ?*c.SSL_SESSION) callconv(.c) c_int {
    const offer = offerFrom(session);
    Ssl.from(ssl).offered_session = &offer.session;
    Ssl.from(ssl).ticket_verify_result = offer.verify_result;
    Ssl.from(ssl).ticket_group = offer.origin.group;
    Ssl.from(ssl).ticket_scheme = offer.origin.scheme;
    return 1;
}

fn peek(ssl: ?*c.SSL, out: ?*anyopaque, length: c_int) callconv(.c) c_int {
    const bytes: [*]u8 = @ptrCast(out orelse return 0);
    // An empty read brings the next record in without taking from it.
    const result = Ssl.from(ssl).read(bytes[0..0]);
    if (Ssl.from(ssl).pending() == 0) return result;
    const connection = &Ssl.from(ssl).connection;
    const plain = connection.input[connection.plain.start..connection.plain.end];
    const count = @min(plain.len, std.math.cast(usize, length) orelse 0);
    @memcpy(bytes[0..count], plain[0..count]);
    return @intCast(count);
}

fn keyUpdate(ssl: ?*c.SSL, request: c_int) callconv(.c) c_int {
    Ssl.from(ssl).connection.requestKeyUpdate(request == c.SSL_KEY_UPDATE_REQUESTED) catch return 0;
    return 1;
}

fn exportKeyingMaterial(ssl: ?*c.SSL, out: [*c]u8, out_length: usize, label: [*c]const u8, label_length: usize, extra: [*c]const u8, extra_length: usize, use_extra: c_int) callconv(.c) c_int {
    const name: []const u8 = if (label == null) "" else label[0..label_length];
    const bytes: []const u8 = if (extra == null) "" else extra[0..extra_length];
    Ssl.from(ssl).connection.exportKeyingMaterial(name, if (use_extra != 0) bytes else null, out[0..out_length]) catch return 0;
    return 1;
}

fn setQuietShutdown(ssl: ?*c.SSL, quiet: c_int) callconv(.c) void {
    Ssl.from(ssl).quiet_shutdown = quiet != 0;
}

fn setMinVersion(ssl: ?*c.SSL, version: u16) callconv(.c) c_int {
    return @intFromBool(Ssl.from(ssl).versions.setMin(version));
}

fn setMaxVersion(ssl: ?*c.SSL, version: u16) callconv(.c) c_int {
    return @intFromBool(Ssl.from(ssl).versions.setMax(version));
}

/// Kept in the context, as every connection of the harness has its own.
fn setCustomVerify(ssl: ?*c.SSL, mode: c_int, callback: ?*const fn (?*c.SSL, [*c]u8) callconv(.c) c.enum_ssl_verify_result_t) callconv(.c) void {
    Ssl.from(ssl).verify_mode = mode;
    Ssl.from(ssl).ctx.overrides.custom_verify = callback;
}

fn getVerifyMode(ssl: ?*const c.SSL) callconv(.c) c_int {
    return Ssl.from(ssl).verify_mode;
}

fn setEnforceRsaKeyUsage(ssl: ?*c.SSL, enabled: c_int) callconv(.c) void {
    Ssl.from(ssl).ctx.overrides.enforce_rsa_key_usage = enabled != 0;
}

/// Only the reset to the defaults, which is what an empty list means.
fn setDefaultGroups(ctx: ?*c.SSL_CTX, _: [*c]const c_int, count: usize) callconv(.c) c_int {
    if (count != 0) return 0;
    Context.from(ctx).groups = Context.default_groups;
    return 1;
}

fn contextClearMode(ctx: ?*c.SSL_CTX, mode: u32) callconv(.c) u32 {
    Context.from(ctx).mode &= ~mode;
    return Context.from(ctx).mode;
}

fn setOptions(ssl: ?*c.SSL, options: u32) callconv(.c) u32 {
    Ssl.from(ssl).options |= options;
    return Ssl.from(ssl).options;
}

fn setMode(ssl: ?*c.SSL, mode: u32) callconv(.c) u32 {
    Ssl.from(ssl).mode |= mode;
    return Ssl.from(ssl).mode;
}

var time_callback: ?*const fn (?*const c.SSL, ?*c.struct_timeval) callconv(.c) void = null;

fn testNow() i64 {
    var now: c.struct_timeval = undefined;
    time_callback.?(null, &now);
    return @as(i64, now.tv_sec) *| 1000 +| @divTrunc(@as(i64, now.tv_usec), 1000);
}

fn setTimeCallback(ctx: ?*c.SSL_CTX, callback: ?*const fn (?*const c.SSL, ?*c.struct_timeval) callconv(.c) void) callconv(.c) void {
    time_callback = callback;
    Context.from(ctx).overrides.now_ms = if (callback != null) testNow else null;
}

fn random(out: []u8) void {
    if (c.RAND_bytes(out.ptr, out.len) != 1) std.process.abort();
}

const ticket_key_length = 48;

fn getTicketKeys(ctx: ?*c.SSL_CTX, out: ?*anyopaque, length: usize) callconv(.c) c_int {
    if (length != ticket_key_length) return 0;
    const now = if (Context.from(ctx).overrides.now_ms) |clock| clock() else abi.ssl.nowMs();
    const key = Context.from(ctx).ticket_keys.sealing(now, random);
    const bytes: [*]u8 = @ptrCast(out.?);
    @memcpy(bytes[0..16], &key.name);
    @memcpy(bytes[16..48], &key.secret);
    return 1;
}

fn setTicketKeys(ctx: ?*c.SSL_CTX, in: ?*const anyopaque, length: usize) callconv(.c) c_int {
    if (length != ticket_key_length) return 0;
    const bytes: [*]const u8 = @ptrCast(in.?);
    const now = if (Context.from(ctx).overrides.now_ms) |clock| clock() else abi.ssl.nowMs();
    Context.from(ctx).ticket_keys.newest = .{ .name = bytes[0..16].*, .secret = bytes[16..48].*, .created_ms = now };
    return 1;
}

fn setCiphersuites(ctx: ?*c.SSL_CTX, text: [*c]const u8) callconv(.c) c_int {
    var list: @TypeOf(Context.from(ctx).tls13_suites) = .{};
    var names = std.mem.splitScalar(u8, std.mem.span(@as([*:0]const u8, @ptrCast(text))), ':');
    while (names.next()) |name| {
        const suite = for (abi.suites.ciphers) |cipher| {
            if (cipher.suite.version() == .tls1_3 and std.mem.eql(u8, cipher.name, name)) break cipher.suite;
        } else return 0;
        if (list.contains(suite)) return 0;
        list.append(suite);
    }
    Context.from(ctx).tls13_suites = list;
    return 1;
}

fn copySchemes(prefs: [*c]const u16, count: usize) ?[]const SignatureScheme {
    // Never freed: a harness process makes a few contexts and exits.
    const list = gpa.alloc(SignatureScheme, count) catch return null;
    for (prefs[0..count], list) |number, *scheme| scheme.* = @fromBackingInt(number);
    return list;
}

fn setVerifySchemes(ctx: ?*c.SSL_CTX, prefs: [*c]const u16, count: usize) callconv(.c) c_int {
    Context.from(ctx).overrides.verify_schemes = copySchemes(prefs, count) orelse return 0;
    return 1;
}

fn setSigningSchemes(ctx: ?*c.SSL_CTX, prefs: [*c]const u16, count: usize) callconv(.c) c_int {
    Context.from(ctx).overrides.signing_schemes = copySchemes(prefs, count) orelse return 0;
    return 1;
}

fn setClientCaList(pointer: ?*c.SSL_CTX, names: ?*c.struct_stack_st_X509_NAME) callconv(.c) void {
    const ctx = Context.from(pointer);
    for (0..c.sk_X509_NAME_num(names)) |i| {
        var der: [*c]u8 = null;
        const length = c.i2d_X509_NAME(c.sk_X509_NAME_value(names, i), &der);
        if (length <= 0) std.process.abort();
        const copy = gpa.dupe(u8, der[0..@intCast(length)]) catch std.process.abort();
        ctx.client_ca_der.append(gpa, copy) catch std.process.abort();
        c.OPENSSL_free(der);
    }
    c.sk_X509_NAME_pop_free(ctx.client_ca, c.X509_NAME_free);
    ctx.client_ca = names;
}

fn setKeyLog(ctx: ?*c.SSL_CTX, callback: abi.context.KeyLogCallback) callconv(.c) void {
    Context.from(ctx).key_log_callback = callback;
}

fn peerSignatureScheme(ssl: ?*const c.SSL) callconv(.c) u16 {
    return Ssl.from(ssl).origin().scheme;
}

fn usedHelloRetryRequest(ssl: ?*const c.SSL) callconv(.c) c_int {
    return @intFromBool(Ssl.from(ssl).connection.info().used_hello_retry_request);
}

fn extendedMasterSecret(ssl: ?*const c.SSL) callconv(.c) c_int {
    const info = Ssl.from(ssl).connection.info();
    return @intFromBool(info.version == .tls1_3 or info.extended_master_secret);
}

fn cipherName(cipher: ?*const c.SSL_CIPHER) callconv(.c) [*c]const u8 {
    const entry: *const abi.suites.Cipher = @ptrCast(@alignCast(cipher orelse return "(NONE)"));
    return entry.name.ptr;
}
