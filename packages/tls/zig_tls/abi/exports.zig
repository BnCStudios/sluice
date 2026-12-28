//! The libssl functions that this repository calls. Anything else is absent,
//! so a new use fails to link instead of doing nothing.

const std = @import("std");
const c = @import("openssl_c");
const zig_tls = @import("zig_tls");
const errors = @import("errors.zig");
const context = @import("context.zig");
const ssl_mod = @import("ssl.zig");
const suites = @import("suites.zig");
const certs = @import("certs.zig");

const Context = context.Context;
const Ssl = ssl_mod.Ssl;

/// Exports each function under its C name, after checking it against the
/// declaration in ssl.h.
pub fn exportAll(comptime functions: anytype) void {
    for (functions) |entry| {
        const name: []const u8 = entry[0];
        const function = entry[1];
        if (!sameSignature(@TypeOf(function), @TypeOf(@field(c, name)))) @compileError(name ++ " does not match ssl.h");
        @export(&function, .{ .name = name });
    }
}

fn sameSignature(comptime ours: type, comptime theirs: type) bool {
    const a = @typeInfo(ours).@"fn";
    const b = @typeInfo(theirs).@"fn";
    if (a.param_types.len != b.param_types.len or !sameType(a.return_type.?, b.return_type.?)) return false;
    for (a.param_types, b.param_types) |x, y| {
        if (!sameType(x.?, y.?)) return false;
    }
    return true;
}

/// C has one pointer kind where Zig has several.
fn sameType(comptime a: type, comptime b: type) bool {
    if (a == b) return true;
    const x = Pointee(a) orelse return false;
    const y = Pointee(b) orelse return false;
    if (x == y or x == anyopaque or y == anyopaque) return true;
    if (@typeInfo(x) == .@"fn" and @typeInfo(y) == .@"fn") return sameSignature(x, y);
    return sameType(x, y);
}

fn Pointee(comptime T: type) ?type {
    return switch (@typeInfo(T)) {
        .optional => |optional| Pointee(optional.child),
        .pointer => |pointer| pointer.child,
        else => null,
    };
}

pub const table = .{
    .{ "TLS_method", anyMethod },
    .{ "TLS_client_method", anyMethod },
    .{ "TLS_server_method", anyMethod },

    .{ "SSL_CTX_new", ctxNew },
    .{ "SSL_CTX_free", ctxFree },
    .{ "SSL_CTX_up_ref", ctxUpRef },
    .{ "SSL_CTX_get_ex_new_index", ctxNewIndex },
    .{ "SSL_CTX_set_ex_data", ctxSetExData },
    .{ "SSL_CTX_get_ex_data", ctxGetExData },
    .{ "SSL_CTX_set_options", ctxSetOptions },
    .{ "SSL_CTX_clear_options", ctxClearOptions },
    .{ "SSL_CTX_get_options", ctxGetOptions },
    .{ "SSL_CTX_set_mode", ctxSetMode },
    .{ "SSL_CTX_set_session_cache_mode", ctxSetSessionCacheMode },
    .{ "SSL_CTX_get_session_cache_mode", ctxGetSessionCacheMode },
    .{ "SSL_CTX_set_early_data_enabled", ctxSetEarlyData },
    .{ "SSL_CTX_set_min_proto_version", ctxSetMinVersion },
    .{ "SSL_CTX_set_max_proto_version", ctxSetMaxVersion },
    .{ "SSL_CTX_get_min_proto_version", ctxGetMinVersion },
    .{ "SSL_CTX_get_max_proto_version", ctxGetMaxVersion },
    .{ "SSL_CTX_set_cipher_list", ctxSetCipherList },
    .{ "SSL_CTX_get_ciphers", ctxGetCiphers },
    .{ "SSL_CTX_set1_groups_list", ctxSetGroups },
    .{ "SSL_CTX_set_session_id_context", ctxSetSessionContext },
    .{ "SSL_CTX_use_certificate", ctxUseCertificate },
    .{ "SSL_CTX_use_PrivateKey", ctxUsePrivateKey },
    .{ "SSL_CTX_set_private_key_method", ctxSetKeyMethod },
    .{ "SSL_CTX_add_extra_chain_cert", ctxAddExtraChain },
    .{ "SSL_CTX_set1_chain", ctxSetChain },
    .{ "SSL_CTX_get0_certificate", ctxGetCertificate },
    .{ "SSL_CTX_get0_privatekey", ctxGetPrivateKey },
    .{ "SSL_CTX_get0_chain_certs", ctxGetChain },
    .{ "SSL_CTX_set_verify", ctxSetVerify },
    .{ "SSL_CTX_get_verify_mode", ctxGetVerifyMode },
    .{ "SSL_CTX_get_verify_callback", ctxGetVerifyCallback },
    .{ "SSL_CTX_get_verify_depth", ctxGetVerifyDepth },
    .{ "SSL_CTX_set_cert_verify_callback", ctxSetChainCallback },
    .{ "SSL_CTX_get_cert_store", ctxGetStore },
    .{ "SSL_CTX_set_cert_store", ctxSetStore },
    .{ "SSL_CTX_set1_cert_store", ctxSet1Store },
    .{ "SSL_CTX_set_default_verify_paths", ctxDefaultPaths },
    .{ "SSL_CTX_load_verify_locations", ctxLoadLocations },
    .{ "SSL_CTX_get0_param", ctxGetParameters },
    .{ "SSL_CTX_add_client_CA", ctxAddClientCa },
    .{ "SSL_CTX_get_client_CA_list", ctxGetClientCa },
    .{ "SSL_CTX_set_alpn_protos", ctxSetAlpn },
    .{ "SSL_CTX_set_alpn_select_cb", ctxSetAlpnCallback },
    .{ "SSL_CTX_set_tlsext_servername_callback", ctxSetNameCallback },
    .{ "SSL_CTX_set_tlsext_servername_arg", ctxSetNameArgument },
    .{ "SSL_CTX_set_client_hello_cb", ctxSetHelloCallback },
    .{ "SSL_CTX_set_quic_method", ctxSetQuicMethod },
    .{ "SSL_CIPHER_get_protocol_id", cipherProtocolId },
    .{ "SSL_CIPHER_get_id", cipherId },
    .{ "SSL_select_next_proto", selectNextProto },
    .{ "SSL_get_group_name", groupName },

    .{ "SSL_new", new },
    .{ "SSL_free", free },
    .{ "SSL_get_ex_new_index", newIndex },
    .{ "SSL_set_ex_data", setExData },
    .{ "SSL_get_ex_data", getExData },
    .{ "SSL_get_ex_data_X509_STORE_CTX_idx", storeCtxIndex },
    .{ "SSL_set_bio", setBio },
    .{ "SSL_get_rbio", getRbio },
    .{ "SSL_get_wbio", getWbio },
    .{ "SSL_set_fd", setFd },
    .{ "SSL_set_connect_state", setConnectState },
    .{ "SSL_set_accept_state", setAcceptState },
    .{ "SSL_connect", connect },
    .{ "SSL_accept", accept },
    .{ "SSL_do_handshake", doHandshake },
    .{ "SSL_read", read },
    .{ "SSL_write", write },
    .{ "SSL_shutdown", shutdown },
    .{ "SSL_key_update", keyUpdate },
    .{ "SSL_send_fatal_alert", sendFatalAlert },
    .{ "SSL_get_error", getError },
    .{ "SSL_get_shutdown", getShutdown },
    .{ "SSL_get_quiet_shutdown", getQuietShutdown },
    .{ "SSL_pending", pending },
    .{ "SSL_has_pending", hasPending },
    .{ "SSL_in_init", inInit },
    .{ "SSL_is_init_finished", isInitFinished },
    .{ "SSL_version", version },
    .{ "SSL_session_reused", sessionReused },
    .{ "SSL_get_group_id", groupId },
    .{ "SSL_get_current_cipher", currentCipher },
    .{ "SSL_get0_alpn_selected", alpnSelected },
    .{ "SSL_get_servername", getServerName },
    .{ "SSL_client_hello_get0_ext", clientHelloExtension },
    .{ "SSL_set_alpn_protos", setAlpn },
    .{ "SSL_set_tlsext_host_name", setHostName },
    .{ "SSL_set1_host", setVerifyHost },
    .{ "SSL_set1_groups_list", setGroups },
    .{ "SSL_set_session_id_context", setSessionContext },
    .{ "SSL_set_verify", setVerify },
    .{ "SSL_get_verify_result", verifyResult },
    .{ "SSL_get_peer_certificate", peerCertificate },
    .{ "SSL_get0_param", getParameters },
    .{ "SSL_get_SSL_CTX", getContext },
    .{ "SSL_set_SSL_CTX", setContext },
    .{ "SSL_set_quic_transport_params", setTransportParameters },
    .{ "SSL_get_peer_quic_transport_params", peerTransportParameters },
    .{ "SSL_provide_quic_data", provideQuicData },
    .{ "SSL_process_quic_post_handshake", processQuicPostHandshake },
    .{ "SSL_in_early_data", inEarlyData },
    .{ "SSL_reset_early_data_reject", resetEarlyDataReject },
};

fn span(text: [*c]const u8) []const u8 {
    return if (text == null) "" else std.mem.span(@as([*:0]const u8, @ptrCast(text)));
}

fn bytesOf(ptr: [*c]const u8, length: usize) []const u8 {
    return if (ptr == null) "" else ptr[0..length];
}

// Contexts.

/// Methods are only compared and passed around; any address will do.
const method_token: u8 = 0;

fn anyMethod() callconv(.c) ?*const c.SSL_METHOD {
    return @ptrCast(&method_token);
}

fn ctxNew(method: ?*const c.SSL_METHOD) callconv(.c) ?*c.SSL_CTX {
    if (method == null) {
        errors.put(c.SSL_R_NULL_SSL_METHOD_PASSED);
        return null;
    }
    const ctx = Context.create() orelse return null;
    return ctx.handle();
}

fn ctxFree(ctx: ?*c.SSL_CTX) callconv(.c) void {
    if (ctx != null) Context.from(ctx).release();
}

fn ctxUpRef(ctx: ?*c.SSL_CTX) callconv(.c) c_int {
    _ = Context.from(ctx).retain();
    return 1;
}

fn ctxNewIndex(argl: c_long, argp: ?*anyopaque, _: ?*c.CRYPTO_EX_unused, _: ?*const c.CRYPTO_EX_dup, free_callback: ?*const c.CRYPTO_EX_free) callconv(.c) c_int {
    return context.registry.register(argl, argp, @ptrCast(free_callback));
}

fn ctxSetExData(ctx: ?*c.SSL_CTX, index: c_int, value: ?*anyopaque) callconv(.c) c_int {
    return @intFromBool(Context.from(ctx).application.set(index, value));
}

fn ctxGetExData(ctx: ?*const c.SSL_CTX, index: c_int) callconv(.c) ?*anyopaque {
    return Context.from(ctx).application.get(index);
}

fn ctxSetOptions(ctx: ?*c.SSL_CTX, options: u32) callconv(.c) u32 {
    Context.from(ctx).options |= options;
    return Context.from(ctx).options;
}

fn ctxClearOptions(ctx: ?*c.SSL_CTX, options: u32) callconv(.c) u32 {
    Context.from(ctx).options &= ~options;
    return Context.from(ctx).options;
}

fn ctxGetOptions(ctx: ?*const c.SSL_CTX) callconv(.c) u32 {
    return Context.from(ctx).options;
}

fn ctxSetMode(ctx: ?*c.SSL_CTX, mode: u32) callconv(.c) u32 {
    Context.from(ctx).mode |= mode;
    return Context.from(ctx).mode;
}

fn ctxSetSessionCacheMode(ctx: ?*c.SSL_CTX, mode: c_int) callconv(.c) c_int {
    const previous = Context.from(ctx).session_cache_mode;
    Context.from(ctx).session_cache_mode = mode;
    return previous;
}

fn ctxGetSessionCacheMode(ctx: ?*const c.SSL_CTX) callconv(.c) c_int {
    return Context.from(ctx).session_cache_mode;
}

/// 0-RTT is optional, and a connection without it is always correct.
fn ctxSetEarlyData(_: ?*c.SSL_CTX, _: c_int) callconv(.c) void {}

fn ctxSetMinVersion(ctx: ?*c.SSL_CTX, wanted: u16) callconv(.c) c_int {
    return @intFromBool(Context.from(ctx).versions.setMin(wanted));
}

fn ctxSetMaxVersion(ctx: ?*c.SSL_CTX, wanted: u16) callconv(.c) c_int {
    return @intFromBool(Context.from(ctx).versions.setMax(wanted));
}

fn ctxGetMinVersion(ctx: ?*const c.SSL_CTX) callconv(.c) u16 {
    return Context.from(ctx).versions.min;
}

fn ctxGetMaxVersion(ctx: ?*const c.SSL_CTX) callconv(.c) u16 {
    return Context.from(ctx).versions.max;
}

fn ctxSetQuicMethod(ctx: ?*c.SSL_CTX, method: ?*const c.SSL_QUIC_METHOD) callconv(.c) c_int {
    Context.from(ctx).quic_method = method;
    return 1;
}

fn ctxSetCipherList(ctx: ?*c.SSL_CTX, text: [*c]const u8) callconv(.c) c_int {
    return @intFromBool(Context.from(ctx).setCipherList(span(text)));
}

fn ctxGetCiphers(ctx: ?*const c.SSL_CTX) callconv(.c) ?*c.struct_stack_st_SSL_CIPHER {
    return Context.from(ctx).cipher_stack;
}

fn ctxSetGroups(ctx: ?*c.SSL_CTX, text: [*c]const u8) callconv(.c) c_int {
    return @intFromBool(context.setGroups(&Context.from(ctx).groups, span(text)));
}

fn ctxSetSessionContext(ctx: ?*c.SSL_CTX, ptr: [*c]const u8, length: usize) callconv(.c) c_int {
    return @intFromBool(Context.from(ctx).certs.setSessionContext(bytesOf(ptr, length)));
}

fn ctxUseCertificate(ctx: ?*c.SSL_CTX, x509: ?*c.X509) callconv(.c) c_int {
    return @intFromBool(Context.from(ctx).certs.useCertificate(x509));
}

fn ctxUsePrivateKey(ctx: ?*c.SSL_CTX, key: ?*c.EVP_PKEY) callconv(.c) c_int {
    return @intFromBool(Context.from(ctx).certs.usePrivateKey(key));
}

fn ctxSetKeyMethod(ctx: ?*c.SSL_CTX, method: ?*const certs.KeyMethod) callconv(.c) void {
    Context.from(ctx).certs.setKeyMethod(method);
}

fn ctxAddExtraChain(ctx: ?*c.SSL_CTX, x509: ?*c.X509) callconv(.c) c_int {
    const cert = x509 orelse {
        errors.put(c.ERR_R_PASSED_NULL_PARAMETER);
        return 0;
    };
    if (!Context.from(ctx).certs.addExtraChain(cert)) return 0;
    // The caller's reference is ours now, and the chain took its own.
    c.X509_free(cert);
    return 1;
}

fn ctxSetChain(ctx: ?*c.SSL_CTX, chain: ?*certs.X509Stack) callconv(.c) c_int {
    return @intFromBool(Context.from(ctx).certs.setChain(chain));
}

fn ctxGetCertificate(ctx: ?*const c.SSL_CTX) callconv(.c) ?*c.X509 {
    return Context.from(ctx).certs.leafX509();
}

fn ctxGetPrivateKey(ctx: ?*const c.SSL_CTX) callconv(.c) ?*c.EVP_PKEY {
    return Context.from(ctx).certs.privateKey();
}

fn ctxGetChain(ctx: ?*const c.SSL_CTX, out: [*c]?*certs.X509Stack) callconv(.c) c_int {
    out.* = Context.from(ctx).certs.chainStack();
    return 1;
}

fn ctxSetVerify(ctx: ?*c.SSL_CTX, mode: c_int, callback: context.VerifyCallback) callconv(.c) void {
    Context.from(ctx).verify_mode = mode;
    Context.from(ctx).verify_callback = callback;
}

fn ctxGetVerifyMode(ctx: ?*const c.SSL_CTX) callconv(.c) c_int {
    return Context.from(ctx).verify_mode;
}

fn ctxGetVerifyCallback(ctx: ?*const c.SSL_CTX) callconv(.c) context.VerifyCallback {
    return Context.from(ctx).verify_callback;
}

fn ctxGetVerifyDepth(ctx: ?*const c.SSL_CTX) callconv(.c) c_int {
    return c.X509_VERIFY_PARAM_get_depth(Context.from(ctx).parameters);
}

fn ctxSetChainCallback(ctx: ?*c.SSL_CTX, callback: context.ChainCallback, argument: ?*anyopaque) callconv(.c) void {
    Context.from(ctx).chain_callback = callback;
    Context.from(ctx).chain_argument = argument;
}

fn ctxGetStore(ctx: ?*const c.SSL_CTX) callconv(.c) ?*c.X509_STORE {
    return Context.from(ctx).store;
}

fn ctxSetStore(ctx: ?*c.SSL_CTX, store: ?*c.X509_STORE) callconv(.c) void {
    // Keeping the old store would trust the wrong roots. An empty one trusts
    // nobody, which is what no store at all means.
    const next = store orelse c.X509_STORE_new() orelse std.process.abort();
    c.X509_STORE_free(Context.from(ctx).store);
    Context.from(ctx).store = next;
}

fn ctxSet1Store(ctx: ?*c.SSL_CTX, store: ?*c.X509_STORE) callconv(.c) void {
    if (store) |s| _ = c.X509_STORE_up_ref(s);
    ctxSetStore(ctx, store);
}

fn ctxDefaultPaths(ctx: ?*c.SSL_CTX) callconv(.c) c_int {
    return c.X509_STORE_set_default_paths(Context.from(ctx).store);
}

fn ctxLoadLocations(ctx: ?*c.SSL_CTX, file: [*c]const u8, directory: [*c]const u8) callconv(.c) c_int {
    return c.X509_STORE_load_locations(Context.from(ctx).store, file, directory);
}

fn ctxGetParameters(ctx: ?*c.SSL_CTX) callconv(.c) ?*c.X509_VERIFY_PARAM {
    return Context.from(ctx).parameters;
}

fn ctxAddClientCa(ctx: ?*c.SSL_CTX, x509: ?*c.X509) callconv(.c) c_int {
    return @intFromBool(Context.from(ctx).addClientCa(x509 orelse return 0));
}

fn ctxGetClientCa(ctx: ?*const c.SSL_CTX) callconv(.c) ?*c.struct_stack_st_X509_NAME {
    return Context.from(ctx).client_ca;
}

/// Zero means success, unlike everything around it.
fn ctxSetAlpn(ctx: ?*c.SSL_CTX, ptr: [*c]const u8, length: usize) callconv(.c) c_int {
    return @intFromBool(!context.setAlpn(&Context.from(ctx).alpn, bytesOf(ptr, length)));
}

fn ctxSetAlpnCallback(ctx: ?*c.SSL_CTX, callback: context.AlpnCallback, argument: ?*anyopaque) callconv(.c) void {
    Context.from(ctx).alpn_callback = callback;
    Context.from(ctx).alpn_argument = argument;
}

fn ctxSetNameCallback(ctx: ?*c.SSL_CTX, callback: context.ServerNameCallback) callconv(.c) c_int {
    Context.from(ctx).server_name_callback = callback;
    return 1;
}

fn ctxSetNameArgument(ctx: ?*c.SSL_CTX, argument: ?*anyopaque) callconv(.c) c_int {
    Context.from(ctx).server_name_argument = argument;
    return 1;
}

fn ctxSetHelloCallback(ctx: ?*c.SSL_CTX, callback: context.ClientHelloCallback, argument: ?*anyopaque) callconv(.c) void {
    Context.from(ctx).client_hello_callback = callback;
    Context.from(ctx).client_hello_argument = argument;
}

fn cipherProtocolId(cipher: ?*const c.SSL_CIPHER) callconv(.c) u16 {
    const entry: *const suites.Cipher = @ptrCast(@alignCast(cipher.?));
    return @backingInt(entry.suite);
}

/// The number in OpenSSL's old notation.
fn cipherId(cipher: ?*const c.SSL_CIPHER) callconv(.c) u32 {
    return 0x03000000 | @as(u32, cipherProtocolId(cipher));
}

/// The first of the peer's protocols that we support too; otherwise our own
/// first choice, marked as no overlap.
fn selectNextProto(out: [*c][*c]u8, out_length: [*c]u8, peer: [*c]const u8, peer_length: c_uint, ours: [*c]const u8, our_length: c_uint) callconv(.c) c_int {
    out.* = null;
    out_length.* = 0;
    const theirs = bytesOf(peer, peer_length);
    const supported = bytesOf(ours, our_length);
    if (!context.validAlpn(theirs) or !context.validAlpn(supported) or supported.len == 0) return c.OPENSSL_NPN_NO_OVERLAP;
    var rest = theirs;
    while (rest.len != 0) {
        const name = rest[1..][0..rest[0]];
        rest = rest[1 + name.len ..];
        var candidates = supported;
        while (candidates.len != 0) {
            const candidate = candidates[1..][0..candidates[0]];
            candidates = candidates[1 + candidate.len ..];
            if (!std.mem.eql(u8, name, candidate)) continue;
            out.* = @constCast(name.ptr);
            out_length.* = @intCast(name.len);
            return c.OPENSSL_NPN_NEGOTIATED;
        }
    }
    out.* = @constCast(supported.ptr + 1);
    out_length.* = supported[0];
    return c.OPENSSL_NPN_NO_OVERLAP;
}

fn groupName(id: u16) callconv(.c) [*c]const u8 {
    return if (suites.groupName(id)) |name| name.ptr else null;
}

// Connections.

fn new(ctx: ?*c.SSL_CTX) callconv(.c) ?*c.SSL {
    if (ctx == null) {
        errors.put(c.SSL_R_NULL_SSL_CTX);
        return null;
    }
    const ssl = Ssl.create(Context.from(ctx)) orelse {
        errors.put(c.ERR_R_MALLOC_FAILURE);
        return null;
    };
    return ssl.handle();
}

fn free(ssl: ?*c.SSL) callconv(.c) void {
    if (ssl != null) Ssl.from(ssl).destroy();
}

fn newIndex(argl: c_long, argp: ?*anyopaque, _: ?*c.CRYPTO_EX_unused, _: ?*const c.CRYPTO_EX_dup, free_callback: ?*const c.CRYPTO_EX_free) callconv(.c) c_int {
    return ssl_mod.registry.register(argl, argp, @ptrCast(free_callback));
}

fn setExData(ssl: ?*c.SSL, index: c_int, value: ?*anyopaque) callconv(.c) c_int {
    return @intFromBool(Ssl.from(ssl).application.set(index, value));
}

fn getExData(ssl: ?*const c.SSL, index: c_int) callconv(.c) ?*anyopaque {
    return Ssl.from(ssl).application.get(index);
}

fn storeCtxIndex() callconv(.c) c_int {
    return 0;
}

fn replaceBio(slot: *?*c.BIO, next: ?*c.BIO) void {
    const old = slot.*;
    slot.* = next;
    c.BIO_free_all(old);
}

/// Takes as many references as libssl does, which depends on what changed.
fn setBio(pointer: ?*c.SSL, rbio: ?*c.BIO, wbio: ?*c.BIO) callconv(.c) void {
    const ssl = Ssl.from(pointer);
    if (rbio == ssl.rbio and wbio == ssl.wbio) return;
    // One reference was given for both uses.
    if (rbio != null and rbio == wbio) _ = c.BIO_up_ref(rbio);
    if (rbio == ssl.rbio) return replaceBio(&ssl.wbio, wbio);
    if (wbio == ssl.wbio and ssl.rbio != ssl.wbio) return replaceBio(&ssl.rbio, rbio);
    replaceBio(&ssl.rbio, rbio);
    replaceBio(&ssl.wbio, wbio);
}

fn getRbio(ssl: ?*const c.SSL) callconv(.c) ?*c.BIO {
    return Ssl.from(ssl).rbio;
}

fn getWbio(ssl: ?*const c.SSL) callconv(.c) ?*c.BIO {
    return Ssl.from(ssl).wbio;
}

fn setFd(ssl: ?*c.SSL, fd: c_int) callconv(.c) c_int {
    const bio = c.BIO_new(c.BIO_s_socket()) orelse {
        errors.put(c.ERR_R_BUF_LIB);
        return 0;
    };
    if (c.BIO_set_fd(bio, fd, c.BIO_NOCLOSE) != 1) {
        _ = c.BIO_free(bio);
        errors.put(c.ERR_R_BUF_LIB);
        return 0;
    }
    setBio(ssl, bio, bio);
    return 1;
}

/// The role is fixed once the engine runs.
fn setConnectState(ssl: ?*c.SSL) callconv(.c) void {
    if (!Ssl.from(ssl).started) Ssl.from(ssl).role = .client;
}

fn setAcceptState(ssl: ?*c.SSL) callconv(.c) void {
    if (!Ssl.from(ssl).started) Ssl.from(ssl).role = .server;
}

fn connect(ssl: ?*c.SSL) callconv(.c) c_int {
    if (Ssl.from(ssl).role == null) setConnectState(ssl);
    return Ssl.from(ssl).handshake();
}

fn accept(ssl: ?*c.SSL) callconv(.c) c_int {
    if (Ssl.from(ssl).role == null) setAcceptState(ssl);
    return Ssl.from(ssl).handshake();
}

fn doHandshake(ssl: ?*c.SSL) callconv(.c) c_int {
    return Ssl.from(ssl).handshake();
}

fn read(ssl: ?*c.SSL, out: ?*anyopaque, length: c_int) callconv(.c) c_int {
    const size = std.math.cast(usize, length) orelse 0;
    const bytes: [*]u8 = @ptrCast(out orelse return Ssl.from(ssl).read(&.{}));
    return Ssl.from(ssl).read(bytes[0..size]);
}

fn write(ssl: ?*c.SSL, data: ?*const anyopaque, length: c_int) callconv(.c) c_int {
    return Ssl.from(ssl).write(@ptrCast(data), length);
}

fn shutdown(ssl: ?*c.SSL) callconv(.c) c_int {
    return Ssl.from(ssl).shutdown();
}

fn keyUpdate(ssl: ?*c.SSL, request: c_int) callconv(.c) c_int {
    return Ssl.from(ssl).keyUpdate(request);
}

fn sendFatalAlert(ssl: ?*c.SSL, alert: u8) callconv(.c) c_int {
    return Ssl.from(ssl).sendFatalAlert(alert);
}

fn getError(ssl: ?*const c.SSL, result: c_int) callconv(.c) c_int {
    return Ssl.from(ssl).getError(result);
}

fn getShutdown(ssl: ?*const c.SSL) callconv(.c) c_int {
    return Ssl.from(ssl).getShutdown();
}

fn getQuietShutdown(ssl: ?*const c.SSL) callconv(.c) c_int {
    return @intFromBool(Ssl.from(ssl).quiet_shutdown);
}

fn pending(ssl: ?*const c.SSL) callconv(.c) c_int {
    return std.math.lossyCast(c_int, Ssl.from(ssl).pending());
}

fn hasPending(ssl: ?*const c.SSL) callconv(.c) c_int {
    return @intFromBool(Ssl.from(ssl).pending() != 0 or Ssl.from(ssl).partial_record);
}

fn inInit(ssl: ?*const c.SSL) callconv(.c) c_int {
    return @intFromBool(!Ssl.from(ssl).complete);
}

fn isInitFinished(ssl: ?*const c.SSL) callconv(.c) c_int {
    return @intFromBool(Ssl.from(ssl).complete);
}

fn version(pointer: ?*const c.SSL) callconv(.c) c_int {
    const ssl = Ssl.from(pointer);
    if (ssl.started) {
        if (ssl.connection.info().version) |negotiated| return negotiated.wire();
    }
    return c.TLS1_2_VERSION;
}

fn sessionReused(ssl: ?*const c.SSL) callconv(.c) c_int {
    return @intFromBool(Ssl.from(ssl).started and Ssl.from(ssl).connection.info().resumed);
}

fn groupId(ssl: ?*const c.SSL) callconv(.c) u16 {
    if (!Ssl.from(ssl).complete) return 0;
    return Ssl.from(ssl).origin().group;
}

fn currentCipher(ssl: ?*const c.SSL) callconv(.c) ?*const c.SSL_CIPHER {
    if (!Ssl.from(ssl).started) return null;
    const suite = Ssl.from(ssl).connection.info().suite orelse return null;
    return @ptrCast(suites.find(suite));
}

fn alpnSelected(ssl: ?*const c.SSL, out: [*c][*c]const u8, out_length: [*c]c_uint) callconv(.c) void {
    out.* = null;
    out_length.* = 0;
    if (!Ssl.from(ssl).started) return;
    const name = Ssl.from(ssl).connection.info().alpn orelse return;
    out.* = name.ptr;
    out_length.* = @intCast(name.len);
}

fn getServerName(pointer: ?*const c.SSL, kind: c_int) callconv(.c) [*c]const u8 {
    const ssl = Ssl.from(pointer);
    if (kind != c.TLSEXT_NAMETYPE_host_name) return null;
    if (ssl.host_name) |name| return name.ptr;
    return if (ssl.peer_host_name) |name| name.ptr else null;
}

fn clientHelloExtension(ssl: ?*c.SSL, kind: c_uint, out: [*c][*c]const u8, out_length: [*c]usize) callconv(.c) c_int {
    const hello = Ssl.from(ssl).client_hello orelse return 0;
    const body = hello.extension(std.math.cast(u16, kind) orelse return 0) orelse return 0;
    if (out != null) out.* = body.ptr;
    if (out_length != null) out_length.* = body.len;
    return 1;
}

/// Zero means success, unlike everything around it.
fn setAlpn(ssl: ?*c.SSL, ptr: [*c]const u8, length: usize) callconv(.c) c_int {
    if (!Ssl.from(ssl).mayConfigure()) return 1;
    return @intFromBool(!context.setAlpn(&Ssl.from(ssl).alpn, bytesOf(ptr, length)));
}

fn setHostName(pointer: ?*c.SSL, text: [*c]const u8) callconv(.c) c_int {
    const gpa = std.heap.c_allocator;
    const ssl = Ssl.from(pointer);
    if (!ssl.mayConfigure()) return 0;
    var next: ?[:0]u8 = null;
    if (text != null) {
        const name = span(text);
        if (name.len == 0 or name.len > c.TLSEXT_MAXLEN_host_name) {
            errors.put(c.SSL_R_SSL3_EXT_INVALID_SERVERNAME);
            return 0;
        }
        next = gpa.dupeSentinel(u8, name, 0) catch {
            errors.put(c.ERR_R_MALLOC_FAILURE);
            return 0;
        };
    }
    if (ssl.host_name) |old| gpa.free(old);
    ssl.host_name = next;
    return 1;
}

fn setVerifyHost(ssl: ?*c.SSL, name: [*c]const u8) callconv(.c) c_int {
    if (c.X509_VERIFY_PARAM_set1_host(Ssl.from(ssl).parameters, name, span(name).len) != 1) return 0;
    return @intFromBool(Ssl.from(ssl).setIdentity(span(name)));
}

fn setGroups(ssl: ?*c.SSL, text: [*c]const u8) callconv(.c) c_int {
    if (!Ssl.from(ssl).mayConfigure()) return 0;
    return @intFromBool(context.setGroups(&Ssl.from(ssl).groups, span(text)));
}

fn setSessionContext(ssl: ?*c.SSL, ptr: [*c]const u8, length: usize) callconv(.c) c_int {
    return @intFromBool(Ssl.from(ssl).certs.setSessionContext(bytesOf(ptr, length)));
}

fn setVerify(ssl: ?*c.SSL, mode: c_int, callback: context.VerifyCallback) callconv(.c) void {
    Ssl.from(ssl).verify_mode = mode;
    if (callback != null) Ssl.from(ssl).verify_callback = callback;
}

fn verifyResult(ssl: ?*const c.SSL) callconv(.c) c_long {
    return Ssl.from(ssl).verifyResult();
}

fn peerCertificate(ssl: ?*const c.SSL) callconv(.c) ?*c.X509 {
    const peer = Ssl.from(ssl).peer orelse return null;
    _ = c.X509_up_ref(peer);
    return peer;
}

fn getParameters(ssl: ?*c.SSL) callconv(.c) ?*c.X509_VERIFY_PARAM {
    return Ssl.from(ssl).parameters;
}

fn getContext(ssl: ?*const c.SSL) callconv(.c) ?*c.SSL_CTX {
    return Ssl.from(ssl).ctx.handle();
}

fn setContext(ssl: ?*c.SSL, ctx: ?*c.SSL_CTX) callconv(.c) ?*c.SSL_CTX {
    if (ctx == null) return Ssl.from(ssl).ctx.handle();
    const now = Ssl.from(ssl).switchContext(Context.from(ctx)) orelse {
        errors.put(c.ERR_R_MALLOC_FAILURE);
        return null;
    };
    return now.handle();
}

fn setTransportParameters(ssl: ?*c.SSL, ptr: [*c]const u8, length: usize) callconv(.c) c_int {
    return @intFromBool(Ssl.from(ssl).setTransportParameters(bytesOf(ptr, length)));
}

fn peerTransportParameters(ssl: ?*const c.SSL, out: [*c][*c]const u8, out_length: [*c]usize) callconv(.c) void {
    out.* = null;
    out_length.* = 0;
    if (!Ssl.from(ssl).started) return;
    const parameters = Ssl.from(ssl).connection.peerTransportParameters() orelse return;
    out.* = parameters.ptr;
    out_length.* = parameters.len;
}

fn provideQuicData(ssl: ?*c.SSL, level: c.enum_ssl_encryption_level_t, ptr: [*c]const u8, length: usize) callconv(.c) c_int {
    const known = std.enums.fromInt(zig_tls.types.EncryptionLevel, level) orelse {
        errors.put(c.SSL_R_WRONG_ENCRYPTION_LEVEL_RECEIVED);
        return 0;
    };
    return @intFromBool(Ssl.from(ssl).provideCrypto(known, bytesOf(ptr, length)));
}

fn processQuicPostHandshake(ssl: ?*c.SSL) callconv(.c) c_int {
    return @intFromBool(Ssl.from(ssl).processPostHandshake());
}

/// Early data is never offered or accepted.
fn inEarlyData(_: ?*const c.SSL) callconv(.c) c_int {
    return 0;
}

/// Answers SSL_ERROR_EARLY_DATA_REJECTED, which never happens for the same
/// reason.
fn resetEarlyDataReject(_: ?*c.SSL) callconv(.c) void {}

test "protocol selection follows the peer's order and falls back to ours" {
    var out: [*c]u8 = null;
    var length: u8 = 0;
    const ours = "\x02h2\x08http/1.1";
    const theirs = "\x03foo\x08http/1.1\x02h2";
    try std.testing.expectEqual(c.OPENSSL_NPN_NEGOTIATED, selectNextProto(&out, &length, theirs, theirs.len, ours, ours.len));
    try std.testing.expectEqualStrings("http/1.1", out[0..length]);
    try std.testing.expectEqual(c.OPENSSL_NPN_NO_OVERLAP, selectNextProto(&out, &length, "\x03foo", 4, ours, ours.len));
    try std.testing.expectEqualStrings("h2", out[0..length]);
    try std.testing.expectEqual(c.OPENSSL_NPN_NO_OVERLAP, selectNextProto(&out, &length, "\x03fo", 3, ours, ours.len));
    try std.testing.expectEqual(@as([*c]u8, null), out);
}
