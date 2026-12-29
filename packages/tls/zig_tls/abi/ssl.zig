//! What an `SSL` pointer points to: one connection, its BIOs, and the hooks
//! through which the engine reaches certificates, callbacks and tickets.

const std = @import("std");
const builtin = @import("builtin");
const c = @import("openssl_c");
const zig_tls = @import("zig_tls");
const aead = @import("aead.zig");
const errors = @import("errors.zig");
const ex_data = @import("ex_data.zig");
const kx = @import("kx.zig");
const suites = @import("suites.zig");
const tickets = @import("tickets.zig");
const certs_mod = @import("certs.zig");
const context = @import("context.zig");

const types = zig_tls.types;
const Certs = certs_mod.Certs;
const Context = context.Context;
const Error = types.Error;
const Presented = certs_mod.Presented;
const VerifyCallback = context.VerifyCallback;

const gpa = std.heap.c_allocator;

pub var registry: ex_data.Registry = .{};

const ReadShutdown = enum { open, close_notify, failed, unexpected_eof };
const WriteShutdown = enum { open, close_notify, failed };

/// A record that was sealed but not sent in full.
const PendingWrite = struct { ptr: ?[*]const u8, length: usize };

/// Prefix of ticket plaintext with what the engine does not track.
const TicketPrefix = extern struct {
    verify_result: i32 align(1),
    group: u16 align(1),
    scheme: u16 align(1),
    has_peer_certificate: u8,
    quic: u8,
    /// When the client's certificate expires, in seconds since the epoch.
    not_after: i64 align(1),
};

pub const Ssl = struct {
    ctx: *Context,
    /// The context the connection was created from; its ticket keys and server
    /// name callback stay in use when a callback switches `ctx`.
    session_ctx: *Context,
    /// Owns the suites the server chooses from, which the first ClientHello
    /// settles.
    negotiated_ctx: ?*Context = null,
    /// Owns the names in `client_ca_names`.
    settled_ctx: ?*Context = null,
    /// The context `start` lent lists from, which the engine keeps using
    /// however often `ctx` is switched.
    start_ctx: ?*Context = null,
    application: ex_data.Values = .{},

    rbio: ?*c.BIO = null,
    wbio: ?*c.BIO = null,

    role: ?types.Role = null,
    options: u32,
    mode: u32,
    quiet_shutdown: bool,
    versions: context.Versions,
    groups: suites.GroupList,
    certs: Certs,
    parameters: *c.X509_VERIFY_PARAM,
    verify_mode: c_int,
    verify_callback: VerifyCallback,
    alpn: []const u8 = &.{},
    host_name: ?[:0]u8 = null,
    /// Set when the handshake runs over QUIC, without records or BIOs.
    quic_method: ?*const c.SSL_QUIC_METHOD,
    transport_parameters: []u8 = &.{},
    /// Server: the message with our parameters may have been written.
    sent_parameters: bool = false,
    /// Handshake bytes went out since the last flush_flight.
    unflushed: bool = false,

    started: bool = false,
    config: zig_tls.Config = undefined,
    connection: zig_tls.Connection = undefined,
    /// A server that has decided not to ask for a certificate.
    asked_for_none: bool = false,
    /// The peer said close_notify before the handshake was over.
    closed_early: bool = false,
    /// While the engine runs, and with it the callbacks.
    busy: bool = false,
    /// What `SSL_set1_host` was given, in the form of `Config.verify_identity`.
    verify_identity: []u8 = &.{},
    /// The names `clientHelloHook` lent to the engine.
    client_ca_names: []const []const u8 = &.{},
    presented: ?*Presented = null,
    session_context: [certs_mod.session_context_max]u8 = undefined,
    offered_session: ?*const zig_tls.Session = null,
    /// ProtocolName chosen by the callback.
    alpn_choice: [255]u8 = undefined,

    complete: bool = false,
    handshake_failure: ?errors.Saved = null,
    peer_host_name: ?[:0]u8 = null,
    client_hello: ?*const zig_tls.config.ClientHelloView = null,
    peer: ?*c.X509 = null,
    peer_der: []u8 = &.{},
    has_session: bool = false,
    verify_result: c_long = c.X509_V_ERR_INVALID_CALL,
    /// From the last ticket opened; counts only if the engine resumes it.
    ticket_verify_result: c_long = c.X509_V_ERR_INVALID_CALL,
    ticket_group: u16 = 0,
    ticket_scheme: u16 = 0,
    ticket_not_after: i64 = 0,

    want: c_int = c.SSL_ERROR_NONE,
    /// Set while part of a record has been read.
    partial_record: bool = false,
    read_shutdown: ReadShutdown = .open,
    read_failure: errors.Saved = .{},
    write_shutdown: WriteShutdown = .open,
    pending_write: ?PendingWrite = null,
    /// Bytes sent by earlier SSL_write calls that returned an error.
    unreported: usize = 0,

    pub fn from(pointer: ?*const c.SSL) *Ssl {
        return @ptrCast(@alignCast(@constCast(pointer.?)));
    }

    pub fn handle(ssl: *Ssl) *c.SSL {
        return @ptrCast(ssl);
    }

    pub fn create(ctx: *Context) ?*Ssl {
        const parameters = c.X509_VERIFY_PARAM_new() orelse return null;
        if (c.X509_VERIFY_PARAM_inherit(parameters, ctx.parameters) != 1) {
            c.X509_VERIFY_PARAM_free(parameters);
            return null;
        }
        var certs = ctx.certs.clone() orelse {
            c.X509_VERIFY_PARAM_free(parameters);
            return null;
        };
        const alpn = gpa.dupe(u8, ctx.alpn) catch {
            certs.deinit();
            c.X509_VERIFY_PARAM_free(parameters);
            return null;
        };
        const ssl = gpa.create(Ssl) catch {
            gpa.free(alpn);
            certs.deinit();
            c.X509_VERIFY_PARAM_free(parameters);
            return null;
        };
        ssl.* = .{
            .ctx = ctx.retain(),
            .session_ctx = ctx.retain(),
            .options = ctx.options,
            .mode = ctx.mode,
            .quiet_shutdown = ctx.quiet_shutdown,
            .versions = ctx.versions,
            .quic_method = ctx.quic_method,
            .groups = ctx.groups,
            .certs = certs,
            .parameters = parameters,
            .verify_mode = ctx.verify_mode,
            .verify_callback = ctx.verify_callback,
            .alpn = alpn,
        };
        return ssl;
    }

    pub fn destroy(ssl: *Ssl) void {
        ssl.application.deinit(&registry, ssl);
        if (ssl.started) ssl.connection.deinit();
        if (ssl.presented) |presented| presented.destroy();
        c.BIO_free_all(ssl.rbio);
        c.BIO_free_all(ssl.wbio);
        c.X509_VERIFY_PARAM_free(ssl.parameters);
        c.X509_free(ssl.peer);
        gpa.free(ssl.peer_der);
        gpa.free(ssl.alpn);
        gpa.free(ssl.transport_parameters);
        gpa.free(ssl.verify_identity);
        gpa.free(ssl.client_ca_names);
        if (ssl.host_name) |name| gpa.free(name);
        if (ssl.peer_host_name) |name| gpa.free(name);
        ssl.certs.deinit();
        if (ssl.negotiated_ctx) |ctx| ctx.release();
        if (ssl.settled_ctx) |ctx| ctx.release();
        if (ssl.start_ctx) |ctx| ctx.release();
        ssl.session_ctx.release();
        ssl.ctx.release();
        gpa.destroy(ssl);
    }

    fn now(ssl: *const Ssl) i64 {
        return if (ssl.ctx.overrides.now_ms) |clock| clock() else nowMs();
    }

    pub fn resetErrors(ssl: *Ssl) void {
        ssl.want = c.SSL_ERROR_NONE;
        c.ERR_clear_error();
    }

    /// Switches certificates and callbacks, as a server name callback does.
    pub fn switchContext(ssl: *Ssl, next: *Context) ?*Context {
        if (ssl.ctx == next) return ssl.ctx;
        const certs = next.certs.clone() orelse return null;
        ssl.certs.deinit();
        ssl.certs = certs;
        const previous = ssl.ctx;
        ssl.ctx = next.retain();
        previous.release();
        return ssl.ctx;
    }

    /// The engine borrows the server name, protocols and groups from the start,
    /// and reads them again after a HelloRetryRequest.
    pub fn mayConfigure(ssl: *const Ssl) bool {
        if (ssl.started) errors.put(c.ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED);
        return !ssl.started;
    }

    /// Callbacks run in the middle of the engine's work, which must not start
    /// over from there.
    fn refuseReentry(ssl: *const Ssl) bool {
        if (ssl.busy) errors.put(c.ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED);
        return ssl.busy;
    }

    /// The name that `SSL_set1_host` wants in the certificate becomes part of
    /// what a session was verified for.
    pub fn setIdentity(ssl: *Ssl, name: []const u8) bool {
        const copy = std.mem.concat(gpa, u8, &.{ identity_prefix, name }) catch return false;
        gpa.free(ssl.verify_identity);
        ssl.verify_identity = copy;
        if (ssl.started and ssl.role == .client) ssl.config.verify_identity = ssl.identity();
        return true;
    }

    const identity_prefix = "host:";

    fn identity(ssl: *const Ssl) []const u8 {
        return if (ssl.verify_identity.len != 0) ssl.verify_identity else identity_prefix;
    }

    /// Whether the client may skip the server's certificate for `session`.
    /// The addresses and names in `parameters` can only be seen by a
    /// verification, so the chain that the session stands for goes through one
    /// that judges nothing else. As with libssl, trust is not judged again:
    /// BoGo's CertificateVerificationDoesNotFailOnResume tests ask for that.
    fn mayOffer(ssl: *Ssl, session: *const zig_tls.Session) bool {
        // The test harness judges certificates itself.
        if (ssl.verify_mode & c.SSL_VERIFY_PEER == 0 or ssl.ctx.overrides.custom_verify != null) return true;
        return session.peer_verified and ssl.namesFit(session.peer_chain);
    }

    fn namesFit(ssl: *Ssl, chain: []const []const u8) bool {
        if (chain.len == 0) return false;
        const before = ssl.verify_result;
        ssl.busy = true;
        defer {
            ssl.busy = false;
            ssl.verify_result = before;
            c.ERR_clear_error();
        }
        const stack = parseChain(chain) catch return false;
        defer c.sk_X509_pop_free(stack, c.X509_free);
        return ssl.judgeWith(stack, null, namesOnly) catch false;
    }

    fn namesOnly(ok: c_int, store_ctx: ?*c.X509_STORE_CTX) callconv(.c) c_int {
        if (ok == 1) return 1;
        return switch (c.X509_STORE_CTX_get_error(store_ctx)) {
            c.X509_V_ERR_HOSTNAME_MISMATCH, c.X509_V_ERR_EMAIL_MISMATCH, c.X509_V_ERR_IP_ADDRESS_MISMATCH => 0,
            else => 1,
        };
    }

    // Handshake.

    fn start(ssl: *Ssl, role: types.Role) bool {
        const range = ssl.versions.range(ssl.options) orelse {
            errors.put(c.SSL_R_NO_SUPPORTED_VERSIONS_ENABLED);
            return false;
        };
        ssl.config = .{
            .role = role,
            .hooks = .{
                .ptr = ssl,
                .randomFn = randomHook,
                .nowMsFn = nowHook,
                .verifyChainFn = verifyChainHook,
                .verifySignatureFn = verifySignatureHook,
            },
            .min_version = range.min,
            .max_version = range.max,
            .tls13_suites = ssl.ctx.tls13_suites.slice(),
            .tls12_suites = ssl.ctx.tls12_suites.slice(),
            .groups = ssl.groups.slice(),
            .verify_schemes = ssl.ctx.overrides.verify_schemes,
            .aead = &aead.provider,
            .key_exchange = &kx.provider,
            .signing_schemes = ssl.ctx.overrides.signing_schemes,
            .prefer_server_order = ssl.options & @as(u32, c.SSL_OP_CIPHER_SERVER_PREFERENCE) != 0,
            // The hook decides; see `verifyChainHook`.
            .verify_peer = true,
            .enable_tickets = ssl.options & @as(u32, c.SSL_OP_NO_TICKET) == 0,
        };
        if (ssl.quic_method != null) {
            // A server may still learn its own from the client's.
            if (role == .client and ssl.transport_parameters.len == 0) {
                errors.put(c.SSL_R_QUIC_TRANSPORT_PARAMETERS_MISCONFIGURED);
                return false;
            }
            // RFC 9001 section 8.1.
            if (role == .client and ssl.alpn.len == 0) {
                errors.put(c.SSL_R_NO_APPLICATION_PROTOCOL);
                return false;
            }
            ssl.config.quic = .{
                .ptr = ssl,
                .installSecretFn = installSecretHook,
                .writeCryptoFn = writeCryptoHook,
                .sendAlertFn = sendAlertHook,
                .transport_parameters = ssl.transport_parameters,
            };
        } else if (role == .client and ssl.transport_parameters.len != 0) {
            errors.put(c.SSL_R_QUIC_TRANSPORT_PARAMETERS_MISCONFIGURED);
            return false;
        }
        if (ssl.ctx.key_log_callback != null) ssl.config.hooks.keyLogFn = keyLogHook;
        switch (role) {
            .server => {
                ssl.config.hooks.onClientHelloFn = clientHelloHook;
                ssl.config.hooks.updateSelectionFn = updateSelectionHook;
                ssl.config.hooks.selectAlpnFn = selectAlpnHook;
                ssl.config.hooks.sealTicketFn = sealTicketHook;
                ssl.config.hooks.openTicketFn = openTicketHook;
            },
            .client => {
                ssl.config.server_name = ssl.host_name;
                ssl.config.alpn = ssl.alpn;
                ssl.config.verify_identity = ssl.identity();
                ssl.config.accept_unverified = ssl.verify_mode & c.SSL_VERIFY_PEER == 0;
                if (ssl.offered_session) |session| {
                    if (ssl.mayOffer(session)) ssl.config.session = session;
                }
                if (ssl.ctx.new_session != null) ssl.config.hooks.onNewSessionFn = newSessionHook;
                if (ssl.certs.own()) |kind| {
                    ssl.config.credential = ssl.present(kind) catch {
                        errors.put(c.ERR_R_INTERNAL_ERROR);
                        return false;
                    };
                }
            },
        }
        ssl.connection.init(gpa, &ssl.config) catch |err| {
            errors.put(errors.reasonFor(err, null));
            return false;
        };
        ssl.start_ctx = ssl.ctx.retain();
        ssl.started = true;
        return true;
    }

    fn clientAuth(ssl: *const Ssl) zig_tls.config.ClientAuth {
        if (ssl.verify_mode & c.SSL_VERIFY_PEER == 0) return .none;
        return if (ssl.verify_mode & c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT != 0) .require else .request;
    }

    /// What the client accepts decides which of our certificates to use.
    fn chooseCertificate(ssl: *Ssl, hello: *const zig_tls.config.ClientHelloView) ?certs_mod.Kind {
        var offer: certs_mod.Offer = .{
            .peer_schemes = "",
            .our_schemes = ssl.config.signing_schemes,
            .prefer_ours = ssl.config.prefer_server_order,
        };
        if (hello.extension(@backingInt(types.ExtensionType.signature_algorithms))) |body| {
            if (body.len >= 2) offer.peer_schemes = body[2..];
        }
        if (ssl.config.max_version == .tls1_3) {
            if (hello.extension(@backingInt(types.ExtensionType.supported_versions))) |body| {
                var i: usize = 1;
                while (i + 2 <= body.len) : (i += 2) {
                    if (std.mem.readInt(u16, body[i..][0..2], .big) == c.TLS1_3_VERSION) return ssl.certs.chooseForClient(offer);
                }
            }
        }
        if (hello.extension(@backingInt(types.ExtensionType.supported_groups))) |body| {
            if (body.len >= 2) offer.peer_groups = body[2..];
        }
        // More suites than exist in TLS 1.2 cannot all matter.
        var theirs: [16]types.CipherSuite = undefined;
        var count: usize = 0;
        var i: usize = 0;
        while (i + 2 <= hello.cipher_suites.len and count < theirs.len) : (i += 2) {
            const suite: types.CipherSuite = @fromBackingInt(std.mem.readInt(u16, hello.cipher_suites[i..][0..2], .big));
            if (suite.tls12Authentication() == null or std.mem.findScalar(types.CipherSuite, theirs[0..count], suite) != null) continue;
            theirs[count] = suite;
            count += 1;
        }
        offer.tls12_suites = .{ .ours = ssl.config.tls12_suites, .theirs = theirs[0..count] };
        return ssl.certs.chooseForClient(offer);
    }

    fn present(ssl: *Ssl, kind: certs_mod.Kind) Error!*const zig_tls.Credential {
        const next = try Presented.create(&ssl.certs, kind, ssl.handle(), &ssl.connection);
        if (ssl.presented) |old| old.destroy();
        ssl.presented = next;
        return &next.credential;
    }

    /// Returns what SSL_do_handshake returns.
    pub fn handshake(ssl: *Ssl) c_int {
        if (ssl.refuseReentry()) return -1;
        ssl.resetErrors();
        const role = ssl.role orelse {
            errors.put(c.SSL_R_CONNECTION_TYPE_NOT_SET);
            return -1;
        };
        if (ssl.complete) return 1;
        if (ssl.closed_early) {
            ssl.want = c.SSL_ERROR_ZERO_RETURN;
            return 0;
        }
        if (ssl.handshake_failure) |*failure| {
            // Finish sending the alert, if the transport had no room for it.
            if (ssl.started) _ = ssl.flush();
            ssl.want = c.SSL_ERROR_NONE;
            failure.restore();
            return -1;
        }
        if (!ssl.started and !ssl.start(role)) return -1;
        while (true) {
            if (ssl.connection.output().len != 0) {
                const sent = ssl.flush();
                if (sent <= 0) return sent;
            }
            const status = ssl.advance() catch |err| {
                if (err == error.PeerAlert and ssl.connection.info().close_notify_received) {
                    // An end without an error, but never a success.
                    ssl.closed_early = true;
                    ssl.read_shutdown = .close_notify;
                    ssl.want = c.SSL_ERROR_ZERO_RETURN;
                    return 0;
                }
                ssl.fail(err);
                ssl.handshake_failure = .take();
                return -1;
            };
            const info = ssl.connection.info();
            // A TLS 1.3 server has only tickets left to send, which go out
            // with its next write: a client that never reads must not hold up
            // the handshake.
            if (status == .complete or (role == .server and info.handshake_complete and info.version == .tls1_3)) {
                if (ssl.finishHandshake(role)) return 1;
                ssl.handshake_failure = .take();
                return -1;
            }
            if (ssl.connection.output().len != 0) continue;
            if (status == .want_write) return ssl.stuck();
            const received = ssl.fill();
            if (received <= 0) return received;
        }
    }

    fn advance(ssl: *Ssl) Error!zig_tls.connection.Status {
        ssl.busy = true;
        defer ssl.busy = false;
        const status = try ssl.connection.handshake();
        if (ssl.connection.askedForNoCertificate()) ssl.asked_for_none = true;
        try ssl.flushFlight();
        return status;
    }

    fn flushFlight(ssl: *Ssl) Error!void {
        if (!ssl.unflushed) return;
        ssl.unflushed = false;
        const callback = ssl.quic_method.?.flush_flight orelse return error.InternalError;
        if (callback(ssl.handle()) != 1) return callbackFailed();
    }

    // QUIC.

    pub fn setTransportParameters(ssl: *Ssl, parameters: []const u8) bool {
        // Too late: they went out in the first message.
        if (ssl.started and (ssl.role != .server or ssl.sent_parameters)) {
            errors.put(c.ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED);
            return false;
        }
        const copy = gpa.dupe(u8, parameters) catch {
            errors.put(c.ERR_R_MALLOC_FAILURE);
            return false;
        };
        gpa.free(ssl.transport_parameters);
        ssl.transport_parameters = copy;
        if (ssl.started) ssl.config.quic.?.transport_parameters = copy;
        return true;
    }

    /// Takes handshake bytes from CRYPTO frames for the next `handshake` or
    /// `processPostHandshake`.
    pub fn provideCrypto(ssl: *Ssl, level: types.EncryptionLevel, data: []const u8) bool {
        if (ssl.refuseReentry()) return false;
        ssl.resetErrors();
        const role = ssl.role orelse {
            errors.put(c.SSL_R_CONNECTION_TYPE_NOT_SET);
            return false;
        };
        if (ssl.quic_method == null) {
            errors.put(c.ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED);
            return false;
        }
        if (!ssl.started and !ssl.start(role)) return false;
        ssl.connection.provideCrypto(level, data) catch |err| {
            if (ssl.connection.info().failure != null) {
                ssl.failCrypto(err);
            } else errors.put(switch (err) {
                // The bytes were not taken, and nothing else has happened.
                error.UnexpectedMessage => c.SSL_R_WRONG_ENCRYPTION_LEVEL_RECEIVED,
                else => errors.reasonFor(err, null),
            });
            return false;
        };
        return true;
    }

    pub fn processPostHandshake(ssl: *Ssl) bool {
        if (ssl.refuseReentry()) return false;
        ssl.resetErrors();
        if (ssl.quic_method == null or !ssl.complete) {
            errors.put(c.ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED);
            return false;
        }
        if (ssl.read_shutdown == .failed) {
            ssl.read_failure.restore();
            return false;
        }
        const status = ssl.advance() catch |err| {
            ssl.failCrypto(err);
            return false;
        };
        if (status == .complete) return true;
        ssl.failCrypto(error.InternalError);
        return false;
    }

    /// The failure is final for both halves of the interface.
    fn failCrypto(ssl: *Ssl, err: Error) void {
        ssl.fail(err);
        ssl.read_failure = .take();
        ssl.read_shutdown = .failed;
        if (!ssl.complete) ssl.handshake_failure = ssl.read_failure;
    }

    /// The engine asked for something it gave no means to provide.
    fn stuck(ssl: *Ssl) c_int {
        ssl.fail(error.InternalError);
        ssl.handshake_failure = .take();
        return -1;
    }

    /// NGINX and others rely on X509_V_OK where no certificate was asked for.
    pub fn verifyResult(ssl: *const Ssl) c_long {
        if (ssl.has_session) return ssl.verify_result;
        return if (ssl.asked_for_none) c.X509_V_OK else c.X509_V_ERR_INVALID_CALL;
    }

    fn finishHandshake(ssl: *Ssl, role: types.Role) bool {
        const info = ssl.connection.info();
        if (info.resumed) {
            // The rules may have changed since the session was offered.
            if (role == .client and ssl.verify_mode & c.SSL_VERIFY_PEER != 0 and
                (!ssl.connection.peer_verified or !std.mem.eql(u8, ssl.connection.verified_identity, ssl.identity()) or
                    (ssl.ctx.overrides.custom_verify == null and !ssl.namesFit(info.peer_chain))))
            {
                errors.put(c.SSL_R_CERTIFICATE_VERIFY_FAILED);
                return false;
            }
            if (info.peer_chain.len != 0) ssl.keepPeer(info.peer_chain[0]) catch |err| {
                if (c.ERR_peek_error() == 0) errors.put(errors.reasonFor(err, null));
                return false;
            };
            ssl.verify_result = ssl.ticket_verify_result;
        } else if (!ssl.has_session) {
            // Only a server gets here without having judged a certificate.
            if (role == .client or info.peer_chain.len != 0) {
                errors.put(c.ERR_R_INTERNAL_ERROR);
                return false;
            }
            ssl.verify_result = c.X509_V_OK;
        }
        ssl.has_session = true;
        ssl.complete = true;
        return true;
    }

    fn keepPeer(ssl: *Ssl, der: []const u8) Error!void {
        const copy = try gpa.dupe(u8, der);
        const x509 = certs_mod.parse(der) orelse {
            gpa.free(copy);
            return unreadable();
        };
        c.X509_free(ssl.peer);
        gpa.free(ssl.peer_der);
        ssl.peer = x509;
        ssl.peer_der = copy;
    }

    /// Reports an engine error on the queue and tries to send its alert.
    fn fail(ssl: *Ssl, err: Error) void {
        const info = ssl.connection.info();
        // A callback may already have said more than the engine can.
        if (c.ERR_peek_error() == 0) {
            errors.put(errors.reasonFor(err, info.alert_received));
            // Like libssl, says in addition that the server turned down our
            // ClientHello, most likely because nothing in it suits both.
            if (err == error.PeerAlert and info.alert_received == .handshake_failure and ssl.role == .client and info.version == null)
                errors.put(c.SSL_R_HANDSHAKE_FAILURE_ON_CLIENT_HELLO);
        }
        if (info.alert_sent != null) ssl.write_shutdown = .failed;
        if (ssl.connection.output().len != 0) {
            const reported: errors.Saved = .take();
            _ = ssl.flush();
            reported.restore();
        }
        ssl.want = c.SSL_ERROR_NONE;
    }

    // Transport.

    /// Sends everything the engine has queued. Returns 1, or what BIO_write
    /// returned.
    fn flush(ssl: *Ssl) c_int {
        while (true) {
            const bytes = ssl.connection.output();
            if (bytes.len == 0) return 1;
            const wbio = ssl.wbio orelse {
                errors.put(c.SSL_R_BIO_NOT_SET);
                return -1;
            };
            const sent = c.BIO_write(wbio, bytes.ptr, @intCast(@min(bytes.len, std.math.maxInt(c_int))));
            if (sent <= 0) {
                ssl.want = c.SSL_ERROR_WANT_WRITE;
                return sent;
            }
            if (sent > bytes.len) {
                errors.put(c.ERR_R_INTERNAL_ERROR);
                return -1;
            }
            ssl.connection.outputConsume(@intCast(sent));
        }
    }

    /// Reads towards the end of the current record and never past it.
    fn fill(ssl: *Ssl) c_int {
        if (ssl.quic_method != null) {
            ssl.want = c.SSL_ERROR_WANT_READ;
            return -1;
        }
        const needed = ssl.connection.inputNeeded();
        const space = ssl.connection.inputBuffer();
        const wanted = @min(needed, space.len, std.math.maxInt(c_int));
        if (wanted == 0) return ssl.stuck();
        const rbio = ssl.rbio orelse {
            errors.put(c.SSL_R_BIO_NOT_SET);
            return -1;
        };
        const received = c.BIO_read(rbio, space.ptr, @intCast(wanted));
        if (received <= 0) {
            if (received == 0 and c.BIO_should_retry(rbio) == 0 and ssl.complete and ssl.read_shutdown == .open) {
                errors.put(c.SSL_R_UNEXPECTED_EOF_WHILE_READING);
                ssl.read_failure = .take();
                ssl.read_shutdown = .unexpected_eof;
                return 0;
            }
            ssl.want = c.SSL_ERROR_WANT_READ;
            return received;
        }
        if (received > wanted) return ssl.stuck();
        ssl.connection.inputCommit(@intCast(received));
        ssl.partial_record = ssl.connection.inputNeeded() != 0;
        return 1;
    }

    /// What a session remembers of the handshake that made it.
    pub const Origin = struct { group: u16, scheme: u16 };

    pub fn origin(ssl: *const Ssl) Origin {
        const info = ssl.connection.info();
        const resumed = info.resumed;
        return .{
            .group = if (info.group) |group| @backingInt(group) else if (resumed) ssl.ticket_group else 0,
            .scheme = if (info.peer_signature_scheme) |scheme| @backingInt(scheme) else if (resumed) ssl.ticket_scheme else 0,
        };
    }

    pub fn pending(ssl: *const Ssl) usize {
        return if (ssl.started and ssl.complete) ssl.connection.pendingPlaintext() else 0;
    }

    /// Finishes the handshake on behalf of SSL_read and SSL_write.
    fn ensureHandshake(ssl: *Ssl) c_int {
        if (ssl.complete) return 1;
        const result = ssl.handshake();
        if (result == 0) {
            errors.put(c.SSL_R_SSL_HANDSHAKE_FAILURE);
            return -1;
        }
        return result;
    }

    pub fn read(ssl: *Ssl, out: []u8) c_int {
        if (ssl.refuseReentry()) return -1;
        ssl.resetErrors();
        if (ssl.refuseOverQuic()) return -1;
        if (ssl.role == null) {
            errors.put(c.SSL_R_UNINITIALIZED);
            return -1;
        }
        switch (ssl.read_shutdown) {
            .failed => {
                ssl.read_failure.restore();
                return -1;
            },
            .unexpected_eof => {
                ssl.read_failure.restore();
                return 0;
            },
            .open, .close_notify => {},
        }
        const ready = ssl.ensureHandshake();
        if (ready <= 0) return ready;
        if (ssl.read_shutdown == .close_notify) {
            ssl.want = c.SSL_ERROR_ZERO_RETURN;
            return 0;
        }
        while (true) {
            const result = ssl.readEngine(out) catch |err| {
                ssl.fail(err);
                // Our own alert ended this: nothing was received.
                if (err == error.Closed) return -1;
                ssl.read_failure = .take();
                ssl.read_shutdown = .failed;
                return -1;
            };
            switch (result) {
                .bytes => |count| {
                    if (count > out.len) return ssl.stuckReading();
                    if (count != 0 or out.len == 0) return @intCast(count);
                    // Nothing but bookkeeping in that record.
                    if (ssl.connection.inputNeeded() == 0) return ssl.stuckReading();
                },
                .closed => {
                    ssl.read_shutdown = .close_notify;
                    ssl.want = c.SSL_ERROR_ZERO_RETURN;
                    return 0;
                },
                .want_write => {
                    if (ssl.connection.output().len == 0) return ssl.stuckReading();
                    const sent = ssl.flush();
                    if (sent <= 0) return sent;
                },
                .want_read => {
                    const received = ssl.fill();
                    if (received <= 0) return received;
                },
            }
        }
    }

    fn readEngine(ssl: *Ssl, out: []u8) Error!zig_tls.connection.ReadResult {
        ssl.busy = true;
        defer ssl.busy = false;
        return ssl.connection.read(out);
    }

    fn stuckReading(ssl: *Ssl) c_int {
        errors.put(c.ERR_R_INTERNAL_ERROR);
        ssl.read_failure = .take();
        ssl.read_shutdown = .failed;
        return -1;
    }

    /// QUIC has its own streams, and closes connections by itself.
    fn refuseOverQuic(ssl: *Ssl) bool {
        if (ssl.quic_method == null) return false;
        errors.put(c.ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED);
        return true;
    }

    pub fn write(ssl: *Ssl, ptr: ?[*]const u8, length: c_int) c_int {
        if (ssl.refuseReentry()) return -1;
        ssl.resetErrors();
        if (ssl.refuseOverQuic()) return -1;
        if (ssl.role == null) {
            errors.put(c.SSL_R_UNINITIALIZED);
            return -1;
        }
        const ready = ssl.ensureHandshake();
        if (ready <= 0) return ready;
        const total = std.math.cast(usize, length) orelse {
            errors.put(c.SSL_R_BAD_LENGTH);
            return -1;
        };
        if (ssl.write_shutdown != .open) {
            errors.put(c.SSL_R_PROTOCOL_IS_SHUTDOWN);
            return -1;
        }
        var written = ssl.unreported;
        if (total < written or (ptr == null and total != 0)) {
            errors.put(c.SSL_R_BAD_LENGTH);
            return -1;
        }
        const empty = [_]u8{};
        const all: []const u8 = if (ptr) |bytes| bytes[0..total] else &empty;
        while (true) {
            const rest = all[written..];
            const result = ssl.writeRecord(rest);
            if (result <= 0) {
                ssl.unreported = written;
                return result;
            }
            if (ssl.pending_write) |sent| written += sent.length;
            ssl.pending_write = null;
            if (written == total or ssl.mode & @as(u32, c.SSL_MODE_ENABLE_PARTIAL_WRITE) != 0) {
                ssl.unreported = 0;
                return @intCast(written);
            }
        }
    }

    /// Seals and sends one record from the front of `data`, or finishes the
    /// one an earlier call left. On success `pending_write` says how much of
    /// `data` it held.
    fn writeRecord(ssl: *Ssl, data: []const u8) c_int {
        if (ssl.pending_write) |sealed| {
            const moved = ssl.mode & @as(u32, c.SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER) == 0 and sealed.ptr != data.ptr;
            // The record holds the bytes of the first attempt.
            if (sealed.length > data.len or moved) {
                errors.put(c.SSL_R_BAD_WRITE_RETRY);
                return -1;
            }
            return ssl.flush();
        }
        if (data.len == 0) return ssl.flush();
        // Sealed before the output in front of it is gone, so that a blocked
        // write is always one that the caller has to repeat.
        const result = ssl.connection.writeBehind(data) catch |err| {
            ssl.fail(err);
            ssl.write_shutdown = .failed;
            return -1;
        };
        const count = switch (result) {
            .bytes => |count| count,
            // Neither can happen after the handshake.
            .want_read, .want_write => 0,
        };
        if (count == 0 or count > data.len) {
            errors.put(c.ERR_R_INTERNAL_ERROR);
            ssl.write_shutdown = .failed;
            return -1;
        }
        ssl.pending_write = .{ .ptr = data.ptr, .length = count };
        return ssl.flush();
    }

    /// While a write waits to be repeated this fails with BAD_WRITE_RETRY and
    /// changes nothing. libssl marks its side as shut down first, after which
    /// the write can never be finished and neither can the shutdown.
    pub fn shutdown(ssl: *Ssl) c_int {
        if (ssl.refuseReentry()) return -1;
        ssl.resetErrors();
        if (ssl.role == null) {
            errors.put(c.SSL_R_UNINITIALIZED);
            return -1;
        }
        // Callers shut down before freeing whether or not the handshake worked.
        if (!ssl.complete) return 1;
        if (ssl.quiet_shutdown) {
            ssl.write_shutdown = .close_notify;
            ssl.read_shutdown = .close_notify;
            return 1;
        }
        if (ssl.write_shutdown != .close_notify) {
            if (ssl.write_shutdown == .failed) {
                errors.put(c.SSL_R_PROTOCOL_IS_SHUTDOWN);
                return -1;
            }
            // The caller still owes the rest of a record it was told is unsent.
            // Closing behind it would make a cut-off message look complete.
            if (ssl.pending_write != null) {
                errors.put(c.SSL_R_BAD_WRITE_RETRY);
                return -1;
            }
            ssl.connection.sendCloseNotify() catch |err| {
                errors.put(errors.reasonFor(err, null));
                return -1;
            };
            ssl.write_shutdown = .close_notify;
            if (ssl.flush() <= 0) return -1;
        } else if (ssl.connection.output().len != 0) {
            if (ssl.flush() <= 0) return -1;
        } else if (ssl.read_shutdown != .close_notify) {
            // An empty read brings data in without taking it from the caller.
            const result = ssl.read(&.{});
            if (ssl.pending() != 0) {
                errors.put(c.SSL_R_APPLICATION_DATA_ON_SHUTDOWN);
                return -1;
            }
            if (result > 0 or ssl.read_shutdown != .close_notify) return -1;
        }
        return @intFromBool(ssl.read_shutdown == .close_notify);
    }

    /// The new keys, and the wish for new ones from the peer, go out with the
    /// next write.
    pub fn keyUpdate(ssl: *Ssl, request: c_int) c_int {
        if (ssl.refuseReentry()) return 0;
        ssl.resetErrors();
        const reason: c_int = if (ssl.role == null)
            c.SSL_R_UNINITIALIZED
        else if (ssl.quic_method != null)
            c.ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED
        else if (!ssl.complete)
            c.SSL_R_HANDSHAKE_NOT_COMPLETE
        else if (ssl.connection.info().version != .tls1_3)
            c.SSL_R_WRONG_SSL_VERSION
        else if (request != c.SSL_KEY_UPDATE_REQUESTED and request != c.SSL_KEY_UPDATE_NOT_REQUESTED)
            c.ERR_R_INTERNAL_ERROR
        else if (ssl.write_shutdown != .open)
            c.SSL_R_PROTOCOL_IS_SHUTDOWN
        else reason: {
            ssl.connection.requestKeyUpdate(request == c.SSL_KEY_UPDATE_REQUESTED) catch |err| break :reason errors.reasonFor(err, null);
            return 1;
        };
        errors.put(reason);
        return 0;
    }

    pub fn sendFatalAlert(ssl: *Ssl, alert: u8) c_int {
        if (ssl.refuseReentry()) return -1;
        if (!ssl.started) {
            const role = ssl.role orelse {
                errors.put(c.SSL_R_UNINITIALIZED);
                return -1;
            };
            if (!ssl.start(role)) return -1;
        }
        const description: types.AlertDescription = @fromBackingInt(alert);
        if (ssl.write_shutdown != .open) {
            // Repeating the call finishes an alert that did not fit.
            if (ssl.connection.info().alert_sent == description and ssl.connection.output().len != 0) return ssl.flush();
            errors.put(c.SSL_R_PROTOCOL_IS_SHUTDOWN);
            return -1;
        }
        ssl.connection.sendFatalAlert(description);
        ssl.write_shutdown = .failed;
        return ssl.flush();
    }

    pub fn getError(ssl: *const Ssl, result: c_int) c_int {
        if (result > 0) return c.SSL_ERROR_NONE;
        const code = c.ERR_peek_error();
        if (code != 0) return if (c.ERR_GET_LIB(code) == c.ERR_LIB_SYS) c.SSL_ERROR_SYSCALL else c.SSL_ERROR_SSL;
        switch (ssl.want) {
            c.SSL_ERROR_ZERO_RETURN => return c.SSL_ERROR_ZERO_RETURN,
            c.SSL_ERROR_WANT_READ => {
                if (ssl.quic_method != null) return c.SSL_ERROR_WANT_READ;
                const bio = ssl.rbio orelse return c.SSL_ERROR_SYSCALL;
                if (c.BIO_should_read(bio) != 0) return c.SSL_ERROR_WANT_READ;
                if (c.BIO_should_write(bio) != 0) return c.SSL_ERROR_WANT_WRITE;
            },
            c.SSL_ERROR_WANT_WRITE => {
                const bio = ssl.wbio orelse return c.SSL_ERROR_SYSCALL;
                if (c.BIO_should_write(bio) != 0) return c.SSL_ERROR_WANT_WRITE;
                if (c.BIO_should_read(bio) != 0) return c.SSL_ERROR_WANT_READ;
            },
            else => {},
        }
        return c.SSL_ERROR_SYSCALL;
    }

    pub fn getShutdown(ssl: *const Ssl) c_int {
        var flags: c_int = 0;
        if (ssl.read_shutdown == .close_notify or ssl.read_shutdown == .failed) flags |= c.SSL_RECEIVED_SHUTDOWN;
        if (ssl.write_shutdown == .close_notify) flags |= c.SSL_SENT_SHUTDOWN;
        return flags;
    }

    fn parseChain(chain: []const []const u8) Error!*certs_mod.X509Stack {
        const stack = c.sk_X509_new_null() orelse return error.OutOfMemory;
        errdefer c.sk_X509_pop_free(stack, c.X509_free);
        for (chain) |der| {
            const x509 = certs_mod.parse(der) orelse return unreadable();
            if (c.sk_X509_push(stack, x509) == 0) {
                c.X509_free(x509);
                return error.OutOfMemory;
            }
        }
        return stack;
    }

    /// `verified` only if a verification ran and found nothing wrong: under
    /// SSL_VERIFY_NONE any other chain gets through as `unverified`.
    fn verifyChain(ssl: *Ssl, chain: []const []const u8) Error!zig_tls.config.Verdict {
        if (chain.len == 0) return error.InternalError;
        const tls13 = (ssl.connection.info().version orelse return error.InternalError) == .tls1_3;
        const stack = try parseChain(chain);
        defer c.sk_X509_pop_free(stack, c.X509_free);
        const leaf = c.sk_X509_value(stack, 0) orelse return error.InternalError;
        const key = c.X509_get0_pubkey(leaf) orelse {
            errors.put(c.SSL_R_DECODE_ERROR);
            return error.DecodeError;
        };
        // libssl tolerates RSA servers with an encryption-only certificate in
        // TLS 1.2, where RSA once was a key exchange.
        const lenient = !ssl.ctx.overrides.enforce_rsa_key_usage and !tls13 and ssl.role == .client and c.EVP_PKEY_id(key) == c.EVP_PKEY_RSA;
        const usable = lenient or certs_mod.allowsSignatures(leaf);
        // TLS 1.3 looks at the leaf first; `verifySignatureHook` has already.
        if (tls13 and !usable) return unusable();
        // In TLS 1.2 our group list covers the certificate's curve too.
        if (!tls13 and ssl.role == .client) {
            if (certs_mod.leafGroup(key)) |group| {
                if (!ssl.groups.contains(group)) {
                    errors.put(c.SSL_R_BAD_ECC_CERT);
                    return error.IllegalParameter;
                }
            }
        }
        try ssl.keepPeer(chain[0]);
        const verdict = try ssl.verdictOn(stack);
        // TLS 1.2 does so last, also when the chain did not have to be good.
        if (!usable) return unusable();
        return verdict;
    }

    /// libcrypto's reasons for a certificate it cannot read say where in the
    /// ASN.1 it gave up. Callers look for the one of libssl. A lack of memory
    /// says nothing about the certificate.
    fn unreadable() Error {
        while (true) {
            const code = c.ERR_get_error();
            if (code == 0) break;
            if (c.ERR_GET_REASON(code) != c.ERR_R_MALLOC_FAILURE) continue;
            c.ERR_clear_error();
            return error.OutOfMemory;
        }
        errors.put(c.SSL_R_CANNOT_PARSE_LEAF_CERT);
        return error.DecodeError;
    }

    fn unusable() Error {
        errors.put(c.SSL_R_KEY_USAGE_BIT_INCORRECT);
        return error.IllegalParameter;
    }

    fn verdictOn(ssl: *Ssl, stack: *certs_mod.X509Stack) Error!zig_tls.config.Verdict {
        if (ssl.ctx.overrides.custom_verify) |callback| {
            ssl.has_session = true;
            var alert: u8 = c.SSL_AD_CERTIFICATE_UNKNOWN;
            if (callback(ssl.handle(), &alert) == c.ssl_verify_ok) {
                ssl.verify_result = c.X509_V_OK;
                return .verified;
            }
            ssl.verify_result = c.X509_V_ERR_APPLICATION_VERIFICATION;
            if (ssl.verify_mode == 0) {
                c.ERR_clear_error();
                return .unverified;
            }
            errors.put(c.SSL_R_CERTIFICATE_VERIFY_FAILED);
            return errors.fromAlert(alert);
        }

        const accepted = try ssl.judge(stack);
        ssl.has_session = true;
        if (!accepted and ssl.verify_mode != 0) {
            errors.put(c.SSL_R_CERTIFICATE_VERIFY_FAILED);
            return errors.fromAlert(alertForVerifyResult(ssl.verify_result));
        }
        c.ERR_clear_error();
        // A callback may accept a chain and still leave an error behind.
        return if (accepted and ssl.verify_result == c.X509_V_OK) .verified else .unverified;
    }

    /// The chain verification of libssl: same purpose, parameters and
    /// callbacks. Leaves the details in `verify_result`.
    fn judge(ssl: *Ssl, stack: *certs_mod.X509Stack) Error!bool {
        return ssl.judgeWith(stack, ssl.ctx.chain_callback, ssl.verify_callback);
    }

    fn judgeWith(ssl: *Ssl, stack: *certs_mod.X509Stack, chain_callback: @FieldType(Context, "chain_callback"), verify_callback: VerifyCallback) Error!bool {
        const leaf = c.sk_X509_value(stack, 0) orelse return error.InternalError;
        const store_ctx = c.X509_STORE_CTX_new() orelse return error.OutOfMemory;
        defer c.X509_STORE_CTX_free(store_ctx);
        const purpose = if (ssl.role == .server) "ssl_client" else "ssl_server";
        if (c.X509_STORE_CTX_init(store_ctx, ssl.ctx.store, leaf, stack) != 1 or
            c.X509_STORE_CTX_set_ex_data(store_ctx, 0, ssl) != 1 or
            c.X509_STORE_CTX_set_default(store_ctx, purpose) != 1 or
            c.X509_VERIFY_PARAM_set1(c.X509_STORE_CTX_get0_param(store_ctx), ssl.parameters) != 1)
        {
            errors.put(c.ERR_R_X509_LIB);
            return error.InternalError;
        }
        if (verify_callback != null) c.X509_STORE_CTX_set_verify_cb(store_ctx, verify_callback);
        const verdict = if (chain_callback) |callback|
            callback(store_ctx, ssl.ctx.chain_argument)
        else
            c.X509_verify_cert(store_ctx);
        ssl.verify_result = c.X509_STORE_CTX_get_error(store_ctx);
        return verdict > 0;
    }

    /// When the client's certificate expires; its tickets live no longer.
    fn peerNotAfter(ssl: *const Ssl) i64 {
        if (ssl.connection.info().resumed) return ssl.ticket_not_after;
        const forever = std.math.maxInt(i64);
        const x509 = ssl.peer orelse return forever;
        var seconds: i64 = 0;
        // A date that cannot be read is no reason to trust it for longer.
        return if (c.ASN1_TIME_to_posix(c.X509_get0_notAfter(x509), &seconds) == 1) seconds else 0;
    }
};

pub fn alertForVerifyResult(result: c_long) c_int {
    return switch (result) {
        c.X509_V_ERR_CERT_CHAIN_TOO_LONG,
        c.X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT,
        c.X509_V_ERR_INVALID_CA,
        c.X509_V_ERR_PATH_LENGTH_EXCEEDED,
        c.X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN,
        c.X509_V_ERR_UNABLE_TO_GET_CRL,
        c.X509_V_ERR_UNABLE_TO_GET_CRL_ISSUER,
        c.X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT,
        c.X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY,
        c.X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE,
        => c.SSL_AD_UNKNOWN_CA,
        c.X509_V_ERR_UNABLE_TO_DECRYPT_CERT_SIGNATURE,
        c.X509_V_ERR_UNABLE_TO_DECRYPT_CRL_SIGNATURE,
        c.X509_V_ERR_UNABLE_TO_DECODE_ISSUER_PUBLIC_KEY,
        c.X509_V_ERR_ERROR_IN_CERT_NOT_BEFORE_FIELD,
        c.X509_V_ERR_ERROR_IN_CERT_NOT_AFTER_FIELD,
        c.X509_V_ERR_ERROR_IN_CRL_LAST_UPDATE_FIELD,
        c.X509_V_ERR_ERROR_IN_CRL_NEXT_UPDATE_FIELD,
        c.X509_V_ERR_CERT_UNTRUSTED,
        c.X509_V_ERR_CERT_REJECTED,
        c.X509_V_ERR_HOSTNAME_MISMATCH,
        c.X509_V_ERR_EMAIL_MISMATCH,
        c.X509_V_ERR_IP_ADDRESS_MISMATCH,
        => c.SSL_AD_BAD_CERTIFICATE,
        c.X509_V_ERR_CERT_SIGNATURE_FAILURE,
        c.X509_V_ERR_CRL_SIGNATURE_FAILURE,
        => c.SSL_AD_DECRYPT_ERROR,
        c.X509_V_ERR_CERT_HAS_EXPIRED,
        c.X509_V_ERR_CERT_NOT_YET_VALID,
        c.X509_V_ERR_CRL_HAS_EXPIRED,
        c.X509_V_ERR_CRL_NOT_YET_VALID,
        => c.SSL_AD_CERTIFICATE_EXPIRED,
        c.X509_V_ERR_CERT_REVOKED => c.SSL_AD_CERTIFICATE_REVOKED,
        c.X509_V_ERR_UNSPECIFIED,
        c.X509_V_ERR_OUT_OF_MEM,
        c.X509_V_ERR_INVALID_CALL,
        c.X509_V_ERR_STORE_LOOKUP,
        => c.SSL_AD_INTERNAL_ERROR,
        c.X509_V_ERR_APPLICATION_VERIFICATION => c.SSL_AD_HANDSHAKE_FAILURE,
        c.X509_V_ERR_INVALID_PURPOSE, c.X509_V_UNABLE_TO_GET_CERTS_PUBLIC_KEY => c.SSL_AD_UNSUPPORTED_CERTIFICATE,
        else => c.SSL_AD_CERTIFICATE_UNKNOWN,
    };
}

// Engine hooks. Each gets the connection back as its pointer.

fn self(ptr: *anyopaque) *Ssl {
    return @ptrCast(@alignCast(ptr));
}

fn fillRandom(out: []u8) void {
    // Going on without randomness would expose every key.
    if (c.RAND_bytes(out.ptr, out.len) != 1) std.process.abort();
}

fn randomHook(_: *anyopaque, out: []u8) void {
    fillRandom(out);
}

pub fn nowMs() i64 {
    // An unknown time is far past every expiry.
    const unknown = std.math.maxInt(i64);
    if (builtin.os.tag == .windows) {
        var now: c.struct_timespec = undefined;
        if (c.timespec_get(&now, c.TIME_UTC) != c.TIME_UTC) return unknown;
        return @as(i64, now.tv_sec) *| 1000 +| @divTrunc(@as(i64, now.tv_nsec), 1_000_000);
    }
    // musl's struct timespec has bit fields, which translate-c leaves opaque.
    var now: std.c.timespec = undefined;
    if (std.c.clock_gettime(.REALTIME, &now) != 0) return unknown;
    return @as(i64, now.sec) *| 1000 +| @divTrunc(@as(i64, now.nsec), 1_000_000);
}

fn nowHook(ptr: *anyopaque) i64 {
    return self(ptr).now();
}

fn verifyChainHook(ptr: *anyopaque, chain: []const []const u8) Error!zig_tls.config.Verdict {
    return self(ptr).verifyChain(chain);
}

fn verifySignatureHook(ptr: *anyopaque, version: types.ProtocolVersion, scheme: types.SignatureScheme, leaf: []const u8, message: []const u8, sig: []const u8) Error!void {
    const ssl = self(ptr);
    if (ssl.peer == null or !std.mem.eql(u8, ssl.peer_der, leaf)) {
        if (version == .tls1_3) {
            // A leaf that may not sign is never shown to the caller.
            const x509 = certs_mod.parse(leaf) orelse return Ssl.unreadable();
            defer c.X509_free(x509);
            if (!certs_mod.allowsSignatures(x509)) return Ssl.unusable();
        }
        try ssl.keepPeer(leaf);
    }
    const key = c.X509_get0_pubkey(ssl.peer) orelse return error.DecodeError;
    certs_mod.verifySignature(key, scheme, version == .tls1_3, message, sig) catch |err| {
        // libcrypto's own reasons would hide which check failed.
        c.ERR_clear_error();
        errors.put(if (err == error.IllegalParameter) c.SSL_R_WRONG_SIGNATURE_TYPE else c.SSL_R_BAD_SIGNATURE);
        return err;
    };
}

fn clientHelloHook(ptr: *anyopaque, hello: *const zig_tls.config.ClientHelloView, server_name: ?[]const u8, selection: *zig_tls.config.ServerSelection) Error!void {
    const ssl = self(ptr);
    if (server_name) |name| {
        if (std.mem.findScalar(u8, name, 0) != null) return error.DecodeError;
        const copy = try gpa.dupeSentinel(u8, name, 0);
        if (ssl.peer_host_name) |old| gpa.free(old);
        ssl.peer_host_name = copy;
    }
    if (ssl.ctx.client_hello_callback) |callback| {
        ssl.client_hello = hello;
        defer ssl.client_hello = null;
        var alert: c_int = c.SSL_AD_INTERNAL_ERROR;
        if (callback(ssl.handle(), &alert, ssl.ctx.client_hello_argument) != 1) {
            errors.put(c.SSL_R_CONNECTION_REJECTED);
            return errors.fromAlert(alert);
        }
    }

    var acknowledge = false;
    const namer = if (ssl.ctx.server_name_callback != null) ssl.ctx else ssl.session_ctx;
    if (namer.server_name_callback) |callback| {
        var alert: c_int = c.SSL_AD_UNRECOGNIZED_NAME;
        switch (callback(ssl.handle(), &alert, namer.server_name_argument)) {
            c.SSL_TLSEXT_ERR_ALERT_FATAL => {
                errors.put(c.SSL_R_CLIENTHELLO_TLSEXT);
                return errors.fromAlert(alert);
            },
            c.SSL_TLSEXT_ERR_NOACK => {},
            else => acknowledge = server_name != null,
        }
    }

    // A callback may have switched the context: take everything from it now.
    const ctx = ssl.ctx;
    if (ssl.negotiated_ctx) |old| old.release();
    ssl.negotiated_ctx = ctx.retain();
    ssl.config.tls12_suites = ctx.tls12_suites.slice();
    ssl.config.tls13_suites = ctx.tls13_suites.slice();
    try settle(ssl, hello, selection);
    selection.acknowledge_server_name = acknowledge;
}

/// Settles what may still change until the server's own certificate is sent.
fn settle(ssl: *Ssl, hello: *const zig_tls.config.ClientHelloView, selection: *zig_tls.config.ServerSelection) Error!void {
    const ctx = ssl.ctx;
    if (ssl.settled_ctx) |old| old.release();
    ssl.settled_ctx = ctx.retain();
    const kind = ssl.chooseCertificate(hello) orelse {
        errors.put(c.SSL_R_NO_CERTIFICATE_SET);
        return error.HandshakeFailure;
    };
    selection.credential = try ssl.present(kind);
    selection.client_auth = ssl.clientAuth();
    // The context keeps the names, but its list may grow and move before a
    // second ClientHello is answered.
    const names = try gpa.dupe([]const u8, ctx.client_ca_der.items);
    gpa.free(ssl.client_ca_names);
    ssl.client_ca_names = names;
    selection.client_ca_names = names;
    const session_context = ssl.certs.sessionContext();
    @memcpy(ssl.session_context[0..session_context.len], session_context);
    selection.session_context = ssl.session_context[0..session_context.len];
}

fn updateSelectionHook(ptr: *anyopaque, hello: ?*const zig_tls.config.ClientHelloView, selection: *zig_tls.config.ServerSelection) Error!void {
    const ssl = self(ptr);
    if (hello) |first| return settle(ssl, first, selection);
    selection.client_auth = ssl.clientAuth();
}

fn selectAlpnHook(ptr: *anyopaque, offered: []const u8) Error!?[]const u8 {
    const ssl = self(ptr);
    const callback = ssl.ctx.alpn_callback orelse return null;
    var chosen: [*c]const u8 = null;
    var length: u8 = 0;
    const offered_length = std.math.cast(c_uint, offered.len) orelse return error.DecodeError;
    switch (callback(ssl.handle(), &chosen, &length, offered.ptr, offered_length, ssl.ctx.alpn_argument)) {
        c.SSL_TLSEXT_ERR_OK => {
            if (length == 0 or chosen == null) {
                errors.put(c.SSL_R_INVALID_ALPN_PROTOCOL);
                return error.InternalError;
            }
            // The callback's memory may not outlive this call.
            @memcpy(ssl.alpn_choice[0..length], chosen[0..length]);
            return ssl.alpn_choice[0..length];
        },
        c.SSL_TLSEXT_ERR_NOACK, c.SSL_TLSEXT_ERR_ALERT_WARNING => return null,
        c.SSL_TLSEXT_ERR_ALERT_FATAL => {
            errors.put(c.SSL_R_NO_APPLICATION_PROTOCOL);
            return error.NoApplicationProtocol;
        },
        else => return error.InternalError,
    }
}

fn sealTicketHook(ptr: *anyopaque, plaintext: []const u8, out: []u8) ?usize {
    const ssl = self(ptr);
    const origin = ssl.origin();
    const prefix: TicketPrefix = .{
        .group = origin.group,
        .scheme = origin.scheme,
        // Tickets go out after the peer was judged, but before the handshake
        // counts as complete.
        .verify_result = std.math.cast(i32, if (ssl.connection.info().resumed)
            ssl.ticket_verify_result
        else if (ssl.has_session) ssl.verify_result else c.X509_V_OK) orelse return null,
        .has_peer_certificate = @intFromBool(ssl.peer != null or ssl.connection.info().peer_chain.len != 0),
        .quic = @intFromBool(ssl.quic_method != null),
        .not_after = ssl.peerNotAfter(),
    };
    const joined = gpa.alloc(u8, @sizeOf(TicketPrefix) + plaintext.len) catch return null;
    defer {
        std.crypto.secureZero(u8, joined);
        gpa.free(joined);
    }
    @memcpy(joined[0..@sizeOf(TicketPrefix)], std.mem.asBytes(&prefix));
    @memcpy(joined[@sizeOf(TicketPrefix)..], plaintext);
    return ssl.session_ctx.ticket_keys.seal(ssl.now(), fillRandom, joined, out);
}

fn openTicketHook(ptr: *anyopaque, ticket: []const u8, out: []u8) ?usize {
    const ssl = self(ptr);
    const joined = gpa.alloc(u8, ticket.len) catch return null;
    defer {
        std.crypto.secureZero(u8, joined);
        gpa.free(joined);
    }
    const length = ssl.session_ctx.ticket_keys.open(ssl.now(), ticket, joined) orelse return null;
    if (length < @sizeOf(TicketPrefix)) return null;
    const prefix = std.mem.bytesToValue(TicketPrefix, joined[0..@sizeOf(TicketPrefix)]);
    const required = c.SSL_VERIFY_PEER | c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
    // The two transports carry different promises, so neither resumes the other.
    if (prefix.quic != @intFromBool(ssl.quic_method != null)) return null;
    // The rules may be stricter now than when the ticket was issued.
    if (ssl.verify_mode & required == required and prefix.has_peer_certificate == 0) return null;
    if (ssl.verify_mode & c.SSL_VERIFY_PEER != 0 and prefix.verify_result != c.X509_V_OK) return null;
    if (@divFloor(ssl.now(), 1000) >= prefix.not_after) return null;
    const plaintext = joined[@sizeOf(TicketPrefix)..length];
    if (plaintext.len > out.len) return null;
    @memcpy(out[0..plaintext.len], plaintext);
    ssl.ticket_verify_result = prefix.verify_result;
    ssl.ticket_group = prefix.group;
    ssl.ticket_scheme = prefix.scheme;
    ssl.ticket_not_after = prefix.not_after;
    return plaintext.len;
}

fn installSecretHook(ptr: *anyopaque, level: types.EncryptionLevel, direction: types.Direction, suite: types.CipherSuite, secret: []const u8) Error!void {
    const ssl = self(ptr);
    const install = (switch (direction) {
        .read => ssl.quic_method.?.set_read_secret,
        .write => ssl.quic_method.?.set_write_secret,
    }) orelse return error.InternalError;
    const cipher = suites.find(suite) orelse return error.InternalError;
    // A server's flight goes out before it can expect an answer.
    if (ssl.role == .server and direction == .read) try ssl.flushFlight();
    if (install(ssl.handle(), @backingInt(level), @ptrCast(cipher), secret.ptr, secret.len) != 1) return callbackFailed();
    // The callback above is the last chance to set the parameters: the
    // message with them is the first one under this key.
    if (ssl.role == .server and level == .handshake and direction == .write) {
        if (ssl.transport_parameters.len == 0) {
            errors.put(c.SSL_R_QUIC_TRANSPORT_PARAMETERS_MISCONFIGURED);
            return error.Misconfigured;
        }
        ssl.sent_parameters = true;
    }
}

fn writeCryptoHook(ptr: *anyopaque, level: types.EncryptionLevel, data: []const u8) Error!void {
    const ssl = self(ptr);
    const add = ssl.quic_method.?.add_handshake_data orelse return error.InternalError;
    if (add(ssl.handle(), @backingInt(level), data.ptr, data.len) != 1) return callbackFailed();
    ssl.unflushed = true;
}

fn callbackFailed() Error {
    errors.put(c.SSL_R_QUIC_INTERNAL_ERROR);
    return error.InternalError;
}

fn sendAlertHook(ptr: *anyopaque, level: types.EncryptionLevel, alert: types.AlertDescription) void {
    const ssl = self(ptr);
    // The connection has failed already, whatever this returns.
    if (ssl.quic_method.?.send_alert) |send| _ = send(ssl.handle(), @backingInt(level), @backingInt(alert));
}

comptime {
    const EncryptionLevel = types.EncryptionLevel;
    if (@backingInt(EncryptionLevel.initial) != c.ssl_encryption_initial or
        @backingInt(EncryptionLevel.early_data) != c.ssl_encryption_early_data or
        @backingInt(EncryptionLevel.handshake) != c.ssl_encryption_handshake or
        @backingInt(EncryptionLevel.application) != c.ssl_encryption_application) @compileError("levels differ from ssl.h");
}

fn newSessionHook(ptr: *anyopaque, session: *const zig_tls.Session) void {
    const ssl = self(ptr);
    if (ssl.ctx.new_session) |report| report(ssl, session);
}

fn keyLogHook(ptr: *anyopaque, label: []const u8, client_random: *const [32]u8, secret: []const u8) void {
    const ssl = self(ptr);
    const callback = ssl.ctx.key_log_callback orelse return;
    var line: [256]u8 = undefined;
    defer std.crypto.secureZero(u8, &line);
    const text = std.fmt.bufPrintSentinel(&line, "{s} {x} {x}", .{ label, client_random, secret }, 0) catch return;
    callback(ssl.handle(), text.ptr);
}

test "a lack of memory is not an unreadable certificate" {
    try std.testing.expectEqual(null, certs_mod.parse("no certificate"));
    try std.testing.expectEqual(error.DecodeError, Ssl.unreadable());
    try std.testing.expectEqual(c.SSL_R_CANNOT_PARSE_LEAF_CERT, c.ERR_GET_REASON(c.ERR_get_error()));
    try std.testing.expectEqual(0, c.ERR_peek_error());
    // libcrypto reports the allocation first, then what it was for.
    errors.put(c.ERR_R_MALLOC_FAILURE);
    errors.put(c.ERR_R_ASN1_LIB);
    try std.testing.expectEqual(error.OutOfMemory, Ssl.unreadable());
    try std.testing.expectEqual(0, c.ERR_peek_error());
}

test "a ticket resumes only on the kind of transport that issued it" {
    const ctx = Context.create() orelse return error.OutOfMemory;
    defer ctx.release();
    const plain = Ssl.create(ctx) orelse return error.OutOfMemory;
    defer plain.destroy();
    const method: c.SSL_QUIC_METHOD = .{};
    ctx.quic_method = &method;
    ctx.versions.min = c.TLS1_3_VERSION;
    const quic = Ssl.create(ctx) orelse return error.OutOfMemory;
    defer quic.destroy();
    try std.testing.expect(plain.start(.server) and quic.start(.server));
    for ([_]*Ssl{ plain, quic }, [_]*Ssl{ quic, plain }) |issuer, other| {
        var ticket: [256]u8 = undefined;
        var opened: [256]u8 = undefined;
        const length = sealTicketHook(issuer, "session", &ticket).?;
        try std.testing.expectEqual(7, openTicketHook(issuer, ticket[0..length], &opened).?);
        try std.testing.expectEqual(null, openTicketHook(other, ticket[0..length], &opened));
    }
}
