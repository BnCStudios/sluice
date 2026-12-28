//! One TLS connection without I/O. The caller moves bytes between `output`,
//! `inputBuffer` and its transport, and calls `handshake`, `read` and `write`.

const std = @import("std");
const builtin = @import("builtin");
const types = @import("types.zig");
const config = @import("config.zig");
const codec = @import("codec.zig");
const messages = @import("messages.zig");
const session_file = @import("session.zig");
const handshake_file = @import("handshake.zig");
const client = @import("client.zig");
const server = @import("server.zig");
const key_schedule = @import("key_schedule.zig");
const prf12 = @import("prf12.zig");
const record = @import("record.zig");

const Error = types.Error;
const Handshake = handshake_file.Handshake;
const Message = handshake_file.Message;
const Protection = record.Protection;
const Secret = key_schedule.Secret;
const limits = types.limits;

pub const Status = enum(u8) {
    complete,
    /// More transport input is needed: see `inputNeeded`.
    want_read,
    /// `output` must be drained before anything else can happen.
    want_write,
};

pub const ReadResult = union(enum) {
    bytes: usize,
    want_read,
    want_write,
    /// The peer sent close_notify.
    closed,
};

pub const WriteResult = union(enum) {
    bytes: usize,
    want_read,
    want_write,
};

pub const Connection = struct {
    gpa: std.mem.Allocator,
    config: *const config.Config,

    /// One record at a time, decrypted in place.
    input: []u8 = &.{},
    input_length: usize = 0,
    input_ended: bool = false,
    /// Decrypted application data still inside `input`.
    plain: struct { start: usize = 0, end: usize = 0 } = .{},
    /// Handshake bytes that do not yet make a whole message.
    handshake_in: std.ArrayList(u8) = .empty,
    handshake_in_start: usize = 0,

    /// Our handshake messages, packed into records by `flushHandshake`.
    handshake_out: codec.Writer,
    out: std.ArrayList(u8) = .empty,
    out_start: usize = 0,

    reader: Protection = .none,
    writer: Protection = .none,
    reader_limit: record.Limit = .plaintext,
    /// Application traffic secrets of TLS 1.3, for KeyUpdate.
    read_secret: Secret = .{},
    write_secret: Secret = .{},
    read_level: types.EncryptionLevel = .initial,
    write_level: types.EncryptionLevel = .initial,

    /// Null once the handshake is over, one way or the other.
    hs: ?*Handshake = null,
    connected: bool = false,
    /// `handshake` has said `complete`, so it never asks for a write again.
    reported: bool = false,

    version: ?types.ProtocolVersion = null,
    suite: ?types.CipherSuite = null,
    group: ?types.NamedGroup = null,
    peer_signature_scheme: ?types.SignatureScheme = null,
    resumed: bool = false,
    extended_master_secret: bool = false,
    retried: bool = false,
    server_name: []const u8 = &.{},
    alpn_bytes: [255]u8 = undefined,
    alpn_length: u8 = 0,
    peer_chain: []const []const u8 = &.{},
    peer_verified: bool = false,
    /// Client: whom the peer was verified for, here or before resumption.
    verified_identity: []const u8 = &.{},
    /// When the peer last did a full handshake.
    authenticated_ms: i64 = 0,
    peer_parameters: ?[]const u8 = null,

    exporter: Secret = .{},
    resumption_master: Secret = .{},
    master: [prf12.master_length]u8 = @splat(0),
    client_random: [32]u8 = @splat(0),
    server_random: [32]u8 = @splat(0),

    empty_records: u8 = 0,
    warning_alerts: u8 = 0,
    key_updates: u16 = 0,
    /// What the next `handshake` has to say about CRYPTO data already refused.
    crypto_fault: ?Error = null,
    /// A KeyUpdate of ours that is still in `out`, untouched. It also answers
    /// every request that arrives before it leaves, which bounds the replies.
    key_update_queued: enum { none, plain, requesting } = .none,
    key_update_start: usize = 0,

    close_notify_sent: bool = false,
    close_notify_received: bool = false,
    alert_sent: ?types.AlertDescription = null,
    alert_received: ?types.AlertDescription = null,
    failure: ?Error = null,
    truncated: bool = false,

    tamper: if (builtin.is_test) ?*const handshake_file.Tamper else void = if (builtin.is_test) null else {},

    pub fn init(c: *Connection, gpa: std.mem.Allocator, cfg: *const config.Config) Error!void {
        c.* = .{ .gpa = gpa, .config = cfg, .handshake_out = .init(gpa) };
        errdefer c.deinit();
        try checkConfig(cfg);
        if (cfg.quic == null) c.input = try gpa.alloc(u8, limits.record_max);
        c.hs = try Handshake.create(gpa, cfg);
    }

    /// Wipes every secret and frees everything.
    pub fn deinit(c: *Connection) void {
        c.wipeSecrets();
        std.crypto.secureZero(u8, c.input);
        c.gpa.free(c.input);
        std.crypto.secureZero(u8, c.handshake_in.allocatedSlice());
        c.handshake_in.deinit(c.gpa);
        c.handshake_out.deinit();
        c.out.deinit(c.gpa);
        c.gpa.free(c.server_name);
        c.gpa.free(c.verified_identity);
        session_file.freeChain(c.gpa, c.peer_chain);
        if (c.peer_parameters) |bytes| c.gpa.free(bytes);
        c.* = undefined;
    }

    fn checkConfig(cfg: *const config.Config) Error!void {
        const low = cfg.min_version.wire();
        const high = cfg.max_version.wire();
        if (low > high or low < types.ProtocolVersion.tls1_2.wire() or high > types.ProtocolVersion.tls1_3.wire()) return error.InternalError;
        if (cfg.quic != null and cfg.max_version != .tls1_3) return error.InternalError;
        for (cfg.tls13_suites) |suite| if (suite.version() != .tls1_3) return error.InternalError;
        for (cfg.tls12_suites) |suite| if (suite.version() != .tls1_2) return error.InternalError;
        if (cfg.groups.len == 0 or cfg.verify_schemes.len == 0) return error.InternalError;
        for (cfg.groups) |group| if (!group.isSupported()) return error.InternalError;
        if (cfg.key_share_groups) |shares| {
            if (shares.len > handshake_file.shares_max) return error.InternalError;
            for (shares, 0..) |group, i| {
                if (std.mem.findScalar(types.NamedGroup, cfg.groups, group) == null) return error.InternalError;
                if (std.mem.findScalar(types.NamedGroup, shares[0..i], group) != null) return error.InternalError;
            }
        }
        if (cfg.server_name) |name| if (name.len == 0 or name.len > 255) return error.InternalError;
        messages.checkProtocolNames(cfg.alpn) catch return error.InternalError;
    }

    fn wipeSecrets(c: *Connection) void {
        c.reader.wipe();
        c.writer.wipe();
        c.reader = .none;
        c.writer = .none;
        c.read_secret.wipe();
        c.write_secret.wipe();
        c.exporter.wipe();
        c.resumption_master.wipe();
        std.crypto.secureZero(u8, &c.master);
        if (c.hs) |hs| hs.destroy(c.gpa);
        c.hs = null;
    }

    /// Records the first failure, queues its alert under the current keys and
    /// wipes the rest. The end of the transport is not such a failure: what we
    /// send can still arrive.
    fn fail(c: *Connection, err: Error) Error {
        if (c.failure) |first| return first;
        if (err == error.TruncatedStream) {
            c.truncated = true;
            return err;
        }
        c.failure = err;
        c.handshake_out.list.clearRetainingCapacity();
        if (types.alertFor(err)) |alert| c.queueAlert(.fatal, alert) catch {};
        c.wipeSecrets();
        std.crypto.secureZero(u8, c.input[0..c.input_length]);
        c.input_length = 0;
        c.plain = .{};
        return err;
    }

    // Transport side.

    /// Bytes missing from the current record: first of its header, then of its
    /// body. Never more, so a caller reading exactly this much never takes
    /// bytes that belong after the record. Zero when a whole record waits.
    pub fn inputNeeded(c: *const Connection) usize {
        if (c.input.len == 0 or c.failure != null or c.close_notify_received or c.input_ended) return 0;
        if (c.plain.start < c.plain.end) return 0;
        // A bad header needs no more bytes: the next call reports it.
        return record.missing(c.input[0..c.input_length], c.reader_limit) catch 0;
    }

    /// Where the next `inputNeeded` bytes go. Follow with `inputCommit`.
    pub fn inputBuffer(c: *Connection) []u8 {
        const room = c.input[c.input_length..];
        return room[0..@min(room.len, c.inputNeeded())];
    }

    pub fn inputCommit(c: *Connection, count: usize) void {
        c.input_length += @min(count, c.inputNeeded());
    }

    /// Copies as much of `bytes` as fits the current record; returns the count.
    pub fn feed(c: *Connection, bytes: []const u8) usize {
        var taken: usize = 0;
        while (taken < bytes.len) {
            const space = c.inputBuffer();
            if (space.len == 0) break;
            const count = @min(space.len, bytes.len - taken);
            @memcpy(space[0..count], bytes[taken..][0..count]);
            c.inputCommit(count);
            taken += count;
        }
        return taken;
    }

    /// The transport has ended. Later reads fail with `TruncatedStream`
    /// unless close_notify came first.
    pub fn inputEnd(c: *Connection) void {
        c.input_ended = true;
    }

    /// Records waiting to be sent. Alerts for a failure are here too, so drain
    /// this even after an error.
    pub fn output(c: *const Connection) []const u8 {
        return c.out.items[c.out_start..];
    }

    pub fn outputConsume(c: *Connection, count: usize) void {
        c.out_start += @min(count, c.out.items.len - c.out_start);
        if (c.out_start > c.key_update_start) c.key_update_queued = .none;
        if (c.out_start < c.out.items.len) return;
        c.out_start = 0;
        c.out.clearRetainingCapacity();
    }

    // Application side.

    /// Advances the handshake as far as buffered input allows. After an error
    /// every later call returns the same error.
    pub fn handshake(c: *Connection) Error!Status {
        if (c.failure) |err| return err;
        return c.advance() catch |err| return c.fail(err);
    }

    fn advance(c: *Connection) Error!Status {
        if (c.crypto_fault) |err| return err;
        while (c.hs) |hs| {
            if (c.output().len != 0) return .want_write;
            if (hs.state == .client_start) {
                try client.start(c, hs);
                try c.flushHandshake();
                continue;
            }
            const message = (try c.nextMessage()) orelse {
                if (c.close_notify_received) return error.PeerAlert;
                return .want_read;
            };
            switch (c.config.role) {
                .client => try client.onMessage(c, hs, message),
                .server => try server.onMessage(c, hs, message),
            }
            try c.flushHandshake();
        }
        if (!c.connected) return error.InternalError;
        if (c.config.quic != null) {
            while (c.takeMessage() catch |err| return err) |message| try c.afterHandshake(message);
        }
        if (!c.reported and c.output().len != 0) return .want_write;
        c.reported = true;
        return .complete;
    }

    /// Also processes tickets, KeyUpdate and alerts. An error here leaves the
    /// write side usable only if the error was `TruncatedStream`.
    pub fn read(c: *Connection, out: []u8) Error!ReadResult {
        if (c.failure) |err| return err;
        return c.readInner(out) catch |err| return c.fail(err);
    }

    fn readInner(c: *Connection, out: []u8) Error!ReadResult {
        if (!c.connected) switch (try c.advance()) {
            .complete => {},
            .want_read => return .want_read,
            .want_write => return .want_write,
        };
        while (true) {
            if (c.plain.start < c.plain.end) {
                const count = @min(out.len, c.plain.end - c.plain.start);
                @memcpy(out[0..count], c.input[c.plain.start..][0..count]);
                c.plain.start += count;
                if (c.plain.start == c.plain.end) {
                    c.plain = .{};
                    c.input_length = 0;
                }
                return .{ .bytes = count };
            }
            if (c.close_notify_received) return .closed;
            if (try c.takeMessage()) |message| {
                try c.afterHandshake(message);
                continue;
            }
            if (!try c.nextRecord()) return .want_read;
        }
    }

    /// Seals at most one record per call, so a count shorter than `data` is
    /// normal. Returns `want_write` while earlier output is still undrained.
    pub fn write(c: *Connection, data: []const u8) Error!WriteResult {
        if (c.failure) |err| return err;
        return c.writeInner(data, false) catch |err| return c.fail(err);
    }

    /// `write` that puts the record behind output that still waits. A caller
    /// that repeats this without draining the output lets it grow.
    pub fn writeBehind(c: *Connection, data: []const u8) Error!WriteResult {
        if (c.failure) |err| return err;
        return c.writeInner(data, true) catch |err| return c.fail(err);
    }

    fn writeInner(c: *Connection, data: []const u8, behind: bool) Error!WriteResult {
        if (!c.connected) switch (try c.advance()) {
            .complete => {},
            .want_read => return .want_read,
            .want_write => return .want_write,
        };
        // Writing after close_notify, or records under QUIC, is a caller bug.
        if (c.close_notify_sent or c.config.quic != null) return error.InternalError;
        if (!behind and c.output().len != 0) return .want_write;
        if (data.len == 0) return .{ .bytes = 0 };
        if (c.version == .tls1_3 and c.writer.needsKeyUpdate()) try c.queueKeyUpdate(false);
        const count = @min(data.len, limits.plaintext);
        try c.queueRecord(.application_data, data[0..count]);
        return .{ .bytes = count };
    }

    /// Decrypted bytes that `read` can return without more input.
    pub fn pendingPlaintext(c: *const Connection) usize {
        return c.plain.end - c.plain.start;
    }

    /// Queues close_notify once; later calls do nothing.
    pub fn sendCloseNotify(c: *Connection) Error!void {
        if (c.close_notify_sent or c.failure != null) return;
        c.queueAlert(.warning, .close_notify) catch |err| return c.fail(err);
        c.close_notify_sent = true;
    }

    /// The connection is over afterwards: later calls fail.
    pub fn sendFatalAlert(c: *Connection, alert: types.AlertDescription) void {
        if (c.failure != null) return;
        c.handshake_out.list.clearRetainingCapacity();
        c.queueAlert(.fatal, alert) catch {};
        c.failure = error.Closed;
        c.wipeSecrets();
    }

    /// TLS 1.3: queues KeyUpdate and moves to the next sending key.
    pub fn requestKeyUpdate(c: *Connection, peer_too: bool) Error!void {
        if (c.failure) |err| return err;
        if (!c.connected or c.version != .tls1_3 or c.config.quic != null or c.close_notify_sent) return error.InternalError;
        if (c.key_update_queued == .requesting or (c.key_update_queued == .plain and !peer_too)) return;
        c.queueKeyUpdate(peer_too) catch |err| return c.fail(err);
    }

    /// RFC 8446 section 7.5, RFC 5705. Fails before the handshake completes,
    /// and on TLS 1.2 without extended master secret.
    pub fn exportKeyingMaterial(c: *const Connection, label: []const u8, context: ?[]const u8, out: []u8) Error!void {
        if (c.failure) |err| return err;
        if (!c.connected) return error.InternalError;
        const hash = c.suite.?.hash();
        if (c.version == .tls1_3) return key_schedule.exportSecret(hash, c.exporter.slice(), label, context orelse &.{}, out);
        if (!c.extended_master_secret) return error.InternalError;
        return prf12.exportSecret(hash, &c.master, &c.client_random, &c.server_random, label, context, out);
    }

    // QUIC side; `Config.quic` must be set.

    /// Buffers handshake bytes, in order, for the next `handshake` or `read`,
    /// which also reports what is wrong with them. `UnexpectedMessage` for the
    /// wrong level and `MessageTooLong` for more than may wait refuse the
    /// bytes and leave the connection as it was.
    pub fn provideCrypto(c: *Connection, level: types.EncryptionLevel, data: []const u8) Error!void {
        if (c.failure) |err| return err;
        if (c.config.quic == null) return error.InternalError;
        if (level != c.read_level) return error.UnexpectedMessage;
        if (data.len == 0) return;
        if (data.len > c.cryptoMax(level) -| c.pendingHandshake().len) return error.MessageTooLong;
        if (c.crypto_fault != null) return;
        c.checkIncoming(data) catch |err| {
            c.crypto_fault = err;
            return;
        };
        c.appendHandshake(data) catch |err| return c.fail(err);
    }

    /// Bytes that may wait at one level, with libssl's limits. A client reads
    /// both a CertificateRequest and a Certificate during the handshake.
    fn cryptoMax(c: *const Connection, level: types.EncryptionLevel) usize {
        return switch (level) {
            .initial, .application => limits.handshake_message_max,
            .early_data => 0,
            .handshake => if (c.config.role == .client)
                2 * c.largeFlightMax()
            else if (c.hs != null and c.hs.?.certificate_requested)
                c.largeFlightMax()
            else
                limits.handshake_message_max,
        };
    }

    /// A server has sent its flight without asking for a certificate.
    pub fn askedForNoCertificate(c: *const Connection) bool {
        const hs = c.hs orelse return false;
        if (c.config.role != .server or hs.resumed or hs.certificate_requested) return false;
        return hs.state == .server_wait_finished or hs.state == .server12_wait_client_key_exchange;
    }

    pub fn peerTransportParameters(c: *const Connection) ?[]const u8 {
        return c.peer_parameters;
    }

    // Results.

    pub const Info = struct {
        handshake_complete: bool = false,
        version: ?types.ProtocolVersion = null,
        suite: ?types.CipherSuite = null,
        group: ?types.NamedGroup = null,
        peer_signature_scheme: ?types.SignatureScheme = null,
        resumed: bool = false,
        extended_master_secret: bool = false,
        used_hello_retry_request: bool = false,
        /// Server: from the ClientHello. Client: from the config.
        server_name: ?[]const u8 = null,
        alpn: ?[]const u8 = null,
        /// DER, leaf first; restored from the session after resumption.
        peer_chain: []const []const u8 = &.{},
        close_notify_sent: bool = false,
        close_notify_received: bool = false,
        alert_sent: ?types.AlertDescription = null,
        alert_received: ?types.AlertDescription = null,
        failure: ?Error = null,
    };

    pub fn info(c: *const Connection) Info {
        return .{
            .handshake_complete = c.connected,
            .version = c.version,
            .suite = c.suite,
            .group = c.group,
            .peer_signature_scheme = c.peer_signature_scheme,
            .resumed = c.resumed,
            .extended_master_secret = c.extended_master_secret,
            .used_hello_retry_request = c.retried,
            .server_name = c.serverName(),
            .alpn = c.alpnName(),
            .peer_chain = c.peer_chain,
            .close_notify_sent = c.close_notify_sent,
            .close_notify_received = c.close_notify_received,
            .alert_sent = c.alert_sent,
            .alert_received = c.alert_received,
            .failure = c.failure orelse if (c.truncated) error.TruncatedStream else null,
        };
    }

    pub fn serverName(c: *const Connection) ?[]const u8 {
        if (c.config.role == .client) return c.config.server_name;
        return if (c.server_name.len == 0) null else c.server_name;
    }

    pub fn alpnName(c: *const Connection) ?[]const u8 {
        return if (c.alpn_length == 0) null else c.alpn_bytes[0..c.alpn_length];
    }

    // The rest is for the handshake files of this engine.

    pub fn setAlpn(c: *Connection, name: []const u8) Error!void {
        const length = std.math.cast(u8, name.len) orelse return error.InternalError;
        @memcpy(c.alpn_bytes[0..name.len], name);
        c.alpn_length = length;
    }

    pub fn setVerifiedIdentity(c: *Connection, identity: []const u8) Error!void {
        const copy = try c.gpa.dupe(u8, identity);
        c.gpa.free(c.verified_identity);
        c.verified_identity = copy;
    }

    pub fn setPeerParameters(c: *Connection, bytes: []const u8) Error!void {
        const copy = try c.gpa.dupe(u8, bytes);
        if (c.peer_parameters) |old| c.gpa.free(old);
        c.peer_parameters = copy;
    }

    /// Ends the handshake. `hs` is gone afterwards.
    pub fn complete(c: *Connection, hs: *Handshake) Error!void {
        const needs_peer = c.config.role == .client or hs.selection.client_auth == .require;
        if (needs_peer and !hs.peer_authenticated) return error.InternalError;
        try c.requireMessageBoundary();
        c.master = hs.master;
        c.client_random = hs.client_random;
        c.server_random = hs.server_random;
        hs.destroy(c.gpa);
        c.hs = null;
        c.handshake_in.clearAndFree(c.gpa);
        c.handshake_in_start = 0;
        c.connected = true;
    }

    /// Handshake messages may not continue across a key change, and nothing
    /// may follow the message that ends a flight (RFC 8446 section 5.1).
    pub fn requireMessageBoundary(c: *const Connection) Error!void {
        if (c.pendingHandshake().len != 0) return error.ExcessHandshakeData;
    }

    pub fn installRead(c: *Connection, level: types.EncryptionLevel, suite: types.CipherSuite, secret: *const Secret) Error!void {
        try c.requireMessageBoundary();
        c.read_level = level;
        if (c.config.quic) |quic| return quic.installSecretFn(quic.ptr, level, .read, suite, secret.slice());
        var next: Protection = try .createTls13(c.config.aead, suite, secret.slice());
        defer std.crypto.secureZero(u8, std.mem.asBytes(&next));
        c.reader.wipe();
        c.reader = next;
        c.reader_limit = .tls13;
        if (level == .application) c.read_secret = secret.*;
    }

    pub fn installWrite(c: *Connection, level: types.EncryptionLevel, suite: types.CipherSuite, secret: *const Secret) Error!void {
        try c.flushHandshake();
        c.write_level = level;
        if (c.config.quic) |quic| return quic.installSecretFn(quic.ptr, level, .write, suite, secret.slice());
        // Made first: if it fails, the alert still goes out under the old key.
        var next: Protection = try .createTls13(c.config.aead, suite, secret.slice());
        defer std.crypto.secureZero(u8, std.mem.asBytes(&next));
        c.writer.wipe();
        c.writer = next;
        if (level == .application) c.write_secret = secret.*;
    }

    pub fn flushHandshake(c: *Connection) Error!void {
        const bytes = c.handshake_out.written();
        if (bytes.len == 0) return;
        if (c.config.quic) |quic| {
            try quic.writeCryptoFn(quic.ptr, c.write_level, bytes);
        } else {
            var rest: []const u8 = bytes;
            while (rest.len != 0) {
                const count = @min(rest.len, limits.plaintext);
                try c.queueRecord(.handshake, rest[0..count]);
                rest = rest[count..];
            }
        }
        c.handshake_out.list.clearRetainingCapacity();
    }

    pub fn queueRecord(c: *Connection, content_type: types.ContentType, content: []const u8) Error!void {
        if (c.out_start != 0) {
            // Bytes already sent must not pile up when the peer drains slowly.
            const rest = c.output().len;
            std.mem.copyForwards(u8, c.out.items[0..rest], c.out.items[c.out_start..]);
            c.out.shrinkRetainingCapacity(rest);
            c.key_update_start -|= c.out_start;
            c.out_start = 0;
        }
        try c.out.ensureUnusedCapacity(c.gpa, c.writer.sealedLength(content.len));
        const length = try c.writer.seal(content_type, content, c.out.unusedCapacitySlice());
        // Some old servers want TLS 1.0 here (RFC 8446 section 5.1).
        const first_hello = c.config.role == .client and c.version == null and !c.retried;
        if (first_hello and content_type == .handshake) c.out.unusedCapacitySlice()[2] = 1;
        c.out.items.len += length;
    }

    fn queueAlert(c: *Connection, level: types.AlertLevel, alert: types.AlertDescription) Error!void {
        if (c.close_notify_sent) return;
        if (c.config.quic) |quic| {
            // QUIC closes with CONNECTION_CLOSE and has no close_notify.
            if (level == .fatal) {
                quic.sendAlertFn(quic.ptr, c.write_level, alert);
                c.alert_sent = alert;
            }
            return;
        }
        try c.queueRecord(.alert, &.{ @backingInt(level), @backingInt(alert) });
        c.alert_sent = alert;
    }

    fn queueKeyUpdate(c: *Connection, request: bool) Error!void {
        const suite = c.suite.?;
        // The message itself still goes out under the old key.
        const waiting = c.output().len;
        try c.queueRecord(.handshake, &.{ @backingInt(types.HandshakeType.key_update), 0, 0, 1, @intFromBool(request) });
        c.key_update_start = waiting;
        var next = key_schedule.nextTraffic(suite.hash(), c.write_secret.slice());
        defer next.wipe();
        try c.installWrite(.application, suite, &next);
        c.key_update_queued = if (request) .requesting else .plain;
    }

    // Input.

    fn pendingHandshake(c: *const Connection) []const u8 {
        return c.handshake_in.items[c.handshake_in_start..];
    }

    fn appendHandshake(c: *Connection, bytes: []const u8) Error!void {
        if (c.handshake_in_start != 0) {
            const rest = c.pendingHandshake().len;
            std.mem.copyForwards(u8, c.handshake_in.items[0..rest], c.handshake_in.items[c.handshake_in_start..]);
            c.handshake_in.shrinkRetainingCapacity(rest);
            c.handshake_in_start = 0;
        }
        try c.handshake_in.appendSlice(c.gpa, bytes);
    }

    /// What may wait of a flight with certificates. Its other messages need
    /// their room even when certificates get less.
    fn largeFlightMax(c: *const Connection) usize {
        return @max(limits.handshake_message_max, c.config.certificate_message_max);
    }

    /// Judges a message by its header alone, so that nothing is buffered of
    /// one that has no place here or is longer than its kind can be. Call it
    /// only for the message that comes next.
    fn checkHeader(c: *const Connection, header: *const [4]u8) Error!void {
        const kind: types.HandshakeType = @fromBackingInt(header[0]);
        const length = std.mem.readInt(u24, header[1..4], .big);
        const hs = c.hs orelse return c.checkLateHeader(kind, length);
        const expected = switch (hs.state) {
            .client_start, .client_wait_server_hello => kind == .server_hello,
            .client_wait_encrypted_extensions => kind == .encrypted_extensions,
            .client_wait_certificate_or_request => kind == .certificate or kind == .certificate_request,
            .client_wait_certificate,
            .client12_wait_certificate,
            .server_wait_certificate,
            .server12_wait_certificate,
            => kind == .certificate,
            .client_wait_certificate_verify,
            .server_wait_certificate_verify,
            .server12_wait_certificate_verify,
            => kind == .certificate_verify,
            .client_wait_finished,
            .client12_wait_finished,
            .server_wait_finished,
            .server12_wait_finished,
            => kind == .finished,
            .client12_wait_server_key_exchange => kind == .server_key_exchange,
            .client12_wait_request_or_done => kind == .certificate_request or kind == .server_hello_done,
            .client12_wait_done => kind == .server_hello_done,
            .client12_wait_ticket => kind == .new_session_ticket,
            .server_wait_client_hello, .server_wait_second_client_hello => kind == .client_hello,
            .server12_wait_client_key_exchange => kind == .client_key_exchange,
            .client12_wait_change_cipher_spec, .server12_wait_change_cipher_spec => return error.UnexpectedRecord,
        };
        if (!expected) return unexpected(length);
        const most = switch (kind) {
            .certificate, .certificate_request, .new_session_ticket => c.config.certificate_message_max,
            else => limits.handshake_message_max,
        };
        if (length > most) return error.MessageTooLong;
    }

    /// A size that no message of any kind may have says more than the kind.
    fn unexpected(length: usize) Error {
        return if (length > limits.handshake_message_max) error.MessageTooLong else error.UnexpectedMessage;
    }

    /// The same once the handshake is over.
    fn checkLateHeader(c: *const Connection, kind: types.HandshakeType, length: usize) Error!void {
        const from_server = c.config.role == .client;
        if (c.version == .tls1_2) {
            if (!from_server) return if (kind == .client_hello) error.NoRenegotiation else unexpected(length);
            if (kind != .hello_request) return unexpected(length);
            if (length != 0) return error.DecodeError;
            return;
        }
        if (kind == .new_session_ticket and from_server) {
            if (length > c.config.certificate_message_max) return error.MessageTooLong;
            return;
        }
        if (kind != .key_update or c.config.quic != null) return unexpected(length);
        if (length != 1) return error.DecodeError;
    }

    /// `checkHeader` for a header that `bytes` complete, before they are kept.
    fn checkIncoming(c: *const Connection, bytes: []const u8) Error!void {
        const pending = c.pendingHandshake();
        if (pending.len >= 4 or pending.len + bytes.len < 4) return;
        var header: [4]u8 = undefined;
        @memcpy(header[0..pending.len], pending);
        @memcpy(header[pending.len..], bytes[0 .. header.len - pending.len]);
        try c.checkHeader(&header);
    }

    /// The next whole message already received. It stays valid until more
    /// input is processed.
    fn takeMessage(c: *Connection) Error!?Message {
        const pending = c.pendingHandshake();
        if (pending.len < 4) return null;
        // Checked again: this message may have come behind another one.
        try c.checkHeader(pending[0..4]);
        const length = std.mem.readInt(u24, pending[1..4], .big);
        if (pending.len - 4 < length) return null;
        const raw = pending[0 .. 4 + @as(usize, length)];
        c.handshake_in_start += raw.len;
        return .{ .kind = @fromBackingInt(raw[0]), .raw = raw };
    }

    fn nextMessage(c: *Connection) Error!?Message {
        while (true) {
            if (try c.takeMessage()) |message| return message;
            if (c.close_notify_received) return null;
            if (!try c.nextRecord()) return null;
        }
    }

    fn countEmpty(c: *Connection) Error!void {
        c.empty_records += 1;
        if (c.empty_records > limits.empty_records_max) return error.TooManyEmptyRecords;
    }

    /// Processes one record; false when it has not arrived in full.
    fn nextRecord(c: *Connection) Error!bool {
        if (c.config.quic != null) return false;
        const missing = record.missing(c.input[0..c.input_length], c.reader_limit) catch |err| return c.foreign() orelse err;
        if (missing != 0) {
            if (c.input_ended) return error.TruncatedStream;
            return false;
        }
        const bytes = c.input[0..c.input_length];
        c.input_length = 0;
        const outer: types.ContentType = @fromBackingInt(bytes[0]);
        if (outer == .change_cipher_spec) {
            try c.changeCipherSpec(bytes[limits.record_header..]);
            return true;
        }
        if (try c.skipsPlainEarlyData(outer, bytes.len)) return true;
        if (outer == .alert and c.awaitsFirstProtected()) {
            // A client that refuses our ServerHello has no keys to seal its
            // alert with. All that anyone gains by forging one is to end a
            // connection it could cut anyway.
            const body = bytes[limits.record_header..];
            if (body.len != 2) return error.BadAlert;
            c.alert_received = @fromBackingInt(body[1]);
            return error.PeerAlert;
        }
        const opened = c.reader.open(bytes) catch |err| {
            if (err != error.BadRecordMac) return err;
            // Early data we refused is sealed under a key we never derive.
            const hs = c.hs orelse return err;
            const size = @max(1, bytes.len - limits.record_header);
            if (hs.skip_early_data < size) return err;
            hs.skip_early_data -= size;
            return true;
        };
        if (c.reader_limit == .tls13) if (c.hs) |hs| {
            // The first record under the handshake key ends the early data.
            if (c.read_level != .initial) hs.skip_early_data = 0;
        };
        switch (opened.content_type) {
            .handshake => {
                if (opened.content.len == 0) return error.UnexpectedMessage;
                c.empty_records = 0;
                c.warning_alerts = 0;
                try c.checkIncoming(opened.content);
                try c.appendHandshake(opened.content);
            },
            .alert => try c.receiveAlert(opened.content),
            .application_data => {
                if (!c.connected or c.pendingHandshake().len != 0) return c.unexpectedData();
                if (opened.content.len == 0) {
                    try c.countEmpty();
                    return true;
                }
                c.empty_records = 0;
                c.warning_alerts = 0;
                c.key_updates = 0;
                const start = @intFromPtr(opened.content.ptr) - @intFromPtr(c.input.ptr);
                c.plain = .{ .start = start, .end = start + opened.content.len };
                // Keep the bytes until they are read.
                c.input_length = bytes.len;
            },
            else => return error.UnexpectedRecord,
        }
        return true;
    }

    /// Tells apart the clients that speak HTTP to a TLS port, as libssl does.
    /// Only for a bad record header, which no such request can avoid.
    fn foreign(c: *const Connection) ?Error {
        const hs = c.hs orelse return null;
        if (hs.state != .server_wait_client_hello or c.pendingHandshake().len != 0) return null;
        const start = c.input[0..c.input_length];
        for ([_][]const u8{ "GET ", "POST ", "HEAD ", "PUT " }) |method| {
            if (std.mem.startsWith(u8, start, method)) return error.HttpRequest;
        }
        return if (std.mem.startsWith(u8, start, "CONNE")) error.HttpsProxyRequest else null;
    }

    fn awaitsFirstProtected(c: *const Connection) bool {
        return c.hs != null and c.config.role == .server and c.version == .tls1_3 and
            c.read_level == .handshake and c.reader.sequence == 0;
    }

    /// After a HelloRetryRequest the client's early data arrives while we
    /// still read cleartext, so its type alone tells it apart.
    fn skipsPlainEarlyData(c: *Connection, outer: types.ContentType, length: usize) Error!bool {
        if (outer != .application_data or c.read_level != .initial) return false;
        const hs = c.hs orelse return false;
        if (hs.state != .server_wait_second_client_hello) return false;
        const size = @max(1, length - limits.record_header);
        if (hs.skip_early_data < size) return false;
        hs.skip_early_data -= size;
        return true;
    }

    /// Application data where a handshake message belongs. Where a ServerHello
    /// should be it has a reason of its own, as in libssl: something on the way
    /// dropped the ServerHello and let the rest of the flight through.
    fn unexpectedData(c: *const Connection) Error {
        const hs = c.hs orelse return error.UnexpectedRecord;
        return if (hs.state == .client_wait_server_hello) error.DataInsteadOfHandshake else error.UnexpectedRecord;
    }

    fn changeCipherSpec(c: *Connection, body: []const u8) Error!void {
        const hs = c.hs orelse return error.UnexpectedRecord;
        if (c.pendingHandshake().len != 0) return error.UnexpectedRecord;
        const ready = switch (hs.state) {
            .client12_wait_change_cipher_spec, .server12_wait_change_cipher_spec => true,
            else => false,
        };
        if (!ready) {
            // RFC 8446 section 5: dropped between the first ClientHello and
            // the peer's Finished, if it is exactly one byte of value 1.
            const allowed = switch (hs.state) {
                .client_wait_server_hello => c.config.max_version == .tls1_3,
                else => c.version == .tls1_3,
            };
            if (!allowed or body.len != 1 or body[0] != 1) return error.UnexpectedRecord;
            if (c.version == null) hs.early_change_cipher_spec = true;
            return c.countEmpty();
        }
        // RFC 5246 section 7.1.
        if (body.len != 1 or body[0] != 1) return error.BadChangeCipherSpec;
        c.reader.wipe();
        c.reader = hs.next_reader;
        hs.next_reader = .none;
        c.reader_limit = .tls12;
        hs.state = if (c.config.role == .client) .client12_wait_finished else .server12_wait_finished;
    }

    fn receiveAlert(c: *Connection, content: []const u8) Error!void {
        // Alerts are never split or joined (RFC 8446 section 5.1).
        if (content.len != 2) return error.BadAlert;
        const level: types.AlertLevel = @fromBackingInt(content[0]);
        const alert: types.AlertDescription = @fromBackingInt(content[1]);
        if (level != .warning and level != .fatal) return error.UnknownAlertLevel;
        c.alert_received = alert;
        if (alert == .close_notify) {
            c.close_notify_received = true;
            return;
        }
        if (level == .fatal) return error.PeerAlert;
        // Since TLS 1.3 user_canceled is the only other alert that is not an
        // error, so nothing else may call itself a warning.
        if (c.version == .tls1_3 and alert != .user_canceled) return error.BadAlert;
        c.warning_alerts += 1;
        if (c.warning_alerts > limits.warning_alerts_max) return error.TooManyWarningAlerts;
    }

    fn afterHandshake(c: *Connection, message: Message) Error!void {
        // `checkLateHeader` has let through nothing but a HelloRequest.
        if (c.version == .tls1_2) return error.NoRenegotiation;
        if (message.kind == .new_session_ticket) return client.receiveTicket13(c, message);
        c.key_updates += 1;
        if (c.key_updates > limits.key_updates_max) return error.TooManyKeyUpdates;
        const request = try messages.keyUpdate(message.body());
        const suite = c.suite.?;
        var next = key_schedule.nextTraffic(suite.hash(), c.read_secret.slice());
        defer next.wipe();
        try c.installRead(.application, suite, &next);
        if (request and c.key_update_queued == .none and !c.close_notify_sent) try c.queueKeyUpdate(false);
    }
};
