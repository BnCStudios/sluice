//! One QUIC version 1 connection, as a client or a server, without I/O or a
//! clock. The caller hands in datagrams and the time, asks for datagrams to
//! send, and calls `onTimeout` when `deadline` has passed. TLS, random octets
//! and stream data go through `Handler`.
//!
//! Every error of `readPacket` and `writePacket` ends the connection. The next
//! `writePacket` then returns the CONNECTION_CLOSE packet for it.
//!
//! `Connection` lists what is left out.

const std = @import("std");
const assert = std.debug.assert;
const Allocator = std.mem.Allocator;

const ack = @import("ack.zig");
const cid = @import("cid.zig");
const crypto = @import("crypto.zig");
const errors = @import("errors.zig");
const frame = @import("frame.zig");
const packet = @import("packet.zig");
const protection = @import("protection.zig");
const reassembly = @import("reassembly.zig");
const recovery_mod = @import("recovery.zig");
const stream_mod = @import("stream.zig");
const token = @import("token.zig");
const types = @import("types.zig");
const varint = @import("varint.zig");
const Amplification = @import("amplification.zig").Amplification;
const SendBuffer = @import("send_buffer.zig").SendBuffer;
const chunks_max = @import("send_buffer.zig").chunks_max;
const TransportParams = @import("transport_params.zig").TransportParams;

const ConnectionId = packet.ConnectionId;
const Directionality = frame.Directionality;
const Instant = types.Instant;
const Level = protection.Level;
const Role = frame.Role;
const Space = types.Space;
const Stream = stream_mod.Stream;
const Writer = varint.Writer;
const TransportError = errors.TransportError;
const ResetToken = [frame.reset_token_length]u8;

pub const never = recovery_mod.never;
const ms = std.time.ns_per_ms;

/// Frames that one packet can carry and that have to be remembered.
const records_per_packet = 32;
/// CRYPTO data that may wait to be sent or acknowledged at each level.
pub const crypto_send_max = 256 * 1024;
/// RFC 9002 Section 6.2.3 wants a limit.
const early_resends_max = 5;
const early_resend_gap = 100 * ms;
/// ACK ranges of one frame that count. The rest is as if it were not there.
const ack_ranges_max = 256;
/// PATH_CHALLENGE frames that wait for their answer. More are not answered.
const path_responses_max = 4;
/// Octets of a reason phrase that are sent and kept.
pub const reason_max = 256;
/// Less room than this may not hold a header with long connection IDs, the tag
/// and an ACK frame, so it counts as none.
const packet_min = 100;
/// The longest token that leaves room for the rest of an Initial packet.
/// Longer ones are not used.
pub const token_max = 1024;
/// Slices of one `writeStream` call.
pub const vectors_max = 16;

pub const Direction = enum { read, write };

pub const CallbackError = error{CallbackFailed};

/// What the connection asks of its owner. A callback may call every method
/// except `readPacket`, `writePacket`, `writeStream`, `writeClose`, `onTimeout`
/// and `deinit`.
pub const Handler = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        /// Fills `out` with octets that nobody can guess.
        random: *const fn (ptr: *anyopaque, out: []u8) void,
        /// Fills in a new connection ID, whose length is set already and must
        /// stay, and its stateless reset token.
        newConnectionId: *const fn (ptr: *anyopaque, id: *ConnectionId, reset_token: *ResetToken) CallbackError!void,
        /// Handshake messages in order. The first call to a client has none and
        /// asks it to begin. TLS answers through `installSecret`, `sendCrypto`,
        /// `setRemoteParams`, `setAlert` and `handshakeComplete`.
        receiveCrypto: *const fn (ptr: *anyopaque, level: Level, bytes: []const u8) error{CryptoFailed}!void,
        /// Stream data in order. `data` can be empty when `fin` is set, and is
        /// only valid during the call.
        streamData: *const fn (ptr: *anyopaque, id: u64, offset: u64, data: []const u8, fin: bool) CallbackError!void,
        /// The peer has all data below `offset + len`, so the octets that
        /// `writeStream` borrowed there are free.
        streamAcked: *const fn (ptr: *anyopaque, id: u64, offset: u64, len: u64) CallbackError!void,
        /// Both directions have ended. The stream is unknown from now on, and
        /// nothing that it borrowed is needed. `code` is from a reset.
        streamClosed: *const fn (ptr: *anyopaque, id: u64, code: ?u64) CallbackError!void,
        /// The peer reset its direction.
        streamReset: *const fn (ptr: *anyopaque, id: u64, final_size: u64, code: u64) CallbackError!void,
        /// The peer wants no more data. The connection has reset this direction
        /// already.
        stopSending: *const fn (ptr: *anyopaque, id: u64, code: u64) CallbackError!void,
        /// The peer allows data up to `max` on a stream.
        streamCredit: *const fn (ptr: *anyopaque, id: u64, max: u64) CallbackError!void,
    };
};

pub const Config = struct {
    allocator: Allocator,
    role: Role,
    now: Instant,
    handler: Handler,
    /// Null for std's implementations.
    provider: ?crypto.Provider = null,
    /// What this endpoint declares. The connection adds the connection IDs and
    /// the reset token, says disable_active_migration, and lowers
    /// active_connection_id_limit to `cid.active_max`.
    params: TransportParams,
    /// Where to send. For a client a random one with at least 8 octets, for a
    /// server the Source Connection ID of the client's Initial.
    dcid: ConnectionId,
    /// Where to receive. All later ones have the same length.
    scid: ConnectionId,
    /// Of a server's `scid`.
    reset_token: ?ResetToken = null,
    /// For a server: the Destination Connection ID of the Initial that it
    /// accepts.
    initial_dcid: ConnectionId = .empty,
    /// For a server that sent a Retry: the client's first Destination
    /// Connection ID, from the token. `initial_dcid` is the one of the Retry.
    retried_from: ?ConnectionId = null,
    /// A token proved the client's address.
    address_validated: bool = false,
    /// For a client: from a NEW_TOKEN frame of an earlier connection.
    token: []const u8 = "",
    /// The largest datagram to send. More than 1200 octets need knowledge of
    /// the path (RFC 9000 Section 14).
    max_datagram_size: u16 = packet.initial_datagram_min,
    /// Nanoseconds until an unfinished handshake is given up.
    handshake_timeout: ?u64 = null,
    initial_rtt: u64 = 333 * ms,
    max_packets: u32 = 16 * 1024,
    pacing: bool = true,
};

pub const CloseReason = union(enum) {
    transport: struct { code: u64, frame_type: u64 = 0, reason: []const u8 = "" },
    application: struct { code: u64, reason: []const u8 = "" },
    tls_alert: u8,
};

const StoredReason = struct {
    code: u64,
    /// Null for the application's own codes.
    frame_type: ?u64,
    text: [reason_max]u8 = undefined,
    len: usize = 0,

    fn init(reason: CloseReason) StoredReason {
        return switch (reason) {
            .transport => |t| .make(t.code, t.frame_type, t.reason),
            .application => |a| .make(a.code, null, a.reason),
            .tls_alert => |alert| .make(errors.crypto_error_base + alert, @backingInt(frame.FrameType.crypto), ""),
        };
    }

    fn make(code: u64, frame_type: ?u64, text: []const u8) StoredReason {
        var s: StoredReason = .{ .code = code, .frame_type = frame_type, .len = @min(text.len, reason_max) };
        @memcpy(s.text[0..s.len], text[0..s.len]);
        return s;
    }

    fn get(s: *const StoredReason) CloseReason {
        const text = s.text[0..s.len];
        const frame_type = s.frame_type orelse return .{ .application = .{ .code = s.code, .reason = text } };
        if (s.code & ~@as(u64, 0xff) == errors.crypto_error_base) return .{ .tls_alert = @truncate(s.code) };
        return .{ .transport = .{ .code = s.code, .frame_type = frame_type, .reason = text } };
    }
};

pub const State = enum {
    handshaking,
    active,
    /// CONNECTION_CLOSE was sent, or the next `writePacket` returns it.
    closing,
    /// The peer closed or reset the connection. Nothing is sent any more.
    draining,
    closed,
};

/// How a datagram arrived.
pub const Arrival = struct {
    ecn: ack.Ecn = .not_ect,
    /// The addresses are not those of the first datagram. It is dropped.
    other_path: bool = false,
};

const FatalError = TransportError || CallbackError || error{ CryptoFailed, OutOfMemory };

pub const ReadError = FatalError || error{
    /// The server speaks no version that this client does.
    VersionNegotiation,
    Closing,
    /// Also when this datagram closed the connection.
    Draining,
    Closed,
};

pub const WriteError = FatalError || error{
    /// `out` has less than 1200 octets.
    BufferTooSmall,
};

pub const StreamWriteError = WriteError || error{
    /// Flow control allows no octet. Nothing was written.
    StreamDataBlocked,
    /// The end of the stream was written or the stream was reset.
    StreamShutWrite,
    /// The stream was never opened or has closed.
    StreamNotFound,
    /// The connection is over.
    Closing,
};

pub const TimeoutError = FatalError || error{ IdleTimeout, HandshakeTimeout };

pub const StreamWrite = struct {
    /// Length of the datagram. Zero if congestion control or pacing holds it.
    len: usize,
    /// Octets of the stream that it carries. Null if there is nothing of the
    /// stream in it, not even its end.
    consumed: ?usize,
};

/// What a packet carried and what has to be sent again if it is lost.
const Record = struct {
    next: u32,
    content: Content,

    const Content = union(enum) {
        crypto: struct { offset: u64, len: u16 },
        stream: struct { id: u64, offset: u64, len: u16, fin: bool },
        reset_stream: u64,
        stop_sending: u64,
        max_data: u64,
        max_stream_data: struct { id: u64, max: u64 },
        max_streams: struct { kind: Directionality, max: u64 },
        data_blocked: u64,
        stream_data_blocked: struct { id: u64, max: u64 },
        streams_blocked: struct { kind: Directionality, max: u64 },
        new_connection_id: u64,
        retire_connection_id: u64,
        handshake_done,
    };
};

const no_record = std.math.maxInt(u32);

/// Records of all packets in flight. Memory grows to the peak and stays.
const Records = struct {
    items: std.ArrayList(Record) = .empty,
    free: u32 = no_record,
    free_count: usize = 0,

    fn reserve(r: *Records, gpa: Allocator, n: usize) error{OutOfMemory}!void {
        if (r.free_count < n) try r.items.ensureUnusedCapacity(gpa, n - r.free_count);
    }

    fn add(r: *Records, next: u32, content: Record.Content) u32 {
        const record: Record = .{ .next = next, .content = content };
        const i = r.free;
        if (i == no_record) {
            r.items.appendAssumeCapacity(record);
            return @intCast(r.items.items.len - 1);
        }
        r.free = r.items.items[i].next;
        r.free_count -= 1;
        r.items.items[i] = record;
        return i;
    }

    /// Frees the record and returns the one after it.
    fn take(r: *Records, i: u32) Record {
        const record = r.items.items[i];
        r.items.items[i].next = r.free;
        r.free = i;
        r.free_count += 1;
        return record;
    }
};

const Meta = struct {
    records: u32 = no_record,
    /// One above the largest number in the packet's ACK frame.
    acked_below: u64 = 0,
};

pub const Recovery = recovery_mod.Recovery(Meta);

/// One packet number space.
const SpaceState = struct {
    received: ack.Received = .{},
    next_pn: u64 = 0,
    largest_acked: ?u64 = null,
    crypto_in: reassembly.Reassembler = .init(reassembly.crypto_window),
    crypto_out: SendBuffer = .{},
    /// Datagrams with an ack-eliciting packet that a probe timeout asks for.
    probes: u8 = 0,
    /// Loss recovery cannot remember another packet, so none can be sent.
    stalled: bool = false,
};

const StreamKinds = std.EnumArray(Directionality, u64);

/// What it leaves out:
///  - Migration. The path of the handshake is the only one. Packets from
///    another path are dropped, which RFC 9000 Section 9 allows because the
///    transport parameters say disable_active_migration. PATH_CHALLENGE is
///    answered, and a server's preferred address is not used.
///  - 0-RTT. Its packets are dropped, and its secrets are ignored.
///  - Discovery of a larger path MTU. `Config.max_datagram_size` is fixed.
///  - Packets that overtake the handshake messages with their keys are dropped
///    and not kept, so the peer sends them again.
///  - NEW_TOKEN frames are neither sent nor remembered.
pub const Connection = struct {
    gpa: Allocator,
    role: Role,
    handler: Handler,
    provider: ?crypto.Provider,
    /// The latest time of any call.
    now: Instant,
    started_at: Instant,
    params: TransportParams,
    remote_params: ?TransportParams = null,
    max_datagram_size: u16,
    handshake_timeout: ?u64,
    recovery: Recovery,
    amplification: Amplification,
    amplification_limited: bool = false,
    /// How often a server may still answer a probe of the client before its own
    /// probe timeout.
    early_resends: u8 = early_resends_max,
    records: Records = .{},
    /// A call is running that callbacks must not make.
    busy: bool = false,

    // Handshake
    keys: [2]struct { read: ?protection.Keys = null, write: ?protection.Keys = null } = .{ .{}, .{} },
    one_rtt: protection.OneRtt,
    failures: protection.Failures = .{},
    spaces: [3]SpaceState = .{ .{}, .{}, .{} },
    discarded: [2]bool = .{ false, false },
    started: bool = false,
    complete: bool = false,
    confirmed: bool = false,
    handshake_done: cid.Delivery = .acknowledged,
    alert: ?u8 = null,
    /// What went wrong in a call that TLS made.
    deferred: ?FatalError = null,
    /// Since when the previous read keys are not needed.
    stale_since: ?Instant = null,

    /// The next 1-RTT packet number that is left out. A peer that acknowledges
    /// it did not wait for what it acknowledges (RFC 9000 Section 21.4).
    skipped_pn: u64 = 0,

    // Connection IDs
    local: cid.Local,
    remote: cid.Remote,
    /// The Source Connection ID in the peer's long headers.
    peer_scid: ?ConnectionId,
    /// The Destination Connection ID of the client's first Initial, and of the
    /// first one that this server accepted or that followed a Retry.
    original_dcid: ConnectionId,
    initial_dcid: ConnectionId,
    retry_scid: ?ConnectionId,
    /// Goes into a client's Initial packets.
    token: []u8,
    received_packet: bool = false,

    // Flow control and streams
    in_total: u64 = 0,
    in_credit: stream_mod.Credit,
    out_total: u64 = 0,
    out_max: u64 = 0,
    out_blocked: stream_mod.Blocked = .{},
    streams: std.AutoHashMapUnmanaged(u64, *Stream) = .empty,
    /// Streams with frames to send, and streams that have ended.
    work: std.DoublyLinkedList = .{},
    ended: std.DoublyLinkedList = .{},
    opened_local: StreamKinds = .initFill(0),
    opened_remote: StreamKinds = .initFill(0),
    max_local: StreamKinds = .initFill(0),
    max_remote: std.EnumArray(Directionality, stream_mod.Credit),
    streams_blocked: std.EnumArray(Directionality, stream_mod.Blocked) = .initFill(.{}),
    path_responses: [path_responses_max][8]u8 = undefined,
    path_responses_len: usize = 0,

    // Timers
    /// When a packet last arrived, or an ack-eliciting one left after it.
    active_at: Instant,
    sent_since_receive: bool = false,
    /// When pacing lets the next datagram out.
    paced_until: ?Instant = null,

    // The end
    phase: enum { open, closing, draining, closed } = .open,
    close_at: Instant = never,
    close_due: bool = false,
    close_sent: bool = false,
    /// Datagrams that arrived while closing.
    late_datagrams: u64 = 0,
    local_reason: ?StoredReason = null,
    peer_reason: ?StoredReason = null,

    /// The connection must not move afterwards.
    pub fn init(c: *Connection, config: Config) error{ OutOfMemory, CryptoFailed }!void {
        const client = config.role == .client;
        if (client) assert(config.dcid.len >= packet.initial_dcid_length_min);
        assert(config.max_datagram_size >= packet.initial_datagram_min);
        var params = config.params;
        params.active_connection_id_limit = std.math.clamp(params.active_connection_id_limit, 2, cid.active_max);
        params.disable_active_migration = true;
        params.preferred_address = null;
        params.initial_source_connection_id = config.scid;
        params.original_destination_connection_id = null;
        params.retry_source_connection_id = null;
        params.stateless_reset_token = null;
        if (!client) {
            params.original_destination_connection_id = config.retried_from orelse config.initial_dcid;
            if (config.retried_from != null) params.retry_source_connection_id = config.initial_dcid;
            params.stateless_reset_token = config.reset_token;
        }
        const initial_dcid = if (client) config.dcid else config.initial_dcid;
        const token_copy = try config.allocator.dupe(u8, if (config.token.len > token_max) "" else config.token);
        errdefer config.allocator.free(token_copy);
        c.* = .{
            .gpa = config.allocator,
            .role = config.role,
            .handler = config.handler,
            .provider = config.provider,
            .now = config.now,
            .started_at = config.now,
            .active_at = config.now,
            .params = params,
            .max_datagram_size = config.max_datagram_size,
            .handshake_timeout = config.handshake_timeout,
            .recovery = .init(.{
                .allocator = config.allocator,
                .is_server = !client,
                .max_datagram_size = config.max_datagram_size,
                .initial_rtt = config.initial_rtt,
                .max_packets = config.max_packets,
                .pacing = config.pacing,
            }),
            .amplification = .init(!client),
            .one_rtt = .init(config.provider),
            .local = .init(config.scid, config.reset_token orelse @splat(0)),
            .remote = .init(config.dcid, @intCast(params.active_connection_id_limit)),
            .peer_scid = if (client) null else config.dcid,
            .original_dcid = config.retried_from orelse initial_dcid,
            .initial_dcid = initial_dcid,
            .retry_scid = if (config.retried_from != null) initial_dcid else null,
            .token = token_copy,
            .in_credit = .init(params.initial_max_data),
            .max_remote = .init(.{
                .bidi = .init(params.initial_max_streams_bidi),
                .uni = .init(params.initial_max_streams_uni),
            }),
        };
        if (config.address_validated) c.amplification.validate();
        c.chooseSkipped();
        try c.installInitialKeys();
    }

    /// Calls nothing. Borrowed stream data is free afterwards.
    pub fn deinit(c: *Connection) void {
        const gpa = c.gpa;
        for (&c.keys) |*pair| dropKeys(pair);
        c.one_rtt.deinit();
        for (&c.spaces) |*s| {
            s.crypto_in.deinit(gpa);
            s.crypto_out.deinit(gpa);
        }
        var it = c.streams.valueIterator();
        while (it.next()) |s| {
            s.*.deinit(gpa);
            gpa.destroy(s.*);
        }
        c.streams.deinit(gpa);
        c.recovery.deinit();
        c.records.items.deinit(gpa);
        gpa.free(c.token);
        c.* = undefined;
    }

    // State

    pub fn state(c: *const Connection) State {
        return switch (c.phase) {
            .open => if (c.complete) .active else .handshaking,
            .closing => .closing,
            .draining => .draining,
            .closed => .closed,
        };
    }

    pub fn handshakeCompleted(c: *const Connection) bool {
        return c.complete;
    }

    pub fn handshakeConfirmed(c: *const Connection) bool {
        return c.confirmed;
    }

    pub fn remoteParams(c: *const Connection) ?*const TransportParams {
        return if (c.remote_params) |*p| p else null;
    }

    /// Why this endpoint closes the connection.
    pub fn failure(c: *const Connection) ?CloseReason {
        return if (c.local_reason) |*r| r.get() else null;
    }

    pub fn peerClose(c: *const Connection) ?CloseReason {
        return if (c.peer_reason) |*r| r.get() else null;
    }

    pub fn tlsAlert(c: *const Connection) ?u8 {
        return c.alert;
    }

    /// The connection IDs that packets for this connection can have. Returns
    /// how many there are. Those that do not fit in `out` are left out.
    pub fn sourceIds(c: *Connection, out: []ConnectionId) usize {
        var n: usize = 0;
        for (c.local.slice()) |entry| {
            if (n < out.len) out[n] = entry.cid;
            n += 1;
        }
        if (c.role == .server and !c.discarded[0]) {
            if (n < out.len) out[n] = c.initial_dcid;
            n += 1;
        }
        return n;
    }

    /// Octets that connection flow control still lets this endpoint send.
    pub fn maxDataLeft(c: *const Connection) u64 {
        return c.out_max - c.out_total;
    }

    // For TLS

    /// The transport parameters for the handshake, encoded.
    pub fn localParams(c: *const Connection, out: []u8) error{NoSpaceLeft}![]u8 {
        var w: Writer = .init(out);
        try c.params.encode(&w);
        return w.written();
    }

    /// The peer's transport parameters as TLS received them. An error also ends
    /// the connection, once the callback has returned.
    pub fn setRemoteParams(c: *Connection, bytes: []const u8) error{TransportParameterError}!void {
        c.applyRemoteParams(bytes) catch |err| {
            c.deferred = err;
            return err;
        };
    }

    fn applyRemoteParams(c: *Connection, bytes: []const u8) error{TransportParameterError}!void {
        if (c.remote_params != null) return error.TransportParameterError;
        const client = c.role == .client;
        const params: TransportParams = try .decode(bytes, if (client) .server else .client);
        try params.authenticate(.{
            .initial_source = c.peer_scid orelse return error.TransportParameterError,
            .original_destination = if (client) c.original_dcid else null,
            .retry_source = if (client) c.retry_scid else null,
        });
        c.remote_params = params;
        c.out_max = params.initial_max_data;
        c.max_local = .init(.{ .bidi = params.initial_max_streams_bidi, .uni = params.initial_max_streams_uni });
        c.recovery.setMaxAckDelay(params.max_ack_delay * ms);
        c.max_datagram_size = @intCast(@min(c.max_datagram_size, params.max_udp_payload_size));
        c.recovery.setMaxDatagramSize(c.max_datagram_size);
        if (params.stateless_reset_token) |reset_token| c.remote.setHandshakeToken(reset_token);
    }

    pub fn installSecret(c: *Connection, level: Level, direction: Direction, suite: crypto.Suite, secret: []const u8) crypto.Error!void {
        if (secret.len != suite.hash().length()) return error.CryptoFailed;
        switch (level) {
            .early_data => {},
            .initial => return error.CryptoFailed,
            .handshake => {
                if (c.discarded[1]) return error.CryptoFailed;
                const slot = switch (direction) {
                    .read => &c.keys[1].read,
                    .write => &c.keys[1].write,
                };
                if (slot.* != null) return error.CryptoFailed;
                const keys: protection.Keys = try .init(c.provider, suite, secret);
                slot.* = keys;
                c.recovery.setHandshakeKeys();
            },
            .application => switch (direction) {
                .read => {
                    if (c.one_rtt.reader != null) return error.CryptoFailed;
                    try c.one_rtt.installRead(suite, secret);
                },
                .write => {
                    if (c.one_rtt.writer != null) return error.CryptoFailed;
                    try c.one_rtt.installWrite(suite, secret);
                },
            },
        }
    }

    /// Queues handshake messages. They are copied.
    pub fn sendCrypto(c: *Connection, level: Level, bytes: []const u8) error{ OutOfMemory, CryptoFailed }!void {
        if (level == .early_data) return error.CryptoFailed;
        const s = level.space();
        if (s != .application and c.discarded[@backingInt(s)]) return error.CryptoFailed;
        const out = &c.space(s).crypto_out;
        if (bytes.len > crypto_send_max - @min(crypto_send_max, out.end - out.base)) return error.CryptoFailed;
        if (out.chunkCount() == chunks_max) return error.CryptoFailed;
        try out.appendCopy(c.gpa, bytes);
    }

    /// The alert to close with when `receiveCrypto` fails.
    pub fn setAlert(c: *Connection, alert: u8) void {
        c.alert = alert;
    }

    /// TLS has sent its Finished message and verified the peer's.
    pub fn handshakeComplete(c: *Connection) void {
        if (c.complete) return;
        if (c.remote_params == null) {
            // RFC 9001 Section 8.2.
            c.alert = @backingInt(std.crypto.tls.Alert.Description.missing_extension);
            c.deferred = error.CryptoFailed;
            return;
        }
        c.complete = true;
        if (c.role == .server) {
            c.handshake_done = .waiting;
            c.confirm();
        }
    }

    /// The Handshake keys go once the current packet is dealt with.
    fn confirm(c: *Connection) void {
        c.confirmed = true;
        c.recovery.setHandshakeConfirmed();
    }

    // Keys and spaces

    fn space(c: *Connection, s: Space) *SpaceState {
        return &c.spaces[@backingInt(s)];
    }

    fn installInitialKeys(c: *Connection) crypto.Error!void {
        var secrets = protection.initialSecrets(c.initial_dcid.slice());
        defer std.crypto.secureZero(u8, std.mem.asBytes(&secrets));
        const suite: crypto.Suite = .aes_128_gcm_sha256;
        const client = c.role == .client;
        var reading: protection.Keys = try .init(c.provider, suite, if (client) &secrets.server else &secrets.client);
        errdefer reading.deinit();
        const writing: protection.Keys = try .init(c.provider, suite, if (client) &secrets.client else &secrets.server);
        dropKeys(&c.keys[0]);
        c.keys[0] = .{ .read = reading, .write = writing };
    }

    fn dropKeys(pair: anytype) void {
        if (pair.read) |*keys| keys.deinit();
        if (pair.write) |*keys| keys.deinit();
        pair.* = .{};
    }

    fn canWrite(c: *const Connection, s: Space) bool {
        return switch (s) {
            .application => c.one_rtt.writer != null and c.remote_params != null,
            else => c.keys[@backingInt(s)].write != null,
        };
    }

    /// RFC 9001 Section 4.9.
    fn discard(c: *Connection, s: Space) void {
        const i = @backingInt(s);
        if (c.discarded[i]) return;
        c.discarded[i] = true;
        dropKeys(&c.keys[i]);
        c.recovery.discardSpace(s, Sink{ .c = c });
        const old = &c.spaces[i];
        old.crypto_in.deinit(c.gpa);
        old.crypto_out.deinit(c.gpa);
        old.* = .{ .next_pn = old.next_pn };
    }

    /// May be called once the handshake is confirmed, and again when the peer
    /// has answered the last update and three probe timeouts have passed.
    pub fn initiateKeyUpdate(c: *Connection) error{ NotAllowed, OutOfMemory, CryptoFailed }!void {
        if (!c.mayUpdateKeys()) return error.NotAllowed;
        try c.one_rtt.update();
        c.stale_since = null;
    }

    fn mayUpdateKeys(c: *Connection) bool {
        return c.phase == .open and c.confirmed and c.one_rtt.canUpdate() and c.one_rtt.reader.?.previous == null;
    }

    fn dropStaleKeys(c: *Connection) void {
        if (!c.one_rtt.previousIsStale()) {
            c.stale_since = null;
            return;
        }
        const since = c.stale_since orelse {
            c.stale_since = c.now;
            return;
        };
        if (c.now - since < 3 *| c.recovery.probeTimeoutDuration(.application)) return;
        c.one_rtt.dropPrevious();
        c.stale_since = null;
    }

    // The end

    fn enterClosing(c: *Connection, reason: StoredReason) void {
        assert(c.phase == .open);
        c.phase = .closing;
        c.local_reason = reason;
        c.close_due = true;
        c.close_at = c.now +| c.closeDuration();
    }

    fn closeDuration(c: *const Connection) u64 {
        return 3 *| c.recovery.probeTimeoutDuration(.application);
    }

    fn drain(c: *Connection) void {
        c.phase = .draining;
        c.close_at = c.now +| c.closeDuration();
    }

    fn fail(c: *Connection, err: FatalError, frame_type: u64) void {
        if (c.phase != .open) return;
        c.enterClosing(.init(switch (err) {
            error.CryptoFailed => .{ .tls_alert = c.alert orelse @backingInt(std.crypto.tls.Alert.Description.internal_error) },
            error.OutOfMemory, error.CallbackFailed => .{ .transport = .{ .code = @backingInt(errors.Code.internal_error), .frame_type = frame_type } },
            else => |e| .{ .transport = .{ .code = @backingInt(errors.code(e)), .frame_type = frame_type } },
        }));
    }

    // Loss recovery

    /// Gets back what every packet carried.
    const Sink = struct {
        c: *Connection,

        pub fn acked(sink: Sink, s: Space, pn: u64, meta: Meta) void {
            _ = pn;
            if (meta.acked_below > 0) sink.c.space(s).received.onAckAcked(meta.acked_below - 1);
            var i = meta.records;
            while (i != no_record) {
                const record = sink.c.records.take(i);
                i = record.next;
                sink.c.onRecordAcked(s, record.content);
            }
        }

        pub fn lost(sink: Sink, s: Space, pn: u64, meta: Meta) void {
            _ = pn;
            var i = meta.records;
            while (i != no_record) {
                const record = sink.c.records.take(i);
                i = record.next;
                _ = sink.c.onRecordLost(s, record.content);
            }
        }

        pub fn discarded(sink: Sink, s: Space, pn: u64, meta: Meta) void {
            _ = s;
            _ = pn;
            var i = meta.records;
            while (i != no_record) i = sink.c.records.take(i).next;
        }
    };

    fn onRecordAcked(c: *Connection, s: Space, content: Record.Content) void {
        switch (content) {
            .crypto => |r| _ = c.space(s).crypto_out.onAcked(c.gpa, r.offset, r.len),
            .stream => |r| {
                const st = c.streams.get(r.id) orelse return;
                const base = st.out.base;
                const released = st.onAcked(c.gpa, r.offset, r.len, r.fin);
                if (released > 0) c.handler.vtable.streamAcked(c.handler.ptr, r.id, base, released) catch |err| c.postpone(err);
                c.noteEnd(st);
            },
            .reset_stream => |id| {
                const st = c.streams.get(id) orelse return;
                st.reset.delivery = .acknowledged;
                st.sending = .done;
                c.noteEnd(st);
            },
            .stop_sending => |id| if (c.streams.get(id)) |st| {
                st.stop.delivery = .acknowledged;
            },
            .new_connection_id => |sequence| if (c.local.find(sequence)) |entry| {
                entry.delivery = .acknowledged;
            },
            .retire_connection_id => |sequence| c.remote.onRetiredAcked(sequence),
            .handshake_done => c.handshake_done = .acknowledged,
            .max_data => |max| c.in_credit.onAcked(max),
            .max_stream_data => |r| if (c.streams.get(r.id)) |st| st.credit.onAcked(r.max),
            .max_streams => |r| c.max_remote.getPtr(r.kind).onAcked(r.max),
            .data_blocked, .stream_data_blocked, .streams_blocked => {},
        }
    }

    /// Returns whether something waits to be sent that did not before.
    fn onRecordLost(c: *Connection, s: Space, content: Record.Content) bool {
        switch (content) {
            .crypto => |r| return c.space(s).crypto_out.onLost(r.offset, r.len),
            .stream => |r| if (c.streams.get(r.id)) |st| {
                const queued = st.onLost(r.offset, r.len, r.fin);
                c.noteWork(st);
                return queued;
            },
            .reset_stream => |id| if (c.streams.get(id)) |st| {
                const queued = st.reset.delivery == .sent;
                if (queued) st.reset.delivery = .waiting;
                c.noteWork(st);
                return queued;
            },
            .stop_sending => |id| if (c.streams.get(id)) |st| {
                // The peer has answered if the end of the stream is known.
                const queued = st.stop.delivery == .sent and st.receiving == .stopped;
                if (queued) st.stop.delivery = .waiting;
                c.noteWork(st);
                return queued;
            },
            .max_data => |max| return c.in_credit.onLost(max),
            .max_stream_data => |r| if (c.streams.get(r.id)) |st| {
                const queued = st.credit.onLost(r.max);
                c.noteWork(st);
                return queued and st.receiving == .open and st.extent.final == null;
            },
            .max_streams => |r| return c.max_remote.getPtr(r.kind).onLost(r.max),
            .data_blocked => |max| return c.out_blocked.onLost(max, c.out_max),
            .stream_data_blocked => |r| if (c.streams.get(r.id)) |st| {
                const queued = st.sending == .open and st.blocked.onLost(r.max, st.out_max);
                c.noteWork(st);
                return queued;
            },
            .streams_blocked => |r| return c.streams_blocked.getPtr(r.kind).onLost(r.max, c.max_local.get(r.kind)),
            .new_connection_id => |sequence| if (c.local.find(sequence)) |entry| {
                const queued = entry.delivery == .sent;
                if (queued) entry.delivery = .waiting;
                return queued;
            },
            .retire_connection_id => |sequence| return c.remote.onRetiredLost(sequence),
            .handshake_done => {
                const queued = c.handshake_done == .sent;
                if (queued) c.handshake_done = .waiting;
                return queued;
            },
        }
        return false;
    }

    /// Remembers the first error of a callback that ran where it cannot be
    /// returned.
    fn postpone(c: *Connection, err: FatalError) void {
        if (c.deferred == null) c.deferred = err;
    }

    fn checkDeferred(c: *Connection) FatalError!void {
        const err = c.deferred orelse return;
        c.deferred = null;
        return err;
    }

    fn runRecoveryTimeout(c: *Connection) FatalError!void {
        const action = c.recovery.onTimeout(c.now, Sink{ .c = c });
        try c.checkDeferred();
        switch (action) {
            .none => {},
            .probe => |s| {
                c.space(s).probes = 2;
                // The other spaces use the opportunity (RFC 9002 Section 6.2.4).
                for (&c.spaces) |*other| other.crypto_out.probe(crypto_send_max);
                c.requeueUnacked();
            },
        }
    }

    /// Queues again what the oldest unacknowledged 1-RTT packets carried, two
    /// datagrams of them, for a probe (RFC 9002 Section 6.2.4). The packets stay
    /// in flight, so an acknowledgment of either copy settles the data. The
    /// other spaces carry only CRYPTO, which a probe queues by itself. A call
    /// looks at each packet that loss recovery holds once at most.
    fn requeueUnacked(c: *Connection) void {
        var left: usize = 2 * @as(usize, c.max_datagram_size);
        var packets = c.recovery.unacked(.application);
        while (packets.next()) |sent| {
            var i = sent.meta.records;
            var queued = false;
            while (i != no_record) {
                const record = c.records.items.items[i];
                i = record.next;
                if (c.onRecordLost(.application, record.content)) queued = true;
            }
            // A packet of obsolete or acknowledged data takes none of the probe.
            if (!queued) continue;
            left -|= sent.size;
            if (left == 0) return;
        }
    }

    fn updateAmplification(c: *Connection) FatalError!void {
        const limited = c.amplification.allowance() < packet.initial_datagram_min;
        if (limited == c.amplification_limited) return;
        c.amplification_limited = limited;
        c.recovery.setAmplificationLimited(limited);
        // The timer may have expired in the meantime.
        if (!limited) try c.runRecoveryTimeout();
    }

    // Streams

    fn noteWork(c: *Connection, st: *Stream) void {
        if (st.has_work or !st.hasWork()) return;
        st.has_work = true;
        c.work.append(&st.work);
    }

    fn noteEnd(c: *Connection, st: *Stream) void {
        if (st.has_ended or !st.isClosed()) return;
        st.has_ended = true;
        c.ended.append(&st.ended);
    }

    /// Removes the streams that have ended. It runs where no callback is on the
    /// stack.
    fn settle(c: *Connection) CallbackError!void {
        while (c.ended.popFirst()) |node| {
            const st: *Stream = @fieldParentPtr("ended", node);
            const id = st.id;
            const code = st.code;
            if (st.has_work) c.work.remove(&st.work);
            _ = c.streams.remove(id);
            st.deinit(c.gpa);
            c.gpa.destroy(st);
            try c.handler.vtable.streamClosed(c.handler.ptr, id, code);
        }
    }

    fn createStream(c: *Connection, id: u64) error{OutOfMemory}!*Stream {
        const peer: TransportParams = c.remote_params orelse .{};
        const ours = stream_mod.initiator(id) == c.role;
        const one_way = stream_mod.directionality(id) == .uni;
        const window = if (one_way) c.params.initial_max_stream_data_uni else if (ours) c.params.initial_max_stream_data_bidi_local else c.params.initial_max_stream_data_bidi_remote;
        const out_max = if (one_way) peer.initial_max_stream_data_uni else if (ours) peer.initial_max_stream_data_bidi_remote else peer.initial_max_stream_data_bidi_local;
        try c.streams.ensureUnusedCapacity(c.gpa, 1);
        const st = try c.gpa.create(Stream);
        st.* = .init(id, c.role, window, out_max);
        c.streams.putAssumeCapacityNoClobber(id, st);
        return st;
    }

    pub fn openStream(c: *Connection, kind: Directionality) error{ StreamLimit, OutOfMemory }!u64 {
        const i = c.opened_local.get(kind);
        if (c.phase != .open) return error.StreamLimit;
        if (i >= c.max_local.get(kind)) {
            if (c.remote_params != null) c.streams_blocked.getPtr(kind).set(i);
            return error.StreamLimit;
        }
        const id = stream_mod.idOf(c.role, kind, i);
        _ = try c.createStream(id);
        c.opened_local.set(kind, i + 1);
        return id;
    }

    /// The stream that a frame from the peer names. Null if it has closed. All
    /// streams below a new one open with it, as RFC 9000 Section 3.2 says, so
    /// this creates at most as many as the limits allow.
    fn streamFor(c: *Connection, id: u64, part: enum { sending, receiving }) (TransportError || error{OutOfMemory})!?*Stream {
        const kind = stream_mod.directionality(id);
        const i = stream_mod.index(id);
        const ours = stream_mod.initiator(id) == c.role;
        if (kind == .uni and (part == .sending) != ours) return error.StreamStateError;
        if (ours) {
            if (i >= c.opened_local.get(kind)) return error.StreamStateError;
        } else {
            if (i >= c.max_remote.get(kind).max) return error.StreamLimitError;
            while (c.opened_remote.get(kind) <= i) {
                const next = c.opened_remote.get(kind);
                _ = try c.createStream(stream_mod.idOf(c.role.other(), kind, next));
                c.opened_remote.set(kind, next + 1);
            }
        }
        return c.streams.get(id);
    }

    /// Ends both directions with `code`. Data that was not sent or not
    /// delivered yet is dropped. Does nothing to a stream that is unknown.
    pub fn shutdownStream(c: *Connection, id: u64, code: u64) void {
        c.shutdownRead(id, code);
        c.shutdownWrite(id, code);
    }

    /// Resets the sending direction, unless the peer has everything already.
    pub fn shutdownWrite(c: *Connection, id: u64, code: u64) void {
        const st = c.streams.get(id) orelse return;
        switch (st.sending) {
            .open, .finished => {},
            .reset, .done => return,
        }
        st.sending = .reset;
        st.fin = .none;
        st.blocked = .{};
        st.code = st.code orelse code;
        st.reset = .{ .code = code, .final_size = st.out.end, .delivery = .waiting };
        st.out.release(c.gpa);
        c.noteWork(st);
    }

    /// Asks the peer to stop sending. No more data of the stream is delivered.
    pub fn shutdownRead(c: *Connection, id: u64, code: u64) void {
        const st = c.streams.get(id) orelse return;
        if (st.receiving != .open) return;
        // Nobody else returns the credit of what is not delivered.
        c.in_credit.extend(st.extent.end - st.in.offset);
        st.code = st.code orelse code;
        if (st.extent.final != null) {
            st.receiving = .done;
            c.noteEnd(st);
            return;
        }
        st.receiving = .stopped;
        st.stop = .{ .code = code, .delivery = .waiting };
        c.noteWork(st);
    }

    /// The application has used `n` octets, so the peer may send as many more.
    pub fn extendMaxOffset(c: *Connection, n: u64) void {
        c.in_credit.extend(n);
    }

    pub fn extendMaxStreamOffset(c: *Connection, id: u64, n: u64) void {
        const st = c.streams.get(id) orelse return;
        st.credit.extend(n);
        c.noteWork(st);
    }

    pub fn extendMaxStreams(c: *Connection, kind: Directionality, n: u64) void {
        const credit = c.max_remote.getPtr(kind);
        credit.next = @min(credit.next +| n, frame.stream_count_max);
    }

    // Reading

    /// Processes one datagram. It is decrypted in place, so its content is
    /// undefined afterwards.
    pub fn readPacket(c: *Connection, datagram: []u8, arrival: Arrival, now: Instant) ReadError!void {
        assert(!c.busy);
        c.busy = true;
        defer c.busy = false;
        c.now = @max(c.now, now);
        if (arrival.other_path) return;
        c.amplification.onDatagramReceived(datagram.len);
        switch (c.phase) {
            .open => {},
            .closing => {
                // Answers get rarer (RFC 9000 Section 10.2.1).
                c.late_datagrams += 1;
                if (std.math.isPowerOfTwo(c.late_datagrams)) c.close_due = true;
                return error.Closing;
            },
            .draining => return error.Draining,
            .closed => return error.Closed,
        }
        var frame_type: u64 = 0;
        c.readDatagram(datagram, arrival.ecn, &frame_type) catch |err| switch (err) {
            error.Draining, error.VersionNegotiation, error.Closing, error.Closed => |e| return e,
            else => |e| {
                c.fail(e, frame_type);
                return e;
            },
        };
    }

    fn readDatagram(c: *Connection, datagram: []u8, ecn: ack.Ecn, frame_type: *u64) ReadError!void {
        c.dropStaleKeys();
        var authentic = false;
        var it: packet.Datagram = .init(datagram, c.local.entries[0].cid.len);
        while (it.next()) |entry| {
            switch (entry.packet) {
                .protected => |p| if (try c.readProtected(p, datagram[entry.start..][0..p.len], datagram.len, ecn, frame_type)) {
                    authentic = true;
                },
                .retry => |retry| try c.readRetry(retry),
                .version_negotiation => |vn| try c.readVersionNegotiation(vn),
                .unsupported => {},
            }
            if (c.phase == .draining) return error.Draining;
        }
        // Failed decryption leaves the end of the datagram as it was.
        if (!authentic and c.remote.isReset(datagram)) {
            c.drain();
            return error.Draining;
        }
        try c.issueConnectionIds();
        try c.settle();
        try c.checkDeferred();
        frame_type.* = 0;
        try c.updateAmplification();
    }

    /// RFC 9000 Section 6.2.
    fn readVersionNegotiation(c: *Connection, vn: packet.VersionNegotiation) error{VersionNegotiation}!void {
        if (c.role != .client or c.received_packet or c.retry_scid != null) return;
        if (!c.local.contains(vn.dcid) or !c.initial_dcid.is(vn.scid)) return;
        if (vn.offers(packet.version_1)) return;
        // The server keeps no state, so there is nobody to tell.
        c.phase = .closed;
        return error.VersionNegotiation;
    }

    /// RFC 9000 Section 17.2.5.2.
    fn readRetry(c: *Connection, retry: packet.Retry) FatalError!void {
        if (c.role != .client or c.received_packet or c.retry_scid != null) return;
        if (!c.local.contains(retry.dcid) or c.initial_dcid.is(retry.scid)) return;
        if (!protection.verifyRetry(c.initial_dcid.slice(), retry)) return;
        if (retry.token.len > token_max) return;
        const copy = try c.gpa.dupe(u8, retry.token);
        c.gpa.free(c.token);
        c.token = copy;
        const scid = ConnectionId.init(retry.scid) catch unreachable;
        c.retry_scid = scid;
        c.initial_dcid = scid;
        c.remote.setHandshakeId(scid);
        try c.installInitialKeys();
        c.recovery.onRetry(Sink{ .c = c });
        c.touch();
    }

    /// Returns whether the packet is authentic. `size` is the length of the
    /// whole datagram.
    fn readProtected(c: *Connection, p: packet.Protected, bytes: []u8, size: usize, ecn: ack.Ecn, frame_type: *u64) ReadError!bool {
        if (p.type == .zero_rtt) return false;
        const s = p.type.space();
        const initial = p.type == .initial;
        // Until the client knows the server's choice, it uses its own.
        const first_id = initial and c.role == .server and c.initial_dcid.is(p.dcid);
        if (!first_id and !c.local.contains(p.dcid)) return false;
        if (p.type != .one_rtt) {
            if (c.peer_scid) |known| if (!known.is(p.scid)) return false;
        }
        if (initial) {
            // RFC 9000 Sections 14.1 and 17.2.2.
            if (c.role == .server and size < packet.initial_datagram_min) return false;
            if (c.role == .client and p.token.len > 0) return false;
        }
        const received = &c.space(s).received;
        const opened = (if (p.type == .one_rtt) opened: {
            // A server waits for the client's Finished (RFC 9001 Section 5.7).
            if (!c.complete or c.one_rtt.reader == null) return false;
            break :opened c.one_rtt.open(bytes, p.pn_offset, received.largest(), &c.failures);
        } else opened: {
            const keys = &(c.keys[@backingInt(s)].read orelse return false);
            break :opened keys.open(bytes, p.pn_offset, received.largest(), &c.failures);
        }) catch |err| switch (err) {
            error.Discarded => return false,
            else => |e| return e,
        };
        if (opened.updated_keys) c.stale_since = null;
        if (received.isDuplicate(opened.pn)) return true;

        if (c.peer_scid == null) {
            // The first packet of the server chooses its connection ID.
            c.peer_scid = ConnectionId.init(p.scid) catch unreachable;
            c.remote.setHandshakeId(c.peer_scid.?);
        }
        c.received_packet = true;
        if (s == .handshake and c.role == .server) {
            c.amplification.validate();
            c.discard(.initial);
        }
        c.touch();

        const crypto_before = c.space(s).crypto_in.offset;
        const sender = c.role.other();
        var it: frame.Iterator = try .init(opened.payload, p.type, sender);
        var eliciting = false;
        var keep = true;
        while (true) {
            const next = it.next();
            frame_type.* = it.frame_type;
            const f = try next orelse break;
            eliciting = eliciting or f.isAckEliciting();
            c.readFrame(f, s, p.dcid, opened) catch |err| switch (err) {
                // Without an acknowledgment the peer sends the data again, when
                // the gaps before it may have closed.
                error.TooManyRanges => keep = false,
                else => |e| return e,
            };
            if (c.phase != .open) return true;
        }
        if (initial and c.role == .server and eliciting and c.space(s).crypto_in.offset == crypto_before) c.resendEarly();
        const delay = if (s == .application) c.params.max_ack_delay * ms else 0;
        if (keep) received.onPacket(opened.pn, c.now, eliciting, ecn, delay);
        if (c.confirmed) {
            c.discard(.initial);
            c.discard(.handshake);
        }
        return true;
    }

    fn touch(c: *Connection) void {
        c.active_at = c.now;
        c.sent_since_receive = false;
    }

    fn readFrame(c: *Connection, f: frame.Frame, s: Space, dcid: []const u8, opened: protection.Opened) (ReadError || error{TooManyRanges})!void {
        switch (f) {
            .padding, .ping => {},
            .ack => |a| try c.readAck(&a, s, opened),
            .crypto => |data| try c.readCrypto(s, data.offset, data.data),
            .stream => |data| try c.readStream(data),
            .reset_stream => |r| {
                const st = try c.streamFor(r.id, .receiving) orelse return;
                try c.countReceived(st, r.final_size, 0, true);
                if (st.receiving == .done) return;
                if (st.receiving == .open) c.in_credit.extend(st.extent.end - st.in.offset);
                st.receiving = .done;
                st.stop.delivery = .acknowledged;
                st.code = st.code orelse r.code;
                c.noteEnd(st);
                try c.handler.vtable.streamReset(c.handler.ptr, r.id, r.final_size, r.code);
            },
            .stop_sending => |r| {
                const st = try c.streamFor(r.id, .sending) orelse return;
                if (st.sending == .reset or st.sending == .done) return;
                c.shutdownWrite(r.id, r.code);
                try c.handler.vtable.stopSending(c.handler.ptr, r.id, r.code);
            },
            .max_data => |max| c.out_max = @max(c.out_max, max),
            .max_stream_data => |r| {
                const st = try c.streamFor(r.id, .sending) orelse return;
                if (r.max <= st.out_max) return;
                st.out_max = r.max;
                if (st.sending == .open) try c.handler.vtable.streamCredit(c.handler.ptr, r.id, r.max);
            },
            .max_streams => |r| c.max_local.set(r.kind, @max(c.max_local.get(r.kind), r.max)),
            .data_blocked, .streams_blocked => {},
            .stream_data_blocked => |r| _ = try c.streamFor(r.id, .receiving),
            .new_connection_id => |new| try c.remote.onNewConnectionId(new),
            .retire_connection_id => |sequence| _ = try c.local.onRetire(sequence, dcid),
            .path_challenge => |data| if (c.path_responses_len < path_responses_max) {
                c.path_responses[c.path_responses_len] = data;
                c.path_responses_len += 1;
            },
            // Nothing asks for either.
            .path_response, .new_token => {},
            .connection_close => |close| {
                c.peer_reason = .make(close.code, close.frame_type, close.reason);
                c.drain();
            },
            .handshake_done => c.confirm(),
        }
    }

    fn readAck(c: *Connection, a: *const frame.Ack, s: Space, opened: protection.Opened) FatalError!void {
        var ranges: [ack_ranges_max]types.PacketRange = undefined;
        var delay: u64 = 0;
        if (s == .application) {
            const exponent = c.remote_params.?.ack_delay_exponent;
            delay = (a.delay *| (@as(u64, 1) << @intCast(exponent))) *| std.time.ns_per_us;
        }
        const ecn: ?recovery_mod.EcnCounts = if (a.ecn) |e| .{ .ect0 = e.ect0, .ect1 = e.ect1, .ce = e.ce } else null;
        try c.recovery.onAck(s, a.collect(&ranges), delay, ecn, c.now, Sink{ .c = c });
        if (s == .application) try c.one_rtt.onAckReceived(opened, a.largest);
        const state_of = c.space(s);
        state_of.largest_acked = @max(state_of.largest_acked orelse 0, a.largest);
        try c.checkDeferred();
    }

    fn readCrypto(c: *Connection, s: Space, offset: u64, data: []const u8) FatalError!void {
        const in = &c.space(s).crypto_in;
        const level: Level = switch (s) {
            .initial => .initial,
            .handshake => .handshake,
            .application => .application,
        };
        const fresh = in.insert(c.gpa, offset, data) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.WindowExceeded, error.TooManyRanges => error.CryptoBufferExceeded,
        };
        if (fresh.len > 0) try c.feedTls(level, fresh);
        while (in.next()) |more| {
            try c.feedTls(level, more);
            in.consume(c.gpa, more.len);
        }
    }

    /// The client probes although the server has all that it sent: it misses the
    /// answer. Without a round trip estimate the probe timeout is a second and
    /// doubles, so the answer goes out again now (RFC 9002 Section 6.2.3).
    fn resendEarly(c: *Connection) void {
        const out = &c.space(.initial).crypto_out;
        // Nothing is missing, or it is about to be sent anyway.
        if (c.early_resends == 0 or !out.isInFlight() or out.next() != null) return;
        // The probe may have crossed the last answer.
        const sent_at = c.recovery.spaces[@backingInt(Space.initial)].last_ack_eliciting_at;
        if (c.now -| sent_at < early_resend_gap) return;
        c.early_resends -= 1;
        for ([_]Space{ .initial, .handshake }) |s| c.space(s).crypto_out.probe(crypto_send_max);
    }

    fn feedTls(c: *Connection, level: Level, bytes: []const u8) FatalError!void {
        const result = c.handler.vtable.receiveCrypto(c.handler.ptr, level, bytes);
        // The cause is more precise than what TLS makes of it.
        try c.checkDeferred();
        try result;
    }

    /// Final size and flow control rules for `len` octets at `offset`.
    fn countReceived(c: *Connection, st: *Stream, offset: u64, len: u64, fin: bool) TransportError!void {
        const growth = try st.extent.check(offset, len, fin);
        if (st.extent.end + growth > st.credit.max) return error.FlowControlError;
        if (growth > c.in_credit.max - c.in_total) return error.FlowControlError;
        st.extent.commit(offset, len, fin);
        c.in_total += growth;
        if (st.receiving == .stopped) c.in_credit.extend(growth);
    }

    fn readStream(c: *Connection, f: frame.Stream) (FatalError || error{TooManyRanges})!void {
        const st = try c.streamFor(f.id, .receiving) orelse return;
        try c.countReceived(st, f.offset, f.data.len, f.fin);
        switch (st.receiving) {
            .open => {},
            .stopped => {
                if (st.extent.final != null) {
                    st.receiving = .done;
                    st.stop.delivery = .acknowledged;
                    c.noteEnd(st);
                }
                return;
            },
            .done => return,
        }
        const start = st.in.offset;
        const fresh = st.in.insert(c.gpa, f.offset, f.data) catch |err| switch (err) {
            // Flow control is the only window.
            error.WindowExceeded => unreachable,
            error.OutOfMemory, error.TooManyRanges => |e| return e,
        };
        if (fresh.len > 0 or st.extent.final == start) try c.deliver(st, start, fresh);
        // A callback can stop the stream.
        while (st.receiving == .open) {
            const more = st.in.next() orelse break;
            const at = st.in.offset;
            // What is delivered needs no credit from `shutdownRead`.
            st.in.offset += more.len;
            defer {
                st.in.offset -= more.len;
                st.in.consume(c.gpa, more.len);
            }
            try c.deliver(st, at, more);
        }
    }

    fn deliver(c: *Connection, st: *Stream, offset: u64, data: []const u8) CallbackError!void {
        const fin = st.extent.final == offset + data.len;
        if (fin) {
            st.receiving = .done;
            c.noteEnd(st);
        }
        try c.handler.vtable.streamData(c.handler.ptr, st.id, offset, data, fin);
    }

    fn issueConnectionIds(c: *Connection) CallbackError!void {
        if (!c.complete) return;
        const limit = c.remote_params.?.active_connection_id_limit;
        for (0..c.local.wanted(limit)) |_| {
            var id: ConnectionId = .{ .len = c.local.entries[0].cid.len };
            var reset_token: ResetToken = undefined;
            try c.handler.vtable.newConnectionId(c.handler.ptr, &id, &reset_token);
            assert(id.len == c.local.entries[0].cid.len);
            // A repeated ID would confuse the peer.
            if (c.local.contains(id.slice())) return error.CallbackFailed;
            c.local.issue(id, reset_token);
        }
    }

    // Timers

    /// When to call `onTimeout`, or `never`. It can have passed already. Ask
    /// again after every other call.
    pub fn deadline(c: *const Connection) Instant {
        switch (c.phase) {
            .open => {},
            .closing, .draining => return c.close_at,
            .closed => return never,
        }
        var at = @min(c.idleAt(), c.handshakeEnd());
        at = @min(at, c.recovery.deadline() orelse never);
        at = @min(at, c.paced_until orelse never);
        if (c.amplification.allowance() >= packet_min) {
            for (&c.spaces, 0..) |*s, i| {
                if (!s.stalled and c.canWrite(@fromBackingInt(@as(u2, @intCast(i))))) at = @min(at, s.received.due orelse never);
            }
        }
        return at;
    }

    fn handshakeEnd(c: *const Connection) Instant {
        const timeout = c.handshake_timeout orelse return never;
        return if (c.complete) never else c.started_at +| timeout;
    }

    /// RFC 9000 Section 10.1.
    fn idleAt(c: *const Connection) Instant {
        var timeout = c.params.max_idle_timeout;
        if (c.remote_params) |p| {
            if (p.max_idle_timeout > 0 and (timeout == 0 or p.max_idle_timeout < timeout)) timeout = p.max_idle_timeout;
        }
        if (timeout == 0) return never;
        return c.active_at +| @max(timeout *| ms, 3 *| c.recovery.probeTimeoutDuration(.application));
    }

    /// Harmless before the deadline. Ask for packets to send afterwards. After
    /// an error for a timeout the connection is closed without a packet.
    pub fn onTimeout(c: *Connection, now: Instant) TimeoutError!void {
        assert(!c.busy);
        c.busy = true;
        defer c.busy = false;
        c.now = @max(c.now, now);
        switch (c.phase) {
            .open => {},
            .closing, .draining => {
                if (c.now >= c.close_at) c.phase = .closed;
                return;
            },
            .closed => return,
        }
        if (c.now >= c.idleAt()) {
            c.phase = .closed;
            return error.IdleTimeout;
        }
        if (c.now >= c.handshakeEnd()) {
            c.phase = .closed;
            return error.HandshakeTimeout;
        }
        if (c.paced_until) |at| if (c.now >= at) {
            c.paced_until = null;
        };
        c.dropStaleKeys();
        c.runRecoveryTimeout() catch |err| {
            c.fail(err, 0);
            return err;
        };
        c.settle() catch |err| {
            c.fail(err, 0);
            return err;
        };
    }

    // Writing

    /// Writes the next datagram into `out` and returns its length, or 0 if
    /// there is nothing to send now. Call it until then.
    pub fn writePacket(c: *Connection, out: []u8, now: Instant) WriteError!usize {
        return c.write(out, null, now);
    }

    const Request = struct {
        stream: *Stream,
        data: []const []const u8,
        /// Octets that flow control allows.
        len: usize,
        fin: bool,
        consumed: ?usize = null,
    };

    /// Like `writePacket`, and adds data of a stream if there is room. `data`
    /// stays borrowed until `streamAcked`, `streamClosed` or `deinit`. The
    /// caller writes what was not consumed again.
    pub fn writeStream(c: *Connection, out: []u8, id: u64, data: []const []const u8, fin: bool, now: Instant) StreamWriteError!StreamWrite {
        assert(data.len <= vectors_max);
        if (c.phase != .open) return error.Closing;
        const st = c.streams.get(id) orelse return error.StreamNotFound;
        if (st.sending != .open) return error.StreamShutWrite;
        var total: usize = 0;
        for (data) |piece| total += piece.len;
        const stream_left = st.out_max - st.out.end;
        if (total > 0) {
            if (stream_left == 0) {
                st.blocked.set(st.out_max);
                c.noteWork(st);
                return error.StreamDataBlocked;
            }
            if (c.maxDataLeft() == 0) {
                c.out_blocked.set(c.out_max);
                return error.StreamDataBlocked;
            }
        }
        const len: usize = @intCast(@min(total, stream_left, c.maxDataLeft()));
        var request: Request = .{ .stream = st, .data = data, .len = len, .fin = fin and len == total };
        const room = st.out.chunkCount() + data.len <= chunks_max;
        const n = try c.write(out, if (room) &request else null, now);
        return .{ .len = n, .consumed = request.consumed };
    }

    /// Closes the connection and writes the packet that says so. `reason` null
    /// means the error that ended the connection, or no error. Returns 0 if
    /// the peer cannot be told.
    pub fn writeClose(c: *Connection, out: []u8, reason: ?CloseReason, now: Instant) WriteError!usize {
        c.now = @max(c.now, now);
        if (c.phase == .open) {
            c.enterClosing(.init(reason orelse .{ .transport = .{ .code = @backingInt(errors.Code.no_error) } }));
        } else if (c.phase == .closing and !c.close_sent) {
            if (reason) |r| c.local_reason = .init(r);
        }
        return c.write(out, null, now);
    }

    fn write(c: *Connection, out: []u8, request: ?*Request, now: Instant) WriteError!usize {
        assert(!c.busy);
        c.busy = true;
        defer c.busy = false;
        if (out.len < packet.initial_datagram_min) return error.BufferTooSmall;
        c.now = @max(c.now, now);
        switch (c.phase) {
            .open => {},
            .closing => return c.writeCloseDatagram(out),
            .draining, .closed => return 0,
        }
        return c.writeDatagram(out, request) catch |err| {
            c.fail(err, 0);
            return err;
        };
    }

    /// A packet that is being written. The one before it in the datagram is
    /// protected only when it is clear whether that needs padding.
    const Packet = struct {
        space: Space,
        /// The rest of the datagram, without room for the tag.
        w: Writer,
        /// Its position in the datagram.
        start: usize,
        pn: u64,
        pn_offset: usize,
        pn_length: usize,
        meta: Meta = .{},
        record_count: usize = 0,
        has_ack: bool = false,
        ack_eliciting: bool = false,

        fn end(p: *const Packet) usize {
            return p.start + p.w.pos + packet.tag_length;
        }

        /// Whether another frame that is remembered can be added.
        fn hasRoom(p: *const Packet) bool {
            return p.record_count < records_per_packet and p.w.remaining() > 0;
        }

        /// Returns whether the frame fit.
        fn add(p: *Packet, c: *Connection, f: frame.Frame, content: ?Record.Content) bool {
            if (!p.hasRoom()) return false;
            f.write(&p.w) catch return false;
            p.ack_eliciting = true;
            if (content) |r| p.remember(c, r);
            return true;
        }

        fn remember(p: *Packet, c: *Connection, content: Record.Content) void {
            p.meta.records = c.records.add(p.meta.records, content);
            p.record_count += 1;
            p.ack_eliciting = true;
        }
    };

    fn writeDatagram(c: *Connection, out: []u8, request: ?*Request) FatalError!usize {
        if (c.role == .client and !c.started) {
            c.started = true;
            try c.feedTls(.initial, "");
        }
        try c.settle();
        try c.updateAmplification();
        if (c.one_rtt.updateDue() and c.mayUpdateKeys()) c.initiateKeyUpdate() catch |err| switch (err) {
            error.NotAllowed => unreachable,
            else => |e| return e,
        };

        // Nothing fails between here and the protection of the packet, so a
        // frame is never taken off a queue and lost.
        try c.records.reserve(c.gpa, 3 * records_per_packet);
        if (request) |r| try r.stream.out.reserve(c.gpa, r.data.len);

        const limit: usize = @intCast(@min(out.len, c.max_datagram_size, c.amplification.allowance()));
        const allowance = c.recovery.sendAllowance(c.now);
        c.paced_until = null;
        const may_send = allowance.bytes > 0;

        var last: ?Packet = null;
        var pos: usize = 0;
        var pad = false;
        var eliciting = false;
        for ([_]Space{ .initial, .handshake, .application }) |s| {
            if (!c.canWrite(s) or limit < pos + packet_min) continue;
            const state_of = c.space(s);
            state_of.stalled = false;
            c.recovery.reserve(s) catch {
                // Acknowledgments make room, if there is anything to acknowledge.
                if (c.recovery.spaces[@backingInt(s)].in_flight_packets == 0) return error.OutOfMemory;
                state_of.stalled = true;
                continue;
            };
            var p = c.begin(s, out[pos..limit], pos) orelse continue;
            // Such a datagram has to have 1200 octets (RFC 9000 Section 14.1).
            const fits = s != .initial or limit >= packet.initial_datagram_min;
            if (c.role == .client and !fits) continue;
            var expand = s == .initial and c.role == .client;
            if (!c.fill(&p, may_send and fits, request, &expand)) continue;
            if (s == .initial and p.ack_eliciting) expand = true;
            if (last) |*previous| try c.finish(previous, out, 0);
            pad = pad or expand;
            eliciting = eliciting or p.ack_eliciting;
            pos = p.end();
            last = p;
        }
        const p = &(last orelse {
            if (!may_send and allowance.at != never) c.paced_until = allowance.at;
            return 0;
        });
        try c.finish(p, out, if (pad) @min(limit, packet.initial_datagram_min) else 0);
        const len = p.end();
        c.amplification.onDatagramSent(len);
        if (eliciting) c.recovery.onElicitingDatagramSent();
        // The keys were needed up to this packet (RFC 9001 Section 4.9.1).
        if (c.role == .client and c.space(.handshake).next_pn > 0) c.discard(.initial);
        try c.updateAmplification();
        return len;
    }

    /// Writes a header. Null if there is no room for a packet behind it.
    fn begin(c: *Connection, s: Space, out: []u8, start: usize) ?Packet {
        const state_of = c.space(s);
        const pn_length = packet.packetNumberLength(state_of.next_pn, state_of.largest_acked);
        var w: Writer = .init(out[0 .. out.len - packet.tag_length]);
        const dcid = c.remote.destination();
        switch (s) {
            .application => packet.writeShortHeader(&w, .{
                .dcid = dcid.slice(),
                .pn = state_of.next_pn,
                .pn_length = pn_length,
                .key_phase = c.one_rtt.phase,
            }) catch return null,
            .initial, .handshake => packet.writeLongHeader(&w, .{
                .type = if (s == .initial) .initial else .handshake,
                .dcid = dcid.slice(),
                .scid = c.params.initial_source_connection_id.?.slice(),
                .token = if (s == .initial) c.token else "",
                .pn = state_of.next_pn,
                .pn_length = pn_length,
            }) catch return null,
        }
        // The shortest packet that can be protected needs this much.
        if (w.remaining() < packet.packet_number_length_max) return null;
        return .{ .space = s, .w = w, .start = start, .pn = state_of.next_pn, .pn_offset = w.pos - pn_length, .pn_length = pn_length };
    }

    /// Adds frames. Returns false, with nothing changed, if there is no reason
    /// to send the packet.
    fn fill(c: *Connection, p: *Packet, may_send: bool, request: ?*Request, expand: *bool) bool {
        const s = c.space(p.space);
        const due = s.received.isDue(c.now);
        if (s.received.hasNews()) {
            const exponent: u6 = if (p.space == .application) @intCast(c.params.ack_delay_exponent) else 3;
            if (s.received.write(&p.w, c.now, exponent)) |largest| {
                p.has_ack = true;
                p.meta.acked_below = largest + 1;
            }
        }
        if (may_send) {
            c.fillCrypto(p);
            if (p.space == .application) c.fillApplication(p, request, expand);
            if (s.probes > 0) {
                if (!p.ack_eliciting) {
                    // The second datagram repeats the first.
                    s.crypto_out.probe(crypto_send_max);
                    if (p.space == .application) c.requeueUnacked();
                    c.fillCrypto(p);
                    if (p.space == .application) c.fillApplication(p, request, expand);
                }
                if (!p.ack_eliciting) _ = p.add(c, .ping, null);
                if (p.ack_eliciting) s.probes -= 1;
            }
        }
        if (!p.ack_eliciting and !(p.has_ack and due)) return false;
        // Header protection samples behind four octets.
        const length = p.w.pos - p.pn_offset;
        if (length < packet.packet_number_length_max) @memset(p.w.reserve(packet.packet_number_length_max - length) catch unreachable, 0);
        return true;
    }

    fn fillCrypto(c: *Connection, p: *Packet) void {
        const out = &c.space(p.space).crypto_out;
        while (out.next()) |range| {
            if (!p.hasRoom()) return;
            const n = roomFor(&p.w, frame.cryptoHeaderLength(range.offset, @min(range.len, p.w.remaining())), range.len) orelse return;
            frame.writeCryptoHeader(&p.w, range.offset, n) catch unreachable;
            out.read(range.offset, p.w.reserve(n) catch unreachable);
            out.onSent(range.offset, n);
            p.remember(c, .{ .crypto = .{ .offset = range.offset, .len = @intCast(n) } });
        }
    }

    /// How many of `len` octets fit behind a header, or null if none do.
    fn roomFor(w: *const Writer, header: usize, len: usize) ?usize {
        if (w.remaining() <= header) return null;
        return @min(len, w.remaining() - header);
    }

    fn fillApplication(c: *Connection, p: *Packet, request: ?*Request, expand: *bool) void {
        if (c.handshake_done == .waiting and p.add(c, .handshake_done, .handshake_done)) c.handshake_done = .sent;
        while (c.path_responses_len > 0) {
            if (!p.add(c, .{ .path_response = c.path_responses[0] }, null)) return;
            c.path_responses_len -= 1;
            @memmove(c.path_responses[0..c.path_responses_len], c.path_responses[1..][0..c.path_responses_len]);
            // RFC 9000 Section 8.2.2.
            expand.* = true;
        }
        for (c.local.slice()) |*entry| {
            if (entry.delivery != .waiting) continue;
            const new: frame.NewConnectionId = .{ .sequence = entry.sequence, .retire_prior_to = 0, .cid = entry.cid, .reset_token = entry.reset_token };
            if (!p.add(c, .{ .new_connection_id = new }, .{ .new_connection_id = entry.sequence })) return;
            entry.delivery = .sent;
        }
        while (c.remote.nextRetired()) |entry| {
            if (!p.add(c, .{ .retire_connection_id = entry.sequence }, .{ .retire_connection_id = entry.sequence })) return;
            entry.delivery = .sent;
        }
        if (c.in_credit.isDue()) {
            if (!p.add(c, .{ .max_data = c.in_credit.next }, .{ .max_data = c.in_credit.next })) return;
            _ = c.in_credit.onSent();
        }
        for ([_]Directionality{ .bidi, .uni }) |kind| {
            const credit = c.max_remote.getPtr(kind);
            if (credit.again or credit.next > credit.max) {
                if (!p.add(c, .{ .max_streams = .{ .kind = kind, .max = credit.next } }, .{ .max_streams = .{ .kind = kind, .max = credit.next } })) return;
                _ = credit.onSent();
            }
            const blocked = c.streams_blocked.getPtr(kind);
            if (blocked.pending and blocked.at == c.max_local.get(kind)) {
                if (!p.add(c, .{ .streams_blocked = .{ .kind = kind, .max = blocked.at.? } }, .{ .streams_blocked = .{ .kind = kind, .max = blocked.at.? } })) return;
            }
            blocked.pending = false;
        }
        if (c.out_blocked.pending and c.out_blocked.at == c.out_max) {
            if (!p.add(c, .{ .data_blocked = c.out_max }, .{ .data_blocked = c.out_max })) return;
        }
        c.out_blocked.pending = false;

        while (c.work.first) |node| {
            const st: *Stream = @fieldParentPtr("work", node);
            if (!c.fillStreamWork(p, st)) return;
            c.work.remove(node);
            st.has_work = false;
        }
        if (request) |r| c.fillStreamData(p, r);
    }

    /// Returns false if something of the stream did not fit.
    fn fillStreamWork(c: *Connection, p: *Packet, st: *Stream) bool {
        const id = st.id;
        if (st.reset.delivery == .waiting) {
            if (!p.add(c, .{ .reset_stream = .{ .id = id, .code = st.reset.code, .final_size = st.reset.final_size } }, .{ .reset_stream = id })) return false;
            st.reset.delivery = .sent;
        }
        if (st.stop.delivery == .waiting) {
            if (!p.add(c, .{ .stop_sending = .{ .id = id, .code = st.stop.code } }, .{ .stop_sending = id })) return false;
            st.stop.delivery = .sent;
        }
        if (st.receiving == .open and st.extent.final == null and st.credit.isDue()) {
            const max = st.credit.next;
            if (!p.add(c, .{ .max_stream_data = .{ .id = id, .max = max } }, .{ .max_stream_data = .{ .id = id, .max = max } })) return false;
            _ = st.credit.onSent();
        }
        if (st.blocked.pending) {
            if (st.blocked.at == st.out_max) {
                if (!p.add(c, .{ .stream_data_blocked = .{ .id = id, .max = st.out_max } }, .{ .stream_data_blocked = .{ .id = id, .max = st.out_max } })) return false;
            }
            st.blocked.pending = false;
        }
        while (st.out.nextLost()) |range| {
            if (!p.hasRoom()) return false;
            const n = roomFor(&p.w, frame.streamHeaderLength(id, range.offset, @min(range.len, p.w.remaining())), range.len) orelse return false;
            c.writeStreamFrame(p, st, range.offset, n);
        }
        if (st.fin == .waiting) {
            if (!p.hasRoom() or p.w.remaining() < frame.streamHeaderLength(id, st.out.end, 0)) return false;
            c.writeStreamFrame(p, st, st.out.end, 0);
        }
        return true;
    }

    /// Writes data that is in the buffer, and the end of the stream if it
    /// follows and has to be sent.
    fn writeStreamFrame(c: *Connection, p: *Packet, st: *Stream, offset: u64, n: usize) void {
        const fin = st.fin == .waiting and offset + n == st.out.end;
        frame.writeStreamHeader(&p.w, st.id, offset, n, fin) catch unreachable;
        st.out.read(offset, p.w.reserve(n) catch unreachable);
        st.out.onSent(offset, n);
        if (fin) st.fin = .sent;
        p.remember(c, .{ .stream = .{ .id = st.id, .offset = offset, .len = @intCast(n), .fin = fin } });
    }

    fn fillStreamData(c: *Connection, p: *Packet, r: *Request) void {
        const st = r.stream;
        if (r.len == 0 and !r.fin) return;
        if (!p.hasRoom()) return;
        const offset = st.out.end;
        const header = frame.streamHeaderLength(st.id, offset, @min(r.len, p.w.remaining()));
        const n = if (r.len > 0) roomFor(&p.w, header, r.len) orelse return else 0;
        if (p.w.remaining() < header + n) return;
        var left = n;
        for (r.data) |piece| {
            const part = piece[0..@min(piece.len, left)];
            st.out.appendBorrowed(part);
            left -= part.len;
        }
        if (r.fin and n == r.len) {
            st.fin = .waiting;
            st.sending = .finished;
        }
        c.out_total += n;
        c.writeStreamFrame(p, st, offset, n);
        r.consumed = n;
    }

    /// Pads the packet until the datagram has `size` octets, protects it and
    /// hands it to loss recovery.
    fn finish(c: *Connection, p: *Packet, datagram: []u8, size: usize) FatalError!void {
        const padding = size -| p.end();
        @memset(p.w.reserve(padding) catch unreachable, 0);
        const bytes = datagram[p.start..p.end()];
        if (p.space != .application) packet.finishLongHeader(bytes, p.pn_offset, bytes.len - p.pn_offset);
        const sealed = switch (p.space) {
            .application => c.one_rtt.seal(bytes, p.pn_offset, p.pn_length, p.pn),
            else => c.keys[@backingInt(p.space)].write.?.seal(bytes, p.pn_offset, p.pn_length, p.pn),
        };
        try sealed;
        const s = c.space(p.space);
        s.next_pn += 1;
        if (p.space == .application and s.next_pn == c.skipped_pn) {
            s.next_pn += 1;
            c.chooseSkipped();
        }
        if (p.has_ack) {
            s.received.onAckSent();
            if (p.space == .application) c.one_rtt.onAckSent();
        }
        // Closing packets are not remembered.
        if (c.phase != .open) return;
        c.recovery.onPacketSent(p.space, .{
            .pn = p.pn,
            .sent_at = c.now,
            .size = @intCast(bytes.len),
            .ack_eliciting = p.ack_eliciting,
            .in_flight = p.ack_eliciting or padding > 0,
            .meta = p.meta,
        }) catch unreachable;
        if (p.ack_eliciting and !c.sent_since_receive) {
            c.active_at = c.now;
            c.sent_since_receive = true;
        }
    }

    fn chooseSkipped(c: *Connection) void {
        var distance: [1]u8 = undefined;
        c.handler.vtable.random(c.handler.ptr, &distance);
        c.skipped_pn = c.space(.application).next_pn + 32 + distance[0];
    }

    /// One CONNECTION_CLOSE for each level whose keys the peer may have
    /// (RFC 9000 Section 10.2.3).
    fn writeCloseDatagram(c: *Connection, out: []u8) FatalError!usize {
        if (!c.close_due) return 0;
        const limit: usize = @intCast(@min(out.len, c.max_datagram_size, c.amplification.allowance()));
        const reason = &c.local_reason.?;
        var last: ?Packet = null;
        var pos: usize = 0;
        var pad = false;
        for ([_]Space{ .initial, .handshake, .application }) |s| {
            const has_keys = if (s == .application) c.one_rtt.writer != null else c.canWrite(s);
            if (!has_keys or limit < pos + packet_min) continue;
            if (s == .initial and c.role == .client and limit < packet.initial_datagram_min) continue;
            var p = c.begin(s, out[pos..limit], pos) orelse continue;
            var close: frame.Close = .{ .code = reason.code, .frame_type = reason.frame_type, .reason = reason.text[0..reason.len] };
            if (s != .application and reason.frame_type == null) {
                // Not every endpoint may see what the application says yet.
                close = .{ .code = @backingInt(errors.Code.application_error), .frame_type = 0 };
            }
            (frame.Frame{ .connection_close = close }).write(&p.w) catch {
                close.reason = "";
                (frame.Frame{ .connection_close = close }).write(&p.w) catch continue;
            };
            if (last) |*previous| try c.finish(previous, out, 0);
            pad = pad or (s == .initial and c.role == .client);
            pos = p.end();
            last = p;
        }
        const p = &(last orelse return 0);
        try c.finish(p, out, if (pad) packet.initial_datagram_min else 0);
        c.close_due = false;
        c.close_sent = true;
        c.amplification.onDatagramSent(p.end());
        return p.end();
    }
};
