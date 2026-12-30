//! Two connections, a scripted TLS and a network with a virtual clock, for the
//! tests of `connection.zig`.

const std = @import("std");
const cid = @import("cid.zig");
const connection = @import("connection.zig");
const crypto = @import("crypto.zig");
const frame = @import("frame.zig");
const packet = @import("packet.zig");
const protection = @import("protection.zig");
const varint = @import("varint.zig");
const TransportParams = @import("transport_params.zig").TransportParams;

const Allocator = std.mem.Allocator;
const CallbackError = connection.CallbackError;
const Connection = connection.Connection;
const ConnectionId = packet.ConnectionId;
const Role = frame.Role;
const ms = std.time.ns_per_ms;

/// Handshake messages: a type, a 16-bit length and a body.
const Message = enum(u8) { client_hello = 1, server_hello, extensions, certificate, finished, ticket };

pub const Received = struct {
    data: std.ArrayList(u8) = .empty,
    fin: bool = false,
    reset: ?u64 = null,
    closed: bool = false,
    code: ?u64 = null,
    acked: u64 = 0,
    stopped: ?u64 = null,
};

const Outgoing = struct { id: u64, data: []const u8, written: usize = 0, fin: bool = true, done: bool = false };

pub const default_params: TransportParams = .{
    .max_idle_timeout = 30_000,
    .initial_max_data = 1 << 20,
    .initial_max_stream_data_bidi_local = 1 << 18,
    .initial_max_stream_data_bidi_remote = 1 << 18,
    .initial_max_stream_data_uni = 1 << 16,
    .initial_max_streams_bidi = 100,
    .initial_max_streams_uni = 10,
    .active_connection_id_limit = 4,
};

pub const Options = struct {
    params: TransportParams = default_params,
    suite: crypto.Suite = .aes_128_gcm_sha256,
    provider: ?crypto.Provider = null,
    /// Octets of the server's certificate message.
    certificate: usize = 2500,
    /// Alert that TLS fails with on the first message.
    fail_with: ?u8 = null,
    omit_params: bool = false,
    /// The server installs its 1-RTT reading keys before the client's Finished.
    early_read: bool = false,
    handshake_timeout: ?u64 = null,
    max_datagram_size: u16 = 1200,
    /// Answer every request on a bidirectional stream with this.
    response: []const u8 = "",
    /// Return credit for what arrives.
    give_credit: bool = true,
};

pub const Endpoint = struct {
    gpa: Allocator,
    role: Role,
    options: Options,
    prng: std.Random.DefaultPrng,
    conn: Connection = undefined,
    live: bool = false,
    tls_in: [3]std.ArrayList(u8) = @splat(.empty),
    streams: std.AutoArrayHashMapUnmanaged(u64, Received) = .empty,
    outgoing: std.ArrayList(Outgoing) = .empty,
    fail_callback: bool = false,
    tickets: usize = 0,

    pub fn create(gpa: Allocator, role: Role, seed: u64, options: Options) !*Endpoint {
        const e = try gpa.create(Endpoint);
        e.* = .{ .gpa = gpa, .role = role, .options = options, .prng = .init(seed) };
        return e;
    }

    pub fn destroy(e: *Endpoint) void {
        if (e.live) e.conn.deinit();
        for (&e.tls_in) |*list| list.deinit(e.gpa);
        for (e.streams.values()) |*s| s.data.deinit(e.gpa);
        e.streams.deinit(e.gpa);
        e.outgoing.deinit(e.gpa);
        e.gpa.destroy(e);
    }

    pub fn randomId(e: *Endpoint, len: u8) ConnectionId {
        var id: ConnectionId = .{ .len = len };
        e.prng.random().bytes(id.bytes[0..len]);
        return id;
    }

    pub fn config(e: *Endpoint, now: u64, dcid: ConnectionId, scid: ConnectionId) connection.Config {
        return .{
            .allocator = e.gpa,
            .role = e.role,
            .now = now,
            .handler = .{ .ptr = e, .vtable = &vtable },
            .provider = e.options.provider,
            .params = e.options.params,
            .dcid = dcid,
            .scid = scid,
            .handshake_timeout = e.options.handshake_timeout,
            .max_datagram_size = e.options.max_datagram_size,
        };
    }

    pub fn start(e: *Endpoint, c: connection.Config) !void {
        try e.conn.init(c);
        e.live = true;
    }

    pub fn stream(e: *Endpoint, id: u64) !*Received {
        const entry = try e.streams.getOrPut(e.gpa, id);
        if (!entry.found_existing) entry.value_ptr.* = .{};
        return entry.value_ptr;
    }

    pub fn send(e: *Endpoint, id: u64, data: []const u8, fin: bool) !void {
        try e.outgoing.append(e.gpa, .{ .id = id, .data = data, .fin = fin });
    }

    /// The next datagram: stream data where possible, otherwise the rest.
    pub fn next(e: *Endpoint, out: []u8, now: u64) !usize {
        for (e.outgoing.items) |*o| {
            if (o.done) continue;
            // Two pieces, so that borrowed vectors get tested.
            const rest = o.data[o.written..];
            const pieces = [_][]const u8{ rest[0 .. rest.len / 3], rest[rest.len / 3 ..] };
            const result = e.conn.writeStream(out, o.id, &pieces, o.fin, now) catch |err| switch (err) {
                error.StreamDataBlocked => continue,
                error.StreamShutWrite, error.StreamNotFound => {
                    o.done = true;
                    continue;
                },
                error.Closing => break,
                else => |other| return other,
            };
            if (result.consumed) |n| {
                o.written += n;
                o.done = o.written == o.data.len;
            }
            return result.len;
        }
        return e.conn.writePacket(out, now);
    }

    pub fn isSent(e: *const Endpoint) bool {
        for (e.outgoing.items) |o| if (!o.done) return false;
        return true;
    }

    const vtable: connection.Handler.VTable = .{
        .random = random,
        .newConnectionId = newConnectionId,
        .receiveCrypto = receiveCrypto,
        .streamData = streamData,
        .streamAcked = streamAcked,
        .streamClosed = streamClosed,
        .streamReset = streamReset,
        .stopSending = stopSending,
        .streamCredit = streamCredit,
    };

    fn from(ptr: *anyopaque) *Endpoint {
        return @ptrCast(@alignCast(ptr));
    }

    fn random(ptr: *anyopaque, out: []u8) void {
        from(ptr).prng.random().bytes(out);
    }

    fn newConnectionId(ptr: *anyopaque, id: *ConnectionId, reset_token: *[16]u8) CallbackError!void {
        const e = from(ptr);
        e.prng.random().bytes(id.bytes[0..id.len]);
        e.prng.random().bytes(reset_token);
    }

    fn streamData(ptr: *anyopaque, id: u64, offset: u64, data: []const u8, fin: bool) CallbackError!void {
        const e = from(ptr);
        if (e.fail_callback) return error.CallbackFailed;
        e.takeData(id, offset, data, fin) catch return error.CallbackFailed;
    }

    fn takeData(e: *Endpoint, id: u64, offset: u64, data: []const u8, fin: bool) !void {
        const s = try e.stream(id);
        std.debug.assert(!s.fin and !s.closed and s.reset == null);
        std.debug.assert(offset == s.data.items.len);
        try s.data.appendSlice(e.gpa, data);
        s.fin = fin;
        if (e.options.give_credit) {
            e.conn.extendMaxOffset(data.len);
            e.conn.extendMaxStreamOffset(id, data.len);
        }
        if (fin and e.options.response.len > 0 and e.role == .server and id & 2 == 0) try e.send(id, e.options.response, true);
    }

    fn streamAcked(ptr: *anyopaque, id: u64, offset: u64, len: u64) CallbackError!void {
        const s = from(ptr).stream(id) catch return error.CallbackFailed;
        std.debug.assert(offset == s.acked and len > 0 and !s.closed);
        s.acked += len;
    }

    fn streamClosed(ptr: *anyopaque, id: u64, code: ?u64) CallbackError!void {
        const s = from(ptr).stream(id) catch return error.CallbackFailed;
        std.debug.assert(!s.closed);
        s.closed = true;
        s.code = code;
    }

    fn streamReset(ptr: *anyopaque, id: u64, final_size: u64, code: u64) CallbackError!void {
        const s = from(ptr).stream(id) catch return error.CallbackFailed;
        std.debug.assert(!s.fin and final_size >= s.data.items.len);
        s.reset = code;
    }

    fn stopSending(ptr: *anyopaque, id: u64, code: u64) CallbackError!void {
        const s = from(ptr).stream(id) catch return error.CallbackFailed;
        s.stopped = code;
    }

    fn streamCredit(ptr: *anyopaque, id: u64, max: u64) CallbackError!void {
        _ = ptr;
        _ = id;
        std.debug.assert(max > 0);
    }

    // TLS

    fn receiveCrypto(ptr: *anyopaque, level: protection.Level, bytes: []const u8) error{CryptoFailed}!void {
        const e = from(ptr);
        e.handshake(level, bytes) catch return error.CryptoFailed;
    }

    fn handshake(e: *Endpoint, level: protection.Level, bytes: []const u8) !void {
        if (bytes.len == 0) {
            std.debug.assert(e.role == .client and level == .initial);
            return e.sendParams(.initial, .client_hello);
        }
        const in = &e.tls_in[@backingInt(level.space())];
        try in.appendSlice(e.gpa, bytes);
        while (in.items.len >= 3) {
            const len = std.mem.readInt(u16, in.items[1..3], .big);
            if (in.items.len < 3 + @as(usize, len)) break;
            const message: Message = std.enums.fromInt(Message, in.items[0]) orelse return error.Unexpected;
            try e.receiveMessage(level, message, in.items[3..][0..len]);
            in.replaceRangeAssumeCapacity(0, 3 + @as(usize, len), &.{});
        }
    }

    fn sendMessage(e: *Endpoint, level: protection.Level, message: Message, body: []const u8) !void {
        var header: [3]u8 = .{ @backingInt(message), 0, 0 };
        std.mem.writeInt(u16, header[1..3], @intCast(body.len), .big);
        try e.conn.sendCrypto(level, &header);
        try e.conn.sendCrypto(level, body);
    }

    fn sendParams(e: *Endpoint, level: protection.Level, message: Message) !void {
        var out: [512]u8 = undefined;
        try e.sendMessage(level, message, if (e.options.omit_params) "" else try e.conn.localParams(&out));
    }

    fn takeParams(e: *Endpoint, body: []const u8) !void {
        if (body.len > 0) try e.conn.setRemoteParams(body);
    }

    fn install(e: *Endpoint, level: protection.Level, direction: connection.Direction) !void {
        const writes_as_client = (e.role == .client) == (direction == .write);
        const secret: [48]u8 = @splat(@as(u8, @backingInt(level)) << 1 | @intFromBool(writes_as_client));
        try e.conn.installSecret(level, direction, e.options.suite, secret[0..e.options.suite.hash().length()]);
    }

    fn receiveMessage(e: *Endpoint, level: protection.Level, message: Message, body: []const u8) !void {
        if (e.options.fail_with) |alert| {
            e.conn.setAlert(alert);
            return error.Alert;
        }
        switch (message) {
            .client_hello => {
                if (e.role != .server or level != .initial) return error.Unexpected;
                try e.takeParams(body);
                try e.sendMessage(.initial, .server_hello, "hello");
                try e.install(.handshake, .read);
                try e.install(.handshake, .write);
                try e.sendParams(.handshake, .extensions);
                const certificate = try e.gpa.alloc(u8, e.options.certificate);
                defer e.gpa.free(certificate);
                @memset(certificate, 0xce);
                try e.sendMessage(.handshake, .certificate, certificate);
                try e.sendMessage(.handshake, .finished, "server");
                try e.install(.application, .write);
                if (e.options.early_read) try e.install(.application, .read);
            },
            .server_hello => {
                if (e.role != .client or level != .initial) return error.Unexpected;
                try e.install(.handshake, .read);
                try e.install(.handshake, .write);
            },
            .extensions => {
                if (e.role != .client or level != .handshake) return error.Unexpected;
                try e.takeParams(body);
            },
            .certificate => if (e.role != .client or level != .handshake) return error.Unexpected,
            .finished => {
                if (level != .handshake) return error.Unexpected;
                if (e.role == .client) {
                    try e.sendMessage(.handshake, .finished, "client");
                    try e.install(.application, .write);
                    try e.install(.application, .read);
                } else {
                    if (!e.options.early_read) try e.install(.application, .read);
                    try e.sendMessage(.application, .ticket, "ticket");
                }
                e.conn.handshakeComplete();
            },
            .ticket => {
                if (e.role != .client or level != .application) return error.Unexpected;
                e.tickets += 1;
            },
        }
    }
};

pub const Network = struct {
    latency: u64 = 10 * ms,
    /// Per 1000 datagrams.
    loss: u32 = 0,
    duplicate: u32 = 0,
    reorder: u32 = 0,
    corrupt: u32 = 0,
    /// Nothing from the client arrives.
    lose_to_server: bool = false,
};

pub const Pair = struct {
    gpa: Allocator,
    client: *Endpoint,
    server: *Endpoint,
    network: Network = .{},
    prng: std.Random.DefaultPrng,
    now: u64 = 1_000_000_000,
    flying: std.ArrayList(Datagram) = .empty,
    /// Client datagrams wait for the server connection that the first makes.
    accepted: bool = false,
    /// Datagrams sent by the client and the server.
    sent: [2]usize = .{ 0, 0 },
    /// Octets that the server got and sent before the client was validated.
    server_received: u64 = 0,
    server_sent: u64 = 0,
    /// Every error of a read ends here instead of failing the test.
    errors: [2]?anyerror = .{ null, null },
    steps: usize = 0,

    const Datagram = struct { at: u64, to_server: bool, len: usize, bytes: [1500]u8 };

    pub fn init(gpa: Allocator, seed: u64, client: Options, server: Options) !Pair {
        const c = try Endpoint.create(gpa, .client, seed *% 3 +% 1, client);
        errdefer c.destroy();
        const s = try Endpoint.create(gpa, .server, seed *% 5 +% 2, server);
        errdefer s.destroy();
        var p: Pair = .{ .gpa = gpa, .client = c, .server = s, .prng = .init(seed) };
        try c.start(c.config(p.now, c.randomId(8), c.randomId(5)));
        p.accepted = false;
        return p;
    }

    pub fn deinit(p: *Pair) void {
        p.client.destroy();
        p.server.destroy();
        p.flying.deinit(p.gpa);
    }

    pub fn accept(p: *Pair, bytes: []const u8) !void {
        const head = switch (try packet.parse(bytes, 0)) {
            .protected => |h| h,
            else => return error.InvalidPacket,
        };
        if (head.type != .initial or bytes.len < packet.initial_datagram_min) return error.InvalidPacket;
        const s = p.server;
        var c = s.config(p.now, try .init(head.scid), s.randomId(8));
        c.initial_dcid = try .init(head.dcid);
        c.reset_token = @splat(0x77);
        try s.start(c);
        p.accepted = true;
    }

    /// What the server has ready is lost, and so is all in flight and all that
    /// the client sends from now on.
    pub fn deafenServer(p: *Pair) !void {
        var out: [1500]u8 = undefined;
        while (try p.server.next(&out, p.now) > 0) {}
        p.flying.clearRetainingCapacity();
        p.network.lose_to_server = true;
    }

    fn post(p: *Pair, to_server: bool, bytes: []const u8) !void {
        if (to_server and p.network.lose_to_server) return;
        const random = p.prng.random();
        const copies: usize = if (random.uintLessThan(u32, 1000) < p.network.loss) 0 else if (random.uintLessThan(u32, 1000) < p.network.duplicate) 2 else 1;
        for (0..copies) |_| {
            var d: Datagram = .{ .at = p.now + p.network.latency, .to_server = to_server, .len = bytes.len, .bytes = undefined };
            @memcpy(d.bytes[0..bytes.len], bytes);
            if (random.uintLessThan(u32, 1000) < p.network.reorder) d.at += random.uintLessThan(u64, 2 * p.network.latency);
            if (random.uintLessThan(u32, 1000) < p.network.corrupt) d.bytes[random.uintLessThan(usize, d.len)] ^= random.intRangeAtMost(u8, 1, 255);
            try p.flying.append(p.gpa, d);
        }
    }

    pub fn flush(p: *Pair) !void {
        var out: [1500]u8 = undefined;
        for ([_]*Endpoint{ p.client, p.server }) |e| {
            if (!e.live) continue;
            for (0..100_000) |_| {
                const n = try e.next(&out, p.now);
                if (n == 0) break;
                const from_server = e.role == .server;
                p.sent[@intFromBool(from_server)] += 1;
                if (from_server and !e.conn.amplification.validated) p.server_sent += n;
                try std.testing.expect(n <= e.options.max_datagram_size);
                // Every client datagram with an Initial packet has 1200 octets.
                if (!from_server and out[0] & 0xf0 == 0xc0) try std.testing.expect(n >= packet.initial_datagram_min);
                try p.post(!from_server, out[0..n]);
            } else return error.EndlessWrites;
            e.conn.recovery.checkInvariants();
        }
        try std.testing.expect(p.server_sent <= 3 * p.server_received);
    }

    fn deliver(p: *Pair, d: *Datagram) !void {
        const e = if (d.to_server) p.server else p.client;
        const bytes = d.bytes[0..d.len];
        if (d.to_server and !p.accepted) p.accept(bytes) catch |err| switch (err) {
            error.InvalidPacket => return,
            else => return err,
        };
        if (d.to_server and !e.conn.amplification.validated) p.server_received += d.len;
        e.conn.readPacket(bytes, .{}, p.now) catch |err| {
            const slot = &p.errors[@intFromBool(d.to_server)];
            if (slot.* == null) slot.* = err;
            return;
        };
        if (d.to_server and !e.conn.received_packet) {
            // The first datagram was damaged. A server forgets it.
            e.conn.deinit();
            e.live = false;
            p.accepted = false;
        }
    }

    /// Sends what is ready and moves time to the next event. False if there is
    /// none.
    pub fn step(p: *Pair) !bool {
        p.steps += 1;
        try p.flush();
        var at: u64 = connection.never;
        for (p.flying.items) |d| at = @min(at, d.at);
        for ([_]*Endpoint{ p.client, p.server }) |e| if (e.live) {
            at = @min(at, e.conn.deadline());
        };
        if (at == connection.never) return false;
        p.now = @max(p.now, at);
        for ([_]*Endpoint{ p.client, p.server }) |e| {
            if (!e.live or e.conn.deadline() > p.now) continue;
            e.conn.onTimeout(p.now) catch |err| {
                const slot = &p.errors[@intFromBool(e.role == .server)];
                if (slot.* == null) slot.* = err;
            };
        }
        var i: usize = 0;
        while (i < p.flying.items.len) {
            if (p.flying.items[i].at > p.now) {
                i += 1;
                continue;
            }
            // Keep the order of datagrams that arrive together.
            var d = p.flying.orderedRemove(i);
            try p.deliver(&d);
        }
        return true;
    }

    pub fn run(p: *Pair, limit: usize, done: *const fn (p: *Pair) bool) !void {
        for (0..limit) |_| {
            if (done(p)) return;
            if (!try p.step()) break;
            for (p.errors) |err| if (err) |e| return e;
        }
        return if (done(p)) {} else error.NotFinished;
    }

    pub fn confirmed(p: *Pair) bool {
        return p.client.conn.confirmed and p.server.live and p.server.conn.confirmed;
    }

    /// Runs the handshake and lets its last datagrams arrive.
    pub fn connect(p: *Pair) !void {
        try p.run(5000, confirmed);
        try p.runFor(200 * ms);
    }

    pub fn runFor(p: *Pair, duration: u64) !void {
        const end = p.now + duration;
        while (true) {
            try p.flush();
            var at: u64 = @min(p.client.conn.deadline(), if (p.server.live) p.server.conn.deadline() else connection.never);
            for (p.flying.items) |d| at = @min(at, d.at);
            if (at > end) break;
            _ = try p.step();
        }
        p.now = end;
    }

    /// All data has arrived and is known to have arrived.
    pub fn idle(p: *Pair) bool {
        for ([_]*Endpoint{ p.client, p.server }) |e| {
            if (!e.live or !e.isSent() or e.conn.streams.count() > 0) return false;
        }
        return true;
    }

    /// Sends one packet with `frames` to `to` as if its peer had written them,
    /// and returns what the receiver says.
    pub fn inject(p: *Pair, to: *Endpoint, frames: []const frame.Frame) !?anyerror {
        var plain: [1100]u8 = undefined;
        var w: varint.Writer = .init(&plain);
        for (frames) |f| try f.write(&w);
        return p.injectRaw(to, w.written());
    }

    pub fn injectRaw(p: *Pair, to: *Endpoint, payload: []const u8) !?anyerror {
        const peer = if (to == p.client) p.server else p.client;
        const c = &peer.conn;
        const s = &c.spaces[2];
        var out: [1500]u8 = undefined;
        var w: varint.Writer = .init(&out);
        // Numbers that the peer does not use for real packets.
        const pn = s.next_pn;
        s.next_pn += 1;
        try packet.writeShortHeader(&w, .{ .dcid = c.remote.destination().slice(), .pn = pn, .pn_length = 4, .key_phase = c.one_rtt.phase });
        const pn_offset = w.pos - 4;
        try w.bytes(payload);
        _ = try w.reserve(packet.tag_length);
        try c.one_rtt.seal(w.written(), pn_offset, 4, pn);
        // Recovery has to know the number, or an acknowledgment is an error.
        try c.recovery.onPacketSent(.application, .{ .pn = pn, .sent_at = p.now, .size = @intCast(w.pos), .ack_eliciting = false, .in_flight = false, .meta = .{} });
        return if (to.conn.readPacket(w.written(), .{}, p.now)) null else |err| @as(?anyerror, err);
    }
};
