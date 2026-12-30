//! A client connection to one origin that carries many requests at a time.
//!
//! An `https` server is offered HTTP/2 and HTTP/1.1. HTTP/2 is spoken only when
//! the server chose it by ALPN; otherwise the same connection carries HTTP/1.1,
//! one request after the other. Trust, pins and TLS versions are those of
//! `fetch`. Every address is checked against `ssrf_policy`; the caller's own
//! `address_check` exists for `fetch` and `Connection`, not here.
//!
//! Two tasks belong to a connection. One reads and one writes, and neither holds
//! `mutex` while it waits for the network. The mutex guards everything else: the
//! HTTP/2 session and all exchanges. A caller waits on its own exchange with its
//! own time limits, so canceling or losing one request leaves the others alone.

const std = @import("std");
const content_coding = @import("content_coding");
const http_wire = @import("http_wire");
const root = @import("root.zig");
const fetch = @import("fetch.zig");
const connection = @import("connection.zig");
const content_decoding = @import("content_decoding.zig");
const policy = @import("policy.zig");

const assert = std.debug.assert;
const Allocator = std.mem.Allocator;
const Io = std.Io;
const frame = http_wire.h2_frame;
const field_rules = http_wire.field_rules;
const h2 = http_wire.h2_session;
pub const Header = http_wire.Header;

pub const Protocol = enum { http1, http2 };

/// What the client says when it opens an HTTP/2 connection and with each
/// request. Servers see all of it, in this order.
pub const Http2Options = struct {
    /// Sent in this order, at most 16 entries, each identifier once.
    /// `enable_push` must be there with the value 0. `initial_window_size` is
    /// how much of one unread response the connection holds.
    settings: []const Setting = &default_settings,
    /// The WINDOW_UPDATE for the connection that follows the settings, added to
    /// the initial 65,535 bytes. Zero sends none.
    connection_window_increment: u31 = 8 * 1024 * 1024 - frame.default_window,
    pseudo_header_order: [4]PseudoHeader = .{ .method, .scheme, .authority, .path },
    /// The deprecated priority fields of HEADERS, sent with every request. The
    /// dependency must be 0 or an even number.
    priority: ?Priority = null,

    pub const Setting = frame.SettingValue;
    pub const Priority = frame.Priority;
    pub const PseudoHeader = enum { method, scheme, authority, path };

    pub const default_settings = [_]Setting{
        .{ .id = .enable_push, .value = 0 },
        .{ .id = .initial_window_size, .value = 1024 * 1024 },
        .{ .id = .max_header_list_size, .value = 64 * 1024 },
    };

    /// Largest accepted `header_table_size` and `max_header_list_size`, which
    /// the client backs with memory.
    pub const setting_bytes_max = 1024 * 1024;

    pub const Error = error{
        TooManySettings,
        DuplicateSetting,
        InvalidSetting,
        /// `enable_push` is missing or not 0.
        PushNotDisabled,
        DuplicatePseudoHeader,
        InvalidWindowIncrement,
        /// The client uses the odd streams, and a stream cannot depend on itself.
        PriorityOnOwnStream,
        /// `Options.buffered_bytes_max` is below the two receive windows.
        BufferBelowWindows,
    };

    fn check(self: *const Http2Options) Error!void {
        if (self.settings.len > h2.Session.settings_max) return error.TooManySettings;
        var push_disabled = false;
        for (self.settings, 0..) |setting, index| {
            for (self.settings[0..index]) |earlier| if (earlier.id == setting.id) return error.DuplicateSetting;
            setting.check() catch return error.InvalidSetting;
            switch (setting.id) {
                .enable_push => push_disabled = setting.value == 0,
                // No response could have a body.
                .initial_window_size => if (setting.value == 0) return error.InvalidSetting,
                .header_table_size, .max_header_list_size => if (setting.value > setting_bytes_max) return error.InvalidSetting,
                else => {},
            }
        }
        if (!push_disabled) return error.PushNotDisabled;
        for (self.pseudo_header_order, 0..) |name, index| {
            if (std.mem.indexOfScalar(PseudoHeader, self.pseudo_header_order[0..index], name) != null) return error.DuplicatePseudoHeader;
        }
        if (self.connection_window_increment > frame.window_max - frame.default_window) return error.InvalidWindowIncrement;
        if (self.priority) |priority| if (priority.dependency % 2 == 1) return error.PriorityOnOwnStream;
    }

    fn value(self: *const Http2Options, id: frame.Setting) ?u32 {
        for (self.settings) |setting| if (setting.id == id) return setting.value;
        return null;
    }

    fn streamWindow(self: *const Http2Options) u32 {
        return self.value(.initial_window_size) orelse frame.default_window;
    }

    fn connectionWindow(self: *const Http2Options) u32 {
        return @as(u32, frame.default_window) + self.connection_window_increment;
    }
};

pub const Options = struct {
    trust: fetch.Trust = .system,
    ssrf_policy: policy.SsrfPolicy = .{},
    enforce_ssrf: bool = true,
    /// See `FetchOptions.min_tls_version`.
    min_tls_version: connection.MinTlsVersion = .tls_1_2,
    /// See `FetchOptions.spki_pins`. The slice must outlive the connection.
    spki_pins: ?[]const [32]u8 = null,
    /// Null offers HTTP/1.1 only.
    http2: ?Http2Options = .{},
    /// Requests open at once. The server can allow fewer.
    requests_max: u32 = 100,
    /// Most unread response body bytes to hold for all requests together. One
    /// slow reader holds at most one stream window of it (`initial_window_size`)
    /// and never slows the others down. Many can: once the unread bytes come
    /// within half a connection window of this limit, the server is stopped for
    /// all requests until somebody reads or gives up. With the defaults that
    /// takes 12 unread responses of 1 MiB or more. Do not let one request wait
    /// for another then; each still ends by its own time limits.
    ///
    /// Null means twice the connection window, or both windows together if that
    /// is more. HTTP/1.1 stops reading at the same limits, and takes 16 MiB for
    /// null without `http2`.
    buffered_bytes_max: ?u32 = null,
    /// Skips response fields with an invalid name or value instead of refusing
    /// the response, as browsers do. HTTP/2 only.
    drop_invalid_fields: bool = false,
    /// Bounds name resolution, TCP connect and TLS handshake together. Zero
    /// disables a timeout, here and in `Request`.
    connect_timeout_ms: u32 = 10_000,

    fn bufferedMax(self: *const Options) (Http2Options.Error || error{InvalidBufferLimit})!u64 {
        const http2 = if (self.http2) |*http2| http2 else {
            const max = self.buffered_bytes_max orelse 16 * 1024 * 1024;
            return if (max == 0) error.InvalidBufferLimit else max;
        };
        const window: u64 = http2.connectionWindow();
        const least = window + http2.streamWindow();
        const max = self.buffered_bytes_max orelse return @max(2 * window, least);
        return if (max < least) error.BufferBelowWindows else max;
    }
};

/// `start` copies what it needs, except for `Body.bytes`.
pub const Request = struct {
    /// Any method but `CONNECT`.
    method: []const u8 = "GET",
    /// Must have the scheme, host and port of the connection.
    url: []const u8,
    /// Sent in this order after the pseudo-headers. Names go out in lowercase
    /// over HTTP/2 and as given over HTTP/1.1, where `Host`, `Connection` and
    /// `Content-Length` come first. Fields that manage the connection are
    /// refused, and so is `Host`. `Content-Length` is added after these unless
    /// it is among them, where it must be right.
    headers: []const Header = &.{},
    body: Body = .none,
    /// Set to `.{}` to offer `gzip`, `deflate`, `br` and `zstd` and to decode
    /// the response; see `ContentDecoding`. `Accept-Encoding` is added at the end
    /// unless `headers` has one.
    content_decoding: ?content_coding.Options = null,
    /// Longest time that a call on the exchange waits without progress. `write`
    /// makes progress whenever the connection takes some of its bytes.
    read_timeout_ms: u32 = 30_000,
    /// Bounds everything from `start` on, also while nobody calls: the connection
    /// then ends the exchange by itself and releases what it held. It cannot while
    /// it is stuck sending to a server that no longer reads, or has ended.
    total_timeout_ms: u32 = 60_000,

    pub const Body = union(enum) {
        none,
        /// Must stay valid until `Exchange.deinit`.
        bytes: []const u8,
        /// Sent with `Exchange.write` and `finish`. The length, if known, is
        /// announced and enforced. HTTP/1.1 needs it.
        stream: ?u64,
    };
};

/// The fields of a response head or of trailers, in the order received.
pub const Head = struct {
    /// Zero for trailers.
    status: u16,
    headers: []const Header,
    text: []u8,

    /// The value of the first field with this name in any case.
    pub fn get(self: *const Head, name: []const u8) ?[]const u8 {
        for (self.headers) |header| if (std.ascii.eqlIgnoreCase(header.name, name)) return header.value;
        return null;
    }

    fn deinit(self: *const Head, gpa: Allocator) void {
        std.crypto.secureZero(u8, self.text);
        gpa.free(self.text);
        gpa.free(self.headers);
    }
};

/// Most 1xx responses kept per request. More fail the request.
pub const interim_max = 8;
/// Upload bytes that `write` can be ahead of the network.
pub const upload_buffer_bytes = 64 * 1024;

const never = std.math.maxInt(i64);

fn now(io: Io) i64 {
    return @intCast(Io.Clock.awake.now(io).nanoseconds);
}

fn after(io: Io, timeout_ms: u32) i64 {
    return if (timeout_ms == 0) never else now(io) + @as(i64, timeout_ms) * std.time.ns_per_ms;
}

/// Tells tasks that something changed. Read it before checking the state and
/// pass that value to `wait`, so that no change is missed.
const Signal = struct {
    word: std.atomic.Value(u32) = .init(0),

    fn read(self: *const Signal) u32 {
        return self.word.load(.acquire);
    }

    fn notify(self: *Signal, io: Io) void {
        _ = self.word.fetchAdd(1, .release);
        io.futexWake(u32, &self.word.raw, std.math.maxInt(u32));
    }

    fn wait(self: *const Signal, io: Io, seen: u32, until: i64) Io.Cancelable!void {
        try io.futexWaitTimeout(u32, &self.word.raw, seen, if (until == never) .none else .{ .deadline = .{
            .raw = .{ .nanoseconds = until },
            .clock = .awake,
        } });
    }
};

/// Collects the fields of a head. One per connection is enough, because heads
/// are never interleaved.
const HeadBuilder = struct {
    status: u16 = 0,
    text: std.ArrayList(u8) = .empty,
    lengths: std.ArrayList([2]u32) = .empty,

    fn reset(self: *HeadBuilder) void {
        self.status = 0;
        self.text.clearRetainingCapacity();
        self.lengths.clearRetainingCapacity();
    }

    fn deinit(self: *HeadBuilder, gpa: Allocator) void {
        std.crypto.secureZero(u8, self.text.allocatedSlice());
        self.text.deinit(gpa);
        self.lengths.deinit(gpa);
    }

    fn add(self: *HeadBuilder, gpa: Allocator, name: []const u8, value: []const u8) Allocator.Error!void {
        try self.text.appendSlice(gpa, name);
        try self.text.appendSlice(gpa, value);
        try self.lengths.append(gpa, .{ @intCast(name.len), @intCast(value.len) });
    }

    fn finish(self: *HeadBuilder, gpa: Allocator) Allocator.Error!Head {
        const text = try gpa.dupe(u8, self.text.items);
        errdefer gpa.free(text);
        const headers = try gpa.alloc(Header, self.lengths.items.len);
        var rest = text;
        for (headers, self.lengths.items) |*header, lengths| {
            header.* = .{ .name = rest[0..lengths[0]], .value = rest[lengths[0]..][0..lengths[1]] };
            rest = rest[lengths[0] + lengths[1] ..];
        }
        return .{ .status = self.status, .headers = headers, .text = text };
    }
};

/// A part of an unread body.
const Block = struct {
    next: ?*Block = null,
    start: u32 = 0,
    end: u32 = 0,
    bytes: [16 * 1024 - 16]u8,

    comptime {
        assert(@sizeOf(Block) == 16 * 1024);
    }
};

/// One connection. Use it from any number of tasks. `gpa` must be thread-safe.
///
/// Lifetimes: `close` is the last call on the connection, also for other tasks,
/// but exchanges may outlive it. They fail with `ConnectionClosed` unless their
/// response has arrived completely, and `Exchange.deinit` stays necessary. It
/// may be called at any time, and is the last call on the exchange. A
/// task that cannot know whether another one has got there uses `abortRequest`.
/// A task canceled inside `open` or `start` leaves nothing behind.
///
/// HTTP/1.1 does not say which request a response belongs to. Bytes that arrive
/// before a request is sent end the connection, but if they come later, no
/// client can tell them from the answer.
///
/// A connection that dies silently is noticed only by the time limits of its
/// requests. Nothing is sent to check it.
///
/// Beside the bodies counted by `Options.buffered_bytes_max`, whose last block
/// can be partly used, it holds about 130 KiB for TLS and output, the tables
/// and buffers of the HTTP/2 session, and per exchange its request head, at most
/// `max_header_list_size` bytes each of 1xx heads, response head and trailers,
/// `upload_buffer_bytes` for a streamed upload, and the decoder.
pub const HttpConnection = struct {
    io: Io,
    gpa: Allocator,
    /// Without `http2.settings`, which may be gone.
    options: Options,
    /// Most unread bytes of one HTTP/1.1 response.
    stream_window: u32,
    /// `host` is owned.
    origin: struct { scheme: fetch.Scheme, host: []const u8, port: u16 },
    protocol: Protocol,
    transport: connection.Connection,
    read_task: Io.Future(void),
    write_task: Io.Future(void),
    /// Used by the writing task alone.
    outgoing: [32 * 1024]u8,
    /// One for `close` and one for each exchange.
    references: std.atomic.Value(u32) = .init(1),

    /// Wakes the writing task: there may be something to send.
    to_write: Signal = .{},
    /// Wakes the reading task of HTTP/1.1: a body was read or the exchange ended.
    to_read: Signal = .{},
    /// Wakes `start`: a request may fit now, or never will.
    vacancy: Signal = .{},

    mutex: Io.Mutex = .init,
    // Guarded by `mutex` from here on.
    exchanges: std.DoublyLinkedList = .{},
    /// Calls of `start` that wait, in the order in which they go out.
    queue: std.DoublyLinkedList = .{},
    builder: HeadBuilder = .{},
    requests: u64 = 0,
    /// Set once nothing more can be received.
    failure: ?anyerror = null,
    /// No new requests, while the open ones continue.
    closing: bool = false,

    /// Null for HTTP/1.1.
    session: ?*h2.Session = null,
    buffered_max: u64 = 0,
    /// Unread body bytes of all exchanges.
    unread: u64 = 0,
    /// Received body bytes for which the server has no credit yet.
    owed: u64 = 0,

    /// Set by the reading task when it receives HTTP/1.1 bytes, before it takes
    /// the mutex, and cleared with the mutex held when they were all used.
    received: std.atomic.Value(bool) = .init(false),
    /// The HTTP/1.1 exchange that the connection is working on.
    current: ?*Exchange = null,

    /// Connects, authenticates an `https` server and starts the connection.
    /// Fails as `fetch` does, with `ConnectTimeout` when the time is up, or with
    /// an `Http2Options.Error`. Options that hold pointers must outlive the
    /// connection, except `http2`.
    pub fn open(io: Io, gpa: Allocator, url: []const u8, options: Options) !*HttpConnection {
        return openAs(io, gpa, url, options, null);
    }

    /// Why nothing can be received any more, or null while the connection works.
    pub fn failureCause(self: *HttpConnection) ?anyerror {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return self.failure;
    }

    /// Closes the connection at once. Open requests fail with `ConnectionClosed`,
    /// and calls of `start` that still wait with `RequestNotProcessed`.
    pub fn close(self: *HttpConnection) void {
        const io = self.io;
        self.failNow(error.ConnectionClosed);
        self.read_task.cancel(io);
        self.write_task.cancel(io);
        self.transport.close();
        self.release();
    }

    /// Does what `Exchange.abort` does, or nothing if that exchange is gone.
    /// This is safe while another task calls `Exchange.deinit`.
    pub fn abortRequest(self: *HttpConnection, ticket: Ticket) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        var node = self.exchanges.first;
        while (node) |item| : (node = item.next) {
            const exchange: *Exchange = @fieldParentPtr("node", item);
            if (exchange.ticket == ticket) return exchange.abandon(error.RequestAborted);
        }
    }

    fn release(self: *HttpConnection) void {
        if (self.references.fetchSub(1, .acq_rel) == 1) self.free();
    }

    fn free(self: *HttpConnection) void {
        const gpa = self.gpa;
        if (self.session) |session| session.release();
        self.builder.deinit(gpa);
        gpa.free(self.origin.host);
        // The buffers held credentials.
        std.crypto.secureZero(u8, std.mem.asBytes(self));
        gpa.destroy(self);
    }

    /// Whether a request for `url` that needs `options` may use this connection:
    /// the scheme, host and port are the same, so are the address policy, trust,
    /// pins and minimum TLS version, and it still accepts requests. Names that
    /// share a certificate or an address are different origins.
    pub fn canServe(self: *HttpConnection, url: []const u8, options: Options) bool {
        var path_buf: [fetch.url_bytes_max + 1]u8 = undefined;
        const target = fetch.Url.parse(url, &path_buf) catch return false;
        const own = &self.options;
        const same_pins = if (own.spki_pins) |mine|
            if (options.spki_pins) |theirs| std.mem.eql([32]u8, mine, theirs) else false
        else
            options.spki_pins == null;
        if (!self.hasOrigin(target) or !same_pins or !std.meta.eql(own.trust, options.trust) or
            !std.meta.eql(own.ssrf_policy, options.ssrf_policy) or own.enforce_ssrf != options.enforce_ssrf or
            own.min_tls_version != options.min_tls_version) return false;
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return self.acceptsRequests();
    }

    /// How many requests `start` would send now without waiting.
    pub fn vacancies(self: *HttpConnection) u32 {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (!self.acceptsRequests() or self.queue.first != null) return 0;
        const session = self.session orelse return @intFromBool(self.current == null);
        const allowed = if (session.hasPeerSettings()) session.peer.streams_max else 1;
        return @min(allowed, session.options.streams_max) -| session.streams_open;
    }

    /// Queues a request, after waiting for one to end if too many are open. Until
    /// the server has said how many it allows, that is more than one. Waiting
    /// calls go on in the order in which they came. The request is sent while the
    /// caller goes on; `Exchange.receiveHead` waits for the answer. Release the
    /// result with `Exchange.deinit`.
    ///
    /// After any error nothing of the request was sent. `RequestNotProcessed`
    /// means that this connection takes no more requests, so the same request may
    /// go to another one. Fails with `WrongOrigin` for a URL of another origin.
    pub fn start(self: *HttpConnection, request: Request) !*Exchange {
        const io = self.io;
        const gpa = self.gpa;
        const total_at = after(io, request.total_timeout_ms);
        var path_buf: [fetch.url_bytes_max + 1]u8 = undefined;
        const url: fetch.Url = try .parse(request.url, &path_buf);
        if (!self.hasOrigin(url)) return error.WrongOrigin;

        // For the exchange, and until then for this call, so that `close` can
        // come while it waits.
        _ = self.references.fetchAdd(1, .monotonic);
        errdefer self.release();
        const exchange = try gpa.create(Exchange);
        exchange.* = .{ .owner = self, .request = .{
            .is_head = std.mem.eql(u8, request.method, "HEAD"),
            .body = request.body,
            .content_decoding = request.content_decoding,
            .read_timeout_ms = request.read_timeout_ms,
        }, .total_at = total_at, .raw = .{
            .vtable = &.{ .stream = Exchange.streamRaw },
            .buffer = &.{},
            .seek = 0,
            .end = 0,
        }, .body = .{
            .vtable = &.{ .stream = Exchange.streamBody },
            .buffer = &exchange.body_buffer,
            .seek = 0,
            .end = 0,
        } };
        errdefer exchange.free();
        var arena_state: std.heap.ArenaAllocator = .init(gpa);
        defer arena_state.deinit();
        const message: Message = try .init(arena_state.allocator(), self, &request, url);
        switch (request.body) {
            .none => {},
            .bytes => |bytes| exchange.upload = .{ .rest = bytes, .ended = true },
            .stream => |length| exchange.upload = .{
                .buffer = try gpa.alloc(u8, upload_buffer_bytes),
                .left = length,
                .length_ends = self.protocol == .http1,
            },
        }
        if (self.protocol == .http1) exchange.head_out = try message.encodeHttp1(gpa);

        var place: Place = .{};
        defer self.leaveQueue(&place);
        while (true) {
            const seen = self.vacancy.read();
            if (try self.tryStart(exchange, &message, &place)) break;
            try self.vacancy.wait(io, seen, total_at);
        }
        self.to_write.notify(io);
        return exchange;
    }

    fn hasOrigin(self: *const HttpConnection, url: fetch.Url) bool {
        return url.scheme == self.origin.scheme and url.port == self.origin.port and std.ascii.eqlIgnoreCase(url.host, self.origin.host);
    }

    fn acceptsRequests(self: *const HttpConnection) bool {
        if (self.failure != null or self.closing) return false;
        return if (self.session) |session| session.acceptsRequests() else true;
    }

    /// The place of a `start` that has to wait.
    const Place = struct { node: std.DoublyLinkedList.Node = .{}, queued: bool = false };

    /// Returns false when the request has to wait, in the order of the first try.
    fn tryStart(self: *HttpConnection, exchange: *Exchange, message: *const Message, place: *Place) !bool {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (!self.acceptsRequests()) return error.RequestNotProcessed;
        // Here, because waiting for a place or for the mutex may have taken long.
        if (now(self.io) >= exchange.total_at) return error.TotalTimeout;
        const is_next = self.queue.first == null or self.queue.first == &place.node;
        if (is_next and try self.admit(exchange, message)) {
            self.requests += 1;
            exchange.ticket = @fromBackingInt(self.requests);
            self.exchanges.append(&exchange.node);
            return true;
        }
        if (!place.queued) {
            self.queue.append(&place.node);
            place.queued = true;
        }
        return false;
    }

    /// Lets the next one try, whether this one was sent or gave up.
    fn leaveQueue(self: *HttpConnection, place: *Place) void {
        if (!place.queued) return;
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        self.queue.remove(&place.node);
        self.vacancy.notify(self.io);
    }

    /// Returns false when there is no room for the request.
    fn admit(self: *HttpConnection, exchange: *Exchange, message: *const Message) !bool {
        const session = self.session orelse {
            if (self.current != null) return false;
            self.current = exchange;
            return true;
        };
        // One request goes out with the preface. More could be refused, because
        // the server has not said how many it allows.
        if (!session.hasPeerSettings() and session.streams_open != 0) return false;
        exchange.id = session.request(message.fields, .{
            .body = if (exchange.request.body == .none) .none else .source,
            .priority = self.options.http2.?.priority,
        }) catch |err| switch (err) {
            error.ConcurrencyLimit => return false,
            // It fits once the queue is empty, unless it is too large as such.
            error.OutputFull => return if (session.queue_start < session.queue_end) false else error.HeadersTooLarge,
            error.InvalidField => return error.InvalidHeader,
            else => |e| return e,
        };
        return true;
    }

    fn find(self: *HttpConnection, id: h2.StreamId) ?*Exchange {
        var node = self.exchanges.first;
        while (node) |item| : (node = item.next) {
            const exchange: *Exchange = @fieldParentPtr("node", item);
            if (exchange.id == id) return if (exchange.over) null else exchange;
        }
        return null;
    }

    /// Ends the connection for every exchange that still needs it.
    fn fail(self: *HttpConnection, reason: anyerror) void {
        if (self.failure != null) return;
        // The server asked for more answers than it takes.
        const err = if (reason == error.OutputFlood) error.Http2ProtocolError else reason;
        self.failure = err;
        var node = self.exchanges.first;
        while (node) |item| : (node = item.next) {
            const exchange: *Exchange = @fieldParentPtr("node", item);
            if (exchange.over) continue;
            const unsent = self.session == null and exchange.head_sent == 0;
            exchange.end(if (unsent) error.RequestNotProcessed else err);
        }
        self.current = null;
        self.to_write.notify(self.io);
        self.to_read.notify(self.io);
        self.vacancy.notify(self.io);
    }

    fn failNow(self: *HttpConnection, err: anyerror) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        self.fail(err);
    }

    // The writing task.

    fn runWriter(self: *HttpConnection) void {
        self.write() catch |err| {
            if (err == error.Canceled) return;
            // The server may have answered before it closed, so the reading
            // task decides how the open requests end.
            self.stopRequests();
            self.keepLimits() catch return;
        };
    }

    fn stopRequests(self: *HttpConnection) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        self.closing = true;
        self.vacancy.notify(self.io);
    }

    /// Goes on ending expired exchanges while the reading task still works.
    fn keepLimits(self: *HttpConnection) Io.Cancelable!void {
        while (true) {
            const seen = self.to_write.read();
            const next_limit = blk: {
                self.mutex.lockUncancelable(self.io);
                defer self.mutex.unlock(self.io);
                if (self.failure != null) return;
                break :blk self.endExpired();
            };
            try self.to_write.wait(self.io, seen, next_limit);
        }
    }

    fn write(self: *HttpConnection) !void {
        const io = self.io;
        const buffer = &self.outgoing;
        while (true) {
            const seen = self.to_write.read();
            var next_limit: i64 = never;
            const len, const stop = blk: {
                self.mutex.lockUncancelable(io);
                defer self.mutex.unlock(io);
                next_limit = self.endExpired();
                const len = if (self.session) |session| try self.fillHttp2(session, buffer) else self.fillHttp1(buffer);
                break :blk .{ len, self.failure != null };
            };
            if (len != 0 or self.transport.owesKeyUpdate()) {
                try self.transport.writer().writeAll(buffer[0..len]);
                try self.transport.flush();
            } else {
                // A last GOAWAY has gone out by now.
                if (stop) return;
                try self.to_write.wait(io, seen, next_limit);
            }
        }
    }

    /// Ends the exchanges whose total time is up, because their callers may not
    /// come back soon. Returns when the next one is due.
    fn endExpired(self: *HttpConnection) i64 {
        const time = now(self.io);
        var next: i64 = never;
        var node = self.exchanges.first;
        while (node) |item| : (node = item.next) {
            const exchange: *Exchange = @fieldParentPtr("node", item);
            if (exchange.abandoned or (exchange.over and exchange.unread == 0)) continue;
            if (exchange.total_at <= time) exchange.abandon(error.TotalTimeout) else next = @min(next, exchange.total_at);
        }
        return next;
    }

    fn fillHttp2(self: *HttpConnection, session: *h2.Session, buffer: []u8) !usize {
        const source: Source = .{ .owner = self };
        var len: usize = 0;
        while (len < buffer.len) {
            const bytes = session.output(source) catch |err| {
                self.fail(err);
                return err;
            };
            if (bytes.len == 0) break;
            const n = @min(bytes.len, buffer.len - len);
            @memcpy(buffer[len..][0..n], bytes[0..n]);
            session.sent(n);
            len += n;
            while (session.takeEvent()) |event| self.handle(session, event);
        }
        if (len != 0) self.vacancy.notify(self.io);
        return len;
    }

    /// Gives the session the request bodies.
    const Source = struct {
        owner: *HttpConnection,

        pub fn read(source: Source, id: h2.StreamId, out: []u8) h2.Read {
            const self = source.owner;
            const exchange = self.find(id) orelse return .blocked;
            const len = exchange.upload.take(out);
            if (len != 0) exchange.signal.notify(self.io);
            if (!exchange.upload.isDone()) {
                if (len == 0 and exchange.upload.isEmpty()) return .blocked;
                return .{ .data = .{ .len = len, .end = .more } };
            }
            const trailers = exchange.upload.trailers;
            if (trailers.len == 0) return .{ .data = .{ .len = len, .end = .stream } };
            self.session.?.sendTrailers(id, trailers) catch |err| {
                exchange.err = err;
                return .failed;
            };
            return .{ .data = .{ .len = len, .end = .body } };
        }
    };

    fn fillHttp1(self: *HttpConnection, buffer: []u8) usize {
        const exchange = self.current orelse return 0;
        if (exchange.request_sent) return 0;
        if (exchange.head_sent == 0 and self.received.load(.acquire)) {
            // They cannot be the answer to a request that has not been sent.
            self.fail(error.UnexpectedResponseBytes);
            return 0;
        }
        const head_left = exchange.head_out.len - exchange.head_sent;
        var len = @min(head_left, buffer.len);
        @memcpy(buffer[0..len], exchange.head_out[exchange.head_sent..][0..len]);
        exchange.head_sent += len;
        if (exchange.head_sent < exchange.head_out.len) return len;
        const taken = exchange.upload.take(buffer[len..]);
        if (taken != 0) exchange.signal.notify(self.io);
        len += taken;
        if (exchange.upload.isDone()) {
            exchange.request_sent = true;
            self.endHttp1(exchange);
        }
        return len;
    }

    // The reading task.

    fn runReader(self: *HttpConnection) void {
        const result = if (self.session) |session| self.readHttp2(session) else self.readHttp1();
        result catch |err| switch (err) {
            error.Canceled => {},
            // The server closed the connection, or cut a message short.
            error.EndOfStream, error.Incomplete, error.ConnectionResetByPeer, error.TlsConnectionTruncated => self.failNow(error.ConnectionClosed),
            else => |e| self.failNow(e),
        };
    }

    /// Waits for received bytes and returns all there are.
    fn receive(self: *HttpConnection) ![]const u8 {
        const reader = self.transport.reader();
        while (reader.bufferedLen() == 0) {
            // One TLS record at a time: it can hold nothing but a request for
            // new keys, which the other task has to answer.
            reader.fillMore() catch |err| return self.transport.cause(err);
            if (self.transport.owesKeyUpdate()) self.to_write.notify(self.io);
        }
        return reader.buffered();
    }

    fn readHttp2(self: *HttpConnection, session: *h2.Session) !void {
        const io = self.io;
        while (true) {
            const bytes = try self.receive();
            {
                self.mutex.lockUncancelable(io);
                defer self.mutex.unlock(io);
                session.now_ns = now(io);
                var input: []const u8 = bytes;
                while (try session.receive(&input)) |event| self.handle(session, event);
                try self.settle(session);
                if (session.hasFailed()) {
                    self.fail(error.Http2ProtocolError);
                    return;
                }
                if (session.wantsWrite()) self.to_write.notify(io);
            }
            self.transport.reader().toss(bytes.len);
        }
    }

    fn handle(self: *HttpConnection, session: *h2.Session, event: h2.Event) void {
        switch (event) {
            .head => self.builder.reset(),
            .field => |field| {
                const exchange = self.find(field.stream) orelse return;
                if (std.mem.eql(u8, field.name, ":status")) {
                    self.builder.status = std.fmt.parseInt(u16, field.value, 10) catch unreachable; // checked by the session
                    return;
                }
                self.builder.add(self.gpa, field.name, field.value) catch |err| exchange.abandon(err);
            },
            .head_end => |end| {
                const exchange = self.find(end.stream) orelse return;
                exchange.receiveFields(end.kind);
                if (end.end_stream) exchange.finishResponse();
            },
            .data => |data| {
                self.owed += data.bytes.len;
                const exchange = self.find(data.stream) orelse return;
                exchange.receiveBytes(data.bytes) catch |err| exchange.abandon(err);
            },
            .data_end => |end| if (self.find(end.stream)) |exchange| exchange.finishResponse(),
            .closed => |closed| {
                self.vacancy.notify(self.io);
                const exchange = self.find(closed.stream) orelse return;
                if (!exchange.response_done) exchange.reset_code = closed.code;
                // A server that has begun to answer did process the request.
                const answered = exchange.head != null or exchange.interims_len != 0;
                exchange.end(if (closed.by_peer)
                    if (closed.code == .refused_stream and !answered) error.RequestNotProcessed else error.StreamReset
                else switch (closed.code) {
                    .enhance_your_calm => error.HeadersTooLarge,
                    else => error.InvalidResponse,
                });
            },
            .goaway => self.vacancy.notify(self.io),
            .reset, .end_sent, .settings_acknowledged => {},
        }
        _ = session;
    }

    /// Lets the server send again on the connection as much as there is room
    /// for: the open window and the unread bytes together stay within
    /// `buffered_max`.
    fn settle(self: *HttpConnection, session: *h2.Session) !void {
        const window: u64 = self.options.http2.?.connectionWindow();
        const held = (window + self.unread) -| self.buffered_max;
        const credit = self.owed -| held;
        if (credit == 0) return;
        self.owed -= credit;
        try session.consumeConnection(credit);
    }

    fn readHttp1(self: *HttpConnection) !void {
        const io = self.io;
        const head_buffer = try self.gpa.alloc(u8, http_wire.header_bytes_max);
        defer {
            std.crypto.secureZero(u8, head_buffer);
            self.gpa.free(head_buffer);
        }
        const scratch = try self.gpa.alloc(u8, 2 * 16 * 1024);
        defer self.gpa.free(scratch);
        while (true) {
            // Waiting here between responses also notices when the server closes.
            _ = try self.receive();
            self.received.store(true, .release);
            const is_head_request = blk: {
                self.mutex.lockUncancelable(io);
                defer self.mutex.unlock(io);
                const exchange = self.current orelse return error.UnexpectedResponseBytes;
                if (exchange.head_sent == 0) return error.UnexpectedResponseBytes;
                break :blk exchange.request.is_head;
            };
            if (!try self.receiveHttp1(is_head_request, head_buffer, scratch)) return error.ConnectionClosed;
        }
    }

    /// Receives one response. Returns whether another one can follow.
    fn receiveHttp1(self: *HttpConnection, is_head_request: bool, head_buffer: []u8, scratch: []u8) !bool {
        const io = self.io;
        const transport: root.Transport = .{ .ctx = self, .writeAllFn = refuseWrite, .readFn = readTransport };
        var len: usize = 0;
        const parsed = while (true) {
            const parsed = root.parseHttp1ResponseHead(head_buffer[0..len]) catch |err| switch (err) {
                error.Incomplete => {
                    if (len == head_buffer.len) return error.HeadersTooLarge;
                    const n = try readTransport(self, head_buffer[len..]);
                    if (n == 0) return error.EndOfStream;
                    len += n;
                    continue;
                },
                else => |e| return e,
            };
            // The client never asks to switch protocols.
            if (parsed.status == 101) return error.InvalidResponse;
            const kind: h2.HeadKind = if (parsed.status < 200) .interim else .response;
            {
                self.mutex.lockUncancelable(io);
                defer self.mutex.unlock(io);
                const exchange = self.current orelse return false;
                self.builder.reset();
                self.builder.status = parsed.status;
                for (parsed.headers[0..parsed.header_count]) |header| try self.builder.add(self.gpa, header.name, header.value);
                exchange.receiveFields(kind);
                // It was given up, and the connection with it.
                if (self.current == null) return false;
            }
            if (kind == .response) break parsed;
            std.mem.copyForwards(u8, head_buffer, head_buffer[parsed.body_offset..len]);
            len -= parsed.body_offset;
        };

        var head: root.ResponseHead = .{
            .status = parsed.status,
            .parsed = parsed,
            .initial_body = head_buffer[parsed.body_offset..len],
            .method = if (is_head_request) .HEAD else .GET,
            // Not read here: the checks below decide.
            .connection = .spent,
        };
        const framed = head.isBodyless() or parsed.chunked or parsed.content_length != null;
        var blocks: root.BodyBlocks = try .init(&head, transport, scratch, std.math.maxInt(u64));
        while (try blocks.next()) |bytes| if (!try self.deliverHttp1(bytes)) return false;
        if (framed) self.decryptReceived();

        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        const exchange = self.current orelse return false;
        // A server that answers early may not read the rest of the request.
        if (!framed or !exchange.request_sent or !http_wire.connectionPersists(parsed.http_minor, parsed.headers[0..parsed.header_count])) {
            self.closing = true;
        }
        exchange.finishResponse();
        // In the same critical section, so that no request goes out in between.
        if (framed and self.transport.reader().bufferedLen() != 0) {
            self.fail(error.UnexpectedResponseBytes);
            return false;
        }
        self.received.store(false, .release);
        self.endHttp1(exchange);
        return !self.closing;
    }

    /// Decrypts what the socket has delivered already, without waiting, so that
    /// bytes after a response are found.
    fn decryptReceived(self: *HttpConnection) void {
        const reader = self.transport.reader();
        while (reader.bufferedLen() == 0 and self.transport.hasRecord()) {
            reader.fillMore() catch {
                // The response is complete, but there will be no other.
                self.mutex.lockUncancelable(self.io);
                defer self.mutex.unlock(self.io);
                self.closing = true;
                return;
            };
            if (self.transport.owesKeyUpdate()) self.to_write.notify(self.io);
        }
    }

    /// Adds to the body, as its reader makes room.
    fn deliverHttp1(self: *HttpConnection, bytes: []const u8) !bool {
        var rest = bytes;
        while (true) {
            const seen = self.to_read.read();
            {
                self.mutex.lockUncancelable(self.io);
                defer self.mutex.unlock(self.io);
                const exchange = self.current orelse return false;
                const n: usize = @intCast(@min(rest.len, self.stream_window -| exchange.unread, self.buffered_max -| self.unread));
                try exchange.receiveBytes(rest[0..n]);
                rest = rest[n..];
                if (rest.len == 0) return true;
            }
            try self.to_read.wait(self.io, seen, never);
        }
    }

    /// Makes way for the next exchange once both directions are finished, or
    /// when there will be no other.
    fn endHttp1(self: *HttpConnection, exchange: *Exchange) void {
        if (!exchange.response_done or !(exchange.request_sent or self.closing)) return;
        self.current = null;
        exchange.end(error.ConnectionClosed);
        self.vacancy.notify(self.io);
    }

    fn readTransport(ctx: *anyopaque, buffer: []u8) anyerror!usize {
        const self: *HttpConnection = @ptrCast(@alignCast(ctx));
        const bytes = self.receive() catch |err| return if (err == error.EndOfStream) 0 else err;
        const n = @min(bytes.len, buffer.len);
        @memcpy(buffer[0..n], bytes[0..n]);
        self.transport.reader().toss(n);
        return n;
    }

    fn refuseWrite(_: *anyopaque, _: []const u8) anyerror!void {
        return error.WriteFailed;
    }
};

/// `HttpConnection.open` with a protocol that is not negotiated. Only tests pass
/// one, to speak HTTP/2 without TLS.
pub fn openAs(io: Io, gpa: Allocator, url_text: []const u8, options: Options, assumed: ?Protocol) !*HttpConnection {
    var path_buf: [fetch.url_bytes_max + 1]u8 = undefined;
    const url: fetch.Url = try .parse(url_text, &path_buf);
    if (options.requests_max == 0) return error.InvalidRequestLimit;
    if (options.http2) |*http2| try http2.check();
    const buffered_max = try options.bufferedMax();

    const self = try gpa.create(HttpConnection);
    const host = gpa.dupe(u8, url.host) catch |err| {
        gpa.destroy(self);
        return err;
    };
    self.* = .{
        .io = io,
        .gpa = gpa,
        .options = options,
        .stream_window = (options.http2 orelse Http2Options{}).streamWindow(),
        .origin = .{ .scheme = url.scheme, .host = host, .port = url.port },
        .protocol = .http1,
        .transport = undefined,
        .read_task = undefined,
        .write_task = undefined,
        .outgoing = undefined,
        .buffered_max = buffered_max,
    };
    errdefer self.free();
    try connect(self, url);
    errdefer self.transport.close();

    if (assumed) |protocol| {
        self.protocol = protocol;
    } else if (self.transport.negotiatedProtocol()) |name| {
        if (std.mem.eql(u8, name, "h2")) self.protocol = .http2;
    }
    if (self.protocol == .http2) {
        const http2 = &self.options.http2.?;
        const list_max = http2.value(.max_header_list_size) orelse 64 * 1024;
        const defaults: h2.Options = .{};
        const session: *h2.Session = try .create(gpa, .client, .{
            .settings = http2.settings,
            .streams_max = options.requests_max,
            .auto_credit = false,
            .field_bytes_max = list_max,
            .header_list_max = list_max,
            .header_block_max = @max(defaults.header_block_max, list_max),
            .continuations_max = @max(defaults.continuations_max, list_max / frame.payload_len_min_limit + 1),
            .drop_invalid_fields = options.drop_invalid_fields,
        });
        self.session = session;
        const increment = http2.connection_window_increment;
        if (increment != 0) try session.enlargeWindow(0, increment);
    }
    // The caller's slice need not outlive this call.
    if (self.options.http2) |*http2| http2.settings = &.{};

    self.write_task = try io.concurrent(HttpConnection.runWriter, .{self});
    errdefer {
        // It goes on after a write that failed, even if that was the cancel.
        self.failNow(error.ConnectionClosed);
        self.write_task.cancel(io);
    }
    self.read_task = try io.concurrent(HttpConnection.runReader, .{self});
    return self;
}

/// Opens the transport in a task, because it has no time limits of its own.
fn connect(self: *HttpConnection, url: fetch.Url) !void {
    const io = self.io;
    const Opening = struct {
        done: std.atomic.Value(u32) = .init(0),

        fn run(opening: *@This(), owner: *HttpConnection, target: fetch.Url) anyerror!void {
            defer {
                opening.done.store(1, .release);
                owner.io.futexWake(u32, &opening.done.raw, 1);
            }
            const options = &owner.options;
            try owner.transport.open(owner.io, owner.gpa, target, .{
                .trust = options.trust,
                .ssrf_policy = options.ssrf_policy,
                .enforce_ssrf = options.enforce_ssrf,
                .alpn_protocols = if (options.http2 == null) &.{"http/1.1"} else &.{ "h2", "http/1.1" },
                .min_tls_version = options.min_tls_version,
                .spki_pins = options.spki_pins,
            });
        }
    };
    const until = after(io, self.options.connect_timeout_ms);
    var opening: Opening = .{};
    var task = try io.concurrent(Opening.run, .{ &opening, self, url });
    while (opening.done.load(.acquire) == 0) {
        const failure: anyerror = blk: {
            if (now(io) >= until) break :blk error.ConnectTimeout;
            const timeout: Io.Timeout = if (until == never) .none else .{ .deadline = .{ .raw = .{ .nanoseconds = until }, .clock = .awake } };
            io.futexWaitTimeout(u32, &opening.done.raw, 0, timeout) catch |err| break :blk err;
            continue;
        };
        // It may have finished just now.
        if (task.cancel(io)) |_| self.transport.close() else |_| {}
        return failure;
    }
    return task.await(io);
}

/// The head of a request as it goes out.
const Message = struct {
    /// For HTTP/2.
    fields: []const h2.Field = &.{},
    /// For HTTP/1.1.
    head: http_wire.OutboundRequest = undefined,
    length: ?u64,

    fn init(arena: Allocator, owner: *const HttpConnection, request: *const Request, url: fetch.Url) !Message {
        const method = request.method;
        if (!http_wire.isValidMethodToken(method)) return error.InvalidMethod;
        if (std.mem.eql(u8, method, "CONNECT")) return error.InvalidMethod;
        const is_http2 = owner.protocol == .http2;
        const length: ?u64 = switch (request.body) {
            .none => if (for ([_][]const u8{ "POST", "PUT", "PATCH" }) |name| {
                if (std.mem.eql(u8, method, name)) break true;
            } else false) 0 else null,
            .bytes => |bytes| bytes.len,
            .stream => |length| length orelse if (is_http2) null else return error.LengthRequired,
        };

        var headers: std.ArrayList(Header) = .empty;
        const given = if (request.content_decoding != null)
            try content_decoding.offerCodings(arena, request.headers) orelse request.headers
        else
            request.headers;
        var has_length = false;
        for (given) |header| {
            const name = if (is_http2) try std.ascii.allocLowerString(arena, header.name) else header.name;
            const value = std.mem.trim(u8, header.value, " \t");
            const lower = if (is_http2) name else try std.ascii.allocLowerString(arena, name);
            if (!field_rules.isFieldName(lower) or !field_rules.isFieldValue(value) or
                field_rules.isConnectionSpecific(lower) or std.mem.eql(u8, lower, "host")) return error.InvalidHeader;
            if (std.mem.eql(u8, lower, "te") and !std.ascii.eqlIgnoreCase(value, "trailers")) return error.InvalidHeader;
            if (std.mem.eql(u8, lower, "content-length")) {
                // `parseInt` also takes signs and underscores.
                for (value) |byte| if (!std.ascii.isDigit(byte)) return error.InvalidHeader;
                const announced = std.fmt.parseInt(u64, value, 10) catch return error.InvalidHeader;
                if (has_length or length != announced) return error.InvalidHeader;
                has_length = true;
                // The HTTP/1.1 encoder writes it.
                if (!is_http2) continue;
            }
            try headers.append(arena, .{ .name = name, .value = value });
        }

        const origin = &owner.origin;
        const authority = if (origin.port == origin.scheme.defaultPort())
            origin.host
        else
            try std.fmt.allocPrint(arena, "{s}:{d}", .{ origin.host, origin.port });
        const path = try arena.dupe(u8, url.target);
        if (!is_http2) return .{ .length = length, .head = .{
            .method = .OTHER,
            .method_token = method,
            .path = path,
            .host = authority,
            .headers = headers.items,
            .keep_alive = true,
        } };

        var fields: std.ArrayList(h2.Field) = .empty;
        for (owner.options.http2.?.pseudo_header_order) |pseudo| try fields.append(arena, switch (pseudo) {
            .method => .{ .name = ":method", .value = method },
            .scheme => .{ .name = ":scheme", .value = @tagName(origin.scheme) },
            .authority => .{ .name = ":authority", .value = authority },
            .path => .{ .name = ":path", .value = path },
        });
        for (headers.items) |header| try fields.append(arena, .{ .name = header.name, .value = header.value });
        if (length) |announced| if (!has_length) try fields.append(arena, .{
            .name = "content-length",
            .value = try std.fmt.allocPrint(arena, "{d}", .{announced}),
        });
        return .{ .fields = fields.items, .length = length };
    }

    fn encodeHttp1(self: *const Message, gpa: Allocator) ![]u8 {
        // Room for the fixed parts, the punctuation and Content-Length.
        var size: usize = 128 + self.head.method_token.?.len + self.head.path.len + self.head.host.len;
        for (self.head.headers) |header| size += header.name.len + header.value.len + 4;
        const buffer = try gpa.alloc(u8, size);
        defer {
            std.crypto.secureZero(u8, buffer);
            gpa.free(buffer);
        }
        return gpa.dupe(u8, try http_wire.encodeHttp1RequestHead(self.head, self.length, buffer));
    }
};

/// A request body on its way out. All of it is guarded by the mutex.
const Upload = struct {
    /// What is left of a body given at once.
    rest: []const u8 = "",
    /// A ring for a streamed body; empty otherwise.
    buffer: []u8 = &.{},
    start: usize = 0,
    len: usize = 0,
    /// What a streamed body must still bring, if announced.
    left: ?u64 = null,
    ended: bool = false,
    /// No trailers can follow, so the last announced byte ends the body.
    length_ends: bool = false,
    trailers: []const h2.Field = &.{},

    fn put(self: *Upload, bytes: []const u8) usize {
        var done: usize = 0;
        while (done < bytes.len and self.len < self.buffer.len) {
            const at = (self.start + self.len) % self.buffer.len;
            const n = @min(bytes.len - done, self.buffer.len - self.len, self.buffer.len - at);
            @memcpy(self.buffer[at..][0..n], bytes[done..][0..n]);
            self.len += n;
            done += n;
        }
        return done;
    }

    fn take(self: *Upload, out: []u8) usize {
        const direct = @min(out.len, self.rest.len);
        @memcpy(out[0..direct], self.rest[0..direct]);
        self.rest = self.rest[direct..];
        var done = direct;
        while (done < out.len and self.len != 0) {
            const n = @min(out.len - done, self.len, self.buffer.len - self.start);
            @memcpy(out[done..][0..n], self.buffer[self.start..][0..n]);
            self.start = (self.start + n) % self.buffer.len;
            self.len -= n;
            done += n;
        }
        return done;
    }

    fn isDone(self: *const Upload) bool {
        const ended = self.ended or (self.length_ends and self.left == 0);
        return ended and self.isEmpty();
    }

    /// Whether everything given so far has been taken.
    fn isEmpty(self: *const Upload) bool {
        return self.rest.len == 0 and self.len == 0;
    }
};

/// Names a request of one connection for `HttpConnection.abortRequest`.
pub const Ticket = enum(u64) { _ };

/// One request and its response. One task may read the response while another
/// sends the body, and any task may call `abort`. After an error, only `deinit`
/// is left to do, except that the response can still be read after an error of
/// `write` or `finish` that names the arguments or `UploadStopped`. The other
/// requests of the connection continue.
///
/// Apart from those of the network, TLS and decoding, the errors are:
/// `RequestNotProcessed`: the request was not sent, or the server promises that
/// it did nothing, so the same request may be sent again on another connection.
/// No other error allows that for a request that is not idempotent.
/// `StreamReset`: see `resetCode`.
/// `ConnectionClosed`, `Http2ProtocolError`: the connection is lost.
/// `InvalidResponse`, `HeadersTooLarge`, `TooManyInterimResponses`: the response
/// was refused. `ReadTimeout`, `WriteTimeout`, `TotalTimeout`; `RequestAborted`
/// after `abort`; `Canceled` when the calling task was canceled.
pub const Exchange = struct {
    owner: *HttpConnection,
    /// The caller's text need not outlive `start`.
    request: struct {
        is_head: bool,
        body: std.meta.Tag(Request.Body),
        content_decoding: ?content_coding.Options,
        read_timeout_ms: u32,
    },
    total_at: i64,
    /// Wakes the callers of this exchange.
    signal: Signal = .{},

    /// Undecoded body.
    raw: Io.Reader,
    raw_err: ?anyerror = null,
    /// Decoded body.
    body: Io.Reader,
    body_err: ?anyerror = null,
    body_buffer: [4096]u8 = undefined,
    decoder: ?*content_coding.Decoder = null,
    decodes: ?content_coding.Codings = null,

    /// Set by `HttpConnection.start` and constant afterwards.
    ticket: Ticket = undefined,

    // Guarded by the mutex of the connection from here on.
    node: std.DoublyLinkedList.Node = .{},
    /// Zero for HTTP/1.1.
    id: h2.StreamId = 0,
    upload: Upload = .{ .ended = true },
    /// The encoded HTTP/1.1 request head.
    head_out: []u8 = &.{},
    head_sent: usize = 0,
    request_sent: bool = false,

    interims: [interim_max]Head = undefined,
    interims_len: u8 = 0,
    interims_read: u8 = 0,
    interim_bytes: usize = 0,
    head: ?Head = null,
    trailer_fields: ?Head = null,
    first_block: ?*Block = null,
    last_block: ?*Block = null,
    unread: u64 = 0,
    response_done: bool = false,

    /// The connection is finished with this exchange.
    over: bool = false,
    /// Given up here, so what has arrived is not returned any more.
    abandoned: bool = false,
    err: ?anyerror = null,
    reset_code: ?h2.ErrorCode = null,

    /// Waits for the next 1xx response, and returns null once the final head is
    /// there. Without this call they are skipped.
    pub fn receiveInterim(self: *Exchange) !?*const Head {
        return self.await(struct {
            fn ready(_: @This(), exchange: *Exchange) !?(?*const Head) {
                if (exchange.interims_read < exchange.interims_len) {
                    exchange.interims_read += 1;
                    return &exchange.interims[exchange.interims_read - 1];
                }
                if (exchange.head != null) return @as(?*const Head, null);
                return if (exchange.err) |err| err else null;
            }
        }{}, error.ReadTimeout);
    }

    /// Waits for the head of the final response. It is valid until `deinit`.
    pub fn receiveHead(self: *Exchange) !*const Head {
        const head = try self.await(struct {
            fn ready(_: @This(), exchange: *Exchange) !?*const Head {
                if (exchange.head) |*head| return head;
                return if (exchange.err) |err| err else null;
            }
        }{}, error.ReadTimeout);
        if (self.request.content_decoding) |options| if (self.decoder == null and self.body_err == null) {
            const bodyless = self.request.is_head or head.status == 204 or head.status == 304;
            self.decodes = content_decoding.codingsNamed(head.headers, head.status, bodyless) catch |err| return self.giveUp(err);
            if (self.decodes) |*codings| {
                self.decoder = content_coding.Decoder.create(self.owner.gpa, &self.raw, codings.slice(), options) catch |err| return self.giveUp(err);
                self.decoder.?.check = checkRaw;
            }
        };
        return head;
    }

    /// The response body, decoded if the request asked for it. A failed read is
    /// explained by `cause`. The reader waits for the head by itself.
    pub fn reader(self: *Exchange) *Io.Reader {
        return &self.body;
    }

    /// The error behind a `ReadFailed` of `reader`.
    pub fn cause(self: *const Exchange) ?anyerror {
        return self.body_err;
    }

    /// The codings that were removed from the body, after `receiveHead`.
    pub fn decodedCodings(self: *const Exchange) ?content_coding.Codings {
        return self.decodes;
    }

    /// The fields after the body, once the body has been read to its end. Null
    /// when there were none, and always over HTTP/1.1, where the trailers of a
    /// chunked response are dropped.
    pub fn trailers(self: *Exchange) ?*const Head {
        const owner = self.owner;
        owner.mutex.lockUncancelable(owner.io);
        defer owner.mutex.unlock(owner.io);
        return if (self.trailer_fields) |*fields| fields else null;
    }

    /// Sends a part of a `Request.Body.stream`. Returns once all of `bytes` is
    /// buffered or sent, so the server's flow control limits the pace.
    ///
    /// A server may answer without reading the whole body. When it then stops
    /// the upload, this fails with `UploadStopped` and the response is still there
    /// to be read. More than the announced length is `BodyLengthMismatch`.
    pub fn write(self: *Exchange, bytes: []const u8) !void {
        if (self.request.body != .stream) return error.NoStreamedBody;
        var rest = bytes;
        while (true) {
            const n = try self.await(struct {
                bytes: []const u8,

                fn ready(part: @This(), exchange: *Exchange) !?usize {
                    try exchange.checkUpload();
                    if (part.bytes.len == 0) return 0;
                    const upload = &exchange.upload;
                    if (upload.left) |left| if (part.bytes.len > left) return error.BodyLengthMismatch;
                    const n = upload.put(part.bytes);
                    if (n == 0) return null;
                    if (upload.left) |*left| left.* -= n;
                    exchange.resumeUpload();
                    return n;
                }
            }{ .bytes = rest }, error.WriteTimeout);
            rest = rest[n..];
            if (rest.len == 0) return;
        }
    }

    /// Ends a `Request.Body.stream`. Trailers go out over HTTP/2 only;
    /// HTTP/1.1 fails with `TrailersUnsupported`.
    pub fn finish(self: *Exchange, fields: []const Header) !void {
        if (self.request.body != .stream) return error.NoStreamedBody;
        const owner = self.owner;
        const gpa = owner.gpa;
        if (owner.protocol == .http1 and fields.len != 0) return error.TrailersUnsupported;
        for (fields) |field| {
            const lower = try std.ascii.allocLowerString(gpa, field.name);
            defer gpa.free(lower);
            if (!field_rules.isFieldName(lower) or !field_rules.isFieldValue(std.mem.trim(u8, field.value, " \t")) or
                field_rules.isConnectionSpecific(lower) or std.mem.eql(u8, lower, "content-length") or
                std.mem.eql(u8, lower, "host") or std.mem.eql(u8, lower, "te")) return error.InvalidHeader;
        }
        const owned = try gpa.alloc(h2.Field, fields.len);
        var count: usize = 0;
        errdefer freeFields(gpa, owned, count);
        for (fields) |field| {
            const name = try std.ascii.allocLowerString(gpa, field.name);
            errdefer gpa.free(name);
            owned[count] = .{ .name = name, .value = try gpa.dupe(u8, field.value) };
            count += 1;
        }

        owner.mutex.lockUncancelable(owner.io);
        defer owner.mutex.unlock(owner.io);
        try self.checkTotal(now(owner.io));
        self.checkUpload() catch |err| {
            // The server had the whole body and has answered already.
            if (err != error.UploadStopped or !self.request_sent) return err;
        };
        if (self.upload.left) |left| if (left != 0) return error.BodyLengthMismatch;
        self.upload.trailers = owned;
        self.upload.ended = true;
        self.resumeUpload();
    }

    fn freeFields(gpa: Allocator, fields: []const h2.Field, count: usize) void {
        for (fields[0..count]) |field| {
            gpa.free(field.name);
            gpa.free(field.value);
        }
        gpa.free(fields);
    }

    /// Gives up the request from any task. Calls that wait on it, and all later
    /// ones, fail with `RequestAborted`. What the response held is free for other
    /// requests at once. HTTP/1.1 loses its connection. Another task must not
    /// call `deinit` meanwhile; see `HttpConnection.abortRequest`.
    pub fn abort(self: *Exchange) void {
        const owner = self.owner;
        owner.mutex.lockUncancelable(owner.io);
        defer owner.mutex.unlock(owner.io);
        self.abandon(error.RequestAborted);
    }

    /// The error code with which the stream was reset, by the server after
    /// `StreamReset` or `RequestNotProcessed` and otherwise by this client.
    pub fn resetCode(self: *Exchange) ?frame.ErrorCode {
        const owner = self.owner;
        owner.mutex.lockUncancelable(owner.io);
        defer owner.mutex.unlock(owner.io);
        return self.reset_code;
    }

    /// Releases the exchange, and gives up what is left of it. A body given as
    /// `bytes` is not read any more after this.
    pub fn deinit(self: *Exchange) void {
        const owner = self.owner;
        {
            owner.mutex.lockUncancelable(owner.io);
            defer owner.mutex.unlock(owner.io);
            self.abandon(error.RequestAborted);
            owner.exchanges.remove(&self.node);
        }
        self.free();
        owner.release();
    }

    fn free(self: *Exchange) void {
        const gpa = self.owner.gpa;
        if (self.decoder) |decoder| decoder.destroy();
        self.freeBlocksAfter(0);
        for (self.interims[0..self.interims_len]) |*head| head.deinit(gpa);
        if (self.head) |*head| head.deinit(gpa);
        if (self.trailer_fields) |*head| head.deinit(gpa);
        std.crypto.secureZero(u8, self.head_out);
        gpa.free(self.head_out);
        gpa.free(self.upload.buffer);
        freeFields(gpa, self.upload.trailers, self.upload.trailers.len);
        gpa.destroy(self);
    }

    // What the caller's task does.

    /// Waits until `condition.ready` returns a value or an error. It is called
    /// with the mutex held.
    fn await(self: *Exchange, condition: anytype, timeout: anyerror) !Ready(@TypeOf(condition)) {
        const owner = self.owner;
        const io = owner.io;
        const step_at = after(io, self.request.read_timeout_ms);
        const until = @min(self.total_at, step_at);
        while (true) {
            const seen = self.signal.read();
            io.checkCancel() catch |err| return self.giveUp(err);
            const time = blk: {
                owner.mutex.lockUncancelable(io);
                defer owner.mutex.unlock(io);
                const time = now(io);
                try self.checkTotal(time);
                if (try condition.ready(self)) |value| return value;
                break :blk time;
            };
            if (time >= until) return self.giveUp(timeout);
            self.signal.wait(io, seen, until) catch |err| return self.giveUp(err);
        }
    }

    fn Ready(comptime Condition: type) type {
        const Result = @typeInfo(@TypeOf(Condition.ready)).@"fn".return_type.?;
        return @typeInfo(@typeInfo(Result).error_union.payload).optional.child;
    }

    fn giveUp(self: *Exchange, err: anyerror) anyerror {
        const owner = self.owner;
        owner.mutex.lockUncancelable(owner.io);
        defer owner.mutex.unlock(owner.io);
        self.abandon(err);
        return self.err.?;
    }

    fn streamRaw(r: *Io.Reader, w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
        const self: *Exchange = @alignCast(@fieldParentPtr("raw", r));
        // The first block stays until this task consumes it, even after `abort`.
        const bytes = self.await(struct {
            fn ready(_: @This(), exchange: *Exchange) !?[]const u8 {
                if (exchange.first_block) |block| return block.bytes[block.start..block.end];
                if (exchange.err) |err| return err;
                return if (exchange.response_done) "" else null;
            }
        }{}, error.ReadTimeout) catch |err| {
            self.raw_err = err;
            return error.ReadFailed;
        };
        if (bytes.len == 0) return error.EndOfStream;
        const n = try w.write(limit.sliceConst(bytes));
        self.consume(n);
        return n;
    }

    fn consume(self: *Exchange, len: usize) void {
        if (len == 0) return;
        const owner = self.owner;
        owner.mutex.lockUncancelable(owner.io);
        defer owner.mutex.unlock(owner.io);
        if (self.abandoned) return;
        const block = self.first_block.?;
        block.start += @intCast(len);
        if (block.start == block.end) {
            self.first_block = block.next;
            if (block.next == null) self.last_block = null;
            owner.gpa.destroy(block);
        }
        self.unread -= len;
        owner.unread -= len;
        if (owner.failure != null) return;
        const session = owner.session orelse return owner.to_read.notify(owner.io);
        if (!self.over) session.consumeStream(self.id, len) catch |err| return owner.fail(err);
        owner.settle(session) catch |err| return owner.fail(err);
        if (session.wantsWrite()) owner.to_write.notify(owner.io);
    }

    fn streamBody(r: *Io.Reader, w: *Io.Writer, limit: Io.Limit) Io.Reader.StreamError!usize {
        const self: *Exchange = @alignCast(@fieldParentPtr("body", r));
        if (self.body_err != null) return error.ReadFailed;
        _ = self.receiveHead() catch |err| {
            self.body_err = err;
            return error.ReadFailed;
        };
        const source = if (self.decoder) |decoder| &decoder.reader else &self.raw;
        return source.stream(w, limit) catch |err| {
            if (err == error.ReadFailed) {
                // The network comes first, so that a cancellation is never lost.
                self.body_err = self.raw_err orelse self.giveUp(content_decoding.decodeError(self.decoder.?.err.?));
            }
            return err;
        };
    }

    /// Notices cancellation and time limits while buffered data is decoded.
    fn checkRaw(r: *Io.Reader) error{ReadFailed}!void {
        const self: *Exchange = @alignCast(@fieldParentPtr("raw", r));
        const io = self.owner.io;
        const err: anyerror = blk: {
            io.checkCancel() catch |err| break :blk err;
            if (now(io) >= self.total_at) break :blk error.TotalTimeout;
            return;
        };
        self.raw_err = self.giveUp(err);
        return error.ReadFailed;
    }

    // With the mutex held.

    /// Every call that can fail comes here before it does anything, because the
    /// connection cannot always end an expired exchange by itself.
    fn checkTotal(self: *Exchange, time: i64) anyerror!void {
        if (self.abandoned) return self.err.?;
        if (time < self.total_at) return;
        self.abandon(error.TotalTimeout);
        return self.err.?;
    }

    fn checkUpload(self: *const Exchange) !void {
        if (self.abandoned) return self.err.?;
        if (self.upload.ended) return error.UploadFinished;
        if (self.err) |err| return err;
        if (self.over) return error.UploadStopped;
    }

    fn resumeUpload(self: *Exchange) void {
        if (self.owner.session) |session| session.resumeBody(self.id);
        self.owner.to_write.notify(self.owner.io);
    }

    /// Gives up the exchange from our side. The first error stays.
    fn abandon(self: *Exchange, err: anyerror) void {
        if (self.abandoned) return;
        self.abandoned = true;
        const owner = self.owner;
        if (self.err == null) self.err = err;
        if (!self.over) {
            self.over = true;
            if (owner.session) |session| {
                self.reset_code = .cancel;
                session.reset(self.id, .cancel) catch |failure| owner.fail(failure);
            } else {
                // Half an HTTP/1.1 exchange leaves the connection unusable.
                owner.fail(error.ConnectionClosed);
            }
        }
        // The connection gets its credit back now, not when `deinit` comes.
        owner.unread -= self.unread;
        self.unread = 0;
        self.freeBlocksAfter(1);
        if (owner.failure == null) if (owner.session) |session| {
            owner.settle(session) catch |failure| owner.fail(failure);
            owner.to_write.notify(owner.io);
        } else owner.to_read.notify(owner.io);
        self.signal.notify(owner.io);
    }

    fn freeBlocksAfter(self: *Exchange, kept: u1) void {
        const first = self.first_block orelse return;
        var next: ?*Block = first;
        if (kept == 1) {
            next = first.next;
            first.next = null;
            self.last_block = first;
        } else self.first_block = null;
        while (next) |block| {
            next = block.next;
            self.owner.gpa.destroy(block);
        }
    }

    /// The connection has nothing more for this exchange. `err` applies when the
    /// response is not complete.
    fn end(self: *Exchange, err: anyerror) void {
        self.over = true;
        if (!self.response_done and self.err == null) self.err = err;
        self.signal.notify(self.owner.io);
    }

    fn receiveFields(self: *Exchange, kind: h2.HeadKind) void {
        self.storeFields(kind) catch |err| self.abandon(err);
        self.signal.notify(self.owner.io);
    }

    fn storeFields(self: *Exchange, kind: h2.HeadKind) !void {
        const owner = self.owner;
        const size = owner.builder.text.items.len + owner.builder.lengths.items.len * @sizeOf(Header);
        if (kind == .interim) {
            const bytes_max = if (owner.session) |session| session.options.header_list_max else http_wire.header_bytes_max;
            if (self.interims_len == interim_max or self.interim_bytes + size > bytes_max) return error.TooManyInterimResponses;
        }
        const head = try owner.builder.finish(owner.gpa);
        switch (kind) {
            .interim => {
                self.interims[self.interims_len] = head;
                self.interims_len += 1;
                self.interim_bytes += size;
            },
            .response => self.head = head,
            .trailers => self.trailer_fields = head,
            .request => unreachable, // the session of a client never reports it
        }
    }

    fn receiveBytes(self: *Exchange, bytes: []const u8) Allocator.Error!void {
        const owner = self.owner;
        var rest = bytes;
        while (rest.len != 0) {
            const last = self.last_block;
            const block = if (last != null and last.?.end < last.?.bytes.len) last.? else blk: {
                const block = try owner.gpa.create(Block);
                block.* = .{ .bytes = undefined };
                if (last) |previous| previous.next = block else self.first_block = block;
                self.last_block = block;
                break :blk block;
            };
            const n = @min(rest.len, block.bytes.len - block.end);
            @memcpy(block.bytes[block.end..][0..n], rest[0..n]);
            block.end += @intCast(n);
            rest = rest[n..];
            self.unread += n;
            owner.unread += n;
        }
        self.signal.notify(owner.io);
    }

    fn finishResponse(self: *Exchange) void {
        self.response_done = true;
        self.signal.notify(self.owner.io);
    }
};
