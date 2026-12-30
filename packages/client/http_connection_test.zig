//! Loopback tests of `HttpConnection`. The scripted servers write HTTP/2 frames
//! themselves, so that they can misbehave.

const std = @import("std");
const builtin = @import("builtin");
const build_options = @import("build_options");
const http_wire = @import("http_wire");
const pki = @import("pki");
const tls = @import("tls");
const root = @import("root.zig");
const http_connection = @import("http_connection.zig");

const Io = std.Io;
const net = Io.net;
const testing = std.testing;
const frame = http_wire.h2_frame;
const hpack = http_wire.hpack;
const h2 = http_wire.h2_session;
const flag = frame.flag;
const Header = http_wire.Header;
const HttpConnection = http_connection.HttpConnection;
const Exchange = http_connection.Exchange;
const Options = http_connection.Options;
const Http2Options = http_connection.Http2Options;
const Protocol = http_connection.Protocol;
const c = if (build_options.enable_tls) http_wire.c_cores.c else struct {};

const io = testing.io;
const gpa = testing.allocator;
const local: Options = .{ .ssrf_policy = .{ .allow_loopback = true }, .connect_timeout_ms = 5_000 };

/// Small windows make flow control matter: 65,535 bytes for each response and
/// for the connection, and room for twice that.
const small: Options = blk: {
    var options = local;
    options.http2 = .{ .settings = &.{.{ .id = .enable_push, .value = 0 }}, .connection_window_increment = 0 };
    break :blk options;
};

/// The server's side of one HTTP/2 connection.
const Wire = struct {
    stream: net.Stream,
    /// The port that the server listens on.
    port: u16,
    reader: net.Stream.Reader,
    writer: net.Stream.Writer,
    in: [32 * 1024]u8,
    out: [32 * 1024]u8,
    table: hpack.TableStorage.Fixed(4096),
    decoder: hpack.Decoder,
    /// The last request head, as `name: value` lines.
    head_text: [8192]u8,

    const Frame = struct { header: frame.Header, payload: []const u8 };

    fn init(self: *Wire, stream: net.Stream) void {
        self.stream = stream;
        self.reader = stream.reader(io, &self.in);
        self.writer = stream.writer(io, &self.out);
        self.decoder = .init(self.table.storage());
    }

    /// Reads the client's preface and answers with these settings.
    fn open(self: *Wire, settings: []const frame.SettingValue) !void {
        try testing.expectEqualStrings(frame.client_preface, try self.reader.interface.take(frame.client_preface.len));
        var buffer: [128]u8 = undefined;
        try self.writer.interface.writeAll(frame.writeSettings(settings, &buffer));
        try self.flush();
    }

    fn next(self: *Wire) !Frame {
        const header: frame.Header = .parse(try self.reader.interface.takeArray(frame.header_len));
        return .{ .header = header, .payload = try self.reader.interface.take(header.len) };
    }

    fn until(self: *Wire, wanted: @FieldType(frame.Header, "type")) !Frame {
        while (true) {
            const got = try self.next();
            if (got.header.type == wanted) return got;
        }
    }

    /// Waits for the next request and returns its stream.
    fn request(self: *Wire) !u31 {
        const got = try self.until(.headers);
        try testing.expect(got.header.has(flag.end_headers));
        try self.decode(got);
        return got.header.stream;
    }

    fn decode(self: *Wire, got: Frame) !void {
        var block = got.payload[if (got.header.has(flag.priority)) frame.Priority.len else 0..];
        var scratch: [8192]u8 = undefined;
        var text: Io.Writer = .fixed(&self.head_text);
        while (try self.decoder.next(&block, &scratch)) |decoded| {
            try text.print("{s}: {s}\n", .{ decoded.field.name, decoded.field.value });
        }
        try self.decoder.finishBlock();
        self.head_text[text.end] = 0;
    }

    fn head(self: *const Wire) []const u8 {
        return std.mem.sliceTo(&self.head_text, 0);
    }

    fn send(self: *Wire, kind: @FieldType(frame.Header, "type"), flags: u8, stream: u31, payload: []const u8) !void {
        var raw: [frame.header_len]u8 = undefined;
        (frame.Header{ .len = @intCast(payload.len), .type = kind, .flags = flags, .stream = stream }).write(&raw);
        try self.writer.interface.writeAll(&raw);
        try self.writer.interface.writeAll(payload);
    }

    /// Sends a field section of literals without validation.
    fn fields(self: *Wire, stream: u31, list: []const Header, end_stream: bool) !void {
        var buffer: [8192]u8 = undefined;
        var block: Io.Writer = .fixed(&buffer);
        for (list) |field| {
            try block.writeByte(0);
            try block.writeByte(@intCast(field.name.len));
            try block.writeAll(field.name);
            try block.writeByte(@intCast(field.value.len));
            try block.writeAll(field.value);
        }
        try self.send(.headers, flag.end_headers | if (end_stream) flag.end_stream else 0, stream, block.buffered());
    }

    fn respond(self: *Wire, stream: u31, body: []const u8) !void {
        try self.fields(stream, &.{.{ .name = ":status", .value = "200" }}, false);
        try self.send(.data, flag.end_stream, stream, body);
        try self.flush();
    }

    fn reset(self: *Wire, stream: u31, code: frame.ErrorCode) !void {
        var raw: [frame.rst_stream_len]u8 = undefined;
        frame.writeRstStream(stream, code, &raw);
        try self.writer.interface.writeAll(&raw);
    }

    fn goAway(self: *Wire, last_stream: u31, code: frame.ErrorCode) !void {
        var raw: [frame.goaway_len]u8 = undefined;
        frame.writeGoAway(last_stream, code, &raw);
        try self.writer.interface.writeAll(&raw);
    }

    fn flush(self: *Wire) !void {
        try self.writer.interface.flush();
    }

    /// Fails unless the client closes the connection between two frames, without
    /// another request. Half a request is one, and so is an unknown end.
    fn expectCloseWithoutRequest(self: *Wire) !void {
        while (true) {
            _ = self.reader.interface.peekByte() catch |err| return if (err == error.EndOfStream) {} else err;
            const got = try self.next();
            try testing.expect(got.header.type != .headers);
        }
    }

    /// Fails if the client sends anything before it closes the connection.
    fn expectClose(self: *Wire) !void {
        try testing.expectError(error.EndOfStream, self.reader.interface.peekByte());
    }

    /// Reads until the client closes the connection.
    fn drain(self: *Wire) !void {
        _ = self.reader.interface.discardRemaining() catch {};
    }
};

/// A server for one connection. `Script.run(*Script, *Wire)` plays it.
fn Peer(comptime Script: type) type {
    return struct {
        server: net.Server,
        script: Script,
        wire: Wire,
        task: Io.Future(anyerror!void),
        url_buffer: [64]u8,

        const Self = @This();

        fn start(script: Script) !*Self {
            const self = try gpa.create(Self);
            errdefer gpa.destroy(self);
            self.script = script;
            const any: net.IpAddress = .{ .ip4 = .loopback(0) };
            self.server = try any.listen(io, .{});
            errdefer self.server.deinit(io);
            self.task = try io.concurrent(run, .{self});
            return self;
        }

        fn run(self: *Self) anyerror!void {
            const stream = try self.server.accept(io);
            defer stream.close(io);
            self.wire.init(stream);
            self.wire.port = self.server.socket.address.getPort();
            try self.script.run(&self.wire);
        }

        fn url(self: *Self, comptime path: []const u8) []const u8 {
            return std.fmt.bufPrint(&self.url_buffer, "http://127.0.0.1:{d}" ++ path, .{self.server.socket.address.getPort()}) catch unreachable;
        }

        fn connect(self: *Self, options: Options, protocol: Protocol) !*HttpConnection {
            return http_connection.openAs(io, gpa, self.url("/"), options, protocol);
        }

        /// Reports what the script itself found wrong.
        fn finish(self: *Self) !void {
            defer {
                self.server.deinit(io);
                gpa.destroy(self);
            }
            try self.task.await(io);
        }

        /// For scripts that wait to be stopped.
        fn stop(self: *Self) void {
            self.task.cancel(io) catch {};
            self.server.deinit(io);
            gpa.destroy(self);
        }
    };
}

/// Answers every request with as many bytes as its path says, through the
/// server role of the session.
const Bodies = struct {
    left: [512]usize = @splat(0),
    streams_max: u32 = 100,
    path: usize = 0,

    fn run(self: *Bodies, wire: *Wire) !void {
        var server: http_wire.h2_test_peer.TestServer(Bodies) = try .init(gpa, self, .{
            .settings = &.{.{ .id = .max_concurrent_streams, .value = self.streams_max }},
            .streams_max = self.streams_max,
            // The tests give up many requests on purpose.
            .peer_resets = .{ .burst = 1000, .per_second = 1000 },
        });
        defer server.deinit();
        const reader = &wire.reader.interface;
        while (true) {
            while (true) {
                const bytes = try server.output();
                if (bytes.len == 0) break;
                wire.writer.interface.writeAll(bytes) catch return;
                try server.sent(bytes.len);
            }
            wire.flush() catch return;
            const bytes = reader.peekGreedy(1) catch return;
            try server.receive(bytes);
            reader.toss(bytes.len);
        }
    }

    pub fn onField(self: *Bodies, name: []const u8, value: []const u8) !void {
        if (std.mem.eql(u8, name, ":path")) self.path = try std.fmt.parseInt(usize, value[1..], 10);
    }

    pub fn onHead(self: *Bodies, _: *h2.Session, id: h2.StreamId) !void {
        self.left[id / 2] = self.path;
    }

    pub fn onRequest(_: *Bodies, session: *h2.Session, id: h2.StreamId) !void {
        try session.respond(id, &.{.{ .name = ":status", .value = "200" }}, .source);
    }

    pub fn read(self: *Bodies, id: h2.StreamId, out: []u8) h2.Read {
        const left = &self.left[id / 2];
        const len = @min(out.len, left.*);
        @memset(out[0..len], 'b');
        left.* -= len;
        return .{ .data = .{ .len = len, .end = if (left.* == 0) .stream else .more } };
    }
};

fn readAll(exchange: *Exchange) ![]u8 {
    return exchange.reader().allocRemaining(gpa, .limited(16 * 1024 * 1024)) catch |err|
        if (err == error.ReadFailed) exchange.cause().? else err;
}

fn expectBody(exchange: *Exchange, expected: []const u8) !void {
    const body = try readAll(exchange);
    defer gpa.free(body);
    try testing.expectEqualStrings(expected, body);
}

/// Sends a GET and expects its body to be `len` bytes.
fn getBytes(connection: *HttpConnection, url: []const u8, len: usize) !void {
    const exchange = try connection.start(.{ .url = url });
    defer exchange.deinit();
    const body = try readAll(exchange);
    defer gpa.free(body);
    try testing.expectEqual(len, body.len);
}

/// Waits until `connection` holds more than `floor` unread bytes, and then a
/// little longer, so that anything beyond the limit has time to arrive.
fn expectUnread(connection: *HttpConnection, floor: usize, max: usize) !void {
    for (0..1000) |_| {
        if (unread(connection) > floor) break;
        try pause(5);
    }
    try pause(20);
    const bytes = unread(connection);
    try testing.expect(bytes > floor and bytes <= max);
}

fn unread(connection: *HttpConnection) usize {
    connection.mutex.lockUncancelable(io);
    defer connection.mutex.unlock(io);
    return connection.unread;
}

/// Waits up to two seconds until `condition` holds.
fn waitFor(connection: *HttpConnection, condition: *const fn (*HttpConnection) bool) !void {
    for (0..1000) |_| {
        {
            connection.mutex.lockUncancelable(io);
            defer connection.mutex.unlock(io);
            if (condition(connection)) return;
        }
        try pause(2);
    }
    return error.TestUnexpectedResult;
}

fn knowsSettings(connection: *HttpConnection) bool {
    return connection.session.?.hasPeerSettings();
}

/// Works as `readAll`, but frees the body and returns its length.
fn bodyLen(exchange: *Exchange) !usize {
    const body = try readAll(exchange);
    defer gpa.free(body);
    return body.len;
}

fn pause(ms: i64) !void {
    try io.sleep(.fromMilliseconds(ms), .awake);
}

test "settings, window update, pseudo-headers, headers and priority go out as configured" {
    const Script = struct {
        fn run(_: *@This(), wire: *Wire) !void {
            try wire.open(&.{});
            const settings = try wire.next();
            try testing.expectEqual(.settings, settings.header.type);
            try testing.expectEqual(0, settings.header.flags);
            try testing.expectEqualSlices(u8, &.{
                0, 4, 0, 0x60, 0, 0, // initial window
                0, 1, 0, 1, 0, 0, // table size
                0, 2, 0, 0, 0, 0, // push
                0, 9, 0, 0, 0, 1, // no priorities
                0, 6, 0, 4, 0, 0, // header list
            }, settings.payload);
            const window = try wire.next();
            try testing.expectEqual(.window_update, window.header.type);
            try testing.expectEqual(0, window.header.stream);
            try testing.expectEqual(15_663_105, frame.readStream(window.payload[0..4]));
            const request = try wire.until(.headers);
            try testing.expectEqual(flag.end_headers | flag.end_stream | flag.priority, request.header.flags);
            try testing.expectEqualSlices(u8, &.{ 0x80, 0, 0, 0, 255 }, request.payload[0..5]);
            try wire.decode(request);
            var expected: [256]u8 = undefined;
            try testing.expectEqualStrings(try std.fmt.bufPrint(&expected,
                \\:method: GET
                \\:authority: 127.0.0.1:{d}
                \\:scheme: http
                \\:path: /a?b=c
                \\zeta: 1
                \\user-agent: test
                \\accept: */*
                \\zeta: 2
                \\
            , .{wire.port}), wire.head());
            try wire.respond(request.header.stream, "ok");
            try wire.drain();
        }
    };
    const peer = try Peer(Script).start(.{});
    var options = local;
    options.http2 = .{
        .settings = &.{
            .{ .id = .initial_window_size, .value = 0x600000 },
            .{ .id = .header_table_size, .value = 65536 },
            .{ .id = .enable_push, .value = 0 },
            .{ .id = .no_rfc7540_priorities, .value = 1 },
            .{ .id = .max_header_list_size, .value = 262144 },
        },
        .connection_window_increment = 15_663_105,
        .pseudo_header_order = .{ .method, .authority, .scheme, .path },
        .priority = .{ .exclusive = true, .weight = 255 },
    };
    {
        const connection = try peer.connect(options, .http2);
        defer connection.close();
        const exchange = try connection.start(.{ .url = peer.url("/a?b=c"), .headers = &.{
            .{ .name = "Zeta", .value = "1" },
            .{ .name = "User-Agent", .value = "test" },
            .{ .name = "accept", .value = "*/*" },
            .{ .name = "zeta", .value = "2" },
        } });
        defer exchange.deinit();
        try expectBody(exchange, "ok");
    }
    try peer.finish();
}

test "a configuration that would break the protocol is refused before connecting" {
    const Setting = Http2Options.Setting;
    const push: Setting = .{ .id = .enable_push, .value = 0 };
    const Case = struct { anyerror, Http2Options };
    for ([_]Case{
        .{ error.DuplicateSetting, .{ .settings = &.{ push, .{ .id = .max_frame_size, .value = 16384 }, .{ .id = .max_frame_size, .value = 32768 } } } },
        .{ error.PushNotDisabled, .{ .settings = &.{.{ .id = .enable_push, .value = 1 }} } },
        .{ error.PushNotDisabled, .{ .settings = &.{} } },
        .{ error.InvalidSetting, .{ .settings = &.{ push, .{ .id = .max_frame_size, .value = 100 } } } },
        .{ error.InvalidSetting, .{ .settings = &.{ push, .{ .id = .initial_window_size, .value = 1 << 31 } } } },
        .{ error.InvalidSetting, .{ .settings = &.{ push, .{ .id = .header_table_size, .value = 1 << 21 } } } },
        .{ error.InvalidSetting, .{ .settings = &.{ push, .{ .id = .max_header_list_size, .value = 1 << 21 } } } },
        .{ error.TooManySettings, .{ .settings = &@as([17]Setting, @splat(push)) } },
        .{ error.DuplicatePseudoHeader, .{ .pseudo_header_order = .{ .method, .path, .scheme, .path } } },
        .{ error.InvalidWindowIncrement, .{ .connection_window_increment = (1 << 31) - 1 } },
        .{ error.InvalidSetting, .{ .settings = &.{ push, .{ .id = .initial_window_size, .value = 0 } } } },
        .{ error.PriorityOnOwnStream, .{ .priority = .{ .dependency = 1 } } },
        .{ error.PriorityOnOwnStream, .{ .priority = .{ .dependency = 101, .exclusive = true } } },
    }) |case| {
        var options = local;
        options.http2 = case[1];
        // Port 9 has no listener.
        try testing.expectError(case[0], HttpConnection.open(io, gpa, "http://127.0.0.1:9/", options));
    }
    var options = small;
    options.buffered_bytes_max = 2 * 65535 - 1;
    try testing.expectError(error.BufferBelowWindows, HttpConnection.open(io, gpa, "http://127.0.0.1:9/", options));
    options = local;
    options.http2 = null;
    options.buffered_bytes_max = 0;
    try testing.expectError(error.InvalidBufferLimit, HttpConnection.open(io, gpa, "http://127.0.0.1:9/", options));
    options = local;
    options.requests_max = 0;
    try testing.expectError(error.InvalidRequestLimit, HttpConnection.open(io, gpa, "http://127.0.0.1:9/", options));
    try testing.expectError(error.SsrfBlocked, HttpConnection.open(io, gpa, "http://127.0.0.1:9/", .{}));
}

test "a connection serves only its own origin under its own policy" {
    const peer = try Peer(Bodies).start(.{});
    const connection = try peer.connect(local, .http2);
    const port = peer.server.socket.address.getPort();
    var buffer: [64]u8 = undefined;
    try testing.expect(connection.canServe(peer.url("/x"), local));
    if (builtin.os.tag == .linux) {
        // Without this an upload waits for a delayed acknowledgement per window.
        var no_delay: c_int = 0;
        var len: std.os.linux.socklen_t = @sizeOf(c_int);
        const TCP = std.os.linux.TCP;
        try testing.expectEqual(0, std.os.linux.getsockopt(connection.transport.stream.socket.handle, std.os.linux.IPPROTO.TCP, TCP.NODELAY, std.mem.asBytes(&no_delay), &len));
        try testing.expect(no_delay != 0);
    }
    for (0..4) |index| {
        const other = switch (index) {
            0 => try std.fmt.bufPrint(&buffer, "http://localhost:{d}/", .{port}),
            1 => try std.fmt.bufPrint(&buffer, "https://127.0.0.1:{d}/", .{port}),
            2 => try std.fmt.bufPrint(&buffer, "http://127.0.0.1:{d}/", .{port ^ 1}),
            else => try std.fmt.bufPrint(&buffer, "http://127.0.0.2:{d}/", .{port}),
        };
        try testing.expect(!connection.canServe(other, local));
        try testing.expectError(error.WrongOrigin, connection.start(.{ .url = other }));
    }
    var roots: root.FetchRoots = .{ .gpa = gpa, .bundle = .empty };
    const pins = [_][32]u8{@splat(1)};
    var other = local;
    other.trust = .{ .roots = &roots };
    try testing.expect(!connection.canServe(peer.url("/"), other));
    other = local;
    other.spki_pins = &pins;
    try testing.expect(!connection.canServe(peer.url("/"), other));
    other = local;
    other.min_tls_version = .tls_1_3;
    try testing.expect(!connection.canServe(peer.url("/"), other));
    other = local;
    other.ssrf_policy.allow_rfc1918 = true;
    try testing.expect(!connection.canServe(peer.url("/"), other));
    other = local;
    other.enforce_ssrf = false;
    try testing.expect(!connection.canServe(peer.url("/"), other));
    try getBytes(connection, peer.url("/7"), 7);
    connection.close();
    try peer.finish();
}

test "requests with fields that manage the connection or a wrong length are refused" {
    const peer = try Peer(Bodies).start(.{});
    const connection = try peer.connect(local, .http2);
    const result = expectRefused(connection, peer.url("/1"));
    connection.close();
    try peer.finish();
    try result;
}

fn expectRefused(connection: *HttpConnection, url: []const u8) !void {
    for ([_]Header{
        .{ .name = "Connection", .value = "close" },  .{ .name = "transfer-encoding", .value = "chunked" },
        .{ .name = "Host", .value = "example.test" }, .{ .name = "te", .value = "gzip" },
        .{ .name = "x", .value = "a\r\nb" },          .{ .name = "x y", .value = "" },
        .{ .name = ":path", .value = "/" },           .{ .name = "", .value = "" },
        .{ .name = "content-length", .value = "1" },  .{ .name = "content-length", .value = "+0" },
        .{ .name = "content-length", .value = "-0" }, .{ .name = "content-length", .value = "0_0" },
        .{ .name = "content-length", .value = "" },
    }) |header| try testing.expectError(error.InvalidHeader, connection.start(.{ .method = "POST", .url = url, .headers = &.{header} }));
    for ([_][]const u8{ "CONNECT", "", "GE T", "G\r\n" }) |method|
        try testing.expectError(error.InvalidMethod, connection.start(.{ .method = method, .url = url }));
    // Nothing of these took a place on the connection.
    try testing.expectEqual(null, connection.exchanges.first);
    try getBytes(connection, url, 1);
}

test "a response has interim heads, a head, a body and trailers" {
    const Script = struct {
        fn run(_: *@This(), wire: *Wire) !void {
            try wire.open(&.{});
            const id = try wire.request();
            try wire.fields(id, &.{ .{ .name = ":status", .value = "103" }, .{ .name = "link", .value = "</a.css>" } }, false);
            try wire.fields(id, &.{.{ .name = ":status", .value = "100" }}, false);
            try wire.fields(id, &.{
                .{ .name = ":status", .value = "203" }, .{ .name = "set-cookie", .value = "a=1" },
                .{ .name = "server", .value = "x" },    .{ .name = "set-cookie", .value = "b=2" },
            }, false);
            try wire.send(.data, 0, id, "hello ");
            try wire.send(.data, flag.padded, id, "\x03world\x00\x00\x00");
            try wire.fields(id, &.{.{ .name = "x-sum", .value = "abc" }}, true);
            try wire.flush();
            try wire.drain();
        }
    };
    const peer = try Peer(Script).start(.{});
    const connection = try peer.connect(local, .http2);
    const exchange = try connection.start(.{ .url = peer.url("/") });
    const hints = (try exchange.receiveInterim()).?;
    try testing.expectEqual(103, hints.status);
    try testing.expectEqualStrings("</a.css>", hints.get("Link").?);
    try testing.expectEqual(100, (try exchange.receiveInterim()).?.status);
    try testing.expectEqual(null, try exchange.receiveInterim());
    const head = try exchange.receiveHead();
    try testing.expectEqual(203, head.status);
    try testing.expectEqual(3, head.headers.len);
    try testing.expectEqualStrings("a=1", head.headers[0].value);
    try testing.expectEqualStrings("server", head.headers[1].name);
    try testing.expectEqualStrings("b=2", head.headers[2].value);
    try testing.expectEqual(null, head.get("missing"));
    try expectBody(exchange, "hello world");
    try testing.expectEqualStrings("abc", exchange.trailers().?.get("x-sum").?);
    exchange.deinit();
    connection.close();
    try peer.finish();
}

test "one slow reader does not hold up the others" {
    const peer = try Peer(Bodies).start(.{});
    const connection = try peer.connect(small, .http2);
    const slow = try connection.start(.{ .url = peer.url("/1000000") });
    _ = try slow.receiveHead();
    for (0..20) |_| {
        var tasks: [4]Io.Future(anyerror!void) = undefined;
        var url_buffer: [64]u8 = undefined;
        const url = try std.fmt.bufPrint(&url_buffer, "http://127.0.0.1:{d}/300000", .{peer.server.socket.address.getPort()});
        for (&tasks) |*task| task.* = try io.concurrent(struct {
            fn run(conn: *HttpConnection, target: []const u8) anyerror!void {
                try getBytes(conn, target, 300_000);
            }
        }.run, .{ connection, url });
        for (&tasks) |*task| try task.await(io);
        try testing.expect(connection.unread <= 2 * 65535);
    }
    const body = try readAll(slow);
    defer gpa.free(body);
    try testing.expectEqual(1_000_000, body.len);
    slow.deinit();
    try testing.expectEqual(0, connection.unread);
    connection.close();
    try peer.finish();
}

test "many slow readers stop the connection until one gives up, within the memory limit" {
    const peer = try Peer(Bodies).start(.{});
    const connection = try peer.connect(small, .http2);
    var slow: [3]*Exchange = undefined;
    for (&slow) |*exchange| exchange.* = try connection.start(.{ .url = peer.url("/1000000") });
    try expectUnread(connection, 65535, 2 * 65535);
    // It ends by its own limit instead of waiting for them.
    const late = try connection.start(.{ .url = peer.url("/200000"), .read_timeout_ms = 200 });
    try testing.expectError(error.ReadTimeout, readAll(late));
    late.deinit();
    try expectUnread(connection, 65535, 2 * 65535);
    const other = try connection.start(.{ .url = peer.url("/200000") });
    _ = try other.receiveHead();
    try pause(20);
    // The credit is back at once, before anybody calls `deinit` and without
    // another frame from the server.
    slow[0].abort();
    slow[1].abort();
    {
        defer other.deinit();
        const body = try readAll(other);
        defer gpa.free(body);
        try testing.expectEqual(200_000, body.len);
    }
    try testing.expectError(error.RequestAborted, slow[0].receiveHead());
    const body = try readAll(slow[2]);
    defer gpa.free(body);
    try testing.expectEqual(1_000_000, body.len);
    for (slow) |exchange| exchange.deinit();
    try testing.expectEqual(0, unread(connection));
    connection.close();
    try peer.finish();
}

test "requests wait for the server's stream limit, a time limit or cancellation" {
    const peer = try Peer(Bodies).start(.{ .streams_max = 1 });
    const connection = try peer.connect(small, .http2);
    const first = try connection.start(.{ .url = peer.url("/1000000") });
    _ = try first.receiveHead();
    try testing.expectEqual(0, connection.vacancies());
    try testing.expectError(error.TotalTimeout, connection.start(.{ .url = peer.url("/1"), .total_timeout_ms = 50 }));

    var canceled = try io.concurrent(HttpConnection.start, .{ connection, http_connection.Request{ .url = peer.url("/2") } });
    try pause(30);
    try testing.expectError(error.Canceled, canceled.cancel(io));

    var url_buffer: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buffer, "http://127.0.0.1:{d}/5", .{peer.server.socket.address.getPort()});
    var waiting = try io.concurrent(HttpConnection.start, .{ connection, http_connection.Request{ .url = url } });
    try pause(30);
    first.deinit();
    const second = try waiting.await(io);
    try expectBody(second, "bbbbb");
    second.deinit();
    try testing.expectEqual(1, connection.vacancies());
    connection.close();
    try peer.finish();
}

test "only one request goes out before the server's settings" {
    const Script = struct {
        fn run(_: *@This(), wire: *Wire) !void {
            try testing.expectEqualStrings(frame.client_preface, try wire.reader.interface.take(frame.client_preface.len));
            const first = try wire.request();
            // They arrive in two parts.
            var buffer: [128]u8 = undefined;
            const settings = frame.writeSettings(&.{.{ .id = .max_concurrent_streams, .value = 1 }}, &buffer);
            for ([_][]const u8{ settings[0 .. frame.header_len + 2], settings[frame.header_len + 2 ..] }) |part| {
                try pause(30);
                try wire.writer.interface.writeAll(part);
                try wire.flush();
            }
            try wire.send(.ping, 0, 0, "pingpong");
            try wire.flush();
            while (true) {
                const got = try wire.next();
                try testing.expect(got.header.type != .headers);
                if (got.header.type == .ping) break;
            }
            try wire.respond(first, "1");
            for (0..2) |_| try wire.respond(try wire.request(), "1");
            try wire.drain();
        }
    };
    const peer = try Peer(Script).start(.{});
    const connection = try peer.connect(local, .http2);
    try testing.expectEqual(1, connection.vacancies());
    var tasks: [3]Io.Future(anyerror!void) = undefined;
    const url = peer.url("/");
    for (&tasks) |*task| task.* = try io.concurrent(struct {
        fn run(conn: *HttpConnection, target: []const u8) anyerror!void {
            try getBytes(conn, target, 1);
        }
    }.run, .{ connection, url });
    for (&tasks) |*task| try task.await(io);
    connection.close();
    try peer.finish();
}

/// Requests that wait in `start`.
const Waiters = struct {
    connection: *HttpConnection,
    urls: [4][64]u8 = undefined,
    tasks: [4]Io.Future(anyerror!void) = undefined,

    /// Starts requests for `/1` and so on, one after the other.
    fn start(self: *Waiters, port: u16) !void {
        for (&self.tasks, &self.urls, 1..) |*task, *buffer, number| {
            const url = try std.fmt.bufPrint(buffer, "http://127.0.0.1:{d}/{d}", .{ port, number });
            task.* = try io.concurrent(get, .{ self.connection, url });
            try self.expect(number);
        }
    }

    fn get(connection: *HttpConnection, url: []const u8) anyerror!void {
        const exchange = try connection.start(.{ .url = url, .total_timeout_ms = 20_000 });
        defer exchange.deinit();
        try expectBody(exchange, "fine");
    }

    /// Waits until this many are waiting.
    fn expect(self: *Waiters, wanted: usize) !void {
        for (0..2000) |_| {
            {
                self.connection.mutex.lockUncancelable(io);
                defer self.connection.mutex.unlock(io);
                var count: usize = 0;
                var node = self.connection.queue.first;
                while (node) |item| : (node = item.next) count += 1;
                if (count == wanted) return;
            }
            try pause(5);
        }
        return error.TestUnexpectedResult;
    }
};

/// Reads the preface and the request for `/0`, and nothing else before `gate`.
fn firstRequest(wire: *Wire, gate: *Io.Event) !u31 {
    try testing.expectEqualStrings(frame.client_preface, try wire.reader.interface.take(frame.client_preface.len));
    const id = try wire.request();
    try expectPath(wire, 0);
    try gate.wait(io);
    return id;
}

fn expectPath(wire: *Wire, number: usize) !void {
    var buffer: [32]u8 = undefined;
    const line = try std.fmt.bufPrint(&buffer, ":path: /{d}\n", .{number});
    try testing.expect(std.mem.indexOf(u8, wire.head(), line) != null);
}

/// Fails if the client sends a request before it answers what it has now.
fn expectNoRequest(wire: *Wire) !void {
    try wire.send(.ping, 0, 0, "pingpong");
    try wire.flush();
    while (true) {
        const got = try wire.next();
        try testing.expect(got.header.type != .headers);
        if (got.header.type == .ping) return;
    }
}

test "waiting requests follow the server's limit in the order they came" {
    const Script = struct {
        limit: ?u32,
        gate: *Io.Event,

        fn run(self: *@This(), wire: *Wire) !void {
            var ids: [5]u31 = undefined;
            ids[0] = try firstRequest(wire, self.gate);
            var buffer: [128]u8 = undefined;
            if (self.limit) |limit| {
                try wire.writer.interface.writeAll(frame.writeSettings(&.{.{ .id = .max_concurrent_streams, .value = limit }}, &buffer));
                try expectNoRequest(wire);
                // Two places open at once.
                try wire.writer.interface.writeAll(frame.writeSettings(&.{.{ .id = .max_concurrent_streams, .value = 3 }}, &buffer));
                try wire.flush();
                for (1..3) |number| {
                    ids[number] = try wire.request();
                    try expectPath(wire, number);
                }
                try expectNoRequest(wire);
                for (ids[0..3]) |id| try wire.respond(id, "fine");
            } else {
                try wire.writer.interface.writeAll(frame.writeSettings(&.{}, &buffer));
                try wire.flush();
            }
            for (@as(usize, if (self.limit == null) 1 else 3)..5) |number| {
                ids[number] = try wire.request();
                try expectPath(wire, number);
            }
            if (self.limit == null) try wire.respond(ids[0], "fine");
            for (ids[if (self.limit == null) 1 else 3..]) |id| try wire.respond(id, "fine");
            try wire.drain();
        }
    };
    for ([_]?u32{ 0, 1, null }) |limit| {
        var gate: Io.Event = .unset;
        const peer = try Peer(Script).start(.{ .limit = limit, .gate = &gate });
        const connection = try peer.connect(local, .http2);
        const first = try connection.start(.{ .url = peer.url("/0") });
        try testing.expectEqual(0, connection.vacancies());
        try testing.expect(connection.canServe(peer.url("/"), local));
        var waiters: Waiters = .{ .connection = connection };
        try waiters.start(peer.server.socket.address.getPort());
        gate.set(io);
        for (&waiters.tasks) |*task| try task.await(io);
        try expectBody(first, "fine");
        first.deinit();
        try testing.expect(connection.canServe(peer.url("/"), local));
        connection.close();
        try peer.finish();
    }
}

test "a waiting request that ends frees its place" {
    const Script = struct {
        gate: *Io.Event,

        fn run(self: *@This(), wire: *Wire) !void {
            const first = try firstRequest(wire, self.gate);
            var buffer: [128]u8 = undefined;
            try wire.writer.interface.writeAll(frame.writeSettings(&.{}, &buffer));
            try wire.respond(first, "fine");
            for (3..5) |number| {
                const id = try wire.request();
                try expectPath(wire, number);
                try wire.respond(id, "fine");
            }
            try wire.drain();
        }
    };
    var gate: Io.Event = .unset;
    const peer = try Peer(Script).start(.{ .gate = &gate });
    const connection = try peer.connect(local, .http2);
    const first = try connection.start(.{ .url = peer.url("/0") });
    try testing.expectError(error.TotalTimeout, connection.start(.{ .url = peer.url("/9"), .total_timeout_ms = 30 }));
    var waiters: Waiters = .{ .connection = connection };
    try waiters.expect(0);
    try waiters.start(peer.server.socket.address.getPort());
    // The first in line and one behind it.
    for ([_]usize{ 1, 0 }, [_]usize{ 3, 2 }) |index, left| {
        try testing.expectError(error.Canceled, waiters.tasks[index].cancel(io));
        try waiters.expect(left);
    }
    gate.set(io);
    for (waiters.tasks[2..]) |*task| try task.await(io);
    try expectBody(first, "fine");
    first.deinit();
    connection.close();
    try peer.finish();
}

test "waiting requests were not processed when the connection ends" {
    const End = enum { closed, goaway_with_settings, goaway_instead, closed_here };
    const Script = struct {
        end: End,
        gate: *Io.Event,

        fn run(self: *@This(), wire: *Wire) !void {
            const first = try firstRequest(wire, self.gate);
            var buffer: [128]u8 = undefined;
            switch (self.end) {
                .closed, .closed_here => return,
                .goaway_with_settings => {
                    try wire.writer.interface.writeAll(frame.writeSettings(&.{}, &buffer));
                    try wire.goAway(first, .no_error);
                    try wire.respond(first, "fine");
                },
                .goaway_instead => {
                    try wire.goAway(first, .no_error);
                    try wire.flush();
                },
            }
            try wire.expectCloseWithoutRequest();
        }
    };
    for (std.enums.values(End)) |end| {
        var gate: Io.Event = .unset;
        const peer = try Peer(Script).start(.{ .end = end, .gate = &gate });
        const connection = try peer.connect(local, .http2);
        const first = try connection.start(.{ .url = peer.url("/0") });
        var waiters: Waiters = .{ .connection = connection };
        try waiters.start(peer.server.socket.address.getPort());
        if (end == .closed_here) connection.close() else gate.set(io);
        for (&waiters.tasks) |*task| try testing.expectError(error.RequestNotProcessed, task.await(io));
        switch (end) {
            .goaway_with_settings => try expectBody(first, "fine"),
            .goaway_instead => try testing.expectError(error.Http2ProtocolError, first.receiveHead()),
            .closed, .closed_here => try testing.expectError(error.ConnectionClosed, first.receiveHead()),
        }
        if (end != .closed_here) {
            try testing.expect(!connection.canServe(peer.url("/"), local));
            try testing.expectEqual(0, connection.vacancies());
            connection.close();
        } else gate.set(io);
        first.deinit();
        try peer.finish();
    }
}

test "a waiting request starts when another ends without any other traffic" {
    const Script = struct {
        fn run(_: *@This(), wire: *Wire) !void {
            try wire.open(&.{.{ .id = .max_concurrent_streams, .value = 1 }});
            const id = try wire.request();
            try wire.fields(id, &.{.{ .name = ":status", .value = "200" }}, false);
            try wire.flush();
            try pause(50);
            try wire.send(.data, flag.end_stream, id, "");
            try wire.flush();
            try wire.respond(try wire.request(), "second");
            try wire.drain();
        }
    };
    const peer = try Peer(Script).start(.{});
    const connection = try peer.connect(local, .http2);
    const first = try connection.start(.{ .url = peer.url("/") });
    _ = try first.receiveHead();
    const second = try connection.start(.{ .url = peer.url("/"), .total_timeout_ms = 5_000 });
    try expectBody(second, "second");
    first.deinit();
    second.deinit();
    connection.close();
    try peer.finish();
}

test "GOAWAY and REFUSED_STREAM say which requests were not processed" {
    const Script = struct {
        fn run(_: *@This(), wire: *Wire) !void {
            try wire.open(&.{});
            var ids: [4]u31 = undefined;
            for (&ids) |*id| id.* = try wire.request();
            try wire.reset(ids[0], .refused_stream);
            try wire.reset(ids[1], .internal_error);
            try wire.goAway(ids[2], .no_error);
            try wire.respond(ids[2], "done");
            try wire.drain();
        }
    };
    const peer = try Peer(Script).start(.{});
    const connection = try peer.connect(local, .http2);
    var exchanges: [4]*Exchange = undefined;
    for (&exchanges) |*exchange| exchange.* = try connection.start(.{ .url = peer.url("/") });
    try testing.expectError(error.RequestNotProcessed, exchanges[0].receiveHead());
    try testing.expectEqual(.refused_stream, exchanges[0].resetCode().?);
    try testing.expectError(error.StreamReset, exchanges[1].receiveHead());
    try testing.expectEqual(.internal_error, exchanges[1].resetCode().?);
    // The fourth is above the limit and the third is not.
    try testing.expectError(error.RequestNotProcessed, exchanges[3].receiveHead());
    try expectBody(exchanges[2], "done");
    try testing.expectEqual(null, exchanges[2].resetCode());
    try testing.expectError(error.RequestNotProcessed, connection.start(.{ .url = peer.url("/") }));
    try testing.expect(!connection.canServe(peer.url("/"), local));
    try testing.expectEqual(0, connection.vacancies());
    for (exchanges) |exchange| exchange.deinit();
    connection.close();
    try peer.finish();
}

test "a request that was being answered was processed, whatever the server says then" {
    const Way = enum { interim_refused, head_refused, body_refused, head_goaway };
    const Script = struct {
        way: Way,

        fn run(self: *@This(), wire: *Wire) !void {
            try wire.open(&.{});
            const id = try wire.request();
            const status = if (self.way == .interim_refused) "103" else "200";
            try wire.fields(id, &.{.{ .name = ":status", .value = status }}, false);
            if (self.way == .body_refused) try wire.send(.data, 0, id, "part");
            if (self.way == .head_goaway) try wire.goAway(0, .no_error) else try wire.reset(id, .refused_stream);
            try wire.flush();
            try wire.drain();
        }
    };
    for (std.enums.values(Way)) |way| {
        const peer = try Peer(Script).start(.{ .way = way });
        const connection = try peer.connect(local, .http2);
        const exchange = try connection.start(.{ .method = "POST", .url = peer.url("/"), .read_timeout_ms = 2_000 });
        const answer = readAll(exchange);
        const code = exchange.resetCode();
        exchange.deinit();
        connection.close();
        try peer.finish();
        try testing.expectError(error.StreamReset, answer);
        try testing.expectEqual(.refused_stream, code.?);
    }
}

test "GOAWAY alone ends a waiting request" {
    const Script = struct {
        fn run(_: *@This(), wire: *Wire) !void {
            try wire.open(&.{.{ .id = .max_concurrent_streams, .value = 1 }});
            const id = try wire.request();
            try pause(50);
            try wire.goAway(id, .no_error);
            try wire.flush();
            try wire.drain();
        }
    };
    const peer = try Peer(Script).start(.{});
    const connection = try peer.connect(local, .http2);
    const first = try connection.start(.{ .url = peer.url("/") });
    const before = Io.Clock.awake.now(io);
    const second = connection.start(.{ .url = peer.url("/"), .total_timeout_ms = 20_000 });
    const waited = before.durationTo(Io.Clock.awake.now(io));
    first.deinit();
    connection.close();
    try peer.finish();
    try testing.expectError(error.RequestNotProcessed, second);
    // Without a wakeup it would notice only when its time is up.
    try testing.expect(waited.toMilliseconds() < 10_000);
}

test "requests_max holds when the server allows more" {
    const peer = try Peer(Bodies).start(.{});
    var options = small;
    options.requests_max = 2;
    const connection = try peer.connect(options, .http2);
    var open: [2]*Exchange = undefined;
    for (&open) |*exchange| exchange.* = try connection.start(.{ .url = peer.url("/1000000") });
    try waitFor(connection, knowsSettings);
    const allowed = connection.session.?.peer.streams_max;
    const vacancies = connection.vacancies();
    const third = connection.start(.{ .url = peer.url("/1"), .total_timeout_ms = 50 });
    if (third) |exchange| exchange.deinit() else |_| {}
    open[0].deinit();
    const next = getBytes(connection, peer.url("/1"), 1);
    open[1].deinit();
    connection.close();
    try peer.finish();
    try testing.expect(allowed > 2);
    try testing.expectEqual(0, vacancies);
    try testing.expectError(error.TotalTimeout, third);
    try next;
}

/// An `Io` in which wakeups of one word are lost, so that the writing task of a
/// connection can be held asleep.
const LostWakes = struct {
    var word: ?*const u32 = null;
    var asleep: std.atomic.Value(bool) = .init(false);
    var vtable: Io.VTable = undefined;

    fn start() Io {
        @atomicStore(?*const u32, &word, null, .release);
        asleep.store(false, .release);
        vtable = testing.io.vtable.*;
        vtable.futexWake = wake;
        vtable.futexWait = wait;
        return .{ .userdata = testing.io.userdata, .vtable = &vtable };
    }

    /// Returns when the writing task waits and no longer wakes up.
    fn hold(connection: *HttpConnection) !void {
        @atomicStore(?*const u32, &word, &connection.to_write.word.raw, .release);
        wakeWriter(connection);
        for (0..1000) |_| {
            if (asleep.load(.acquire)) return;
            try pause(2);
        }
        return error.TestUnexpectedResult;
    }

    fn release(connection: *HttpConnection) void {
        @atomicStore(?*const u32, &word, null, .release);
        wakeWriter(connection);
    }

    fn wakeWriter(connection: *HttpConnection) void {
        _ = connection.to_write.word.fetchAdd(1, .release);
        testing.io.futexWake(u32, &connection.to_write.word.raw, 1);
    }

    fn wake(userdata: ?*anyopaque, ptr: *const u32, count: u32) void {
        if (ptr != @atomicLoad(?*const u32, &word, .acquire)) testing.io.vtable.futexWake(userdata, ptr, count);
    }

    fn wait(userdata: ?*anyopaque, ptr: *const u32, expected: u32, timeout: Io.Timeout) Io.Cancelable!void {
        if (ptr == @atomicLoad(?*const u32, &word, .acquire) and @atomicLoad(u32, ptr, .acquire) == expected) asleep.store(true, .release);
        return testing.io.vtable.futexWait(userdata, ptr, expected, timeout);
    }
};

test "a waiting call ends at the total limit while the writing task cannot act" {
    var resets: std.atomic.Value(u32) = .init(0);
    const peer = try Peer(Silent).start(.{ .resets = &resets });
    const connection = try http_connection.openAs(LostWakes.start(), gpa, peer.url("/"), local, .http2);
    // It sleeps without a limit and never hears of the request.
    try LostWakes.hold(connection);
    const exchange = try connection.start(.{ .url = peer.url("/"), .read_timeout_ms = 3_000, .total_timeout_ms = 300 });
    const result = if (exchange.receiveHead()) |_| {} else |err| err;
    LostWakes.release(connection);
    exchange.deinit();
    connection.close();
    try peer.finish();
    try testing.expectError(error.TotalTimeout, result);
}

test "an upload past its total limit cannot go on or end while the writing task cannot act" {
    const Call = enum { finish, empty, part };
    for (std.enums.values(Call)) |call| {
        errdefer std.debug.print("{t}\n", .{call});
        var resets: std.atomic.Value(u32) = .init(0);
        const peer = try Peer(Silent).start(.{ .resets = &resets });
        const connection = try http_connection.openAs(LostWakes.start(), gpa, peer.url("/"), local, .http2);
        try LostWakes.hold(connection);
        const exchange = try connection.start(.{ .method = "POST", .url = peer.url("/"), .body = .{ .stream = null }, .total_timeout_ms = 1_000 });
        const before = exchange.write("");
        const slept = pause(1_100);
        const result = switch (call) {
            .finish => exchange.finish(&.{}),
            .empty => exchange.write(""),
            .part => exchange.write("part"),
        };
        const ended = exchange.upload.ended;
        const code = exchange.resetCode();
        LostWakes.release(connection);
        exchange.deinit();
        connection.close();
        try peer.finish();
        try slept;
        try before;
        try testing.expectError(error.TotalTimeout, result);
        try testing.expect(!ended);
        try testing.expectEqual(.cancel, code.?);
    }
}

test "one wakeup starts all waiting requests in order, and nobody goes ahead of them" {
    const Script = struct {
        gates: *[2]Io.Event,

        fn run(self: *@This(), wire: *Wire) !void {
            try wire.open(&.{.{ .id = .max_concurrent_streams, .value = 1 }});
            const first = try wire.request();
            try self.gates[0].wait(io);
            var buffer: [128]u8 = undefined;
            try wire.writer.interface.writeAll(frame.writeSettings(&.{.{ .id = .max_concurrent_streams, .value = 50 }}, &buffer));
            try wire.flush();
            try self.gates[1].wait(io);
            try wire.respond(first, "fine");
            for (0..4) |number| {
                const id = try wire.request();
                try expectPath(wire, number + 1);
                try wire.respond(id, "fine");
            }
            try wire.drain();
        }
    };
    var gates: [2]Io.Event = @splat(.unset);
    const peer = try Peer(Script).start(.{ .gates = &gates });
    const connection = try http_connection.openAs(LostWakes.start(), gpa, peer.url("/"), local, .http2);
    const first = try connection.start(.{ .url = peer.url("/0") });
    try waitFor(connection, knowsSettings);
    var waiters: Waiters = .{ .connection = connection };
    try waiters.start(peer.server.socket.address.getPort());
    try LostWakes.hold(connection);
    gates[0].set(io);
    try waitFor(connection, struct {
        fn hold(conn: *HttpConnection) bool {
            return conn.session.?.peer.streams_max == 50;
        }
    }.hold);
    // There is room, but not for a newcomer.
    const vacancies = connection.vacancies();
    // Now only the end of the first request wakes anybody.
    gates[1].set(io);
    const started = waitFor(connection, struct {
        fn hold(conn: *HttpConnection) bool {
            return conn.queue.first == null;
        }
    }.hold);
    LostWakes.release(connection);
    for (&waiters.tasks) |*task| task.await(io) catch {};
    const answer = expectBody(first, "fine");
    first.deinit();
    connection.close();
    const script = peer.finish();
    try testing.expectEqual(0, vacancies);
    try started;
    try answer;
    try script;
}

test "a waiting request that gives up wakes the next one" {
    const Script = struct {
        fn run(_: *@This(), wire: *Wire) !void {
            try wire.open(&.{});
            try wire.drain();
        }
    };
    const peer = try Peer(Script).start(.{});
    const connection = try http_connection.openAs(LostWakes.start(), gpa, peer.url("/"), local, .http2);
    try waitFor(connection, knowsSettings);
    try LostWakes.hold(connection);
    // Two heads of this size do not fit into the output, but a small one does
    // next to one of them. Nothing is sent, so nothing else wakes a request.
    const value = try gpa.alloc(u8, 700 * 1024);
    defer gpa.free(value);
    @memset(value, '~');
    const headers: []const Header = &.{.{ .name = "x", .value = value }};
    const sending = try connection.start(.{ .url = peer.url("/"), .headers = headers });
    const Late = struct {
        fn run(conn: *HttpConnection, url: []const u8) anyerror!i64 {
            const before = Io.Clock.awake.now(io);
            const exchange = try conn.start(.{ .url = url, .total_timeout_ms = 20_000 });
            exchange.deinit();
            return before.durationTo(Io.Clock.awake.now(io)).toMilliseconds();
        }
        fn hold(conn: *HttpConnection) bool {
            return conn.queue.first != null;
        }
        fn big(conn: *HttpConnection, url: []const u8, fields: []const Header) anyerror!void {
            const exchange = try conn.start(.{ .url = url, .headers = fields, .total_timeout_ms = 500 });
            exchange.deinit();
        }
    };
    const url = peer.url("/");
    var big = try io.concurrent(Late.big, .{ connection, url, headers });
    const waits = waitFor(connection, Late.hold);
    var next = try io.concurrent(Late.run, .{ connection, url });
    const gave_up = big.await(io);
    const waited = next.await(io);
    LostWakes.release(connection);
    sending.deinit();
    connection.close();
    try peer.finish();
    try waits;
    try testing.expectError(error.TotalTimeout, gave_up);
    try testing.expect(try waited < 10_000);
}

test "a head that can never fit fails at once while an upload goes on" {
    const Script = struct {
        gate: *Io.Event,

        fn run(self: *@This(), wire: *Wire) !void {
            try wire.open(&.{.{ .id = .initial_window_size, .value = 0 }});
            const id = try wire.request();
            try self.gate.wait(io);
            var raw: [frame.window_update_len]u8 = undefined;
            frame.writeWindowUpdate(id, 1000, &raw);
            try wire.writer.interface.writeAll(&raw);
            try wire.flush();
            try wire.drain();
        }
    };
    var gate: Io.Event = .unset;
    const peer = try Peer(Script).start(.{ .gate = &gate });
    const connection = try http_connection.openAs(LostWakes.start(), gpa, peer.url("/"), local, .http2);
    try waitFor(connection, knowsSettings);
    const upload = try connection.start(.{ .method = "POST", .url = peer.url("/"), .body = .{ .bytes = &@as([5000]u8, @splat('u')) } });
    try waitFor(connection, struct {
        fn hold(conn: *HttpConnection) bool {
            return !conn.session.?.wantsWrite();
        }
    }.hold);
    try LostWakes.hold(connection);
    gate.set(io);
    try waitFor(connection, struct {
        fn hold(conn: *HttpConnection) bool {
            return conn.session.?.wantsWrite();
        }
    }.hold);
    const value = try gpa.alloc(u8, 1100 * 1024);
    defer gpa.free(value);
    @memset(value, 'h');
    try testing.expectError(error.HeadersTooLarge, connection.start(.{
        .url = peer.url("/"),
        .headers = &.{.{ .name = "x", .value = value }},
        .total_timeout_ms = 300,
    }));
    LostWakes.release(connection);
    upload.deinit();
    connection.close();
    try peer.finish();
}

/// Reads a request and the answer to the settings, in either order. After them
/// the client has nothing to write for now.
fn requestAndAck(wire: *Wire) !u31 {
    var id: ?u31 = null;
    var acked = false;
    while (id == null or !acked) {
        const got = try wire.next();
        if (got.header.type == .headers) id = got.header.stream;
        if (got.header.type == .settings and got.header.has(flag.ack)) acked = true;
    }
    return id.?;
}

test "an answer still arrives after writing has failed" {
    const Script = struct {
        gate: *Io.Event,

        fn run(self: *@This(), wire: *Wire) !void {
            try wire.open(&.{});
            const id = try requestAndAck(wire);
            try wire.fields(id, &.{.{ .name = ":status", .value = "103" }}, false);
            try wire.flush();
            try self.gate.wait(io);
            try wire.respond(id, "answer");
        }
    };
    var gate: Io.Event = .unset;
    const peer = try Peer(Script).start(.{ .gate = &gate });
    const connection = try peer.connect(local, .http2);
    const first = try connection.start(.{ .url = peer.url("/") });
    try testing.expectEqual(103, (try first.receiveInterim()).?.status);
    try testing.expectEqual(null, connection.failureCause());
    try connection.transport.stream.shutdown(io, .send);
    const second = try connection.start(.{ .url = peer.url("/") });
    try waitFor(connection, struct {
        fn hold(conn: *HttpConnection) bool {
            return conn.closing or conn.failure != null;
        }
    }.hold);
    try testing.expect(!connection.canServe(peer.url("/"), local));
    gate.set(io);
    const answer = expectBody(first, "answer");
    try testing.expectError(error.ConnectionClosed, second.receiveHead());
    try testing.expectEqual(error.ConnectionClosed, connection.failureCause().?);
    first.deinit();
    second.deinit();
    connection.close();
    try peer.finish();
    try answer;
}

test "total limits hold after writing has failed" {
    const Script = struct {
        gate: *Io.Event,

        fn run(self: *@This(), wire: *Wire) !void {
            try wire.open(&.{});
            const id = try requestAndAck(wire);
            try wire.fields(id, &.{.{ .name = ":status", .value = "200" }}, false);
            try wire.send(.data, 0, id, "part");
            try wire.flush();
            try self.gate.wait(io);
        }
    };
    var gate: Io.Event = .unset;
    const peer = try Peer(Script).start(.{ .gate = &gate });
    const connection = try peer.connect(local, .http2);
    const first = try connection.start(.{ .url = peer.url("/"), .total_timeout_ms = 1_000 });
    _ = try first.receiveHead();
    try connection.transport.stream.shutdown(io, .send);
    const second = try connection.start(.{ .url = peer.url("/"), .total_timeout_ms = 20_000 });
    const failed = waitFor(connection, struct {
        fn hold(conn: *HttpConnection) bool {
            return conn.closing;
        }
    }.hold);
    // Nobody calls for the first one, so the connection has to end it.
    const returned = waitFor(connection, struct {
        fn hold(conn: *HttpConnection) bool {
            const oldest: *Exchange = @fieldParentPtr("node", conn.exchanges.first.?);
            return conn.failure == null and oldest.abandoned and conn.unread == 0;
        }
    }.hold);
    gate.set(io);
    const answer = first.receiveInterim();
    first.deinit();
    second.deinit();
    connection.close();
    try peer.finish();
    try failed;
    try returned;
    try testing.expectError(error.TotalTimeout, answer);
}

test "the caller's text may go once start returned" {
    const Script = struct {
        protocol: Protocol,

        fn run(self: *@This(), wire: *Wire) !void {
            if (self.protocol == .http1) {
                try testing.expect(std.mem.indexOf(u8, try readHttp1Head(wire), "X-Name: kept") != null);
                try wire.writer.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Encoding: gzip\r\n\r\n");
            } else {
                try wire.open(&.{});
                const id = try wire.request();
                try testing.expect(std.mem.indexOf(u8, wire.head(), "x-name: kept\n") != null);
                try wire.fields(id, &.{ .{ .name = ":status", .value = "200" }, .{ .name = "content-encoding", .value = "gzip" } }, true);
            }
            try wire.flush();
            try wire.drain();
        }
    };
    for ([_]Protocol{ .http1, .http2 }) |protocol| {
        const peer = try Peer(Script).start(.{ .protocol = protocol });
        const connection = try peer.connect(local, protocol);
        var method = "HEAD".*;
        var name = "X-Name".*;
        var text = "kept".*;
        var headers = [_]Header{.{ .name = &name, .value = &text }};
        const exchange = try connection.start(.{
            .url = peer.url("/"),
            .method = &method,
            .headers = &headers,
            .content_decoding = .{},
            .read_timeout_ms = 2_000,
        });
        @memset(&method, 'G');
        @memset(&name, 'y');
        @memset(&text, 'z');
        @memset(&peer.url_buffer, ' ');
        headers[0] = undefined;
        // A response to HEAD has no body, whatever its length says.
        const body = expectBody(exchange, "");
        exchange.deinit();
        connection.close();
        try peer.finish();
        try body;
    }
}

test "a lost connection fails the open requests and not the finished ones" {
    const Script = struct {
        fn run(_: *@This(), wire: *Wire) !void {
            try wire.open(&.{});
            const first = try wire.request();
            const second = try wire.request();
            try wire.respond(first, "whole");
            try wire.fields(second, &.{.{ .name = ":status", .value = "200" }}, false);
            try wire.send(.data, 0, second, "half");
            try wire.flush();
            try pause(50);
        }
    };
    const peer = try Peer(Script).start(.{});
    const connection = try peer.connect(local, .http2);
    const first = try connection.start(.{ .url = peer.url("/") });
    const second = try connection.start(.{ .url = peer.url("/") });
    _ = try second.receiveHead();
    var part: [4]u8 = undefined;
    try second.reader().readSliceAll(&part);
    try testing.expectEqualStrings("half", &part);
    try testing.expectError(error.ReadFailed, second.reader().takeByte());
    try testing.expectEqual(error.ConnectionClosed, second.cause().?);
    try expectBody(first, "whole");
    try testing.expectError(error.RequestNotProcessed, connection.start(.{ .url = peer.url("/") }));
    first.deinit();
    second.deinit();
    connection.close();
    try peer.finish();
}

test "malformed and oversized responses fail their own request only" {
    const Script = struct {
        fn run(_: *@This(), wire: *Wire) !void {
            try wire.open(&.{});
            const ok: Header = .{ .name = ":status", .value = "200" };
            var id = try wire.request();
            try wire.fields(id, &.{ ok, .{ .name = "content-length", .value = "5" } }, false);
            try wire.send(.data, flag.end_stream, id, "four");
            try wire.flush();
            id = try wire.request();
            try wire.fields(id, &.{ ok, .{ .name = "bad name", .value = "1" } }, true);
            try wire.flush();
            id = try wire.request();
            const long: Header = .{ .name = "x", .value = &@as([100]u8, @splat('v')) };
            try wire.fields(id, &(.{ok} ++ @as([8]Header, @splat(long))), true);
            try wire.flush();
            id = try wire.request();
            for (0..http_connection.interim_max + 1) |_| try wire.fields(id, &.{.{ .name = ":status", .value = "103" }}, false);
            try wire.flush();
            // Each is small enough, but not two together.
            id = try wire.request();
            for (0..2) |_| try wire.fields(id, &(.{Header{ .name = ":status", .value = "103" }} ++ @as([4]Header, @splat(long))), false);
            try wire.flush();
            try wire.respond(try wire.request(), "fine");
            try wire.drain();
        }
    };
    const peer = try Peer(Script).start(.{});
    var options = local;
    options.http2.?.settings = &.{ .{ .id = .enable_push, .value = 0 }, .{ .id = .max_header_list_size, .value = 1000 } };
    const connection = try peer.connect(options, .http2);
    for ([_]anyerror{ error.InvalidResponse, error.InvalidResponse, error.HeadersTooLarge, error.TooManyInterimResponses, error.TooManyInterimResponses }) |expected| {
        const exchange = try connection.start(.{ .url = peer.url("/") });
        defer exchange.deinit();
        try testing.expectError(expected, readAll(exchange));
    }
    const exchange = try connection.start(.{ .url = peer.url("/") });
    try expectBody(exchange, "fine");
    exchange.deinit();
    connection.close();
    try peer.finish();
}

test "invalid response fields can be dropped" {
    const Script = struct {
        fn run(_: *@This(), wire: *Wire) !void {
            try wire.open(&.{});
            const id = try wire.request();
            try wire.fields(id, &.{ .{ .name = ":status", .value = "200" }, .{ .name = "bad name", .value = "1" }, .{ .name = "good", .value = "2" } }, true);
            try wire.flush();
            try wire.drain();
        }
    };
    const peer = try Peer(Script).start(.{});
    var options = local;
    options.drop_invalid_fields = true;
    const connection = try peer.connect(options, .http2);
    const exchange = try connection.start(.{ .url = peer.url("/") });
    const head = try exchange.receiveHead();
    try testing.expectEqual(1, head.headers.len);
    try testing.expectEqualStrings("2", head.get("good").?);
    exchange.deinit();
    connection.close();
    try peer.finish();
}

test "a protocol violation ends the connection after GOAWAY" {
    const Script = struct {
        fn run(_: *@This(), wire: *Wire) !void {
            try wire.open(&.{});
            _ = try wire.request();
            try wire.send(.push_promise, flag.end_headers, 1, &.{ 0, 0, 0, 2 });
            try wire.flush();
            const goaway = try wire.until(.goaway);
            try testing.expectEqual(.protocol_error, (try frame.GoAway.parse(goaway.payload)).code);
        }
    };
    const peer = try Peer(Script).start(.{});
    const connection = try peer.connect(local, .http2);
    const exchange = try connection.start(.{ .url = peer.url("/") });
    try testing.expectError(error.Http2ProtocolError, exchange.receiveHead());
    try peer.finish();
    exchange.deinit();
    connection.close();
}

test "a streamed body follows the windows and may end with trailers" {
    const Script = struct {
        fn run(_: *@This(), wire: *Wire) !void {
            try wire.open(&.{});
            const id = try wire.request();
            try testing.expect(std.mem.indexOf(u8, wire.head(), "content-length") == null);
            try testing.expect(std.mem.indexOf(u8, wire.head(), "\nte: trailers\n") != null);
            // The response starts before the request ends.
            try wire.fields(id, &.{.{ .name = ":status", .value = "200" }}, false);
            try wire.send(.data, 0, id, "early");
            try wire.flush();
            var total: usize = 0;
            while (true) {
                const got = try wire.next();
                switch (got.header.type) {
                    .data => {
                        for (got.payload) |byte| try testing.expectEqual('u', byte);
                        total += got.payload.len;
                        if (got.payload.len == 0) continue;
                        for ([_]u31{ 0, id }) |stream| {
                            var raw: [frame.window_update_len]u8 = undefined;
                            frame.writeWindowUpdate(stream, @intCast(got.payload.len), &raw);
                            try wire.writer.interface.writeAll(&raw);
                        }
                        try wire.flush();
                    },
                    .headers => {
                        try testing.expect(got.header.has(flag.end_stream));
                        try wire.decode(got);
                        break;
                    },
                    else => {},
                }
            }
            try testing.expectEqual(300_000, total);
            try testing.expectEqualStrings("x-sum: 1\n", wire.head());
            try wire.send(.data, flag.end_stream, id, " late");
            try wire.flush();
            try wire.drain();
        }
    };
    const peer = try Peer(Script).start(.{});
    const connection = try peer.connect(local, .http2);
    const exchange = try connection.start(.{
        .method = "POST",
        .url = peer.url("/"),
        .headers = &.{.{ .name = "TE", .value = "trailers" }},
        .body = .{ .stream = null },
    });
    var early: [5]u8 = undefined;
    try exchange.reader().readSliceAll(&early);
    try testing.expectEqualStrings("early", &early);
    const part: [100_000]u8 = @splat('u');
    for (0..3) |_| try exchange.write(&part);
    try testing.expectError(error.InvalidHeader, exchange.finish(&.{.{ .name = "content-length", .value = "3" }}));
    try exchange.finish(&.{.{ .name = "X-Sum", .value = "1" }});
    try testing.expectError(error.UploadFinished, exchange.write("more"));
    try expectBody(exchange, " late");
    exchange.deinit();
    connection.close();
    try peer.finish();
}

test "a streamed body ends without room in the window" {
    const Script = struct {
        settings: []const frame.SettingValue,

        fn run(self: *@This(), wire: *Wire) !void {
            try wire.open(self.settings);
            const id = try wire.request();
            while (true) {
                const got = try wire.next();
                if ((got.header.type == .data or got.header.type == .headers) and got.header.has(flag.end_stream)) break;
            }
            try wire.respond(id, "fine");
            try wire.drain();
        }
    };
    const Case = struct { []const frame.SettingValue, usize, []const Header };
    for ([_]Case{
        .{ &.{}, 65535, &.{} },
        .{ &.{}, 65535, &.{.{ .name = "x-sum", .value = "7" }} },
        .{ &.{.{ .id = .initial_window_size, .value = 0 }}, 0, &.{} },
    }) |case| {
        const peer = try Peer(Script).start(.{ .settings = case[0] });
        const connection = try peer.connect(local, .http2);
        try waitFor(connection, knowsSettings);
        const exchange = try connection.start(.{
            .method = "POST",
            .url = peer.url("/"),
            .body = .{ .stream = null },
            .read_timeout_ms = 2_000,
        });
        try exchange.write(@as([65535]u8, @splat('u'))[0..case[1]]);
        // The window is used up before the end is known.
        try waitFor(connection, struct {
            fn hold(conn: *HttpConnection) bool {
                return conn.session.?.streamSendWindow(1) == 0;
            }
        }.hold);
        try exchange.finish(case[2]);
        const answer = expectBody(exchange, "fine");
        exchange.deinit();
        connection.close();
        peer.stop();
        try answer;
    }
}

test "a large upload does not hold up a small one" {
    const Script = struct {
        /// Bytes of the large one that came before the end of the small one.
        ahead: usize = 0,

        fn run(self: *@This(), wire: *Wire) !void {
            try wire.open(&.{.{ .id = .initial_window_size, .value = 0 }});
            const large = try wire.request();
            const little = try wire.request();
            var raw: [3][frame.window_update_len]u8 = undefined;
            for (&raw, [_]u31{ 0, large, little }) |*bytes, id| frame.writeWindowUpdate(id, 16 * 1024 * 1024, bytes);
            try wire.writer.interface.writeAll(@ptrCast(&raw));
            try wire.flush();
            while (true) {
                const got = try wire.until(.data);
                if (got.header.stream == little and got.header.has(flag.end_stream)) break;
                if (got.header.stream == large) self.ahead += got.payload.len;
            }
            try wire.respond(little, "fine");
            try wire.drain();
        }
    };
    const peer = try Peer(Script).start(.{});
    const connection = try peer.connect(local, .http2);
    try waitFor(connection, knowsSettings);
    const body = try gpa.alloc(u8, 4 * 1024 * 1024);
    defer gpa.free(body);
    @memset(body, 'u');
    const large = try connection.start(.{ .method = "POST", .url = peer.url("/"), .body = .{ .bytes = body } });
    const little = try connection.start(.{ .method = "POST", .url = peer.url("/"), .body = .{ .bytes = "little" } });
    try expectBody(little, "fine");
    large.deinit();
    little.deinit();
    connection.close();
    const ahead = peer.script.ahead;
    try peer.finish();
    // They take turns by DATA frame.
    try testing.expect(ahead <= 2 * 16 * 1024);
}

test "an announced body length is kept" {
    const Script = struct {
        fn run(_: *@This(), wire: *Wire) !void {
            try wire.open(&.{});
            var id = try wire.request();
            try testing.expect(std.mem.endsWith(u8, wire.head(), "content-length: 4\n"));
            try testing.expectEqualStrings("full", (try wire.until(.data)).payload);
            try wire.respond(id, "1");
            id = try wire.request();
            // The caller chose the place of the length.
            try testing.expect(std.mem.endsWith(u8, wire.head(), "content-length: 5\naccept: a\n"));
            const got = try wire.until(.data);
            try testing.expectEqualStrings("bytes", got.payload);
            try testing.expect(got.header.has(flag.end_stream));
            try wire.respond(id, "2");
            id = try wire.request();
            try testing.expect(std.mem.endsWith(u8, wire.head(), "content-length: 0\n"));
            try wire.respond(id, "3");
            try wire.drain();
        }
    };
    const peer = try Peer(Script).start(.{});
    const connection = try peer.connect(local, .http2);
    {
        const exchange = try connection.start(.{ .method = "PUT", .url = peer.url("/"), .body = .{ .stream = 4 } });
        defer exchange.deinit();
        try testing.expectError(error.BodyLengthMismatch, exchange.write("too long"));
        try testing.expectError(error.BodyLengthMismatch, exchange.finish(&.{}));
        try exchange.write("full");
        try exchange.finish(&.{});
        try expectBody(exchange, "1");
    }
    {
        const exchange = try connection.start(.{ .method = "POST", .url = peer.url("/"), .body = .{ .bytes = "bytes" }, .headers = &.{
            .{ .name = "Content-Length", .value = "5" },
            .{ .name = "Accept", .value = "a" },
        } });
        defer exchange.deinit();
        try testing.expectError(error.NoStreamedBody, exchange.write("x"));
        try expectBody(exchange, "2");
    }
    {
        const exchange = try connection.start(.{ .method = "POST", .url = peer.url("/") });
        defer exchange.deinit();
        try expectBody(exchange, "3");
    }
    connection.close();
    try peer.finish();
}

test "a server may stop an upload and still answer" {
    const Script = struct {
        fn run(_: *@This(), wire: *Wire) !void {
            try wire.open(&.{});
            const id = try wire.request();
            try wire.respond(id, "enough");
            try wire.reset(id, .no_error);
            try wire.flush();
            try wire.drain();
        }
    };
    const peer = try Peer(Script).start(.{});
    const connection = try peer.connect(local, .http2);
    const exchange = try connection.start(.{ .method = "POST", .url = peer.url("/"), .body = .{ .stream = null } });
    const part: [50_000]u8 = @splat('u');
    // The windows hold 65,535 bytes and the buffer a little more.
    const result = for (0..10) |_| {
        exchange.write(&part) catch |err| break err;
    } else error.NeverStopped;
    try testing.expectEqual(error.UploadStopped, result);
    try expectBody(exchange, "enough");
    exchange.deinit();
    connection.close();
    try peer.finish();
}

test "content codings are offered and removed" {
    const hello = "hello, hello, hello world\n";
    const Script = struct {
        fn run(_: *@This(), wire: *Wire) !void {
            try wire.open(&.{});
            for ([_][]const u8{ @embedFile("testdata/hello.gz"), @embedFile("testdata/hello.gz")[0..20], @embedFile("testdata/zeros.gz") }) |body| {
                const id = try wire.request();
                try testing.expect(std.mem.endsWith(u8, wire.head(), "accept-encoding: gzip, deflate, br, zstd\n"));
                try wire.fields(id, &.{ .{ .name = ":status", .value = "200" }, .{ .name = "content-encoding", .value = "gzip" } }, false);
                try wire.send(.data, flag.end_stream, id, body);
                try wire.flush();
            }
            const id = try wire.request();
            try testing.expect(std.mem.indexOf(u8, wire.head(), "accept-encoding: br\n") != null);
            try wire.respond(id, "plain");
            try wire.drain();
        }
    };
    const peer = try Peer(Script).start(.{});
    const connection = try peer.connect(local, .http2);
    for ([_]?anyerror{ null, error.ContentTruncated, error.PayloadTooLarge }) |failure| {
        const exchange = try connection.start(.{ .url = peer.url("/"), .content_decoding = .{ .max_output_bytes = 1000 } });
        defer exchange.deinit();
        if (failure) |err| {
            try testing.expectError(err, readAll(exchange));
        } else {
            try expectBody(exchange, hello);
            try testing.expectEqual(1, exchange.decodedCodings().?.len);
        }
    }
    const exchange = try connection.start(.{ .url = peer.url("/"), .content_decoding = .{}, .headers = &.{.{ .name = "Accept-Encoding", .value = "br" }} });
    try expectBody(exchange, "plain");
    try testing.expectEqual(null, exchange.decodedCodings());
    exchange.deinit();
    connection.close();
    try peer.finish();
}

/// Never answers, but counts the streams that the client reset.
const Silent = struct {
    resets: *std.atomic.Value(u32),

    fn run(self: *Silent, wire: *Wire) !void {
        try wire.open(&.{});
        while (true) {
            const got = wire.next() catch return;
            if (got.header.type != .rst_stream) continue;
            try testing.expectEqual(.cancel, frame.readErrorCode(got.payload[0..4]));
            _ = self.resets.fetchAdd(1, .monotonic);
        }
    }
};

test "a damaged body ends its stream, and HEAD has none to decode" {
    const Script = struct {
        fn run(_: *@This(), wire: *Wire) !void {
            try wire.open(&.{});
            const gzip = [_]Header{ .{ .name = ":status", .value = "200" }, .{ .name = "content-encoding", .value = "gzip" } };
            const id = try wire.request();
            try wire.fields(id, &gzip, false);
            try wire.send(.data, 0, id, "this is not gzip data");
            try wire.flush();
            const got = try wire.until(.rst_stream);
            try testing.expectEqual(id, got.header.stream);
            try wire.fields(try wire.request(), &gzip, true);
            try wire.flush();
            try wire.drain();
        }
    };
    const peer = try Peer(Script).start(.{});
    const connection = try peer.connect(local, .http2);
    const damaged = try connection.start(.{ .url = peer.url("/"), .content_decoding = .{} });
    try testing.expectError(error.ContentCorrupt, readAll(damaged));
    const head_only = try connection.start(.{ .method = "HEAD", .url = peer.url("/"), .content_decoding = .{} });
    try expectBody(head_only, "");
    try testing.expectEqual(null, head_only.decodedCodings());
    damaged.deinit();
    head_only.deinit();
    connection.close();
    try peer.finish();
}

test "cancellation and the time limit interrupt decoding" {
    const Script = struct {
        fn run(_: *@This(), wire: *Wire) !void {
            try wire.open(&.{});
            try wire.fields(try wire.request(), &.{ .{ .name = ":status", .value = "200" }, .{ .name = "content-encoding", .value = "gzip" } }, false);
            try wire.send(.data, flag.end_stream, 1, @embedFile("testdata/zeros.gz"));
            try wire.flush();
            try wire.drain();
        }
    };
    // Every read of the body notices both by itself. This is about one that
    // decodes for long without giving output, where the decoder asks.
    const Read = struct {
        fn run(exchange: *Exchange, wait_ms: i64) anyerror!void {
            _ = exchange.reader().takeByte() catch return exchange.cause().?;
            const check = exchange.decoder.?.check.?;
            try check(&exchange.raw);
            pause(wait_ms) catch io.recancel();
            check(&exchange.raw) catch return exchange.raw_err.?;
        }
    };
    for ([_]bool{ false, true }) |cancels| {
        const peer = try Peer(Script).start(.{});
        const connection = try peer.connect(local, .http2);
        const exchange = try connection.start(.{
            .url = peer.url("/"),
            .content_decoding = .{},
            .total_timeout_ms = if (cancels) 0 else 2_000,
        });
        _ = try exchange.receiveHead();
        // Windows ends a sleep up to one clock tick early, so sleep past the limit.
        var task = try io.concurrent(Read.run, .{ exchange, if (cancels) 60_000 else 2_200 });
        const result = if (cancels) blk: {
            pause(50) catch {};
            break :blk task.cancel(io);
        } else task.await(io);
        const rest = exchange.reader().discardRemaining();
        exchange.deinit();
        connection.close();
        try peer.finish();
        try testing.expectError(if (cancels) error.Canceled else error.TotalTimeout, result);
        try testing.expectError(error.ReadFailed, rest);
    }
}

test "the total limit ends a body whose received data is still being decoded" {
    const Script = struct {
        fn run(_: *@This(), wire: *Wire) !void {
            try wire.open(&.{});
            try wire.fields(try wire.request(), &.{ .{ .name = ":status", .value = "200" }, .{ .name = "content-encoding", .value = "gzip" } }, false);
            try wire.send(.data, flag.end_stream, 1, @embedFile("testdata/zeros.gz"));
            try wire.flush();
            try wire.drain();
        }
    };
    // The first write returns after the limit. Nothing has to be received then.
    const Sink = struct {
        writer: Io.Writer = .{ .vtable = &.{ .drain = drain }, .buffer = &.{} },
        written: usize = 0,

        fn drain(w: *Io.Writer, data: []const []const u8, splat: usize) Io.Writer.Error!usize {
            const self: *@This() = @alignCast(@fieldParentPtr("writer", w));
            const first = self.written == 0;
            const n = Io.Writer.countSplat(data, splat);
            self.written += n;
            if (first) pause(600) catch return error.WriteFailed;
            return n;
        }
    };
    const peer = try Peer(Script).start(.{});
    const connection = try peer.connect(local, .http2);
    const exchange = try connection.start(.{
        .url = peer.url("/"),
        .content_decoding = .{ .max_expansion = 0 },
        .total_timeout_ms = 500,
    });
    var sink: Sink = .{};
    try testing.expectError(error.ReadFailed, exchange.reader().streamRemaining(&sink.writer));
    try testing.expectEqual(error.TotalTimeout, exchange.cause().?);
    try testing.expect(sink.written != 0 and sink.written <= 256 * 1024);
    exchange.deinit();
    connection.close();
    try peer.finish();
}

test "time limits, cancellation and abort end one request at any stage" {
    var resets: std.atomic.Value(u32) = .init(0);
    const peer = try Peer(Silent).start(.{ .resets = &resets });
    const connection = try peer.connect(local, .http2);
    const Stage = enum { interim, head, body, write };
    const Call = struct {
        fn run(exchange: *Exchange, stage: Stage) anyerror!void {
            const part: [200_000]u8 = @splat('u');
            switch (stage) {
                .interim => _ = try exchange.receiveInterim(),
                .head => _ = try exchange.receiveHead(),
                .body => _ = exchange.reader().takeByte() catch return exchange.cause().?,
                .write => try exchange.write(&part),
            }
        }
    };
    const End = enum { read_limit, total_limit, cancel, abort, abort_request };
    var count: u32 = 0;
    {
        errdefer {
            connection.close();
            peer.stop();
        }
        for (std.enums.values(Stage)) |stage| for (std.enums.values(End)) |end| {
            const exchange = try connection.start(.{
                .method = "POST",
                .url = peer.url("/"),
                .body = .{ .stream = null },
                .read_timeout_ms = if (end == .read_limit) 30 else 0,
                .total_timeout_ms = if (end == .total_limit) 100 else 0,
            });
            defer exchange.deinit();
            var task = try io.concurrent(Call.run, .{ exchange, stage });
            const expected = switch (end) {
                .read_limit => if (stage == .write) error.WriteTimeout else error.ReadTimeout,
                .total_limit => error.TotalTimeout,
                .cancel => error.Canceled,
                .abort, .abort_request => error.RequestAborted,
            };
            const got = switch (end) {
                .read_limit, .total_limit => task.await(io),
                else => blk: {
                    try pause(10);
                    switch (end) {
                        .cancel => break :blk task.cancel(io),
                        .abort => exchange.abort(),
                        else => connection.abortRequest(exchange.ticket),
                    }
                    break :blk task.await(io);
                },
            };
            try testing.expectError(expected, got);
            // It stays that way, for every call.
            for (std.enums.values(Stage)) |later| if (later != .body) try testing.expectError(expected, Call.run(exchange, later));
            try testing.expectEqual(.cancel, exchange.resetCode().?);
            count += 1;
        };
        try testing.expect(connection.canServe(peer.url("/"), local));
        for (0..200) |_| {
            if (resets.load(.monotonic) == count) break;
            try pause(10);
        }
        try testing.expectEqual(count, resets.load(.monotonic));
    }
    connection.close();
    try peer.finish();
}

test "a request past its total limit ends while nobody calls, and returns its credit" {
    const peer = try Peer(Bodies).start(.{});
    const connection = try peer.connect(small, .http2);
    var open: [3]*Exchange = undefined;
    // Some complete responses and some stopped ones.
    for (&open) |*exchange| exchange.* = try connection.start(.{ .url = peer.url("/60000"), .total_timeout_ms = 1_500 });
    const filled = waitFor(connection, struct {
        fn hold(conn: *HttpConnection) bool {
            return conn.unread > 65535;
        }
    }.hold);
    // They end by themselves. This waits longer than their limit.
    var returned: anyerror!void = error.TestUnexpectedResult;
    for (0..10) |_| {
        returned = waitFor(connection, struct {
            fn hold(conn: *HttpConnection) bool {
                return conn.unread == 0 and conn.session.?.streams_open == 0;
            }
        }.hold);
        if (returned) break else |_| {}
    }
    // Another one gets all of the window again.
    const other = try connection.start(.{ .url = peer.url("/200000"), .total_timeout_ms = 20_000, .read_timeout_ms = 10_000 });
    const len = bodyLen(other);
    other.deinit();
    var expired: u32 = 0;
    for (open) |exchange| {
        if (exchange.receiveHead()) |_| {} else |err| expired += @intFromBool(err == error.TotalTimeout);
        exchange.deinit();
    }
    connection.close();
    try peer.finish();
    try filled;
    try returned;
    try testing.expectEqual(3, expired);
    try testing.expectEqual(200_000, try len);
}

test "cancellation is noticed while data keeps arriving" {
    const peer = try Peer(Bodies).start(.{});
    const connection = try peer.connect(local, .http2);
    const exchange = try connection.start(.{ .url = peer.url("/4000000000") });
    var task = try io.concurrent(struct {
        fn run(item: *Exchange) anyerror!void {
            _ = item.reader().discardRemaining() catch return item.cause().?;
        }
    }.run, .{exchange});
    try pause(50);
    try testing.expectError(error.Canceled, task.cancel(io));
    exchange.deinit();
    try getBytes(connection, peer.url("/9"), 9);
    connection.close();
    try peer.finish();
}

test "a canceled task gets no more of a body that has arrived" {
    const peer = try Peer(Bodies).start(.{});
    const connection = try peer.connect(local, .http2);
    const exchange = try connection.start(.{ .url = peer.url("/200000") });
    try expectUnread(connection, 199_999, 200_000);
    var task = try io.concurrent(struct {
        fn run(item: *Exchange) anyerror!void {
            pause(60_000) catch io.recancel();
            _ = item.reader().discardRemaining() catch return item.cause().?;
        }
    }.run, .{exchange});
    try testing.expectError(error.Canceled, task.cancel(io));
    exchange.deinit();
    connection.close();
    try peer.finish();
}

test "a connection can close during every call that waits on an exchange" {
    const Script = struct {
        protocol: Protocol,

        /// Sends as much as the call needs to get to its wait, and no more.
        fn run(self: *@This(), wire: *Wire) !void {
            const number = blk: {
                if (self.protocol == .http1) break :blk (try readHttp1Head(wire))["POST /".len];
                try wire.open(&.{});
                _ = try wire.request();
                break :blk wire.head()[std.mem.indexOf(u8, wire.head(), ":path: /").? + ":path: /".len];
            };
            const has_head = number >= '2';
            if (has_head and self.protocol == .http1) {
                try wire.writer.interface.writeAll(if (number == '3')
                    "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 36\r\n\r\n"
                else
                    "HTTP/1.1 200 OK\r\nContent-Length: 36\r\n\r\n");
            } else if (has_head) {
                const head = [_]Header{ .{ .name = ":status", .value = "200" }, .{ .name = "content-encoding", .value = "gzip" } };
                try wire.fields(1, head[0..if (number == '3') 2 else 1], false);
            }
            if (number == '3') {
                const part = @embedFile("testdata/hello.gz")[0..20];
                if (self.protocol == .http1) try wire.writer.interface.writeAll(part) else try wire.send(.data, 0, 1, part);
            }
            try wire.flush();
            // It reads no more, so an upload stops.
            while (true) try pause(1000);
        }
    };
    const Call = enum(u8) { interim = '0', head = '1', body = '2', decoded = '3', write = '4' };
    const Wait = struct {
        fn run(exchange: *Exchange, call: Call) anyerror!void {
            const part: [100_000]u8 = @splat('u');
            switch (call) {
                .interim => _ = try exchange.receiveInterim(),
                .head => _ = try exchange.receiveHead(),
                .body, .decoded => _ = exchange.reader().discardRemaining() catch return exchange.cause().?,
                .write => while (true) try exchange.write(&part),
            }
        }
    };
    for ([_]Protocol{ .http2, .http1 }) |protocol| for (std.enums.values(Call)) |call| {
        const peer = try Peer(Script).start(.{ .protocol = protocol });
        const connection = try peer.connect(local, protocol);
        var url_buffer: [64]u8 = undefined;
        const url = try std.fmt.bufPrint(&url_buffer, "http://127.0.0.1:{d}/{c}", .{ peer.server.socket.address.getPort(), @backingInt(call) });
        const exchange = try connection.start(.{
            .method = "POST",
            .url = url,
            .body = .{ .stream = 1 << 40 },
            .content_decoding = if (call == .decoded) .{} else null,
            .read_timeout_ms = 0,
            .total_timeout_ms = 0,
        });
        var task = try io.concurrent(Wait.run, .{ exchange, call });
        try pause(30);
        connection.close();
        try testing.expectError(error.ConnectionClosed, task.await(io));
        try testing.expectError(error.ConnectionClosed, exchange.finish(&.{}));
        exchange.deinit();
        peer.stop();
    };
}

/// An `Io` in which a call that waits for room comes back only after `gone`.
const LateWaiter = struct {
    var word: ?*const u32 = null;
    var gone: std.atomic.Value(bool) = .init(false);
    var vtable: Io.VTable = undefined;

    fn start() Io {
        @atomicStore(?*const u32, &word, null, .release);
        gone.store(false, .release);
        vtable = testing.io.vtable.*;
        vtable.futexWait = wait;
        return .{ .userdata = testing.io.userdata, .vtable = &vtable };
    }

    fn wait(userdata: ?*anyopaque, ptr: *const u32, expected: u32, timeout: Io.Timeout) Io.Cancelable!void {
        const late = ptr == @atomicLoad(?*const u32, &word, .acquire);
        defer if (late) while (!gone.load(.acquire)) std.Thread.yield() catch {};
        return testing.io.vtable.futexWait(userdata, ptr, expected, timeout);
    }
};

test "a connection can close and go while a request waits to start" {
    const Script = struct {
        fn run(_: *@This(), wire: *Wire) !void {
            try wire.open(&.{.{ .id = .max_concurrent_streams, .value = 0 }});
            try wire.drain();
        }
    };
    const peer = try Peer(Script).start(.{});
    const connection = try http_connection.openAs(LateWaiter.start(), gpa, peer.url("/"), local, .http2);
    try waitFor(connection, knowsSettings);
    @atomicStore(?*const u32, &LateWaiter.word, &connection.vacancy.word.raw, .release);
    var task = try io.concurrent(HttpConnection.start, .{ connection, http_connection.Request{ .url = peer.url("/"), .total_timeout_ms = 20_000 } });
    try waitFor(connection, struct {
        fn hold(conn: *HttpConnection) bool {
            return conn.queue.first != null;
        }
    }.hold);
    connection.close();
    LateWaiter.gone.store(true, .release);
    try testing.expectError(error.RequestNotProcessed, task.await(io));
    try peer.finish();
}

test "a request whose total limit has passed is not sent when a place opens" {
    const Script = struct {
        fn run(_: *@This(), wire: *Wire) !void {
            try wire.open(&.{.{ .id = .max_concurrent_streams, .value = 1 }});
            _ = try wire.request();
            try wire.expectCloseWithoutRequest();
        }
    };
    const peer = try Peer(Script).start(.{});
    const connection = try http_connection.openAs(LateWaiter.start(), gpa, peer.url("/"), local, .http2);
    const first = try connection.start(.{ .url = peer.url("/") });
    try waitFor(connection, knowsSettings);
    // The waiting task is held until its limit has passed and a place is free.
    @atomicStore(?*const u32, &LateWaiter.word, &connection.vacancy.word.raw, .release);
    var task = try io.concurrent(HttpConnection.start, .{ connection, http_connection.Request{ .url = peer.url("/"), .total_timeout_ms = 500 } });
    const queued = waitFor(connection, struct {
        fn hold(conn: *HttpConnection) bool {
            return conn.queue.first != null;
        }
    }.hold);
    const slept = pause(600);
    first.deinit();
    const vacant = waitFor(connection, struct {
        fn hold(conn: *HttpConnection) bool {
            return conn.session.?.streams_open == 0;
        }
    }.hold);
    LateWaiter.gone.store(true, .release);
    const result = task.await(io);
    if (result) |exchange| exchange.deinit() else |_| {}
    // What went out until now comes before the end of the connection.
    try pause(20);
    connection.close();
    try peer.finish();
    try queued;
    try slept;
    try vacant;
    try testing.expectError(error.TotalTimeout, result);
}

test "a request whose total limit passes before the first try is not sent" {
    for ([_]Protocol{ .http2, .http1 }) |protocol| {
        const Script = struct {
            protocol: Protocol,

            fn run(self: *@This(), wire: *Wire) !void {
                if (self.protocol == .http1) return wire.expectClose();
                try wire.open(&.{});
                try wire.expectCloseWithoutRequest();
            }
        };
        const peer = try Peer(Script).start(.{ .protocol = protocol });
        const connection = try peer.connect(local, protocol);
        connection.mutex.lockUncancelable(io);
        var task = try io.concurrent(HttpConnection.start, .{ connection, http_connection.Request{ .url = peer.url("/"), .total_timeout_ms = 300 } });
        const slept = pause(400);
        connection.mutex.unlock(io);
        const result = task.await(io);
        if (result) |exchange| exchange.deinit() else |_| {}
        // Closing with unread settings would reset the connection.
        const settled = if (protocol == .http2) waitFor(connection, knowsSettings) else {};
        try pause(20);
        connection.close();
        try peer.finish();
        try slept;
        try settled;
        try testing.expectError(error.TotalTimeout, result);
    }
}

test "a connection can close before its exchanges" {
    const peer = try Peer(Bodies).start(.{});
    const connection = try peer.connect(local, .http2);
    const done = try connection.start(.{ .url = peer.url("/5") });
    _ = try done.receiveHead();
    while (!done.response_done) try pause(1);
    const open = try connection.start(.{ .url = peer.url("/4000000000") });
    _ = try open.receiveHead();
    var waiting = try io.concurrent(struct {
        fn run(item: *Exchange) anyerror!void {
            const part: [200_000]u8 = @splat('u');
            while (true) try item.write(&part);
        }
    }.run, .{try connection.start(.{ .method = "POST", .url = peer.url("/1"), .body = .{ .stream = null } })});
    const third: *Exchange = @fieldParentPtr("node", connection.exchanges.last.?);
    try pause(20);
    connection.close();
    try testing.expectError(error.ConnectionClosed, waiting.await(io));
    try expectBody(done, "bbbbb");
    try testing.expectError(error.ConnectionClosed, readAll(open));
    done.deinit();
    open.abort();
    open.deinit();
    third.deinit();
    try peer.finish();
}

test "an exchange can go while its body is being sent" {
    const Script = struct {
        fn run(_: *@This(), wire: *Wire) !void {
            try wire.open(&.{.{ .id = .initial_window_size, .value = 1 << 30 }});
            var raw: [frame.window_update_len]u8 = undefined;
            frame.writeWindowUpdate(0, 1 << 30, &raw);
            try wire.writer.interface.writeAll(&raw);
            try wire.flush();
            while (true) {
                // The close may cut the last frame.
                const got = wire.next() catch |err| return if (err == error.EndOfStream) {} else err;
                if (got.header.type != .data) continue;
                for (got.payload) |byte| try testing.expectEqual('u', byte);
            }
        }
    };
    const peer = try Peer(Script).start(.{});
    const connection = try peer.connect(local, .http2);
    for (0..200) |round| {
        const body = try gpa.alloc(u8, 1 << 20);
        @memset(body, 'u');
        const exchange = try connection.start(.{ .method = "POST", .url = peer.url("/"), .body = .{ .bytes = body } });
        if (round % 4 != 0) try io.sleep(.fromMicroseconds(@intCast(round * 5)), .awake);
        exchange.deinit();
        // Bytes read after this would not be `u`.
        @memset(body, 0);
        gpa.free(body);
    }
    connection.close();
    try peer.finish();
}

test "abortRequest may meet deinit" {
    const peer = try Peer(Bodies).start(.{});
    const connection = try peer.connect(small, .http2);
    for (0..300) |round| {
        const exchange = try connection.start(.{ .url = peer.url("/100000") });
        var task = try io.concurrent(HttpConnection.abortRequest, .{ connection, exchange.ticket });
        if (round % 3 == 0) _ = exchange.receiveHead() catch {};
        exchange.deinit();
        task.await(io);
        // Its number does not come back.
        connection.abortRequest(@fromBackingInt(@as(u64, round + 1)));
    }
    try testing.expectEqual(0, connection.unread);
    const exchange = try connection.start(.{ .url = peer.url("/9") });
    for (0..300) |number| connection.abortRequest(@fromBackingInt(@as(u64, number + 1)));
    try expectBody(exchange, "bbbbbbbbb");
    exchange.deinit();
    connection.close();
    try peer.finish();
}

/// Accepts and then does nothing, for clients that wait for a handshake.
const Stalled = struct {
    fn run(_: *Stalled, wire: *Wire) !void {
        try wire.drain();
    }
};

test "open ends by its own limit or cancellation and closes the socket" {
    for ([_]bool{ false, true }) |cancels| {
        const peer = try Peer(Stalled).start(.{});
        var roots: root.FetchRoots = .{ .gpa = gpa, .bundle = .empty };
        var options = local;
        options.trust = .{ .roots = &roots };
        if (!cancels) options.connect_timeout_ms = 50;
        var url_buffer: [64]u8 = undefined;
        const url = try std.fmt.bufPrint(&url_buffer, "https://127.0.0.1:{d}/", .{peer.server.socket.address.getPort()});
        var task = try io.concurrent(HttpConnection.open, .{ io, gpa, url, options });
        if (cancels) {
            try pause(50);
            try testing.expectError(error.Canceled, task.cancel(io));
        } else try testing.expectError(error.ConnectTimeout, task.await(io));
        // The script ends only when the client closes.
        try peer.finish();
    }
}

/// An `Io` that starts only so many tasks.
const FewTasks = struct {
    var left: std.atomic.Value(i32) = .init(0);
    var writing: std.atomic.Value(bool) = .init(false);
    var vtable: Io.VTable = undefined;

    fn start(tasks: i32) Io {
        left.store(tasks, .monotonic);
        vtable = testing.io.vtable.*;
        vtable.concurrent = concurrent;
        if (tasks == 2) vtable.operate = operate;
        return .{ .userdata = testing.io.userdata, .vtable = &vtable };
    }

    fn concurrent(
        userdata: ?*anyopaque,
        result_len: usize,
        result_alignment: std.mem.Alignment,
        context: []const u8,
        context_alignment: std.mem.Alignment,
        run: *const fn (*const anyopaque, *anyopaque) void,
    ) Io.ConcurrentError!*Io.AnyFuture {
        if (left.fetchSub(1, .monotonic) <= 0) {
            // The writing task is in the middle of a write by now.
            if (vtable.operate == operate) while (!writing.load(.acquire)) std.Thread.yield() catch {};
            return error.ConcurrencyUnavailable;
        }
        return testing.io.vtable.concurrent(userdata, result_len, result_alignment, context, context_alignment, run);
    }

    /// A write goes on until it is canceled, which it reports as its own error.
    fn operate(userdata: ?*anyopaque, operation: Io.Operation) Io.Cancelable!Io.Operation.Result {
        if (operation != .net_write) return testing.io.vtable.operate(userdata, operation);
        writing.store(true, .release);
        while (true) {
            try testing.io.vtable.checkCancel(userdata);
            std.Thread.yield() catch {};
        }
    }
};

test "open fails cleanly when a task cannot start" {
    for (0..4) |tasks| {
        const peer = try Peer(Stalled).start(.{});
        const result = http_connection.openAs(FewTasks.start(@intCast(tasks)), gpa, peer.url("/"), local, .http2);
        if (tasks < 3) {
            try testing.expectError(error.ConcurrencyUnavailable, result);
        } else (try result).close();
        // Without the first task there was no connection.
        if (tasks == 0) peer.stop() else try peer.finish();
    }
}

/// An `Io` whose first task starts when somebody waits. That wait ends with
/// `Canceled`, but only when what it waited for has happened.
const LateCancel = struct {
    var used: bool = false;
    var held: ?*const fn (*const anyopaque, *anyopaque) void = null;
    var vtable: Io.VTable = undefined;

    fn start() Io {
        used = false;
        held = null;
        vtable = testing.io.vtable.*;
        vtable.concurrent = concurrent;
        vtable.futexWait = wait;
        return .{ .userdata = testing.io.userdata, .vtable = &vtable };
    }

    fn concurrent(
        userdata: ?*anyopaque,
        result_len: usize,
        result_alignment: std.mem.Alignment,
        context: []const u8,
        context_alignment: std.mem.Alignment,
        run: *const fn (*const anyopaque, *anyopaque) void,
    ) Io.ConcurrentError!*Io.AnyFuture {
        const is_first = held == null;
        if (is_first) held = run;
        return testing.io.vtable.concurrent(userdata, result_len, result_alignment, context, context_alignment, if (is_first) hold else run);
    }

    fn hold(context: *const anyopaque, result: *anyopaque) void {
        while (!@atomicLoad(bool, &used, .monotonic)) std.Thread.yield() catch {};
        held.?(context, result);
    }

    fn wait(userdata: ?*anyopaque, ptr: *const u32, expected: u32, timeout: Io.Timeout) Io.Cancelable!void {
        if (@atomicRmw(bool, &used, .Xchg, true, .monotonic)) return testing.io.vtable.futexWait(userdata, ptr, expected, timeout);
        while (@atomicLoad(u32, ptr, .acquire) == expected) testing.io.vtable.futexWaitUncancelable(userdata, ptr, expected);
        return error.Canceled;
    }
};

test "open closes a connection that was ready just when it was canceled" {
    const peer = try Peer(Stalled).start(.{});
    try testing.expectError(error.Canceled, http_connection.openAs(LateCancel.start(), gpa, peer.url("/"), local, .http2));
    // The script ends only when the client closes.
    try peer.finish();
}

/// Fails from the `limit`th allocation on.
const Failing = struct {
    limit: usize,
    count: std.atomic.Value(usize) = .init(0),

    fn allocator(self: *Failing) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }

    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
        const self: *Failing = @ptrCast(@alignCast(ctx));
        if (self.count.fetchAdd(1, .monotonic) >= self.limit) return null;
        return gpa.rawAlloc(len, alignment, ra);
    }

    fn resize(_: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ra: usize) bool {
        return gpa.rawResize(memory, alignment, new_len, ra);
    }

    fn remap(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) ?[*]u8 {
        return null;
    }

    fn free(_: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ra: usize) void {
        gpa.rawFree(memory, alignment, ra);
    }
};

test "running out of memory fails the call or the request, and leaks nothing" {
    const Try = struct {
        fn run(allocator: std.mem.Allocator, url: []const u8, protocol: Protocol) !void {
            const connection = try http_connection.openAs(io, allocator, url, local, protocol);
            defer connection.close();
            // A request that had not been sent reports only that.
            exchangeOn(connection, url) catch |err|
                return if (err == error.RequestNotProcessed) connection.failureCause().? else err;
        }

        fn exchangeOn(connection: *HttpConnection, url: []const u8) !void {
            const exchange = try connection.start(.{ .method = "POST", .url = url, .body = .{ .stream = 3 }, .content_decoding = .{}, .read_timeout_ms = 5_000 });
            defer exchange.deinit();
            try exchange.write("abc");
            try exchange.finish(&.{});
            const body = try readAll(exchange);
            defer gpa.free(body);
            try testing.expectEqual(70_000, body.len);
        }
    };
    const Http1 = struct {
        fn run(_: *@This(), wire: *Wire) !void {
            _ = readHttp1Head(wire) catch return;
            // An answer before the end of the upload would stop it.
            _ = wire.reader.interface.take(3) catch return;
            wire.writer.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 70000\r\n\r\n" ++ @as([70_000]u8, @splat('b'))) catch return;
            wire.flush() catch return;
            try wire.drain();
        }
    };
    inline for (.{ Bodies, Http1 }) |Script| {
        var limit: usize = 0;
        while (true) : (limit += 1) {
            const peer = try Peer(Script).start(.{});
            var failing: Failing = .{ .limit = limit };
            const result = Try.run(failing.allocator(), peer.url("/70000"), if (Script == Bodies) .http2 else .http1);
            // The client may not have connected.
            peer.stop();
            result catch |err| {
                if (err != error.OutOfMemory and err != error.ConnectionClosed) return err;
                try testing.expect(limit < 200);
                continue;
            };
            break;
        }
        try testing.expect(limit > 10);
    }
}

test "a flood of frames that need answers ends the connection" {
    const Script = struct {
        fn run(_: *@This(), wire: *Wire) !void {
            try wire.open(&.{});
            _ = try wire.request();
            // From here on it reads nothing, so the answers pile up.
            for (0..200_000) |_| wire.send(.ping, 0, 0, "pingpong") catch return;
            return error.FloodAccepted;
        }
    };
    const peer = try Peer(Script).start(.{});
    const connection = try peer.connect(local, .http2);
    const exchange = try connection.start(.{ .url = peer.url("/"), .read_timeout_ms = 20_000 });
    if (exchange.receiveHead()) |_| return error.FloodAccepted else |err| {
        try testing.expectEqual(error.Http2ProtocolError, err);
    }
    exchange.deinit();
    connection.close();
    try peer.finish();
}

fn readHttp1Head(wire: *Wire) ![]const u8 {
    var seen: usize = 1;
    while (true) {
        const bytes = try wire.reader.interface.peekGreedy(seen);
        if (std.mem.indexOf(u8, bytes, "\r\n\r\n")) |end| {
            wire.reader.interface.toss(end + 4);
            return bytes[0 .. end + 4];
        }
        seen = bytes.len + 1;
    }
}

test "HTTP/1.1 carries one request after the other" {
    const Script = struct {
        fn run(_: *@This(), wire: *Wire) !void {
            const out = &wire.writer.interface;
            var expected: [256]u8 = undefined;
            try testing.expectEqualStrings(try std.fmt.bufPrint(&expected, "GET /1 HTTP/1.1\r\nHost: 127.0.0.1:{d}\r\n" ++
                "Connection: keep-alive\r\nX-Case: Kept\r\n\r\n", .{wire.port}), try readHttp1Head(wire));
            // The next request must not come before this response is complete.
            try testing.expectEqual(0, wire.reader.interface.bufferedLen());
            try out.writeAll("HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nVary: *\r\n\r\n5\r\n");
            try wire.flush();
            try pause(30);
            try testing.expectEqual(0, wire.reader.interface.bufferedLen());
            try out.writeAll("hello\r\n0\r\n\r\n");
            try wire.flush();
            _ = try readHttp1Head(wire);
            try testing.expectEqualStrings("body", try wire.reader.interface.take(4));
            try out.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ntwo");
            try wire.flush();
            _ = try readHttp1Head(wire);
            try out.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 9\r\nConnection: close\r\n\r\n");
            try wire.flush();
            try wire.expectClose();
        }
    };
    const peer = try Peer(Script).start(.{});
    const connection = try peer.connect(local, .http1);
    const first = try connection.start(.{ .url = peer.url("/1"), .headers = &.{.{ .name = "X-Case", .value = "Kept" }} });
    try testing.expectEqual(0, connection.vacancies());
    try testing.expectEqual(103, (try first.receiveInterim()).?.status);
    try testing.expectEqualStrings("*", (try first.receiveHead()).get("vary").?);
    const second = try connection.start(.{ .method = "POST", .url = peer.url("/2"), .body = .{ .stream = 4 } });
    try expectBody(first, "hello");
    try testing.expectError(error.TrailersUnsupported, second.finish(&.{.{ .name = "a", .value = "b" }}));
    try second.write("body");
    // The server may answer before the caller has said that this was all.
    try expectBody(second, "two");
    try second.finish(&.{});
    try testing.expectError(error.UploadFinished, second.finish(&.{}));
    try testing.expectError(error.LengthRequired, connection.start(.{ .url = peer.url("/"), .body = .{ .stream = null } }));
    const third = try connection.start(.{ .method = "HEAD", .url = peer.url("/3") });
    try expectBody(third, "");
    try testing.expectEqual(200, (try third.receiveHead()).status);
    for ([_]*Exchange{ first, second, third }) |exchange| exchange.deinit();
    if (connection.start(.{ .url = peer.url("/4") })) |_| return error.UsedAfterClose else |err| {
        try testing.expectEqual(error.RequestNotProcessed, err);
    }
    connection.close();
    try peer.finish();
}

test "HTTP/1.1 fails closed on early, extra and cut-off responses" {
    const Script = struct {
        bytes: []const u8,
        early: bool = false,

        fn run(self: *@This(), wire: *Wire) !void {
            if (!self.early) _ = try readHttp1Head(wire);
            try wire.writer.interface.writeAll(self.bytes);
            try wire.flush();
            if (self.early) try wire.drain();
        }
    };
    const Case = struct { anyerror, Script };
    for ([_]Case{
        .{ error.UnexpectedResponseBytes, .{ .bytes = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", .early = true } },
        .{ error.UnexpectedResponseBytes, .{ .bytes = "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nabc" } },
        .{ error.ConnectionClosed, .{ .bytes = "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc" } },
        .{ error.ConnectionClosed, .{ .bytes = "HTTP/1.1 200" } },
        .{ error.InvalidResponse, .{ .bytes = "HTTP/1.1 101 Switching Protocols\r\n\r\n" } },
        .{ error.InvalidStatusLine, .{ .bytes = "nonsense\r\n\r\n" } },
    }) |case| {
        const peer = try Peer(Script).start(case[1]);
        const connection = try peer.connect(local, .http1);
        if (case[1].early) try pause(50);
        if (connection.start(.{ .url = peer.url("/") })) |exchange| {
            defer exchange.deinit();
            try testing.expectError(case[0], readAll(exchange));
        } else |err| {
            try testing.expect(case[1].early);
            try testing.expectEqual(error.RequestNotProcessed, err);
            try testing.expectEqual(case[0], connection.failure.?);
        }
        connection.close();
        try peer.finish();
    }
}

/// An `Io` that delays the reading task after it made way for a request, so that
/// the request is sent before the task goes on.
const SlowReader = struct {
    var connection: ?*HttpConnection = null;
    /// The reading task, once it made way.
    var held: std.atomic.Value(std.Thread.Id) = .init(0);
    var vtable: Io.VTable = undefined;

    fn start() Io {
        connection = null;
        held.store(0, .release);
        vtable = testing.io.vtable.*;
        vtable.futexWake = wake;
        return .{ .userdata = testing.io.userdata, .vtable = &vtable };
    }

    fn wake(userdata: ?*anyopaque, ptr: *const u32, count: u32) void {
        testing.io.vtable.futexWake(userdata, ptr, count);
        const conn = @atomicLoad(?*HttpConnection, &connection, .acquire) orelse return;
        if (ptr == &conn.vacancy.word.raw) {
            // This task holds the mutex, so the waiting request comes to it.
            if (conn.queue.first == null) return;
            held.store(std.Thread.getCurrentId(), .release);
            for (0..500) |_| {
                if (@atomicLoad(@TypeOf(conn.mutex.state.raw), &conn.mutex.state.raw, .monotonic) == .contended) break;
                pause(2) catch {};
            }
        } else if (@intFromPtr(ptr) == @intFromPtr(&conn.mutex.state.raw) and held.load(.acquire) == std.Thread.getCurrentId()) {
            held.store(0, .release);
            for (0..500) |_| {
                {
                    conn.mutex.lockUncancelable(testing.io);
                    defer conn.mutex.unlock(testing.io);
                    if (conn.failure != null) return;
                    if (conn.current) |exchange| if (exchange.head_sent != 0) return;
                }
                pause(2) catch {};
            }
        }
    }

    /// Returns how the second of two requests ends, when more bytes follow the
    /// response to the first.
    fn second(peer: anytype, conn: *HttpConnection, url: []const u8, first_len: usize) !anyerror![]u8 {
        const first = try conn.start(.{ .url = url });
        var task = try io.concurrent(struct {
            fn run(owner: *HttpConnection, target: []const u8) anyerror![]u8 {
                const exchange = try owner.start(.{ .url = target, .total_timeout_ms = 2_000 });
                defer exchange.deinit();
                return readAll(exchange);
            }
        }.run, .{ conn, url });
        try waitFor(conn, struct {
            fn hold(owner: *HttpConnection) bool {
                return owner.queue.first != null;
            }
        }.hold);
        @atomicStore(?*HttpConnection, &connection, conn, .release);
        peer.script.gate.set(io);
        const len = bodyLen(first);
        const result = task.await(io);
        @atomicStore(?*HttpConnection, &connection, null, .release);
        first.deinit();
        try testing.expectEqual(first_len, try len);
        return result;
    }

    fn expectNotProcessed(conn: *HttpConnection, result: anyerror![]u8) !void {
        const cause = conn.failureCause();
        conn.close();
        if (result) |body| {
            defer gpa.free(body);
            std.debug.print("the next request got: {s}\n", .{body});
            return error.TestUnexpectedResult;
        } else |err| try testing.expectEqual(error.RequestNotProcessed, err);
        try testing.expectEqual(error.UnexpectedResponseBytes, cause.?);
    }
};

test "HTTP/1.1 bytes after a response do not answer the next request" {
    const Script = struct {
        gate: Io.Event = .unset,

        fn run(self: *@This(), wire: *Wire) !void {
            _ = try readHttp1Head(wire);
            try self.gate.wait(io);
            try wire.writer.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 20000\r\n\r\n" ++ @as([20000]u8, @splat('b')) ++
                "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nwrong");
            try wire.flush();
            try wire.drain();
        }
    };
    const peer = try Peer(Script).start(.{});
    const connection = try http_connection.openAs(SlowReader.start(), gpa, peer.url("/"), local, .http1);
    const result = try SlowReader.second(peer, connection, peer.url("/"), 20000);
    const checked = SlowReader.expectNotProcessed(connection, result);
    try peer.finish();
    try checked;
}

test "HTTP/1.1 bytes that come before a request is sent do not answer it" {
    const Script = struct {
        gate: *Io.Event,

        fn run(self: *@This(), wire: *Wire) !void {
            try self.gate.wait(io);
            try wire.writer.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nearly");
            try wire.flush();
            try wire.drain();
        }
    };
    // The task that notices them first is the reading or the writing one.
    for ([_]bool{ false, true }) |writer_first| {
        var gate: Io.Event = .unset;
        const peer = try Peer(Script).start(.{ .gate = &gate });
        const connection = try http_connection.openAs(HeldReader.start(), gpa, peer.url("/"), local, .http1);
        try LostWakes.hold(connection);
        const exchange = try connection.start(.{ .url = peer.url("/"), .read_timeout_ms = 2_000 });
        if (writer_first) {
            connection.mutex.lockUncancelable(io);
            @atomicStore(?*const u32, &HeldReader.word, @ptrCast(&connection.mutex.state.raw), .release);
        }
        gate.set(io);
        if (writer_first) {
            const held = HeldReader.waitUntilHeld();
            connection.mutex.unlock(io);
            try held;
            LostWakes.release(connection);
            try pause(30);
            HeldReader.release();
        }
        const result = readAll(exchange);
        LostWakes.release(connection);
        exchange.deinit();
        const cause = connection.failureCause();
        connection.close();
        try peer.finish();
        if (result) |body| {
            gpa.free(body);
            return error.TestUnexpectedResult;
        } else |err| try testing.expectEqual(error.RequestNotProcessed, err);
        try testing.expectEqual(error.UnexpectedResponseBytes, cause.?);
    }
}

/// `LostWakes` that can also hold the first task that waits for a mutex.
const HeldReader = struct {
    var word: ?*const u32 = null;
    var held: std.atomic.Value(bool) = .init(false);

    fn start() Io {
        @atomicStore(?*const u32, &word, null, .release);
        held.store(false, .release);
        const the_io = LostWakes.start();
        LostWakes.vtable.futexWaitUncancelable = wait;
        return the_io;
    }

    fn wait(userdata: ?*anyopaque, ptr: *const u32, expected: u32) void {
        if (ptr != @atomicLoad(?*const u32, &word, .acquire) or held.swap(true, .acq_rel))
            return testing.io.vtable.futexWaitUncancelable(userdata, ptr, expected);
        while (@atomicLoad(?*const u32, &word, .acquire) != null) std.Thread.yield() catch {};
    }

    fn waitUntilHeld() !void {
        for (0..1000) |_| {
            if (held.load(.acquire)) return;
            try pause(2);
        }
        return error.TestUnexpectedResult;
    }

    fn release() void {
        @atomicStore(?*const u32, &word, null, .release);
    }
};

test "HTTP/1.1 stops an upload that the server has already answered" {
    const Script = struct {
        fn run(_: *@This(), wire: *Wire) !void {
            _ = try readHttp1Head(wire);
            try testing.expectEqualStrings("12345", try wire.reader.interface.take(5));
            try wire.writer.interface.writeAll("HTTP/1.1 413 Content Too Large\r\nContent-Length: 2\r\n\r\nno");
            try wire.flush();
            try wire.drain();
        }
    };
    const peer = try Peer(Script).start(.{});
    const connection = try peer.connect(local, .http1);
    const exchange = try connection.start(.{ .method = "POST", .url = peer.url("/"), .body = .{ .stream = 10 } });
    try exchange.write("12345");
    try expectBody(exchange, "no");
    try testing.expectError(error.UploadStopped, exchange.write("67890"));
    try testing.expectError(error.UploadStopped, exchange.finish(&.{}));
    try testing.expect(!connection.canServe(peer.url("/"), local));
    exchange.deinit();
    connection.close();
    try peer.finish();
}

test "a slow HTTP/1.1 reader holds one stream window, and giving up ends the connection" {
    const Script = struct {
        fn run(_: *@This(), wire: *Wire) !void {
            _ = try readHttp1Head(wire);
            const out = &wire.writer.interface;
            out.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 4000000\r\n\r\n") catch return;
            for (0..40) |_| out.writeAll(&@as([100_000]u8, @splat('b'))) catch return;
            wire.flush() catch return;
            try wire.drain();
        }
    };
    for ([_]bool{ false, true }) |gives_up| {
        const peer = try Peer(Script).start(.{});
        const connection = try peer.connect(small, .http1);
        const exchange = try connection.start(.{ .url = peer.url("/") });
        _ = try exchange.receiveHead();
        try expectUnread(connection, 65534, 65535);
        if (!gives_up) {
            const body = try readAll(exchange);
            defer gpa.free(body);
            try testing.expectEqual(4_000_000, body.len);
        }
        exchange.deinit();
        try testing.expectEqual(!gives_up, connection.canServe(peer.url("/"), small));
        connection.close();
        try peer.finish();
    }
}

test "HTTP/1.1 holds as much of a response as the configured window" {
    const Script = struct {
        fn run(_: *@This(), wire: *Wire) !void {
            _ = try readHttp1Head(wire);
            const out = &wire.writer.interface;
            try out.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 200000\r\n\r\n");
            for (0..2) |_| try out.writeAll(&@as([100_000]u8, @splat('b')));
            try wire.flush();
            try wire.drain();
        }
    };
    // The caller's settings may go once the connection is open.
    var settings = [_]http_connection.Http2Options.Setting{ .{ .id = .enable_push, .value = 0 }, .{ .id = .initial_window_size, .value = 30_000 } };
    var configured = local;
    configured.http2 = .{ .settings = &settings };
    var plain = local;
    plain.http2 = null;
    for ([_]Options{ local, plain, configured }, [_]usize{ 200_000, 200_000, 30_000 }) |options, held| {
        const peer = try Peer(Script).start(.{});
        const connection = try peer.connect(options, .http1);
        if (held == 30_000) @memset(&settings, .{ .id = .enable_push, .value = 0 });
        const exchange = try connection.start(.{ .url = peer.url("/") });
        try expectUnread(connection, held - 1, held);
        try testing.expectEqual(200_000, try bodyLen(exchange));
        exchange.deinit();
        connection.close();
        try peer.finish();
    }
}

/// Notices when the task that reads HTTP/1.1 frees its buffer for heads, which
/// it does at its end.
const HeadBuffer = struct {
    var freed: std.atomic.Value(bool) = .init(false);
    const vtable: std.mem.Allocator.VTable = .{ .alloc = alloc, .resize = resize, .remap = remap, .free = free };

    fn alloc(_: *anyopaque, len: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
        return gpa.rawAlloc(len, alignment, ra);
    }
    fn resize(_: *anyopaque, memory: []u8, alignment: std.mem.Alignment, len: usize, ra: usize) bool {
        return gpa.rawResize(memory, alignment, len, ra);
    }
    fn remap(_: *anyopaque, memory: []u8, alignment: std.mem.Alignment, len: usize, ra: usize) ?[*]u8 {
        return gpa.rawRemap(memory, alignment, len, ra);
    }
    fn free(_: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ra: usize) void {
        if (memory.len == http_wire.header_bytes_max) freed.store(true, .release);
        gpa.rawFree(memory, alignment, ra);
    }
};

test "HTTP/1.1 reads no more after too many interim responses" {
    const Script = struct {
        fn run(_: *@This(), wire: *Wire) !void {
            _ = try readHttp1Head(wire);
            for (0..http_connection.interim_max + 1) |_| try wire.writer.interface.writeAll("HTTP/1.1 100 Continue\r\n\r\n");
            try wire.flush();
            try wire.drain();
        }
    };
    HeadBuffer.freed.store(false, .release);
    const allocator: std.mem.Allocator = .{ .ptr = undefined, .vtable = &HeadBuffer.vtable };
    const peer = try Peer(Script).start(.{});
    const connection = try http_connection.openAs(io, allocator, peer.url("/"), local, .http1);
    const exchange = try connection.start(.{ .url = peer.url("/") });
    try testing.expectError(error.TooManyInterimResponses, readAll(exchange));
    const ended = waitFor(connection, struct {
        fn hold(_: *HttpConnection) bool {
            return HeadBuffer.freed.load(.acquire);
        }
    }.hold);
    exchange.deinit();
    connection.close();
    try peer.finish();
    try ended;
}

test "unread HTTP/1.1 responses stay within the memory limit together" {
    const Script = struct {
        fn run(_: *@This(), wire: *Wire) !void {
            while (true) {
                _ = readHttp1Head(wire) catch return;
                try wire.writer.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 65535\r\n\r\n" ++ @as([65535]u8, @splat('b')));
                try wire.flush();
            }
        }
    };
    var plain = local;
    plain.http2 = null;
    plain.buffered_bytes_max = 2 * 65535;
    for ([_]Options{ small, plain }) |options| {
        const peer = try Peer(Script).start(.{});
        const connection = try peer.connect(options, .http1);
        const result = expectSharedLimit(connection, peer.url("/"));
        connection.close();
        try peer.finish();
        try result;
    }
}

fn expectSharedLimit(connection: *HttpConnection, url: []const u8) !void {
    var open: [4]*Exchange = undefined;
    for (open[0..3]) |*exchange| exchange.* = try connection.start(.{ .url = url, .total_timeout_ms = 10_000 });
    _ = try open[2].receiveHead();
    try expectUnread(connection, 2 * 65535 - 1, 2 * 65535);
    // The next one gets through when an earlier one is read, and when it is
    // given up.
    try testing.expectEqual(65535, try bodyLen(open[0]));
    open[3] = try connection.start(.{ .url = url, .total_timeout_ms = 2_000 });
    _ = try open[3].receiveHead();
    try expectUnread(connection, 2 * 65535 - 1, 2 * 65535);
    open[1].deinit();
    try waitFor(connection, struct {
        fn hold(conn: *HttpConnection) bool {
            return conn.current == null;
        }
    }.hold);
    try testing.expectEqual(65535, try bodyLen(open[2]));
    try testing.expectEqual(65535, try bodyLen(open[3]));
    for ([_]usize{ 0, 2, 3 }) |index| open[index].deinit();
}

// TLS, where the profile has a server for it.

const Tls = struct {
    ca: pki.x509.KeyCertPair,
    leaf: pki.x509.KeyCertPair,
    ctx: *anyopaque,
    roots: root.FetchRoots,

    fn init(self: *Tls, protocols: [:0]const u8) !void {
        self.ca = try pki.x509.generateCa("http-connection-ca", null, 1, 3600);
        self.leaf = try pki.x509.issueLeaf(&self.ca, "localhost", "DNS:localhost", .server_auth, 100, 3600);
        self.ctx = try tls.ctx.createServerCtx(.{});
        const ctx: *c.SSL_CTX = @ptrCast(@alignCast(self.ctx));
        try testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_certificate(ctx, @ptrCast(@alignCast(self.leaf.cert))));
        try testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_PrivateKey(ctx, @ptrCast(@alignCast(self.leaf.pkey))));
        c.SSL_CTX_set_alpn_select_cb(ctx, select, @ptrCast(@constCast(protocols.ptr)));

        var der: ?[*]u8 = null;
        const len = c.i2d_X509(@ptrCast(@alignCast(self.ca.cert)), &der);
        if (len <= 0) return error.CertEncodeFailed;
        defer c.OPENSSL_free(der);
        var bundle: std.crypto.Certificate.Bundle = .empty;
        errdefer bundle.deinit(gpa);
        try bundle.bytes.appendSlice(gpa, der.?[0..@intCast(len)]);
        try bundle.parseCert(gpa, 0, Io.Clock.real.now(io).toSeconds());
        self.roots = try .only(gpa, bundle);
    }

    fn deinit(self: *Tls) void {
        self.roots.deinit();
        tls.ctx.freeCtx(self.ctx);
        self.leaf.deinit();
        self.ca.deinit();
    }

    /// Chooses the server's protocol if it is offered, and none otherwise. An
    /// empty one stands for a server without ALPN.
    fn select(_: ?*c.SSL, out: [*c][*c]const u8, out_len: [*c]u8, in: [*c]const u8, in_len: c_uint, arg: ?*anyopaque) callconv(.c) c_int {
        const wanted = std.mem.span(@as([*:0]const u8, @ptrCast(arg.?)));
        var rest = in[0..in_len];
        while (rest.len != 0) {
            const name = rest[1..][0..rest[0]];
            if (std.mem.eql(u8, name, wanted)) {
                out.* = name.ptr;
                out_len.* = @intCast(name.len);
                return c.SSL_TLSEXT_ERR_OK;
            }
            rest = rest[1 + name.len ..];
        }
        return c.SSL_TLSEXT_ERR_NOACK;
    }
};

const has_tls_server = build_options.enable_tls and builtin.os.tag == .linux;

test "HTTP/2 is spoken only when the server chooses it" {
    if (comptime !has_tls_server) return;
    const Script = struct {
        ctx: *anyopaque,

        fn run(self: *@This(), wire: *Wire) !void {
            const ssl = c.SSL_new(@ptrCast(@alignCast(self.ctx))) orelse return error.OutOfMemory;
            defer c.SSL_free(ssl);
            _ = c.SSL_set_fd(ssl, @intCast(wire.stream.socket.handle));
            if (c.SSL_accept(ssl) != 1) return error.HandshakeFailed;
            var request: [1024]u8 = undefined;
            var len: usize = 0;
            try more(ssl, &request, &len);
            if (std.mem.startsWith(u8, &request, "PRI ")) {
                // The answer may not come before the request.
                var at: usize = frame.client_preface.len;
                while (true) {
                    while (len < at + frame.header_len) try more(ssl, &request, &len);
                    const header: frame.Header = .parse(request[at..][0..frame.header_len]);
                    if (header.type == .headers) break;
                    at += frame.header_len + header.len;
                }
                const reply = "\x00\x00\x00\x04\x00\x00\x00\x00\x00" ++ "\x00\x00\x01\x01\x05\x00\x00\x00\x01\x89";
                _ = c.SSL_write(ssl, reply, reply.len);
            } else {
                const reply = "HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n";
                _ = c.SSL_write(ssl, reply, reply.len);
            }
            while (c.SSL_read(ssl, &request, request.len) > 0) {}
        }

        fn more(ssl: *c.SSL, buffer: []u8, len: *usize) !void {
            const n = c.SSL_read(ssl, buffer[len.*..].ptr, @intCast(buffer.len - len.*));
            if (n <= 0) return error.EndOfStream;
            len.* += @intCast(n);
        }
    };
    const Case = struct { [:0]const u8, bool, Protocol, u16 };
    for ([_]Case{
        .{ "h2", true, .http2, 204 },
        .{ "h2", false, .http1, 201 },
        .{ "http/1.1", true, .http1, 201 },
        .{ "", true, .http1, 201 },
    }) |case| {
        var server: Tls = undefined;
        try server.init(case[0]);
        defer server.deinit();
        const peer = try Peer(Script).start(.{ .ctx = server.ctx });
        var url_buffer: [64]u8 = undefined;
        const url = try std.fmt.bufPrint(&url_buffer, "https://localhost:{d}/", .{peer.server.socket.address.getPort()});
        var options = local;
        options.trust = .{ .roots = &server.roots };
        if (!case[1]) options.http2 = null;
        const connection = try HttpConnection.open(io, gpa, url, options);
        try testing.expectEqual(case[2], connection.protocol);
        const exchange = try connection.start(.{ .url = url });
        try testing.expectEqual(case[3], (try exchange.receiveHead()).status);
        exchange.deinit();
        connection.close();
        try peer.finish();
    }
}

test "a TLS record after a response does not answer the next request" {
    if (comptime !has_tls_server) return;
    const Script = struct {
        ctx: *anyopaque,
        gate: Io.Event = .unset,

        fn run(self: *@This(), wire: *Wire) !void {
            const ssl = c.SSL_new(@ptrCast(@alignCast(self.ctx))) orelse return error.OutOfMemory;
            defer c.SSL_free(ssl);
            const socket = wire.stream.socket.handle;
            _ = c.SSL_set_fd(ssl, @intCast(socket));
            if (c.SSL_accept(ssl) != 1) return error.HandshakeFailed;
            var request: [1024]u8 = undefined;
            if (c.SSL_read(ssl, &request, request.len) <= 0) return error.EndOfStream;
            try self.gate.wait(io);
            // Both records leave in one segment.
            const linux = std.os.linux;
            for ([_]u32{ 1, 0 }) |cork| {
                if (cork == 0) for ([_][]const u8{
                    "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst",
                    "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nwrong",
                }) |reply| {
                    if (c.SSL_write(ssl, reply.ptr, @intCast(reply.len)) <= 0) return error.WriteFailed;
                };
                try std.posix.setsockopt(socket, linux.IPPROTO.TCP, linux.TCP.CORK, std.mem.asBytes(&cork));
            }
            while (c.SSL_read(ssl, &request, request.len) > 0) {}
        }
    };
    var server: Tls = undefined;
    try server.init("http/1.1");
    defer server.deinit();
    const peer = try Peer(Script).start(.{ .ctx = server.ctx });
    var url_buffer: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buffer, "https://localhost:{d}/", .{peer.server.socket.address.getPort()});
    var options = local;
    options.trust = .{ .roots = &server.roots };
    const connection = try HttpConnection.open(SlowReader.start(), gpa, url, options);
    const result = try SlowReader.second(peer, connection, url, 5);
    const checked = SlowReader.expectNotProcessed(connection, result);
    try peer.finish();
    try checked;
}

test "a server's request for new keys is answered without other traffic and under load" {
    if (comptime !has_tls_server) return;
    const Script = struct {
        ctx: *anyopaque,
        idle_answered: bool = false,
        idle_over: std.atomic.Value(bool) = .init(false),
        client_done: std.atomic.Value(bool) = .init(false),

        fn run(self: *@This(), wire: *Wire) !void {
            const ssl = c.SSL_new(@ptrCast(@alignCast(self.ctx))) orelse return error.OutOfMemory;
            defer c.SSL_free(ssl);
            defer self.idle_over.store(true, .release);
            const fd = wire.stream.socket.handle;
            _ = c.SSL_set_fd(ssl, @intCast(fd));
            if (c.SSL_accept(ssl) != 1) return error.HandshakeFailed;
            var in: [16 * 1024]u8 = undefined;
            var bodies: Bodies = .{};
            var server: http_wire.h2_test_peer.TestServer(Bodies) = try .init(gpa, &bodies, .{});
            defer server.deinit();
            try send(ssl, &server);
            while (readable(fd, 200)) {
                const n = c.SSL_read(ssl, &in, in.len);
                if (n <= 0) return error.EndOfStream;
                try server.receive(in[0..@intCast(n)]);
                try send(ssl, &server);
            }

            // The client has nothing to say to this frame, only to the request.
            if (c.SSL_key_update(ssl, c.SSL_KEY_UPDATE_REQUESTED) != 1) return error.KeyUpdateFailed;
            try server.session.enlargeWindow(0, 1);
            try send(ssl, &server);
            self.idle_answered = readable(fd, 3000);
            self.idle_over.store(true, .release);

            // New keys every few reads in both directions.
            var rounds: usize = 0;
            while (true) : (rounds += 1) {
                try send(ssl, &server);
                if (rounds % 8 == 0) _ = c.SSL_key_update(ssl, c.SSL_KEY_UPDATE_REQUESTED);
                const n = c.SSL_read(ssl, &in, in.len);
                if (n <= 0) {
                    // `close` ends the connection without a TLS close_notify.
                    if (self.client_done.load(.acquire)) return;
                    std.debug.print("round {d}: {s}\n", .{ rounds, c.ERR_reason_error_string(c.ERR_get_error()) });
                    return error.BadRecord;
                }
                try server.receive(in[0..@intCast(n)]);
            }
        }

        fn send(ssl: *c.SSL, server: *http_wire.h2_test_peer.TestServer(Bodies)) !void {
            while (true) {
                const bytes = try server.output();
                if (bytes.len == 0) return;
                if (c.SSL_write(ssl, bytes.ptr, @intCast(bytes.len)) <= 0) return error.WriteFailed;
                try server.sent(bytes.len);
            }
        }

        fn readable(fd: std.posix.fd_t, ms: i32) bool {
            var fds = [_]std.posix.pollfd{.{ .fd = fd, .events = std.posix.POLL.IN, .revents = 0 }};
            return (std.posix.poll(&fds, ms) catch 0) == 1;
        }
    };
    var server: Tls = undefined;
    try server.init("h2");
    defer server.deinit();
    const peer = try Peer(Script).start(.{ .ctx = server.ctx });
    var url_buffer: [64]u8 = undefined;
    const port = peer.server.socket.address.getPort();
    const url = try std.fmt.bufPrint(&url_buffer, "https://localhost:{d}/500000", .{port});
    var options = local;
    options.trust = .{ .roots = &server.roots };
    const connection = try HttpConnection.open(io, gpa, url, options);
    while (!peer.script.idle_over.load(.acquire)) try io.sleep(.fromMilliseconds(1), .awake);
    var tasks: [4]Io.Future(anyerror!void) = undefined;
    for (&tasks) |*task| task.* = try io.concurrent(struct {
        fn run(conn: *HttpConnection, target: []const u8) anyerror!void {
            const upload: [400_000]u8 = @splat('u');
            for (0..4) |_| {
                const exchange = try conn.start(.{ .method = "POST", .url = target, .body = .{ .bytes = &upload } });
                defer exchange.deinit();
                const body = try readAll(exchange);
                defer gpa.free(body);
                try testing.expectEqual(500_000, body.len);
            }
        }
    }.run, .{ connection, url });
    var failure: ?anyerror = null;
    for (&tasks) |*task| task.await(io) catch |err| {
        failure = err;
    };
    peer.script.client_done.store(true, .release);
    connection.close();
    const answered = peer.script.idle_answered;
    try peer.finish();
    if (failure) |err| return err;
    try testing.expect(answered);
}
