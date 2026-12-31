//! URL, loopback HTTP, timeout and trust tests for the one-call client.

const std = @import("std");
const core_io = @import("core_io");
const builtin = @import("builtin");
const build_options = @import("build_options");
const http_wire = @import("http_wire");
const pki = @import("pki");
const tls = @import("tls");
const root = @import("root.zig");
const fetch_mod = @import("fetch.zig");

const Io = std.Io;
const net = Io.net;
const testing = std.testing;
const Url = fetch_mod.Url;
const c = if (build_options.enable_tls) http_wire.c_cores.c else struct {};

const local: root.FetchOptions = .{
    .ssrf_policy = .{ .allow_loopback = true },
    .connect_timeout_ms = 5_000,
    .read_timeout_ms = 5_000,
    .total_timeout_ms = 10_000,
};

fn with(comptime overrides: anytype) root.FetchOptions {
    var options = local;
    inline for (@typeInfo(@TypeOf(overrides)).@"struct".field_names) |name| @field(options, name) = @field(overrides, name);
    return options;
}

/// One-connection loopback server running `serve` on a second task.
const Peer = struct {
    server: net.Server,
    task: Io.Future(anyerror!void) = undefined,

    fn start(self: *Peer, comptime serve: fn (Io, net.Stream) anyerror!void) !void {
        const io = testing.io;
        const any: net.IpAddress = .{ .ip4 = .loopback(0) };
        self.server = try any.listen(io, .{});
        errdefer self.server.deinit(io);
        self.task = try io.concurrent(struct {
            fn run(task_io: Io, server: *net.Server) anyerror!void {
                const stream = try server.accept(task_io);
                defer stream.close(task_io);
                try serve(task_io, stream);
            }
        }.run, .{ io, &self.server });
    }

    /// Reports the server's own failure, such as an unexpected request.
    fn finish(self: *Peer) !void {
        defer self.server.deinit(testing.io);
        try self.task.await(testing.io);
    }

    fn stop(self: *Peer) void {
        self.task.cancel(testing.io) catch {};
        self.server.deinit(testing.io);
    }

    fn url(self: *const Peer, buf: []u8, comptime scheme: []const u8, path: []const u8) []const u8 {
        return std.fmt.bufPrint(buf, scheme ++ "://127.0.0.1:{d}{s}", .{ self.server.socket.address.getPort(), path }) catch unreachable;
    }
};

fn readHead(reader: *Io.Reader) ![]const u8 {
    var seen: usize = 1;
    while (true) {
        const bytes = try reader.peekGreedy(seen);
        if (std.mem.indexOf(u8, bytes, "\r\n\r\n")) |end| {
            reader.toss(end + 4);
            return bytes[0 .. end + 4];
        }
        seen = bytes.len + 1;
    }
}

fn stall(io: Io, _: net.Stream) anyerror!void {
    try io.sleep(.fromSeconds(60), .awake);
}

test "Url.parse splits scheme, host, port and request target" {
    var buf: [64]u8 = undefined;
    const Case = struct { []const u8, fetch_mod.Scheme, []const u8, u16, []const u8 };
    for ([_]Case{
        .{ "http://example.test", .http, "example.test", 80, "/" },
        .{ "https://example.test", .https, "example.test", 443, "/" },
        .{ "HTTPS://example.test:8443/v1/items?limit=2#frag", .https, "example.test", 8443, "/v1/items?limit=2" },
        .{ "https://example.test?x=%2F#f", .https, "example.test", 443, "/?x=%2F" },
        .{ "https://example.test#frag", .https, "example.test", 443, "/" },
        .{ "http://example.test./a%20b", .http, "example.test.", 80, "/a%20b" },
        .{ "http://127.0.0.1:8080/a//b?c=/d", .http, "127.0.0.1", 8080, "/a//b?c=/d" },
        .{ "http://[::1]:8080/", .http, "[::1]", 8080, "/" },
        .{ "https://[2001:db8::1]", .https, "[2001:db8::1]", 443, "/" },
        .{ "http://node42.example/x@y", .http, "node42.example", 80, "/x@y" },
    }) |case| {
        const url = try Url.parse(case[0], &buf);
        try testing.expectEqual(case[1], url.scheme);
        try testing.expectEqualStrings(case[2], url.host);
        try testing.expectEqual(case[3], url.port);
        try testing.expectEqualStrings(case[4], url.target);
    }
    try testing.expect((try Url.parse("http://example.test/", &buf)).address() == null);
    try testing.expectEqual(@as(u16, 8080), (try Url.parse("http://127.0.0.1:8080/", &buf)).address().?.getPort());
    try testing.expect((try Url.parse("http://[::1]/", &buf)).address().? == .ip6);
}

test "Url.parse rejects other schemes, ambiguous hosts, oversized and malformed URLs" {
    var buf: [16]u8 = undefined;
    for ([_][]const u8{ "ftp://example.test/", "file:///etc/hosts", "ws://example.test/", "h2c+x://example.test/" }) |url|
        try testing.expectError(error.UnsupportedScheme, Url.parse(url, &buf));
    for ([_][]const u8{
        "",                              "example.test/",                "http:/example.test",
        "://example.test",               "1http://example.test",         "http://",
        "http:///path",                  "http://user@example.test/",    "http://user:pw@example.test/",
        "http://example.test:/",         "http://example.test:0/",       "http://example.test:65536/",
        "http://example.test:+80/",      "http://example.test:8 0/",     "http://127.1/",
        "http://2130706433/",            "http://0x7f000001/",           "http://0177.0.0.1/",
        "http://[::1/",                  "http://[::1]80/",              "http://[fe80::1%25eth0]/",
        "http://::1/",                   "http://exa mple.test/",        "http://example.test/a b",
        "http://example.test/\r\nX: y",  "http://example.test/a\x00",    "http://example.test/\xc3\xa9",
        "http://example.test\r\n.test/", "http://example.test/a?b=\x7f", "http://-example.test\\@evil.test/",
        "http://.",
    }) |url| {
        testing.expectError(error.InvalidUrl, Url.parse(url, &buf)) catch |err| {
            std.debug.print("accepted: {s}\n", .{url});
            return err;
        };
    }
    try testing.expectError(error.UrlTooLong, Url.parse("http://example.test?longer-than-the-buffer", &buf));
    const long = "http://example.test/" ++ @as([fetch_mod.url_bytes_max]u8, @splat('a'));
    try testing.expectError(error.UrlTooLong, Url.parse(long, &buf));
    _ = try Url.parse(long[0..fetch_mod.url_bytes_max], &buf);
}

test "fetch refuses bad URLs and blocked addresses before any connection" {
    var response: [1024]u8 = undefined;
    const io = testing.io;
    const gpa = testing.allocator;
    try testing.expectError(error.UnsupportedScheme, root.fetch(io, gpa, "ftp://example.test/", .{}, &response));
    try testing.expectError(error.InvalidUrl, root.fetch(io, gpa, "example.test", .{}, &response));
    const long = "http://example.test/" ++ @as([fetch_mod.url_bytes_max]u8, @splat('a'));
    try testing.expectError(error.UrlTooLong, root.fetch(io, gpa, long, .{}, &response));
    for ([_][]const u8{
        "http://127.0.0.1:9/",    "https://127.0.0.1:9/",   "http://[::1]:9/", "http://10.0.0.1/",
        "http://169.254.169.254", "http://[::ffff:7f00:1]", "http://0.0.0.0/",
    }) |url| try testing.expectError(error.SsrfBlocked, root.fetch(io, gpa, url, .{}, &response));
}

test "pins are refused for a URL without TLS and when the set cannot be checked" {
    var response: [1024]u8 = undefined;
    const pins = [_][32]u8{@splat(1)};
    const io = testing.io;
    const gpa = testing.allocator;
    var options = local;
    options.spki_pins = &pins;
    // Port 9 has no listener; the pins are refused before any connection.
    try testing.expectError(error.SpkiPinsNeedHttps, root.fetch(io, gpa, "http://127.0.0.1:9/", options, &response));
    var peer: Peer = undefined;
    try peer.start(stall);
    defer peer.stop();
    var roots = testRoots();
    options.trust = .{ .roots = &roots };
    options.spki_pins = &.{};
    var url_buf: [96]u8 = undefined;
    try testing.expectError(error.EmptySpkiPinSet, root.fetch(io, gpa, peer.url(&url_buf, "https", "/"), options, &response));
}

test "fetch runs a loopback GET with the URL's target, host and headers" {
    var peer: Peer = undefined;
    try peer.start(struct {
        fn serve(io: Io, stream: net.Stream) anyerror!void {
            var in: [2048]u8 = undefined;
            var out: [256]u8 = undefined;
            var reader = stream.reader(io, &in);
            var writer = stream.writer(io, &out);
            const head = try readHead(&reader.interface);
            const ok = std.mem.startsWith(u8, head, "GET /items?limit=2 HTTP/1.1\r\nHost: 127.0.0.1:") and
                std.mem.indexOf(u8, head, "Connection: close\r\n") != null and
                std.mem.indexOf(u8, head, "Authorization: Bearer token\r\n") != null and
                std.mem.indexOf(u8, head, "frag") == null;
            try writer.interface.writeAll(if (ok)
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-Test: yes\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"
            else
                "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
            try writer.interface.flush();
        }
    }.serve);
    var url_buf: [96]u8 = undefined;
    var response: [2048]u8 = undefined;
    const got = root.fetch(testing.io, testing.allocator, peer.url(&url_buf, "http", "/items?limit=2#frag"), with(.{
        .headers = &[_]http_wire.Header{.{ .name = "Authorization", .value = "Bearer token" }},
    }), &response);
    try peer.finish();
    const reply = try got;
    try testing.expectEqual(@as(u16, 200), reply.status);
    try testing.expectEqualStrings("hello world", reply.body);
    try testing.expectEqualStrings("yes", reply.getHeader("x-test").?);
}

test "fetch resolves a host name and returns redirects without following them" {
    var peer: Peer = undefined;
    try peer.start(struct {
        fn serve(io: Io, stream: net.Stream) anyerror!void {
            var in: [2048]u8 = undefined;
            var reader = stream.reader(io, &in);
            _ = try readHead(&reader.interface);
            var writer = stream.writer(io, &.{});
            try writer.interface.writeAll("HTTP/1.1 302 Found\r\nLocation: http://example.test/\r\nContent-Length: 0\r\n\r\n");
        }
    }.serve);
    var url_buf: [96]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "http://localhost:{d}", .{peer.server.socket.address.getPort()});
    var response: [2048]u8 = undefined;
    const reply = root.fetch(testing.io, testing.allocator, url, local, &response) catch |err| {
        peer.stop();
        return err;
    };
    try peer.finish();
    try testing.expectEqual(@as(u16, 302), reply.status);
    try testing.expectEqualStrings("http://example.test/", reply.getHeader("location").?);
}

test "fetch sends a body larger than its buffers and bounds the response" {
    const Server = struct {
        const body: [100_000]u8 = @splat('u');

        fn serve(io: Io, stream: net.Stream) anyerror!void {
            var in: [4096]u8 = undefined;
            var reader = stream.reader(io, &in);
            const head = try readHead(&reader.interface);
            try testing.expect(std.mem.indexOf(u8, head, "Content-Length: 100000\r\n") != null);
            try reader.interface.discardAll(body.len);
            var writer = stream.writer(io, &.{});
            try writer.interface.writeAll("HTTP/1.1 201 Created\r\nContent-Length: 600\r\n\r\n" ++ @as([600]u8, @splat('d')));
        }
    };
    const options = with(.{ .method = http_wire.Method.POST, .body = &Server.body });
    var url_buf: [96]u8 = undefined;
    var response: [1024]u8 = undefined;
    for ([_]usize{ response.len, 512 }) |room| {
        var peer: Peer = undefined;
        try peer.start(Server.serve);
        const got = root.fetch(testing.io, testing.allocator, peer.url(&url_buf, "http", "/"), options, response[0..room]);
        if (room == response.len) {
            try peer.finish();
            const reply = try got;
            try testing.expectEqual(@as(u16, 201), reply.status);
            try testing.expectEqual(@as(usize, 600), reply.body.len);
        } else {
            peer.stop();
            try testing.expectError(error.PayloadTooLarge, got);
        }
    }
}

/// More than the socket buffers of both ends hold, so an unread upload stalls.
const unread_body_bytes = 32 * 1024 * 1024;

test "an upload can go on after an early success, but its connection is not kept" {
    const serve = struct {
        fn serve(io: Io, stream: net.Stream) anyerror!void {
            var in: [2048]u8 = undefined;
            var reader = stream.reader(io, &in);
            var writer = stream.writer(io, &.{});
            _ = try readHead(&reader.interface);
            try writer.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nda");
            // By now the upload waits for room in the socket buffers.
            try io.sleep(.fromMilliseconds(100), .awake);
            try reader.interface.discardAll(unread_body_bytes);
            try writer.interface.writeAll("ta");
        }
    }.serve;
    const body = try testing.allocator.alloc(u8, unread_body_bytes);
    defer testing.allocator.free(body);
    @memset(body, 'u');
    var url_buf: [96]u8 = undefined;
    var response: [1024]u8 = undefined;
    var options = local;
    options.method = .POST;
    options.body = body;
    var peer: Peer = undefined;
    try peer.start(serve);
    {
        defer peer.stop();
        try testing.expectError(error.IncompleteUpload, root.fetch(testing.io, testing.allocator, peer.url(&url_buf, "http", "/"), options, &response));
    }
    var connections: root.IdleConnections = .{ .gpa = testing.allocator };
    defer connections.deinit(testing.io);
    options.connections = &connections;
    options.early_success = .finish_upload;
    try peer.start(serve);
    const reply = try root.fetch(testing.io, testing.allocator, peer.url(&url_buf, "http", "/"), options, &response);
    try testing.expectEqualStrings("data", reply.body);
    try testing.expect(!reply.early_upload_response);
    try testing.expectEqual(.spent, reply.connection);
    try testing.expectEqual(0, connections.len);
    try peer.finish();
}

test "an accepted upload times out when the server waits for its early response to be read" {
    const Server = struct {
        const block: [16 * 1024]u8 = @splat('d');

        fn serve(io: Io, stream: net.Stream) anyerror!void {
            var in: [2048]u8 = undefined;
            var reader = stream.reader(io, &in);
            var writer = stream.writer(io, &.{});
            _ = try readHead(&reader.interface);
            try writer.interface.print("HTTP/1.1 200 OK\r\nContent-Length: {d}\r\n\r\n", .{unread_body_bytes});
            // Windows takes a single write of any size into its buffer.
            for (0..unread_body_bytes / block.len) |_| try writer.interface.writeAll(&block);
            try reader.interface.discardAll(unread_body_bytes);
        }
    };
    const body = try testing.allocator.alloc(u8, unread_body_bytes);
    defer testing.allocator.free(body);
    @memset(body, 'u');
    var url_buf: [96]u8 = undefined;
    var response: [1024]u8 = undefined;
    for ([_]anyerror{ error.WriteTimeout, error.TotalTimeout }) |expected| {
        var options = local;
        options.method = .POST;
        options.body = body;
        options.early_success = .finish_upload;
        if (expected == error.WriteTimeout) options.read_timeout_ms = 500 else options.total_timeout_ms = 500;
        var discarded: Io.Writer.Discarding = .init(&.{});
        options.response_sink = .{ .ctx = &discarded, .selectWriter = struct {
            fn select(ctx: *anyopaque, _: *const root.ResponseHead) anyerror!*Io.Writer {
                const into: *Io.Writer.Discarding = @ptrCast(@alignCast(ctx));
                return &into.writer;
            }
        }.select };
        var peer: Peer = undefined;
        try peer.start(Server.serve);
        defer peer.stop();
        try testing.expectError(expected, root.fetch(testing.io, testing.allocator, peer.url(&url_buf, "http", "/"), options, &response));
    }
}

test "an upload does not wake up for input that its probe leaves unread" {
    var peer: Peer = undefined;
    try peer.start(struct {
        fn serve(io: Io, stream: net.Stream) anyerror!void {
            var in: [2048]u8 = undefined;
            var reader = stream.reader(io, &in);
            var writer = stream.writer(io, &.{});
            try writer.interface.writeAll("unread");
            try io.sleep(.fromMilliseconds(100), .awake);
            try reader.interface.discardAll(unread_body_bytes);
        }
    }.serve);
    const Probe = struct {
        checks: usize = 0,

        fn check(ctx: *anyopaque) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            self.checks += 1;
        }
    };
    const body = try testing.allocator.alloc(u8, unread_body_bytes);
    defer testing.allocator.free(body);
    @memset(body, 'u');
    const stream = try peer.server.socket.address.connect(testing.io, .{ .mode = .stream });
    defer stream.close(testing.io);
    var tcp_stream: core_io.os_driver.TcpStream = .{ .stream = stream, .peer_addr = .fromPeer(peer.server.socket.address) };
    var tcp: root.TcpTransport = .{ .io = testing.io, .stream = &tcp_stream };
    var probe: Probe = .{};
    const satisfied = true;
    try tcp.transport().writeUploadFn.?(&tcp, body, .{ .ctx = &probe, .checkFn = Probe.check, .satisfied = &satisfied });
    try peer.finish();
    // One for each partial write at most. Spinning for 100 ms makes far more.
    try testing.expect(probe.checks < 5_000);
}

test "fetch returns an early rejection while the server leaves the upload unread" {
    var peer: Peer = undefined;
    try peer.start(struct {
        fn serve(io: Io, stream: net.Stream) anyerror!void {
            var in: [2048]u8 = undefined;
            var reader = stream.reader(io, &in);
            _ = try readHead(&reader.interface);
            // Let the upload fill the socket buffers first.
            try io.sleep(.fromMilliseconds(100), .awake);
            var writer = stream.writer(io, &.{});
            try writer.interface.writeAll("HTTP/1.1 413 Payload Too Large\r\nContent-Length: 9\r\n\r\ntoo large");
            try io.sleep(.fromSeconds(60), .awake);
        }
    }.serve);
    defer peer.stop();
    const body = try testing.allocator.alloc(u8, unread_body_bytes);
    defer testing.allocator.free(body);
    @memset(body, 'u');
    var url_buf: [96]u8 = undefined;
    var response: [1024]u8 = undefined;
    var options = with(.{ .method = http_wire.Method.POST });
    options.body = body;
    const reply = try root.fetch(testing.io, testing.allocator, peer.url(&url_buf, "http", "/"), options, &response);
    try testing.expectEqual(@as(u16, 413), reply.status);
    try testing.expectEqualStrings("too large", reply.body);
    try testing.expect(reply.early_upload_response);
}

test "fetch dials a permitted address that follows more refused ones than it dials" {
    const Resolver = struct {
        fn lookup(_: ?*anyopaque, _: net.HostName, results: *Io.Queue(net.HostName.LookupResult), options: net.HostName.LookupOptions) net.HostName.LookupError!void {
            defer results.close(testing.io);
            for (0..fetch_mod.addresses_max + 1) |i| {
                const bytes: [4]u8 = if (i == fetch_mod.addresses_max) .{ 127, 0, 0, 1 } else .{ 10, 0, 0, @intCast(i + 1) };
                results.putOneUncancelable(testing.io, .{ .address = .{ .ip4 = .{ .bytes = bytes, .port = options.port } } }) catch unreachable;
            }
        }
    };
    var vtable = testing.io.vtable.*;
    vtable.netLookup = Resolver.lookup;
    const io: Io = .{ .userdata = testing.io.userdata, .vtable = &vtable };

    var peer: Peer = undefined;
    try peer.start(struct {
        fn serve(task_io: Io, stream: net.Stream) anyerror!void {
            var in: [2048]u8 = undefined;
            var reader = stream.reader(task_io, &in);
            _ = try readHead(&reader.interface);
            var writer = stream.writer(task_io, &.{});
            try writer.interface.writeAll("HTTP/1.1 204 No Content\r\n\r\n");
        }
    }.serve);
    var url_buf: [96]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "http://many.test:{d}/", .{peer.server.socket.address.getPort()});
    var response: [1024]u8 = undefined;
    const reply = root.fetch(io, testing.allocator, url, local, &response) catch |err| {
        peer.stop();
        return err;
    };
    try peer.finish();
    try testing.expectEqual(@as(u16, 204), reply.status);

    // Without the loopback permission every result is refused.
    try testing.expectError(error.SsrfBlocked, root.fetch(io, testing.allocator, url, .{}, &response));
}

/// Answers any number of connections with a script: one line of `script` per
/// request, in the order in which they arrive.
const Origin = struct {
    server: net.Server,
    task: Io.Future(void) = undefined,
    script: []const Step,
    accepted: std.atomic.Value(u32) = .init(0),
    answered: std.atomic.Value(u32) = .init(0),
    send_late: Io.Event = .unset,
    sent_late: Io.Event = .unset,

    const Step = union(enum) {
        reply: []const u8,
        /// Send this after an ordinary OK response, when the caller signals.
        late: []const u8,
        /// Replies, then closes the connection.
        last: []const u8,
    };
    const ok: Step = .{ .reply = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok" };

    fn start(self: *Origin, script: []const Step) !void {
        const any: net.IpAddress = .{ .ip4 = .loopback(0) };
        self.* = .{ .server = try any.listen(testing.io, .{}), .script = script };
        self.task = try testing.io.concurrent(run, .{self});
    }

    fn stop(self: *Origin) void {
        self.task.cancel(testing.io);
        self.server.deinit(testing.io);
    }

    fn run(self: *Origin) void {
        var group: Io.Group = .init;
        defer group.cancel(testing.io);
        while (true) {
            const stream = self.server.accept(testing.io) catch return;
            _ = self.accepted.fetchAdd(1, .acq_rel);
            group.concurrent(testing.io, serve, .{ self, stream }) catch return stream.close(testing.io);
        }
    }

    fn serve(self: *Origin, stream: net.Stream) Io.Cancelable!void {
        defer stream.close(testing.io);
        var in: [2048]u8 = undefined;
        var reader = stream.reader(testing.io, &in);
        var writer = stream.writer(testing.io, &.{});
        while (true) {
            _ = readHead(&reader.interface) catch return;
            const step = self.script[self.answered.fetchAdd(1, .acq_rel)];
            switch (step) {
                .late => |bytes| {
                    writer.interface.writeAll(ok.reply) catch return;
                    try self.send_late.wait(testing.io);
                    try testing.io.sleep(.fromMilliseconds(50), .awake);
                    writer.interface.writeAll(bytes) catch return;
                    self.sent_late.set(testing.io);
                    // Only a fresh connection gets another real response.
                    // Otherwise the two responses could arrive in one read.
                    try testing.io.sleep(.fromSeconds(60), .awake);
                    return;
                },
                inline else => |bytes| writer.interface.writeAll(bytes) catch return,
            }
            if (step == .last) return;
        }
    }

    fn sendLateBytes(self: *Origin) !void {
        self.send_late.set(testing.io);
        try self.sent_late.waitTimeout(testing.io, .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(5) } });
        try testing.io.sleep(.fromMilliseconds(50), .awake);
    }

    fn get(self: *Origin, host: []const u8, options: root.FetchOptions) ![]const u8 {
        var url_buf: [96]u8 = undefined;
        var response: [1024]u8 = undefined;
        const url = try std.fmt.bufPrint(&url_buf, "http://{s}:{d}/", .{ host, self.server.socket.address.getPort() });
        const reply = try root.fetch(testing.io, testing.allocator, url, options, &response);
        try testing.expectEqual(self.server.socket.address, reply.peer.?);
        if (reply.body.len == 0) return "";
        if (std.mem.eql(u8, reply.body, "wrong")) return "wrong";
        return if (std.mem.eql(u8, reply.body, "ok")) "ok" else "other";
    }

    fn expectCounts(self: *Origin, requests: u32, connections: u32) !void {
        try testing.expectEqual(requests, self.answered.load(.acquire));
        try testing.expectEqual(connections, self.accepted.load(.acquire));
    }
};

test "calls that share their connections use one again only for the same host and a safe request" {
    var origin: Origin = undefined;
    try origin.start(&@as([8]Origin.Step, @splat(Origin.ok)));
    defer origin.stop();
    var connections: root.IdleConnections = .{ .gpa = testing.allocator };
    defer connections.deinit(testing.io);
    var options = sharing(&connections);

    for (0..3) |_| try testing.expectEqualStrings("ok", try origin.get("127.0.0.1", options));
    try origin.expectCounts(3, 1);
    try testing.expectEqual(1, connections.len);

    // The name leads to the same address, but is another host.
    try testing.expectEqualStrings("ok", try origin.get("localhost", options));
    try origin.expectCounts(4, 2);
    try testing.expectEqualStrings("ok", try origin.get("LOCALHOST", options));
    try origin.expectCounts(5, 2);

    // Sending it twice could do something twice, so it gets its own connection.
    options.method = .POST;
    try testing.expectEqualStrings("ok", try origin.get("127.0.0.1", options));
    try origin.expectCounts(6, 3);
    try testing.expectEqual(2, connections.len);

    options.method = .GET;
    connections.idle_ms = 0;
    try testing.expectEqualStrings("ok", try origin.get("127.0.0.1", options));
    try origin.expectCounts(7, 4);
}

test "a request with a body neither takes a shared connection nor leaves one" {
    // The server never looks at the body: it takes it for the next request.
    const smuggled = "GET /admin HTTP/1.1\r\nX-Ignore: ";
    const Case = struct { method: http_wire.Method, kind: enum { none, bytes, upload }, early_success: root.EarlySuccess = .fail };
    for ([_]Case{
        .{ .method = .POST, .kind = .bytes },
        .{ .method = .POST, .kind = .bytes, .early_success = .finish_upload },
        .{ .method = .POST, .kind = .upload, .early_success = .finish_upload },
        .{ .method = .GET, .kind = .bytes },
        .{ .method = .OPTIONS, .kind = .upload },
        .{ .method = .GET, .kind = .bytes, .early_success = .finish_upload },
        .{ .method = .OPTIONS, .kind = .upload, .early_success = .finish_upload },
        .{ .method = .POST, .kind = .none },
        .{ .method = .DELETE, .kind = .none },
    }) |case| {
        errdefer std.debug.print("case: {}\n", .{case});
        var origin: Origin = undefined;
        // One more than expected, for a server that did get the smuggled request.
        try origin.start(&@as([5]Origin.Step, @splat(Origin.ok)));
        defer origin.stop();
        var connections: root.IdleConnections = .{ .gpa = testing.allocator };
        defer connections.deinit(testing.io);
        const bodyless = sharing(&connections);
        var reader: Io.Reader = .fixed(smuggled);
        var options = bodyless;
        options.method = case.method;
        options.early_success = case.early_success;
        if (case.early_success == .finish_upload) options.surplus = .discard;
        switch (case.kind) {
            .none => {},
            .bytes => options.body = smuggled,
            .upload => options.upload = .{ .reader = &reader, .length = smuggled.len },
        }
        // An early answer can also be seen before the body is out.
        const early = if (origin.get("127.0.0.1", options)) |_| false else |err| err == error.IncompleteUpload;
        try testing.expect(!early or case.early_success == .fail);
        try testing.expectEqual(0, connections.len);
        for (0..2) |_| try testing.expectEqualStrings("ok", try origin.get("127.0.0.1", bodyless));
        try origin.expectCounts(3, 2);
        try testing.expectEqual(1, connections.len);
        // Nor does it take the one that is there now.
        reader = .fixed(smuggled);
        _ = origin.get("127.0.0.1", options) catch |err| try testing.expectEqual(error.IncompleteUpload, err);
        try origin.expectCounts(4, 3);
        try testing.expectEqual(1, connections.len);
    }
}

test "a kept connection that the server closed is replaced, once and only before an answer" {
    var connections: root.IdleConnections = .{ .gpa = testing.allocator };
    defer connections.deinit(testing.io);
    const options = sharing(&connections);

    // Closed while idle, without having announced it.
    var idle: Origin = undefined;
    try idle.start(&.{ .{ .last = Origin.ok.reply }, Origin.ok });
    defer idle.stop();
    for (0..2) |_| try testing.expectEqualStrings("ok", try idle.get("127.0.0.1", options));
    try idle.expectCounts(2, 2);

    // Closed when the next request arrives.
    var racing: Origin = undefined;
    try racing.start(&.{ Origin.ok, .{ .last = "" }, Origin.ok });
    defer racing.stop();
    for (0..2) |_| try testing.expectEqualStrings("ok", try racing.get("127.0.0.1", options));
    try racing.expectCounts(3, 2);

    // Half an answer is an answer.
    var partial: Origin = undefined;
    try partial.start(&.{ Origin.ok, .{ .last = "HTTP/1.1 200 OK\r\nContent-Le" }, Origin.ok });
    defer partial.stop();
    try testing.expectEqualStrings("ok", try partial.get("127.0.0.1", options));
    try testing.expectError(error.Incomplete, partial.get("127.0.0.1", options));
    try partial.expectCounts(2, 1);

    // A new connection that closes without an answer is not tried again.
    var silent: Origin = undefined;
    try silent.start(&.{ .{ .last = "" }, Origin.ok });
    defer silent.stop();
    try testing.expectError(error.Incomplete, silent.get("127.0.0.1", options));
    try silent.expectCounts(1, 1);
}

test "late bytes on a kept connection force a fresh request with reject or discard" {
    for ([_]root.Surplus{ .reject, .discard }) |surplus| try expectLateBytesClosed(surplus);
}

fn expectLateBytesClosed(surplus: root.Surplus) !void {
    var origin: Origin = undefined;
    try origin.start(&.{ .{ .late = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nwrong" }, Origin.ok });
    defer origin.stop();
    var connections: root.IdleConnections = .{ .gpa = testing.allocator };
    defer connections.deinit(testing.io);
    var options = sharing(&connections);
    options.surplus = surplus;
    try testing.expectEqualStrings("ok", try origin.get("127.0.0.1", options));
    try testing.expectEqual(1, connections.len);
    try origin.sendLateBytes();
    try testing.expectEqualStrings("ok", try origin.get("127.0.0.1", options));
    try origin.expectCounts(2, 2);
}

test "late bytes during address_check force a fresh connection" {
    const Check = struct {
        origin: *Origin,
        calls: usize = 0,

        fn check(ctx: ?*anyopaque, _: net.IpAddress) !void {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.calls += 1;
            // Only the checked-out peer gets late bytes. The fresh dial
            // must also pass this check.
            if (self.calls == 1) try self.origin.sendLateBytes();
        }
    };
    var origin: Origin = undefined;
    try origin.start(&.{ .{ .late = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nwrong" }, Origin.ok });
    defer origin.stop();
    var connections: root.IdleConnections = .{ .gpa = testing.allocator };
    defer connections.deinit(testing.io);
    var options = sharing(&connections);
    options.surplus = .discard;
    try testing.expectEqualStrings("ok", try origin.get("127.0.0.1", options));
    try testing.expectEqual(1, connections.len);
    var rule: Check = .{ .origin = &origin };
    options.address_check = .{ .ctx = &rule, .check = Check.check };
    try testing.expectEqualStrings("ok", try origin.get("127.0.0.1", options));
    try testing.expectEqual(2, rule.calls);
    try origin.expectCounts(2, 2);
}

test "discard checks the socket before pooling a streamed response" {
    const Sink = struct {
        origin: *Origin,
        writer: Io.Writer,

        fn select(ctx: *anyopaque, _: *const root.ResponseHead) !*Io.Writer {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            // The head has already been read. Queue a separate byte before
            // fetch finishes writing the body and decides whether to pool.
            try self.origin.sendLateBytes();
            return &self.writer;
        }
    };
    var origin: Origin = undefined;
    try origin.start(&.{ .{ .late = "!" }, Origin.ok });
    defer origin.stop();
    var connections: root.IdleConnections = .{ .gpa = testing.allocator };
    defer connections.deinit(testing.io);
    var options = sharing(&connections);
    options.surplus = .discard;
    var body: [2]u8 = undefined;
    var sink: Sink = .{ .origin = &origin, .writer = .fixed(&body) };
    options.response_sink = .{ .ctx = &sink, .selectWriter = Sink.select };
    _ = try origin.get("127.0.0.1", options);
    try testing.expectEqualStrings("ok", sink.writer.buffered());
    try testing.expectEqual(0, connections.len);
    options.response_sink = null;
    try testing.expectEqualStrings("ok", try origin.get("127.0.0.1", options));
    try origin.expectCounts(2, 2);
}

test "discard reuses one connection for clean Content-Length responses" {
    var origin: Origin = undefined;
    try origin.start(&@as([14]Origin.Step, @splat(Origin.ok)));
    defer origin.stop();
    var connections: root.IdleConnections = .{ .gpa = testing.allocator };
    defer connections.deinit(testing.io);
    var options = sharing(&connections);
    options.surplus = .discard;
    for (0..14) |_| try testing.expectEqualStrings("ok", try origin.get("127.0.0.1", options));
    try origin.expectCounts(14, 1);
    try testing.expectEqual(1, connections.len);
}

test "discard reuses clean chunked and bodyless responses across policies" {
    var origin: Origin = undefined;
    try origin.start(&.{
        .{ .reply = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\no\r\n1\r\nk\r\n0\r\n\r\n" },
        .{ .reply = "HTTP/1.1 204 No Content\r\n\r\n" },
        .{ .reply = "HTTP/1.1 304 Not Modified\r\nContent-Length: 12\r\n\r\n" },
        .{ .reply = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n" },
        .{ .reply = "HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n" },
        Origin.ok,
        Origin.ok,
    });
    defer origin.stop();
    var connections: root.IdleConnections = .{ .gpa = testing.allocator };
    defer connections.deinit(testing.io);
    var options = sharing(&connections);
    options.surplus = .discard;
    try testing.expectEqualStrings("ok", try origin.get("127.0.0.1", options));
    for (0..3) |_| try testing.expectEqualStrings("", try origin.get("127.0.0.1", options));
    options.method = .HEAD;
    try testing.expectEqualStrings("", try origin.get("127.0.0.1", options));
    try testing.expectEqualStrings("ok", try origin.get("127.0.0.1", sharing(&connections)));
    options.method = .GET;
    try testing.expectEqualStrings("ok", try origin.get("127.0.0.1", options));
    try origin.expectCounts(7, 1);
}

fn expectDiscardSpent(step: Origin.Step, expected: anyerror![]const u8) !void {
    errdefer std.debug.print("step: {any}\n", .{step});
    var origin: Origin = undefined;
    try origin.start(&.{ Origin.ok, step, Origin.ok });
    defer origin.stop();
    var connections: root.IdleConnections = .{ .gpa = testing.allocator };
    defer connections.deinit(testing.io);
    var options = sharing(&connections);
    options.surplus = .discard;
    try testing.expectEqualStrings("ok", try origin.get("127.0.0.1", options));
    const result = origin.get("127.0.0.1", options);
    if (expected) |body| {
        try testing.expectEqualStrings(body, try result);
    } else |err| try testing.expectError(err, result);
    try origin.expectCounts(2, 1);
    try testing.expectEqual(0, connections.len);
    try testing.expectEqualStrings("ok", try origin.get("127.0.0.1", options));
    try origin.expectCounts(3, 2);
}

test "discard spends the connection for even one trailing byte" {
    try expectDiscardSpent(.{ .reply = Origin.ok.reply ++ "!" }, "ok");
    try expectDiscardSpent(.{ .reply = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n!" }, "ok");
    try expectDiscardSpent(.{ .reply = "HTTP/1.1 204 No Content\r\n\r\n!" }, "");
    try expectDiscardSpent(.{ .reply = Origin.ok.reply ++ "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nwrong" }, "ok");
}

test "discard closes on ambiguous framing, close, upgrade and incomplete bodies" {
    try expectDiscardSpent(.{ .reply = "HTTP/1.1 103 Early Hints\r\nContent-Length: 0\r\n\r\n" ++ Origin.ok.reply }, "ok");
    try expectDiscardSpent(.{ .reply = "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n" }, "");
    try expectDiscardSpent(.{ .reply = "HTTP/1.1 103 Early Hints\r\nConnection: close\r\n\r\n" ++ Origin.ok.reply }, "ok");
    try expectDiscardSpent(.{ .reply = "HTTP/1.1 204 No Content\r\nContent-Length: 2\r\n\r\n" }, "");
    try expectDiscardSpent(.{ .reply = "HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n" }, "");
    try expectDiscardSpent(.{ .reply = "HTTP/1.1 200 OK\r\nContent-Length: 9\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n" }, error.AmbiguousFraming);
    try expectDiscardSpent(.{ .reply = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok" }, "ok");
    try expectDiscardSpent(.{ .reply = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: example\r\n\r\n" }, "");
    try expectDiscardSpent(.{ .last = "HTTP/1.1 200 OK\r\n\r\nok" }, "ok");
    try expectDiscardSpent(.{ .last = "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nok" }, error.Incomplete);
    try expectDiscardSpent(.{ .last = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n" }, error.Incomplete);
}

test "invalid headers on a kept connection do not cause a fresh dial" {
    var origin: Origin = undefined;
    try origin.start(&.{Origin.ok});
    defer origin.stop();
    var connections: root.IdleConnections = .{ .gpa = testing.allocator };
    defer connections.deinit(testing.io);
    var options = sharing(&connections);
    _ = try origin.get("127.0.0.1", options);
    try testing.expectEqual(1, connections.len);
    var rule: Rule = .{};
    options.address_check = .{ .ctx = &rule, .check = Rule.check };
    options.headers = &.{.{ .name = "bad name", .value = "value" }};
    try testing.expectError(error.InvalidHeader, origin.get("127.0.0.1", options));
    try testing.expectEqual(1, rule.seen);
    try origin.expectCounts(1, 1);
}

test "reject and discard spend connections after head repair or nonpersistent responses" {
    for ([_]root.Surplus{ .discard, .reject }) |surplus| for ([_][]const u8{
        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        "HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok",
        "HTTP/1.0 200 OK\r\nConnection: keep-alive\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 9\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n",
        // After repair both heads allow reuse. Only the repair itself spends the connection.
        "HTTP/1.1 103 Early Hints\r\nContent-Length: bad\r\n\r\n" ++ Origin.ok.reply,
    }) |reply| {
        errdefer std.debug.print("reply: {s}\n", .{reply});
        var origin: Origin = undefined;
        try origin.start(&.{ .{ .reply = reply }, Origin.ok });
        defer origin.stop();
        var connections: root.IdleConnections = .{ .gpa = testing.allocator };
        defer connections.deinit(testing.io);
        var options = sharing(&connections);
        options.surplus = surplus;
        options.head_repair = .{ .repair = struct {
            fn dropLength(_: ?*anyopaque, refused: root.ResponseParseError, head: []u8) ?usize {
                const line: []const u8 = switch (refused) {
                    error.AmbiguousFraming => "Content-Length: 9\r\n",
                    error.InvalidContentLength => "Content-Length: bad\r\n",
                    else => return null,
                };
                const start = std.mem.indexOf(u8, head, line) orelse return null;
                @memmove(head[start .. head.len - line.len], head[start + line.len ..]);
                return head.len - line.len;
            }
        }.dropLength };
        try testing.expectEqualStrings("ok", try origin.get("127.0.0.1", options));
        try testing.expectEqual(0, connections.len);
        try testing.expectEqualStrings("ok", try origin.get("127.0.0.1", options));
        try testing.expectEqual(1, connections.len);
        try origin.expectCounts(2, 2);
    };
}

test "the store closes the connection that was idle for longest when it is full" {
    const count = root.IdleConnections.capacity + 1;
    var origin: Origin = undefined;
    try origin.start(&@as([count + 2]Origin.Step, @splat(Origin.ok)));
    defer origin.stop();
    var connections: root.IdleConnections = .{ .gpa = testing.allocator };
    defer connections.deinit(testing.io);
    // Calls with different root stores do not share a connection.
    var stores: [count]root.FetchRoots = @splat(testRoots());
    var options = sharing(&connections);
    for (&stores) |*roots| {
        options.trust = .{ .roots = roots };
        _ = try origin.get("127.0.0.1", options);
    }
    try testing.expectEqual(root.IdleConnections.capacity, connections.len);
    try origin.expectCounts(count, count);
    options.trust = .{ .roots = &stores[1] };
    _ = try origin.get("127.0.0.1", options);
    try origin.expectCounts(count + 1, count);
    options.trust = .{ .roots = &stores[0] };
    _ = try origin.get("127.0.0.1", options);
    try origin.expectCounts(count + 2, count + 1);
}

/// `local` with a store.
fn sharing(connections: *root.IdleConnections) root.FetchOptions {
    var options = local;
    options.connections = connections;
    return options;
}

const Rule = struct {
    refused: ?[4]u8 = null,
    port: ?u16 = null,
    seen: usize = 0,

    fn check(ctx: ?*anyopaque, address: net.IpAddress) anyerror!void {
        const self: *Rule = @ptrCast(@alignCast(ctx.?));
        self.seen += 1;
        if (address != .ip4) return error.UnexpectedAddress;
        if (self.port) |port| if (address.getPort() != port) return error.UnexpectedAddress;
        if (self.refused) |refused| if (std.mem.eql(u8, &refused, &address.ip4.bytes)) return error.RefusedByRule;
    }
};

test "an address check refuses a literal and a name with one bad address before dialing" {
    const Resolver = struct {
        fn lookup(_: ?*anyopaque, _: net.HostName, results: *Io.Queue(net.HostName.LookupResult), options: net.HostName.LookupOptions) net.HostName.LookupError!void {
            defer results.close(testing.io);
            for ([_][4]u8{ .{ 127, 0, 0, 1 }, .{ 127, 0, 0, 2 } }) |bytes| {
                results.putOneUncancelable(testing.io, .{ .address = .{ .ip4 = .{ .bytes = bytes, .port = options.port } } }) catch unreachable;
            }
        }
    };
    var vtable = testing.io.vtable.*;
    vtable.netLookup = Resolver.lookup;
    const io: Io = .{ .userdata = testing.io.userdata, .vtable = &vtable };

    var rule: Rule = .{ .refused = .{ 127, 0, 0, 2 } };
    var options = local;
    options.address_check = .{ .ctx = &rule, .check = Rule.check };
    var response: [1024]u8 = undefined;
    // Nothing listens on port 9: a dial would fail with another error.
    try testing.expectError(error.RefusedByRule, root.fetch(io, testing.allocator, "http://127.0.0.2:9/", options, &response));
    try testing.expectEqual(1, rule.seen);
    // The first address is fine, the second is not.
    try testing.expectError(error.RefusedByRule, root.fetch(io, testing.allocator, "http://two.test:9/", options, &response));
    try testing.expectEqual(3, rule.seen);
    rule.port = 9;
    try testing.expectError(error.RefusedByRule, root.fetch(io, testing.allocator, "http://[::ffff:127.0.0.2]:9/", options, &response));
    try testing.expectEqual(4, rule.seen);
    rule.refused = null;
    try testing.expectError(error.ConnectionRefused, root.fetch(io, testing.allocator, "http://two.test:9/", options, &response));
    // It cannot permit what the policy refuses.
    options.ssrf_policy = .{};
    try testing.expectError(error.SsrfBlocked, root.fetch(io, testing.allocator, "http://127.0.0.1:9/", options, &response));
}

test "an address check also covers the peer of a kept connection" {
    var origin: Origin = undefined;
    try origin.start(&@as([4]Origin.Step, @splat(Origin.ok)));
    defer origin.stop();
    var connections: root.IdleConnections = .{ .gpa = testing.allocator };
    defer connections.deinit(testing.io);
    // The port tells the server's address from our own end.
    var rule: Rule = .{ .port = origin.server.socket.address.getPort() };
    var options = sharing(&connections);
    options.address_check = .{ .ctx = &rule, .check = Rule.check };

    for (1..3) |n| {
        try testing.expectEqualStrings("ok", try origin.get("127.0.0.1", options));
        try testing.expectEqual(n, rule.seen);
    }
    try origin.expectCounts(2, 1);
    rule.refused = .{ 127, 0, 0, 1 };
    try testing.expectError(error.RefusedByRule, origin.get("127.0.0.1", options));
    try testing.expectEqual(0, connections.len);
    // The refusal ends the call: no new connection is tried.
    try testing.expectEqual(3, rule.seen);

    // So does the policy.
    rule.refused = null;
    try testing.expectEqualStrings("ok", try origin.get("127.0.0.1", options));
    options.ssrf_policy = .{};
    try testing.expectError(error.SsrfBlocked, origin.get("127.0.0.1", options));
    try origin.expectCounts(3, 2);
}

test "fetch enforces connect, read and total timeouts on a stalled server" {
    const Case = struct { scheme: enum { http, https }, options: root.FetchOptions, expected: anyerror };
    var empty_roots = testRoots();
    for ([_]Case{
        .{ .scheme = .http, .options = with(.{ .read_timeout_ms = 60 }), .expected = error.ReadTimeout },
        .{ .scheme = .http, .options = with(.{ .total_timeout_ms = 60 }), .expected = error.TotalTimeout },
        .{ .scheme = .http, .options = with(.{ .total_timeout_ms = 60, .read_timeout_ms = 0, .connect_timeout_ms = 0 }), .expected = error.TotalTimeout },
        // The server accepts but never answers the TLS handshake.
        .{ .scheme = .https, .options = with(.{ .connect_timeout_ms = 60 }), .expected = error.ConnectTimeout },
    }) |case| {
        var peer: Peer = undefined;
        try peer.start(stall);
        defer peer.stop();
        var url_buf: [96]u8 = undefined;
        var response: [1024]u8 = undefined;
        var options = case.options;
        options.trust = .{ .roots = &empty_roots };
        const url = switch (case.scheme) {
            .http => peer.url(&url_buf, "http", "/"),
            .https => peer.url(&url_buf, "https", "/"),
        };
        const started = Io.Clock.awake.now(testing.io);
        try testing.expectError(case.expected, root.fetch(testing.io, testing.allocator, url, options, &response));
        const elapsed = started.durationTo(Io.Clock.awake.now(testing.io)).toMilliseconds();
        try testing.expect(elapsed >= 55 and elapsed < 4_000);
    }
}

test "a slow response within the read timeout is not cut short" {
    var peer: Peer = undefined;
    try peer.start(struct {
        fn serve(io: Io, stream: net.Stream) anyerror!void {
            var in: [2048]u8 = undefined;
            var reader = stream.reader(io, &in);
            _ = try readHead(&reader.interface);
            var writer = stream.writer(io, &.{});
            try writer.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\n");
            for (0..8) |_| {
                try io.sleep(.fromMilliseconds(100), .awake);
                try writer.interface.writeAll("x");
            }
        }
    }.serve);
    var url_buf: [96]u8 = undefined;
    var response: [1024]u8 = undefined;
    // The body takes about 800 ms, longer than one read may take.
    const got = root.fetch(testing.io, testing.allocator, peer.url(&url_buf, "http", "/"), with(.{ .read_timeout_ms = 600 }), &response);
    if (got) |_| try peer.finish() else |_| peer.stop();
    try testing.expectEqualStrings("xxxxxxxx", (try got).body);
}

test "canceling the caller ends a fetch in progress" {
    const io = testing.io;
    var peer: Peer = undefined;
    try peer.start(stall);
    defer peer.stop();
    var url_buf: [96]u8 = undefined;
    var response: [1024]u8 = undefined;
    var task = try io.concurrent(root.fetch, .{ io, testing.allocator, peer.url(&url_buf, "http", "/"), local, &response });
    try io.sleep(.fromMilliseconds(30), .awake);
    try testing.expectError(error.Canceled, task.cancel(io));
}

/// Anchors that authorize nothing, for handshakes that must not get that far.
fn testRoots() root.FetchRoots {
    return .{ .gpa = testing.allocator, .bundle = .empty };
}

test "canceling the caller ends dials that run on its own thread" {
    const io = testing.io;
    const any: net.IpAddress = .{ .ip4 = .loopback(0) };
    var server = try any.listen(io, .{});
    defer server.deinit(io);
    var addresses: fetch_mod.Addresses = .{ .allowed = null };
    const Caller = struct {
        fn run(task_io: Io, dialed: *const fetch_mod.Addresses) !void {
            // The cancelation is there before the first dial starts.
            while (true) task_io.checkCancel() catch break;
            task_io.recancel();
            const threads = &testing.io_instance;
            const before = threads.async_limit;
            threads.setAsyncLimit(.nothing);
            defer threads.setAsyncLimit(before);
            const connected = try dialed.connect(task_io);
            connected.stream.close(task_io);
        }
    };
    // With the second address, the dial after the canceled one has to end too.
    for (0..2) |_| {
        try addresses.add(server.socket.address);
        var caller = try io.concurrent(Caller.run, .{ io, &addresses });
        try testing.expectError(error.Canceled, caller.cancel(io));
    }
}

test "an https fetch fails closed without trust anchors or a TLS peer" {
    try testing.expectError(error.EmptyTrustStore, root.FetchRoots.only(testing.allocator, .empty));

    var peer: Peer = undefined;
    try peer.start(struct {
        fn serve(io: Io, stream: net.Stream) anyerror!void {
            var writer = stream.writer(io, &.{});
            try writer.interface.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            try io.sleep(.fromSeconds(60), .awake);
        }
    }.serve);
    defer peer.stop();
    var url_buf: [96]u8 = undefined;
    var response: [1024]u8 = undefined;
    var roots = testRoots();
    var options = local;
    options.trust = .{ .roots = &roots };
    if (root.fetch(testing.io, testing.allocator, peer.url(&url_buf, "https", "/"), options, &response)) |_|
        return error.PlaintextAccepted
    else |err|
        try testing.expect(err != error.ConnectTimeout and err != error.TotalTimeout);
}

test "an https fetch verifies the chain and the URL host" {
    if (comptime !build_options.enable_tls or builtin.os.tag == .windows) return;
    const io = testing.io;
    const gpa = testing.allocator;

    const Server = struct {
        const reply = "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecure";

        fn run(task_io: Io, server: *net.Server, ssl_ctx: *c.SSL_CTX, refused: *Io.Event) void {
            var group: Io.Group = .init;
            defer group.cancel(task_io);
            while (true) {
                const stream = server.accept(task_io) catch return;
                group.concurrent(task_io, answer, .{ task_io, stream, ssl_ctx, refused }) catch return stream.close(task_io);
            }
        }

        fn answer(task_io: Io, stream: net.Stream, ssl_ctx: *c.SSL_CTX, refused: *Io.Event) Io.Cancelable!void {
            defer stream.close(task_io);
            const ssl = c.SSL_new(ssl_ctx) orelse return;
            defer c.SSL_free(ssl);
            if (c.SSL_set_fd(ssl, @intCast(stream.socket.handle)) != 1) return;
            if (c.SSL_accept(ssl) != 1) {
                c.ERR_clear_error();
                return;
            }
            var request: [1024]u8 = undefined;
            while (c.SSL_read(ssl, &request, request.len) > 0) {
                if (std.mem.startsWith(u8, &request, "POST ")) {
                    // Refuses the upload and leaves it unread until the client is done.
                    try task_io.sleep(.fromMilliseconds(100), .awake);
                    const refusal = "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 9\r\n\r\ntoo large";
                    _ = c.SSL_write(ssl, refusal, refusal.len);
                    return refused.wait(task_io);
                }
                if (std.mem.startsWith(u8, &request, "GET /same-record ")) {
                    const extra = reply ++ "!";
                    _ = c.SSL_write(ssl, extra, extra.len);
                    continue;
                }
                if (std.mem.startsWith(u8, &request, "GET /next-record ")) {
                    // Seal two records and send them together so the second
                    // is already in the socket reader when the first opens.
                    var inner: ?*c.BIO = null;
                    var outer: ?*c.BIO = null;
                    if (c.BIO_new_bio_pair(&inner, 1024, &outer, 1024) != 1) return;
                    defer _ = c.BIO_free(outer);
                    c.SSL_set_bio(ssl, inner, inner);
                    if (c.SSL_write(ssl, reply, reply.len) != reply.len or c.SSL_write(ssl, "!", 1) != 1) return;
                    var records: [1024]u8 = undefined;
                    const n = c.BIO_read(outer, &records, records.len);
                    if (n <= 0) return;
                    var writer = stream.writer(task_io, &.{});
                    writer.interface.writeAll(records[0..@intCast(n)]) catch return;
                    // Do not let a server FIN make the connection look spent.
                    var reader = stream.reader(task_io, &records);
                    _ = reader.interface.takeByte() catch return;
                    return;
                }
                _ = c.SSL_write(ssl, reply, reply.len);
                if (std.mem.startsWith(u8, &request, "GET /keep ")) continue;
                _ = c.SSL_shutdown(ssl);
                return;
            }
        }

        fn anchors(cert: *c.X509) !root.FetchRoots {
            var der: ?[*]u8 = null;
            const len = c.i2d_X509(cert, &der);
            if (len <= 0) return error.CertEncodeFailed;
            defer c.OPENSSL_free(der);
            var bundle: std.crypto.Certificate.Bundle = .empty;
            errdefer bundle.deinit(gpa);
            try bundle.bytes.appendSlice(gpa, der.?[0..@intCast(len)]);
            try bundle.parseCert(gpa, 0, Io.Clock.real.now(io).toSeconds());
            return .only(gpa, bundle);
        }
    };

    var ca = try pki.x509.generateCa("fetch-ca", null, 1, 3600);
    defer ca.deinit();
    var other_ca = try pki.x509.generateCa("fetch-other-ca", null, 1, 3600);
    defer other_ca.deinit();
    var leaf = try pki.x509.issueLeaf(&ca, "localhost", "DNS:localhost", .server_auth, 100, 3600);
    defer leaf.deinit();
    const ssl_ctx_raw = try tls.ctx.createServerCtx(.{});
    defer tls.ctx.freeCtx(ssl_ctx_raw);
    const ssl_ctx: *c.SSL_CTX = @ptrCast(@alignCast(ssl_ctx_raw));
    try testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_certificate(ssl_ctx, @ptrCast(@alignCast(leaf.cert))));
    try testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_PrivateKey(ssl_ctx, @ptrCast(@alignCast(leaf.pkey))));

    const any: net.IpAddress = .{ .ip4 = .loopback(0) };
    var server = try any.listen(io, .{});
    defer server.deinit(io);
    var refused: Io.Event = .unset;
    var task = try io.concurrent(Server.run, .{ io, &server, ssl_ctx, &refused });
    defer task.cancel(io);

    var trusted = try Server.anchors(@ptrCast(@alignCast(ca.cert)));
    defer trusted.deinit();
    var untrusted = try Server.anchors(@ptrCast(@alignCast(other_ca.cert)));
    defer untrusted.deinit();
    const port = server.socket.address.getPort();
    var url_buf: [96]u8 = undefined;
    var response: [1024]u8 = undefined;
    var options = local;

    options.trust = .{ .roots = &trusted };
    const by_name = try std.fmt.bufPrint(&url_buf, "https://localhost:{d}/", .{port});
    const reply = try root.fetch(io, gpa, by_name, options, &response);
    try testing.expectEqual(@as(u16, 200), reply.status);
    try testing.expectEqualStrings("secure", reply.body);

    const body = try gpa.alloc(u8, unread_body_bytes);
    defer gpa.free(body);
    @memset(body, 'u');
    options.method = .POST;
    options.body = body;
    const refusal = root.fetch(io, gpa, by_name, options, &response);
    refused.set(io);
    try testing.expectEqual(@as(u16, 413), (try refusal).status);
    try testing.expectEqualStrings("too large", (try refusal).body);
    try testing.expect((try refusal).early_upload_response);
    options.method = .GET;
    options.body = "";

    options.trust = .{ .roots = &untrusted };
    try testing.expectError(error.TlsCertificateNotVerified, root.fetch(io, gpa, by_name, options, &response));

    // The certificate names only `localhost`, not the address.
    options.trust = .{ .roots = &trusted };
    const by_address = try std.fmt.bufPrint(&url_buf, "https://127.0.0.1:{d}/", .{port});
    try testing.expectError(error.CertificateHostMismatch, root.fetch(io, gpa, by_address, options, &response));

    // A kept connection serves only the store that it was verified with, not
    // the next one in the same variable.
    var connections: root.IdleConnections = .{ .gpa = gpa };
    defer connections.deinit(io);
    var roots = try Server.anchors(@ptrCast(@alignCast(ca.cert)));
    defer roots.deinit();
    options.trust = .{ .roots = &roots };
    options.connections = &connections;
    // Leave exactly enough room for the declared response. Excess plaintext
    // stays in the TLS reader, beyond the reach of HTTP framing checks.
    options.surplus = .discard;
    for ([_][]const u8{ "same-record", "next-record" }) |path| {
        const url = try std.fmt.bufPrint(&url_buf, "https://localhost:{d}/{s}", .{ port, path });
        const result = try root.fetch(io, gpa, url, options, response[0..Server.reply.len]);
        try testing.expectEqualStrings("secure", result.body);
        try testing.expectEqual(.spent, result.connection);
        try testing.expectEqual(0, connections.len);
    }
    options.surplus = .reject;
    const kept = try std.fmt.bufPrint(&url_buf, "https://localhost:{d}/keep", .{port});
    for (0..2) |_| {
        try testing.expectEqualStrings("secure", (try root.fetch(io, gpa, kept, options, &response)).body);
        try testing.expectEqual(1, connections.len);
    }
    const next = try Server.anchors(@ptrCast(@alignCast(other_ca.cert)));
    roots.deinit();
    roots = next;
    try testing.expectError(error.TlsCertificateNotVerified, root.fetch(io, gpa, kept, options, &response));
}
