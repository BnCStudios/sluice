//! Body callbacks and release callbacks that close connections, open others or
//! end other responses while the pump is still working on the connection.

const std = @import("std");
const builtin = @import("builtin");
const build_options = @import("build_options");
const core_io = @import("core_io");
const http_wire = @import("http_wire");
const http_server = @import("root.zig");
const stream_pump = @import("stream_pump.zig");
const pump_test = @import("stream_pump_test.zig");

const t = std.testing;
const ConnId = stream_pump.ConnId;
const PassThroughFilter = stream_pump.PassThroughFilter;
const TestClient = http_wire.h2_test_peer.TestClient;
const exchange = pump_test.exchangeH2ForTest;

/// Uses of a filter after its connection was released.
var misuses: u32 = 0;
/// Makes writes that can be partial fail.
var writes_fail = false;

fn StrictFilter(comptime alpn: []const u8) type {
    return struct {
        pub const Config = PassThroughFilter.Config;
        pub const Context = PassThroughFilter.Context;
        pub const ConnState = struct {
            inner: PassThroughFilter.ConnState = .{},
            released: bool = false,

            fn use(self: *ConnState) *PassThroughFilter.ConnState {
                if (self.released) misuses += 1;
                return &self.inner;
            }
            pub fn init(ctx: *Context) !ConnState {
                return .{ .inner = try .init(ctx) };
            }
            pub fn deinit(self: *ConnState) void {
                self.use().deinit();
                self.released = true;
            }
            pub fn feedRaw(self: *ConnState, raw: []const u8) usize {
                return self.use().feedRaw(raw);
            }
            pub fn stepHandshake(self: *ConnState) stream_pump.HandshakeResult {
                return self.use().stepHandshake();
            }
            pub fn selectedAlpn(_: *const ConnState) []const u8 {
                return alpn;
            }
            pub fn shutdown(self: *ConnState) void {
                self.use().shutdown();
            }
            pub fn readPlain(self: *ConnState, out: []u8) stream_pump.ReadResult {
                return self.use().readPlain(out);
            }
            pub fn writePlain(self: *ConnState, plain: []const u8) void {
                self.use().writePlain(plain);
            }
            pub fn writePlainPartial(self: *ConnState, plain: []const u8) !usize {
                if (writes_fail) return error.TlsWriteFailed;
                return self.use().writePlainPartial(plain);
            }
            pub fn drainRaw(self: *ConnState, out: []u8) usize {
                return self.use().drainRaw(out);
            }
            pub fn pendingRawBytes(self: *const ConnState) usize {
                return self.inner.pendingRawBytes();
            }
        };
    };
}

/// A body whose callbacks act on the pump.
fn Body(comptime Pump: type) type {
    return struct {
        const Self = @This();
        const Gives = enum { data, end, failure };
        const Action = enum { none, close, close_only, replace, replace_same, abort_other };

        pump: *Pump,
        conn: ConnId,
        other: i32 = 0,
        on_next: Action = .none,
        /// The call that acts, counted from 1.
        at: u32 = 1,
        stream: i32 = 0,
        replaced: ?anyerror!void = null,
        on_release: Action = .none,
        gives: Gives = .data,
        gives_next: Gives = .data,
        fd: core_io.poller.SocketHandle = core_io.poller.invalid_socket,
        opened: ?anyerror!ConnId = null,
        calls: u32 = 0,
        released: u32 = 0,

        fn response(self: *Self) http_server.Response {
            return .{ .status = 200, .body = .{ .stream = .{ .ctx = self, .nextFn = next, .releaseFn = release } } };
        }

        fn act(self: *Self, action: Action) !void {
            switch (action) {
                .none => {},
                .close => {
                    self.pump.closeConn(self.conn);
                    while (self.pump.pollEvent()) |_| {}
                    self.opened = self.pump.openConnWithFdAndPeer(self.fd, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 1 }, 20);
                },
                .close_only => self.pump.closeConn(self.conn),
                .replace => try self.pump.respondRaw(self.conn, "own"),
                // Another body with the same callbacks, which has nothing to send.
                .replace_same => {
                    self.on_next = .none;
                    self.gives_next = self.gives;
                    self.gives = .end;
                    self.at = self.calls + 1;
                    self.replaced = self.pump.respondStream(self.conn, self.stream, &self.response());
                    self.gives = self.gives_next;
                },
                .abort_other => self.pump.abortPushResponse(self.conn, self.other),
            }
        }

        fn next(raw: *anyopaque, out: []u8) anyerror!?u32 {
            const self: *Self = @ptrCast(@alignCast(raw));
            self.calls += 1;
            @memset(out, 'S');
            if (self.calls != self.at) return @intCast(out.len);
            try self.act(self.on_next);
            return switch (self.gives) {
                .data => @intCast(out.len),
                .end => null,
                .failure => error.StreamBroken,
            };
        }

        fn release(raw: *anyopaque) void {
            const self: *Self = @ptrCast(@alignCast(raw));
            self.released += 1;
            self.act(self.on_release) catch {};
        }

        /// The connection is gone, its slot was not given away, and nothing used
        /// it afterwards.
        fn expectClosed(self: *Self) !void {
            try t.expectEqual(1, self.released);
            try t.expectError(error.ConnectionPoolFull, self.opened.?);
            try t.expectEqual(0, self.pump.activeCount());
            try t.expectEqual(0, self.pump.body_stream_errors);
            try t.expectEqual(0, misuses);
            for (&self.pump.slots) |*slot| {
                try t.expectEqual(0, slot.holds);
                try t.expectEqual(.http1, slot.mode);
            }
        }
    };
}

const Http1 = struct {
    const Pump = stream_pump.StreamPump(StrictFilter("http/1.1"), 1, 16);

    pump: *Pump,
    conn: ConnId = 0,

    fn init() !Http1 {
        misuses = 0;
        const pump = try t.allocator.create(Pump);
        errdefer t.allocator.destroy(pump);
        try pump.initInPlace(t.io, .{});
        return .{ .pump = pump };
    }

    fn deinit(self: *Http1) void {
        self.pump.deinit();
        t.allocator.destroy(self.pump);
    }

    fn request(self: *Http1, method: []const u8) !void {
        self.conn = try self.pump.openConn(10);
        var buffer: [64]u8 = undefined;
        const head = try std.fmt.bufPrint(&buffer, "{s} / HTTP/1.1\r\nHost: a\r\n\r\n", .{method});
        try t.expectEqual(head.len, try self.pump.feedRaw(self.conn, head, 10));
        while (self.pump.pollEvent()) |_| {}
    }

    fn drain(self: *Http1, out: []u8) []const u8 {
        var len: usize = 0;
        while (len < out.len) {
            const got = self.pump.drainRaw(self.conn, out[len..]);
            if (got == 0) break;
            len += got;
        }
        return out[0..len];
    }

    /// Another connection gets the slot and only its own response.
    fn expectClean(self: *Http1) !void {
        try self.request("GET");
        try self.pump.respond(self.conn, &.{ .status = 200, .body = .{ .slice = "own" } });
        var out: [4096]u8 = undefined;
        const got = self.drain(&out);
        try t.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200 "));
        try t.expect(std.mem.endsWith(u8, got, "\r\n\r\nown"));
    }
};

test "an HTTP/1.1 body callback may close its connection" {
    const Own = Body(Http1.Pump);
    for ([_]@FieldType(Own, "gives"){ .data, .end, .failure }) |gives| {
        for ([_]u32{ 1, 2 }) |at| {
            errdefer std.debug.print("gives {t} at call {d}\n", .{ gives, at });
            var server: Http1 = try .init();
            defer server.deinit();
            try server.request("GET");
            var body: Own = .{ .pump = server.pump, .conn = server.conn, .on_next = .close, .at = at, .gives = gives };
            try server.pump.respond(server.conn, &body.response());
            var out: [16384]u8 = undefined;
            if (at > 1) _ = server.drain(&out);
            try t.expectEqual(at, body.calls);
            try body.expectClosed();
            try server.expectClean();
        }
    }
}

test "an HTTP/1.1 body callback may answer in another way" {
    const Own = Body(Http1.Pump);
    for ([_]@FieldType(Own, "gives"){ .data, .end, .failure }) |gives| {
        var server: Http1 = try .init();
        defer server.deinit();
        try server.request("GET");
        var body: Own = .{ .pump = server.pump, .conn = server.conn, .on_next = .replace, .gives = gives };
        try server.pump.respond(server.conn, &body.response());
        var out: [16384]u8 = undefined;
        try t.expect(std.mem.endsWith(u8, server.drain(&out), "\r\n\r\nown"));
        try t.expectEqual(1, body.released);
        try t.expectEqual(1, body.calls);
        try t.expectEqual(0, server.pump.body_stream_errors);
        try t.expectEqual(0, misuses);
    }
}

test "a callback that installs another body with its own context answers only for the old one" {
    const Own = Body(Http1.Pump);
    for (std.enums.values(Own.Gives)) |gives| {
        errdefer std.debug.print("HTTP/1.1, gives {t}\n", .{gives});
        var server: Http1 = try .init();
        defer server.deinit();
        try server.request("GET");
        var body: Own = .{ .pump = server.pump, .conn = server.conn, .on_next = .replace_same, .gives = gives };
        try server.pump.respond(server.conn, &body.response());
        try body.replaced.?;
        var out: [16384]u8 = undefined;
        // The new body is empty and ends once.
        const got = server.drain(&out);
        try t.expect(std.mem.endsWith(u8, got, "\r\n\r\n0\r\n\r\n"));
        try t.expectEqual(1, std.mem.count(u8, got, "0\r\n\r\n"));
        try t.expectEqual(null, std.mem.indexOfScalar(u8, got, 'S'));
        try t.expectEqual(2, body.calls);
        try t.expectEqual(2, body.released);
        try t.expectEqual(0, server.pump.body_stream_errors);
        try t.expectEqual(0, misuses);
    }
    if (comptime !build_options.enable_h2) return;
    const Server = Http2(1);
    const Body2 = Body(Server.Pump);
    for (std.enums.values(Body2.Gives)) |gives| {
        errdefer std.debug.print("HTTP/2, gives {t}\n", .{gives});
        var server: Server = try .init(65535);
        defer server.deinit();
        const id = try server.request();
        var body: Body2 = .{ .pump = server.pump, .conn = server.conn, .stream = id, .on_next = .replace_same, .gives = gives };
        try server.pump.respondStream(server.conn, id, &body.response());
        try server.run();
        // A stream has one response, so the old one must not look complete.
        try t.expectError(error.H2SubmitFailed, body.replaced.?);
        try t.expect(!server.client.exchange(id).ended);
        try t.expectEqual(.internal_error, server.client.exchange(id).closed.?);
        try t.expectEqual(0, server.client.exchange(id).body.items.len);
        try t.expectEqual(2, body.released);
        try t.expectEqual(1, server.pump.activeCount());
    }
}

test "a second HTTP/2 response fails and leaves the first one incomplete" {
    if (comptime !build_options.enable_h2) return;
    const Server = Http2(1);
    for ([_]bool{ false, true }) |push| {
        var server: Server = try .init(1000);
        defer server.deinit();
        const id = try server.request();
        var body: Body(Server.Pump) = .{ .pump = server.pump, .conn = server.conn };
        try server.pump.respondStream(server.conn, id, &body.response());
        try server.run();
        try t.expectEqual(1000, server.client.exchange(id).body.items.len);
        if (push) {
            try t.expectError(error.H2SubmitFailed, server.pump.beginPushH2Response(server.conn, id, &.{ .status = 200 }, false));
        } else try t.expectError(error.H2SubmitFailed, server.pump.respondStream(server.conn, id, &.{ .status = 200, .body = .{ .slice = "own" } }));
        try server.client.session.enlargeWindow(@intCast(id), 1000);
        try server.run();
        try t.expect(!server.client.exchange(id).ended);
        try t.expectEqual(.internal_error, server.client.exchange(id).closed.?);
        try t.expectEqual(1, body.released);
        try t.expectEqual(1, server.pump.activeCount());
    }
}

test "a failed response says who has its body" {
    for ([_][]const u8{ "GET", "HEAD" }) |method| {
        var server: Http1 = try .init();
        defer server.deinit();
        server.pump.setHttp1KeepAlive(true);
        try server.request(method);
        var body: Body(Http1.Pump) = .{ .pump = server.pump, .conn = server.conn };
        writes_fail = true;
        defer writes_fail = false;
        try t.expectError(error.ResponseReleased, server.pump.respond(server.conn, &body.response()));
        try t.expectEqual(1, body.released);
        try t.expectEqual(0, server.pump.activeCount());
        // Nothing takes a body for a connection that is gone.
        try t.expectError(error.UnknownConn, server.pump.respond(server.conn, &body.response()));
        try t.expectEqual(1, body.released);
        try t.expectEqual(0, misuses);
    }
}

test "a second HTTP/2 response leaves one that is complete alone" {
    if (comptime !build_options.enable_h2) return;
    const Server = Http2(1);
    const upload: [100_000]u8 = @splat('u');
    // The answer comes before the end of the upload, which the client cannot
    // send yet. So the stream is still open for the second one.
    for ([_]u16{ 200, 200, 204 }, [_]bool{ false, true, false }) |status, push| {
        errdefer std.debug.print("{d}, push: {}\n", .{ status, push });
        var server: Server = try .init(60_000);
        defer server.deinit();
        server.pump.setApplicationBodyPolicy(struct {
            fn streams(_: []const u8, _: []const u8) bool {
                return true;
            }
        }.streams);
        const id = try server.client.request("POST", "/", .{ .upload = &upload });
        try server.run();
        const event = while (server.pump.pollEvent()) |event| {
            if (event == .http_request) break event.http_request;
        } else return error.NoRequest;
        const body: []const u8 = if (status == 204) "" else "whole answer";
        try server.pump.respondStream(server.conn, id, &.{ .status = status, .body = .{ .slice = body } });
        try server.run();
        try t.expect(server.client.exchange(id).ended);
        try t.expect(server.pump.isRequestLive(event));
        const late: http_server.Response = .{ .status = 504 };
        try t.expectError(error.H2SubmitFailed, if (push)
            server.pump.beginPushH2Response(server.conn, id, &late, false)
        else
            server.pump.respondStream(server.conn, id, &late));
        try server.run();
        const got = server.client.exchange(id);
        try t.expectEqual(null, got.closed);
        try t.expectEqual(status, got.status);
        try t.expectEqualStrings(body, got.body.items);
    }
}

test "the release of a rejected response may close the connection" {
    for (std.enums.values(enum { interim, malformed, keep_alive })) |how| {
        errdefer std.debug.print("HTTP/1.1, {t}\n", .{how});
        var server: Http1 = try .init();
        defer server.deinit();
        server.pump.setHttp1KeepAlive(how == .keep_alive);
        try server.request("GET");
        var body: Body(Http1.Pump) = .{ .pump = server.pump, .conn = server.conn, .on_release = .close };
        var response = body.response();
        if (how == .interim) response.status = 103 else {
            response.headers[0] = .{ .name = "bad name", .value = "x" };
            response.header_count = 1;
        }
        try t.expectError(error.ResponseReleased, server.pump.respond(server.conn, &response));
        try t.expectEqual(0, body.calls);
        try body.expectClosed();
        try server.expectClean();
    }
    if (comptime !build_options.enable_h2) return;
    const Server = Http2(1);
    for (std.enums.values(enum { interim, malformed, push })) |how| {
        errdefer std.debug.print("HTTP/2, {t}\n", .{how});
        var server: Server = try .init(1000);
        defer server.deinit();
        const id = try server.request();
        var body: Body(Server.Pump) = .{ .pump = server.pump, .conn = server.conn, .on_release = .close };
        var response = body.response();
        if (how == .interim) response.status = 103;
        if (how == .malformed) {
            response.headers[0] = .{ .name = "bad name", .value = "x" };
            response.header_count = 1;
        }
        if (how == .push) {
            try t.expectError(error.UnsupportedBodySource, server.pump.beginPushH2Response(server.conn, id, &response, false));
        } else try t.expectError(error.H2SubmitFailed, server.pump.respondStream(server.conn, id, &response));
        try t.expectEqual(0, body.calls);
        try body.expectClosed();
        try server.expectClean();
    }
}

test "the release of a replaced HTTP/1.1 body may close the connection" {
    const Noop = struct {
        fn release(_: *anyopaque) void {}
    };
    for (std.enums.values(enum { respond, raw, owned, push, tunnel, websocket, sse })) |how| {
        errdefer std.debug.print("{t}\n", .{how});
        var server: Http1 = try .init();
        defer server.deinit();
        try server.request("GET");
        const pump = server.pump;
        const conn = server.conn;
        var body: Body(Http1.Pump) = .{ .pump = pump, .conn = conn, .on_release = .close };
        try pump.respond(conn, &body.response());
        switch (how) {
            .respond => try pump.respond(conn, &.{ .status = 200, .body = .{ .slice = "own" } }),
            .raw => try pump.respondRaw(conn, "own"),
            .owned => try pump.respondRawOwned(conn, "own", &body, Noop.release),
            .push => try pump.beginPushResponseHead(conn, "HTTP/1.1 200 OK\r\n\r\n", true, false),
            .tunnel => try pump.beginRawTunnel(conn, "HTTP/1.1 200 OK\r\n\r\n"),
            .websocket => try pump.upgradeWebSocket(conn, "dGhlIHNhbXBsZSBub25jZQ=="),
            .sse => try pump.beginSse(conn),
        }
        try body.expectClosed();
        try server.expectClean();
    }
}

test "the release of a body that a HEAD response does not send may close the connection" {
    for ([_]bool{ false, true }) |keep_alive| {
        var server: Http1 = try .init();
        defer server.deinit();
        server.pump.setHttp1KeepAlive(keep_alive);
        try server.request("HEAD");
        var body: Body(Http1.Pump) = .{ .pump = server.pump, .conn = server.conn, .on_release = .close };
        try server.pump.respond(server.conn, &body.response());
        try t.expectEqual(0, body.calls);
        try body.expectClosed();
        try server.expectClean();
    }
}

fn Http2(comptime conns: u32) type {
    return struct {
        const Self = @This();
        const Pump = stream_pump.StreamPump(StrictFilter("h2"), conns, 32);

        pump: *Pump,
        client: *TestClient,
        conn: ConnId = 0,

        fn init(window: u32) !Self {
            misuses = 0;
            const client: *TestClient = try newClient(window);
            errdefer client.destroy();
            const pump = try t.allocator.create(Pump);
            errdefer t.allocator.destroy(pump);
            try pump.initInPlace(t.io, .{ .enable_h2 = true });
            errdefer pump.deinit();
            return .{ .pump = pump, .client = client, .conn = try pump.openConn(10) };
        }

        fn newClient(window: u32) !*TestClient {
            return .create(t.allocator, .{
                .settings = &.{ .{ .id = .enable_push, .value = 0 }, .{ .id = .initial_window_size, .value = window } },
                .auto_credit = false,
            });
        }

        fn deinit(self: *Self) void {
            self.pump.deinit();
            t.allocator.destroy(self.pump);
            self.client.destroy();
        }

        fn request(self: *Self) !i32 {
            const id = try self.client.request("GET", "/", .{});
            try self.run();
            while (self.pump.pollEvent()) |_| {}
            return id;
        }

        fn run(self: *Self) !void {
            try exchange(self.pump, self.conn, self.client);
        }

        /// Another connection gets the slot and only its own response.
        fn expectClean(self: *Self) !void {
            self.client.destroy();
            self.client = try newClient(1000);
            self.conn = try self.pump.openConn(30);
            const id = try self.request();
            try self.pump.respondStream(self.conn, id, &.{ .status = 200, .body = .{ .slice = "own" } });
            try self.run();
            try t.expectEqualStrings("own", self.client.exchange(id).body.items);
            try t.expect(self.client.exchange(id).ended);
        }

        /// Leaves output that a flush can add to only after the transport took a
        /// part of it, and lets the next call of `body` act.
        fn fill(self: *Self, body: *Body(Pump)) !void {
            const slot = &self.pump.slots[0];
            const pending = slot.tx_len - slot.tx_off;
            var out: [32768]u8 = undefined;
            const part = pending * 3 / 4;
            try t.expect(part > 0);
            const calls = body.calls;
            try t.expectEqual(part, self.pump.drainRaw(self.conn, out[0..part]));
            try self.client.receive(out[0..part]);
            try t.expectEqual(calls, body.calls);
            body.at = calls + 1;
        }
    };
}

test "a callback of another body may close the connection or the stream during a push" {
    if (comptime !build_options.enable_h2) return;
    const Server = Http2(1);
    for ([_]Body(Server.Pump).Action{ .close, .abort_other }) |action| {
        errdefer std.debug.print("{t}\n", .{action});
        var server: Server = try .init(0);
        defer server.deinit();
        const pushed = try server.request();
        const other = try server.request();
        try server.pump.beginPushH2Response(server.conn, pushed, &.{ .status = 200 }, false);
        try t.expectEqual(5, try server.pump.pushResponseBytes(server.conn, pushed, "part1"));
        try server.run();
        try server.client.session.enlargeWindow(@intCast(other), 60_000);
        try server.run();
        var body: Body(Server.Pump) = .{ .pump = server.pump, .conn = server.conn, .on_next = action, .at = 0, .other = pushed };
        try server.pump.respondStream(server.conn, other, &body.response());
        try server.fill(&body);
        const result = server.pump.pushResponseBytes(server.conn, pushed, "part2");
        try t.expectEqual(body.at, @min(body.calls, body.at));
        if (action == .close) {
            try t.expectError(error.UnknownConn, result);
            try body.expectClosed();
            try server.expectClean();
        } else {
            try t.expectError(error.UnknownStream, result);
            try t.expectEqual(0, misuses);
            try server.run();
            try t.expectEqual(.internal_error, server.client.exchange(pushed).closed.?);
            try t.expectEqual(0, server.client.exchange(pushed).body.items.len);
        }
    }
}

test "a callback that closes the connection while it is drained leaves nothing to drain" {
    if (comptime !build_options.enable_h2) return;
    const Server = Http2(1);
    for ([_]@FieldType(Body(Server.Pump), "gives"){ .data, .end, .failure }) |gives| {
        var server: Server = try .init(60_000);
        defer server.deinit();
        const id = try server.request();
        var body: Body(Server.Pump) = .{ .pump = server.pump, .conn = server.conn, .on_next = .close, .at = 0, .gives = gives };
        try server.pump.respondStream(server.conn, id, &body.response());
        try server.fill(&body);
        var out: [32768]u8 = undefined;
        try t.expectEqual(0, server.pump.drainRaw(server.conn, &out));
        try body.expectClosed();
        try server.expectClean();
    }
}

test "a callback may close the connection while a body is read ahead" {
    if (comptime !build_options.enable_h2) return;
    const Server = Http2(1);
    for ([_]@FieldType(Body(Server.Pump), "gives"){ .data, .end, .failure }) |gives| {
        var server: Server = try .init(0);
        defer server.deinit();
        const id = try server.request();
        var body: Body(Server.Pump) = .{ .pump = server.pump, .conn = server.conn, .on_next = .close, .gives = gives };
        try server.pump.respondStream(server.conn, id, &body.response());
        try body.expectClosed();
        try server.expectClean();
    }
}

test "the release of an HTTP/2 body may close the connection" {
    if (comptime !build_options.enable_h2) return;
    const Server = Http2(1);
    for (std.enums.values(enum { abort, respond, push, client_reset })) |how| {
        errdefer std.debug.print("{t}\n", .{how});
        var server: Server = try .init(0);
        defer server.deinit();
        const id = try server.request();
        var body: Body(Server.Pump) = .{ .pump = server.pump, .conn = server.conn, .on_release = .close };
        try server.pump.respondStream(server.conn, id, &body.response());
        switch (how) {
            .abort => server.pump.abortPushResponse(server.conn, id),
            // Only one response is possible.
            .respond => try t.expectError(error.H2SubmitFailed, server.pump.respondStream(server.conn, id, &.{ .status = 200, .body = .{ .slice = "own" } })),
            .push => try t.expectError(error.H2SubmitFailed, server.pump.beginPushH2Response(server.conn, id, &.{ .status = 200 }, false)),
            .client_reset => {
                try server.client.session.reset(@intCast(id), .cancel);
                try t.expectError(error.UnknownConn, server.run());
            },
        }
        try body.expectClosed();
        try server.expectClean();
    }
}

test "all bodies of a closed connection are released, and a connection opened meanwhile keeps its socket" {
    if (comptime !build_options.enable_h2) return;
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const linux = std.os.linux;
    const Server = Http2(2);
    var server: Server = try .init(0);
    defer server.deinit();
    const first = try server.request();
    const second = try server.request();
    var fds: [2]i32 = undefined;
    try t.expectEqual(0, linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM, 0, &fds));
    defer _ = linux.close(fds[1]);
    var bodies: [2]Body(Server.Pump) = @splat(.{ .pump = server.pump, .conn = server.conn });
    bodies[0].on_release = .close;
    bodies[0].fd = fds[0];
    try server.pump.respondStream(server.conn, first, &bodies[0].response());
    try server.pump.respondStream(server.conn, second, &bodies[1].response());
    server.pump.closeConn(server.conn);
    try t.expectEqual(1, bodies[0].released);
    try t.expectEqual(1, bodies[1].released);
    try t.expectEqual(1, server.pump.activeCount());
    // The slot of the closed connection was still in use.
    try t.expect(!server.pump.slots[0].active);
    try t.expectEqual(try bodies[0].opened.?, server.pump.slots[1].conn_id);
    try t.expectEqual(fds[0], server.pump.slots[1].fd);
    try t.expectEqual(0, misuses);
}

test "an upload does not go on after a callback closed its connection" {
    if (comptime !build_options.enable_h2) return;
    const Server = Http2(1);
    const Policy = struct {
        fn stream(_: []const u8, _: []const u8) bool {
            return true;
        }
    };
    misuses = 0;
    var server: Server = try .init(60_000);
    defer server.deinit();
    server.pump.setApplicationBodyPolicy(Policy.stream);
    const upload = try server.client.request("POST", "/", .{ .upload = "hello" });
    try server.run();
    const id = try server.request();
    var body: Body(Server.Pump) = .{ .pump = server.pump, .conn = server.conn, .on_next = .close, .at = 0 };
    try server.pump.respondStream(server.conn, id, &body.response());
    try server.fill(&body);
    try t.expectError(error.UnknownConn, server.pump.continueAndBufferRequest(server.conn, upload));
    try body.expectClosed();
    try server.expectClean();
}

/// Two connections in one poll set. While the events are handled, the release of
/// the second one's body closes the first and opens another, which gets the same
/// slot and the same descriptors. The first one's event is still to come.
const Reuse = struct {
    const linux = std.os.linux;
    const Pump = stream_pump.HttpPump(3, 16);
    const upgrade = "GET / HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n" ++
        "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
    const route: http_server.proxy.ProxyRoute = .{ .allow_websocket = true };

    pump: *Pump,
    listener: *core_io.os_driver.TcpListener,
    tunnel: bool,
    old: ConnId,
    fd: std.posix.fd_t,
    opened: ?anyerror!ConnId = null,

    fn open(self: *Reuse, fd: std.posix.fd_t) !ConnId {
        const conn = try self.pump.openConnWithFdAndPeer(fd, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 1 }, 10);
        if (!self.tunnel) return conn;
        try t.expectEqual(upgrade.len, try self.pump.feedRaw(conn, upgrade, 10));
        while (self.pump.pollEvent()) |ev| if (ev == .http_request) try self.pump.proxyWebSocket(ev.http_request, .{
            .route = &route,
            .address = self.listener.boundIp(),
            .connect_timeout_ns = std.time.ns_per_s,
            .io_timeout_ns = std.time.ns_per_s,
            .deadline_ns = std.time.ns_per_s,
            .tunnel_idle_ns = std.time.ns_per_s,
            .completion = .{ .ctx = self, .finish = finished },
        }, 10);
        return conn;
    }

    fn finished(_: *anyopaque, _: ?u16, _: bool) void {}

    fn next(_: *anyopaque, out: []u8) anyerror!?u32 {
        @memset(out, 'S');
        return @intCast(out.len);
    }

    fn release(raw: *anyopaque) void {
        const self: *Reuse = @ptrCast(@alignCast(raw));
        self.opened = self.replace();
    }

    fn replace(self: *Reuse) !ConnId {
        // The second connection's own descriptor is free by now.
        const filler = linux.dup(self.fd);
        defer _ = linux.close(@intCast(filler));
        self.pump.closeConn(self.old);
        while (self.pump.pollEvent()) |_| {}
        const fd: std.posix.fd_t = @intCast(linux.dup(self.fd));
        return self.open(fd);
    }
};

test "an event of a closed connection does not reach the one that has its slot and descriptors" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const linux = std.os.linux;
    for (std.enums.values(enum { hangup, origin })) |event| {
        errdefer std.debug.print("{t}\n", .{event});
        var listener = try core_io.os_driver.TcpListener.bind(t.io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
        defer listener.close(t.io);
        const pump = try t.allocator.create(Reuse.Pump);
        defer t.allocator.destroy(pump);
        try pump.initInPlace(t.io, .{});
        defer pump.deinit();
        pump.accept_enabled = false;
        var pairs: [3][2]i32 = undefined;
        for (&pairs) |*pair| try t.expectEqual(0, linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.NONBLOCK, 0, pair));
        defer {
            for (&pairs) |*pair| _ = linux.close(pair[1]);
            _ = linux.close(pairs[2][0]);
        }
        var reuse: Reuse = .{ .pump = pump, .listener = &listener, .tunnel = event == .origin, .old = 0, .fd = pairs[2][0] };
        reuse.old = try reuse.open(pairs[0][0]);
        const old = &pump.slots[0];
        try t.expectEqual(reuse.old, old.conn_id);
        const get = "GET / HTTP/1.1\r\nHost: a\r\n\r\n";
        switch (event) {
            .hangup => {
                // Its request waits for an answer, so only the state of the
                // socket is watched.
                pump.setApplicationBodyPolicy(noUploads);
                _ = try pump.feedRaw(reuse.old, get, 10);
            },
            .origin => {
                for (0..100) |_| {
                    if (old.upstream.phase == .head) break;
                    pump.stepPoll(t.io, &listener, 1, 20);
                }
                try t.expectEqual(.head, old.upstream.phase);
                const accepted = core_io.poller.acceptPeerNonBlocking(listener.handle());
                core_io.poller.closeSocket(accepted.accepted.handle);
            },
        }
        const old_origin = old.upstream.fd;
        const busy = try pump.openConnWithFdAndPeer(pairs[1][0], .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 1 }, 10);
        _ = try pump.feedRaw(busy, get, 10);
        while (pump.pollEvent()) |_| {}
        try pump.respond(busy, &.{ .status = 200, .body = .{ .stream = .{ .ctx = &reuse, .nextFn = Reuse.next, .releaseFn = Reuse.release } } });
        if (event != .origin) _ = linux.shutdown(pairs[0][1], linux.SHUT.RDWR);
        _ = linux.shutdown(pairs[1][1], linux.SHUT.RDWR);
        // The origin's end of stream arrives by itself.
        if (event == .origin) {
            var poller: core_io.poller.Poller(1) = .{};
            try t.expect(poller.add(old_origin, 0, true, false));
            try t.expect(poller.wait(1000) > 0);
        }
        pump.rr_cursor = 1;
        pump.stepPoll(t.io, &listener, 0, 20);
        const opened = try reuse.opened.?;
        try t.expectEqual(pairs[0][0], old.fd);
        try t.expectEqual(old_origin, old.upstream.fd);
        try t.expectEqual(opened, old.conn_id);
        try t.expect(old.active and !old.poll_hangup and !old.close_after_flush);
        try t.expectEqual(1, pump.activeCount());
    }
}

fn noUploads(_: []const u8, _: []const u8) bool {
    return false;
}

test "an event of a closed socket does not close the connection that took the slot" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    for ([_]bool{ false, true }) |accepts| {
        errdefer std.debug.print("accepts: {}\n", .{accepts});
        const linux = std.os.linux;
        // One slot stays free, because a full pump does not accept.
        const Pump = stream_pump.HttpPump(3, 16);
        const pump = try t.allocator.create(Pump);
        defer t.allocator.destroy(pump);
        try pump.initInPlace(t.io, .{});
        defer pump.deinit();
        var pairs: [3][2]i32 = undefined;
        for (&pairs) |*pair| try t.expectEqual(0, linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM, 0, pair));
        defer for (&pairs) |*pair| {
            _ = linux.close(pair[1]);
        };
        var listener = try core_io.os_driver.TcpListener.bind(t.io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 1);
        defer listener.close(t.io);
        const peer: core_io.Address = .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 1 };
        // Added to the poll set first, then closed by the callback of the second.
        const idle = try pump.openConnWithFdAndPeer(pairs[0][0], peer, 10);
        const busy = try pump.openConnWithFdAndPeer(pairs[1][0], peer, 10);
        _ = try pump.feedRaw(busy, "GET / HTTP/1.1\r\nHost: a\r\n\r\n", 10);
        while (pump.pollEvent()) |_| {}
        var body: Body(Pump) = .{ .pump = pump, .conn = idle, .on_next = if (accepts) .close_only else .close, .at = 0, .fd = pairs[2][0] };
        try pump.respond(busy, &body.response());
        body.at = body.calls + 1;
        pump.rr_cursor = 0;
        // The next client gets the slot and the descriptor before the old event.
        var client: ?core_io.os_driver.TcpStream = if (accepts) try .connect(t.io, listener.bound_addr) else null;
        defer if (client) |*stream| stream.close(t.io);
        defer if (accepts) {
            _ = linux.close(pairs[2][0]);
        };
        pump.stepPoll(t.io, &listener, if (accepts) 1000 else 0, 20);
        try t.expectEqual(body.at, @min(body.calls, body.at));
        if (accepts) {
            try t.expectEqual(pairs[0][0], pump.slots[0].fd);
            try t.expect(pump.slots[0].conn_id != idle);
        } else try t.expectEqual(try body.opened.?, pump.slots[0].conn_id);
        try t.expect(pump.slots[0].active);
    }
}
