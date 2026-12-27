//! slow_client_test: A client that keeps reading slowly outlives the idle
//! timeout through a live proxy route, also while only the kernel still holds
//! response bytes. A client that stops reading does not.

const std = @import("std");
const builtin = @import("builtin");
const t = std.testing;
const build_options = @import("build_options");
const core_io = @import("core_io");
const client = @import("client");
const ingress = @import("root.zig");
const TlsRw = @import("ws_tunnel_test.zig").TlsRw;
const TcpStream = core_io.os_driver.TcpStream;

const idle_ms = 1500;
// The slow client takes 640 KiB/s and opens its window only once it has read all of
// it. So the proxy waits for a window, and at the end for the kernel to deliver the
// last one, for longer than `idle_ms`.
const step_bytes = 128 * 1024;
const step_ms = 200;
const window_bytes = 0x180000;
const slow_bytes = 3 * window_bytes;
// More than all buffers on the way hold.
const stalled_bytes = 32 * 1024 * 1024;

fn bodyByte(i: usize) u8 {
    return @truncate(i % 251);
}

const Origin = struct {
    listener: *core_io.os_driver.TcpListener,
    /// How long the proxy kept the stalled client's response after its last progress.
    stalled_ms: std.atomic.Value(i64) = .init(-1),
    failed: std.atomic.Value(bool) = .init(false),

    fn serve(self: *Origin) void {
        self.run() catch self.failed.store(true, .release);
    }

    fn run(self: *Origin) !void {
        var stream = try self.listener.accept(t.io);
        defer stream.close(t.io);
        var head: [2048]u8 = undefined;
        var len: usize = 0;
        while (std.mem.indexOf(u8, head[0..len], "\r\n\r\n") == null) {
            const n = try stream.read(t.io, head[len..]);
            if (n == 0) return error.UnexpectedEof;
            len += n;
        }
        const stalled = std.mem.startsWith(u8, &head, "GET /stalled");
        const body_bytes: usize = if (stalled) stalled_bytes else slow_bytes;
        var moved = std.Io.Clock.awake.now(t.io);
        var out: [64 * 1024]u8 = undefined;
        try stream.writeAll(t.io, try std.fmt.bufPrint(&out, "HTTP/1.1 200 OK\r\nContent-Length: {d}\r\n\r\n", .{body_bytes}));
        var sent: usize = 0;
        while (sent < body_bytes) {
            const n = @min(out.len, body_bytes - sent);
            for (out[0..n], sent..) |*b, i| b.* = bodyByte(i);
            stream.writeAll(t.io, out[0..n]) catch |err| {
                if (!stalled) return err;
                break;
            };
            sent += n;
            moved = std.Io.Clock.awake.now(t.io);
        }
        if (!stalled) return;
        // The proxy closes its side when it gives up on the client.
        if (sent == body_bytes) return error.StalledClientBuffered;
        self.stalled_ms.store(@intCast(@divTrunc(std.Io.Clock.awake.now(t.io).nanoseconds - moved.nanoseconds, std.time.ns_per_ms)), .release);
    }
};

const Ingress = struct {
    server: *ingress.Server,
    upstream: []const u8,
    port: std.atomic.Value(u16) = .init(0),
    stop: std.atomic.Value(bool) = .init(false),
    result: anyerror!void = undefined,

    fn run(self: *Ingress) void {
        self.result = self.server.run(t.allocator, t.io, .{
            .port = 0,
            .bound_port = &self.port,
            .stop_requested = &self.stop,
            .cli_upstream = self.upstream,
            .io_timeout_ms = idle_ms,
            .install_signal_handlers = false,
        });
    }
};

/// Checks one HTTP/2 download, frame by frame.
const Download = struct {
    header: [9]u8 = undefined,
    header_len: usize = 0,
    payload_left: usize = 0,
    received: usize = 0,
    ended: bool = false,
    settings: bool = false,
    pong: bool = false,

    const request =
        "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" ++
        // SETTINGS: a window of `window_bytes` per stream. WINDOW_UPDATE: no limit
        // for the connection.
        "\x00\x00\x06\x04\x00\x00\x00\x00\x00" ++ "\x00\x04\x00\x18\x00\x00" ++
        "\x00\x00\x04\x08\x00\x00\x00\x00\x00" ++ "\x7f\xff\x00\x00" ++
        // HEADERS: GET https://localhost/
        "\x00\x00\x0e\x01\x05\x00\x00\x00\x01" ++ "\x82\x84\x87\x41\x09localhost";
    const settings_ack = "\x00\x00\x00\x04\x01\x00\x00\x00\x00";
    const window_update = "\x00\x00\x04\x08\x00\x00\x00\x00\x01" ++ "\x00\x18\x00\x00";
    const ping = "\x00\x00\x08\x06\x00\x00\x00\x00\x00" ++ "slowtest";

    fn read(self: *Download, c: *client.TlsClientConnection, buf: []u8) !void {
        const n = try TlsRw.readSome(c, t.io, buf);
        if (n == 0) return error.UnexpectedClientEof;
        var rest: []const u8 = buf[0..n];
        while (rest.len > 0) {
            if (self.header_len < self.header.len) {
                const take = @min(rest.len, self.header.len - self.header_len);
                @memcpy(self.header[self.header_len..][0..take], rest[0..take]);
                self.header_len += take;
                rest = rest[take..];
                if (self.header_len < self.header.len) return;
                self.payload_left = std.mem.readInt(u24, self.header[0..3], .big);
            } else {
                const take = @min(rest.len, self.payload_left);
                if (self.header[3] == 0) {
                    for (rest[0..take], self.received..) |b, i| if (b != bodyByte(i)) return error.CorruptBody;
                    self.received += take;
                }
                self.payload_left -= take;
                rest = rest[take..];
            }
            if (self.payload_left > 0) continue;
            self.header_len = 0;
            const flag = self.header[4] & 1 != 0;
            switch (self.header[3]) {
                0 => self.ended = flag,
                3, 7 => return error.DownloadAborted,
                4 => if (!flag) {
                    self.settings = true;
                },
                6 => self.pong = flag,
                else => {},
            }
        }
    }
};

fn readHead(c: *client.TlsClientConnection, buf: []u8) !void {
    var len: usize = 0;
    while (true) {
        const n = try TlsRw.readSome(c, t.io, buf[len..]);
        if (n == 0) return error.UnexpectedClientEof;
        len += n;
        if (std.mem.indexOf(u8, buf[0..len], "\r\n\r\n") != null) {
            try t.expect(std.mem.startsWith(u8, buf, "HTTP/1.1 200"));
            return;
        }
    }
}

test "a proxied download outlives the idle timeout while the client drains and ends once it stalls" {
    if (!build_options.enable_tls or !build_options.enable_h2 or builtin.os.tag != .linux) return error.SkipZigTest;
    const io = t.io;
    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer listener.close(io);
    var origin = Origin{ .listener = &listener };

    var upstream: [32]u8 = undefined;
    const server = try t.allocator.create(ingress.Server);
    defer t.allocator.destroy(server);
    server.init();
    var runner = Ingress{
        .server = server,
        .upstream = try std.fmt.bufPrint(&upstream, "127.0.0.1:{d}", .{listener.bound_addr.port}),
    };
    const proxy = try std.Thread.spawn(.{}, Ingress.run, .{&runner});
    defer {
        runner.stop.store(true, .release);
        proxy.join();
        runner.result catch |err| @panic(@errorName(err));
    }
    for (0..600) |_| {
        if (runner.port.load(.acquire) != 0) break;
        try io.sleep(.fromMilliseconds(5), .awake);
    } else return error.IngressStartTimeout;
    const addr = core_io.Address{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = runner.port.load(.acquire) };
    var ctx = try client.TlsClientContext.init(io, .{ .verify_peer = false });
    defer ctx.deinit();

    var buf: [16 * 1024]u8 = undefined;
    var stalled = try client.TlsClientConnection.connect(io, &ctx, addr, .{ .enforce_ssrf = false });
    TlsRw.writeAll(&stalled, io, "GET /stalled HTTP/1.1\r\nHost: localhost\r\n\r\n") catch |err| {
        stalled.deinit();
        return err;
    };
    const stalled_origin = std.Thread.spawn(.{}, Origin.serve, .{&origin}) catch |err| {
        stalled.deinit();
        return err;
    };
    defer stalled_origin.join();
    // Runs before the join above, so a failed check cannot leave the origin waiting.
    defer stalled.deinit();
    try readHead(&stalled, &buf);

    // The client library offers no HTTP/2 itself, so its configuration refuses "h2".
    var h2_ctx = try client.TlsClientContext.init(io, .{ .verify_peer = false });
    defer h2_ctx.deinit();
    h2_ctx.alpn_buf[0..2].* = "h2".*;
    h2_ctx.alpn_len = 2;
    var slow = try client.TlsClientConnection.connect(io, &h2_ctx, addr, .{ .enforce_ssrf = false });
    TlsRw.writeAll(&slow, io, Download.request) catch |err| {
        slow.deinit();
        return err;
    };
    // A small receive buffer keeps the undelivered bytes in the proxy's send queue.
    std.posix.setsockopt(slow.stream.handle(), std.posix.SOL.SOCKET, std.posix.SO.RCVBUF, &std.mem.toBytes(@as(c_int, 32 * 1024))) catch |err| {
        slow.deinit();
        return err;
    };
    const slow_origin = std.Thread.spawn(.{}, Origin.serve, .{&origin}) catch |err| {
        slow.deinit();
        return err;
    };
    defer slow_origin.join();
    defer slow.deinit();

    var download = Download{};
    var acknowledged = false;
    var pause_at: usize = step_bytes;
    var window_end: usize = window_bytes;
    while (!download.ended) {
        try download.read(&slow, &buf);
        if (download.settings and !acknowledged) {
            acknowledged = true;
            try TlsRw.writeAll(&slow, io, Download.settings_ack);
        }
        if (download.received == window_end and !download.ended) {
            window_end += window_bytes;
            try TlsRw.writeAll(&slow, io, Download.window_update);
        }
        if (download.received >= pause_at) {
            pause_at += step_bytes;
            try io.sleep(.fromMilliseconds(step_ms), .awake);
        }
    }
    try t.expectEqual(slow_bytes, download.received);
    // A connection closed while the kernel still held the tail cannot answer.
    try TlsRw.writeAll(&slow, io, Download.ping);
    while (!download.pong) try download.read(&slow, &buf);
    // The stalled download started first, so it must be over.
    const stalled_ms = origin.stalled_ms.load(.acquire);
    try t.expect(stalled_ms >= 0 and stalled_ms < idle_ms * 7 / 4);
    try t.expect(!origin.failed.load(.acquire));
}
