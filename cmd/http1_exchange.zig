//! TLS I/O with time limits for the CLIs, and an HTTP/1 GET over it.
const std = @import("std");
const TcpStream = @import("core_io").os_driver.TcpStream;
const client = @import("client");
const http_wire = @import("http_wire");
const c = http_wire.c_cores.c;

/// Bounded I/O on a TLS session over a non-blocking socket. A read or write ends
/// after 5 seconds without a complete record, a handshake after 5 seconds
/// without any input, and all calls together at `deadline`.
pub const TlsIo = struct {
    io: std.Io,
    stream: *const TcpStream,
    ssl: *c.SSL,
    deadline: i96,

    pub fn init(io: std.Io, stream: *const TcpStream, ssl: *c.SSL, limit_ms: u32) TlsIo {
        return .{ .io = io, .stream = stream, .ssl = ssl, .deadline = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, limit_ms) * std.time.ns_per_ms };
    }

    fn stepDeadline(self: *const TlsIo) !i96 {
        const now = std.Io.Clock.awake.now(self.io).nanoseconds;
        if (now >= self.deadline) return error.ReadTimeout;
        return @min(self.deadline, now + 5 * std.time.ns_per_s);
    }

    fn wait(self: *const TlsIo, reason: c_int, deadline: i96) !void {
        const read_ready = reason == c.SSL_ERROR_WANT_READ;
        const write_ready = reason == c.SSL_ERROR_WANT_WRITE;
        if (!read_ready and !write_ready) return error.TlsIoFailed;
        try self.stream.waitReady(self.io, read_ready, write_ready, deadline, null);
        if (std.Io.Clock.awake.now(self.io).nanoseconds >= deadline) return error.ReadTimeout;
    }

    /// The client's side of the handshake.
    pub fn connect(self: *const TlsIo) !void {
        while (true) {
            const deadline = try self.stepDeadline();
            const n = c.SSL_connect(self.ssl);
            if (n == 1) return;
            try self.wait(c.SSL_get_error(self.ssl, n), deadline);
        }
    }

    pub fn writeAll(self: *const TlsIo, bytes: []const u8) !void {
        var offset: usize = 0;
        while (offset < bytes.len) {
            const deadline = try self.stepDeadline();
            while (true) {
                const n = c.SSL_write(self.ssl, bytes[offset..].ptr, @intCast(bytes.len - offset));
                if (n > 0) {
                    offset += @intCast(n);
                    break;
                }
                try self.wait(c.SSL_get_error(self.ssl, n), deadline);
            }
        }
    }

    /// Returns 0 after the peer's close_notify.
    pub fn read(self: *const TlsIo, buf: []u8) !usize {
        const deadline = try self.stepDeadline();
        while (true) {
            const n = c.SSL_read(self.ssl, buf.ptr, @intCast(buf.len));
            if (n > 0) return @intCast(n);
            const reason = c.SSL_get_error(self.ssl, n);
            // Only close_notify terminates a close-delimited response successfully.
            if (reason == c.SSL_ERROR_ZERO_RETURN) return 0;
            try self.wait(reason, deadline);
        }
    }
};

fn writeAll(ctx: *anyopaque, bytes: []const u8) !void {
    const tls_io: *TlsIo = @ptrCast(@alignCast(ctx));
    return tls_io.writeAll(bytes);
}

fn read(ctx: *anyopaque, buf: []u8) !usize {
    const tls_io: *TlsIo = @ptrCast(@alignCast(ctx));
    return tls_io.read(buf);
}

fn discardWriter(ctx: *anyopaque, _: *const client.ResponseHead) !*std.Io.Writer {
    return @ptrCast(@alignCast(ctx));
}

pub const Result = struct {
    status: u16,
    status_line: []const u8,
    body: []const u8,
    reusable: bool,
};

/// Result slices borrow response_buf. Close the session on any error.
pub fn get(
    io: std.Io,
    stream: *const TcpStream,
    ssl: *c.SSL,
    host: []const u8,
    path: []const u8,
    keep_alive: bool,
    traceparent: ?[]const u8,
    response_buf: []u8,
    comptime output: enum { capture, discard },
) !Result {
    var scratch: [4096]u8 = undefined;
    var discard_buf: [1024]u8 = undefined;
    var discard = std.Io.Writer.Discarding.init(&discard_buf);
    const opts = client.RequestOptions{
        .host = host,
        .path = path,
        .keep_alive = keep_alive,
        .headers = if (traceparent) |tp| &.{.{ .name = "traceparent", .value = tp }} else &.{},
        .response_sink = if (output == .discard) .{ .ctx = &discard.writer, .selectWriter = discardWriter } else null,
        .max_body_bytes = if (output == .discard) 64 * 1024 * 1024 else response_buf.len,
    };
    var tls_io: TlsIo = .init(io, stream, ssl, opts.total_timeout_ms);
    const response = try client.executeOnTransport(.{
        .ctx = &tls_io,
        .writeAllFn = writeAll,
        .readFn = read,
    }, opts, &scratch, response_buf);
    const head = response_buf[0..response.parsed.body_offset];
    const end = std.mem.indexOf(u8, head, "\r\n") orelse return error.InvalidStatusLine;
    return .{
        .status = response.status,
        .status_line = head[0..end],
        .body = response.body,
        .reusable = client.responseAllowsKeepAlive(opts, response),
    };
}
