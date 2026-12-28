//! Test-only driver for `tests/tls_client.py`, built by `zig build tls-client-test`.
//!
//! `tls-client-fixture fetch|open|echo|duplex|requests [--ca PEM] [--pin HEX]... [--tls13] [--alpn A,B]
//! [--upload LEN] [--repeat N] [--count N] [--http1] [--unread] [--timeout MS] URL`
//!
//! `fetch` runs one `client.fetch`; `--upload` posts LEN bytes from stdin and
//! `--repeat` runs N of them that share their connections. `open` drives a `client.Connection` the way
//! another protocol would: it offers the `--alpn` list and, unless the server
//! chose `h2`, sends one HTTP/1.1 request on the raw stream. `echo` returns each
//! line the server sends. `duplex` numbers the lines it sends in one task while
//! another task reads. Both stop at the line `end`. `requests` runs `--count`
//! requests at once on one `HttpConnection` with a configuration of its own, and
//! prints a line for each; `--upload` streams LEN bytes with each, and `--unread`
//! reads no body until the connection has failed, which it must. Without `--ca` the system
//! trust store applies. Loopback is allowed. Prints `ok ...` and the response
//! body, or `error NAME` with exit status 1.

const std = @import("std");
const client = @import("client");

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    var out_buf: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(init.io, &out_buf);
    run(init, args, &stdout.interface) catch |err| {
        try stdout.interface.print("error {t}\n", .{err});
        try stdout.interface.flush();
        std.process.exit(1);
    };
    try stdout.interface.flush();
}

fn run(init: std.process.Init, args: []const [:0]const u8, out: *std.Io.Writer) !void {
    const io = init.io;
    const gpa = init.gpa;
    if (args.len < 3) return error.Usage;
    var pins: [17][32]u8 = undefined;
    var pin_count: usize = 0;
    var ca: ?[]const u8 = null;
    var min_tls_version: client.MinTlsVersion = .tls_1_2;
    var protocols: [8][]const u8 = undefined;
    var protocol_count: usize = 0;
    var upload_len: ?u64 = null;
    var repeat: ?u32 = null;
    var count: usize = 1;
    var timeout_ms: u32 = 20_000;
    var http1 = false;
    var unread = false;
    var i: usize = 2;
    while (i < args.len - 1) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--tls13")) {
            min_tls_version = .tls_1_3;
            continue;
        }
        if (std.mem.eql(u8, args[i], "--http1")) {
            http1 = true;
            continue;
        }
        if (std.mem.eql(u8, args[i], "--unread")) {
            unread = true;
            continue;
        }
        const value = args[i + 1];
        if (std.mem.eql(u8, args[i], "--ca")) {
            ca = value;
        } else if (std.mem.eql(u8, args[i], "--pin")) {
            if (value.len != 64) return error.Usage;
            _ = try std.fmt.hexToBytes(&pins[pin_count], value);
            pin_count += 1;
        } else if (std.mem.eql(u8, args[i], "--alpn")) {
            var names = std.mem.splitScalar(u8, value, ',');
            while (names.next()) |name| : (protocol_count += 1) protocols[protocol_count] = name;
        } else if (std.mem.eql(u8, args[i], "--upload")) {
            upload_len = try std.fmt.parseInt(u64, value, 10);
        } else if (std.mem.eql(u8, args[i], "--repeat")) {
            repeat = try std.fmt.parseInt(u32, value, 10);
        } else if (std.mem.eql(u8, args[i], "--count")) {
            count = try std.fmt.parseInt(usize, value, 10);
        } else if (std.mem.eql(u8, args[i], "--timeout")) {
            timeout_ms = try std.fmt.parseInt(u32, value, 10);
        } else return error.Usage;
        i += 1;
    }
    const url = args[args.len - 1];

    var roots: client.FetchRoots = if (ca) |path| blk: {
        var bundle: std.crypto.Certificate.Bundle = .empty;
        errdefer bundle.deinit(gpa);
        try bundle.addCertsFromFilePath(gpa, io, std.Io.Clock.real.now(io), std.Io.Dir.cwd(), path);
        break :blk try .only(gpa, bundle);
    } else try .system(gpa, io);
    defer roots.deinit();

    if (std.mem.eql(u8, args[1], "requests")) {
        const connection: *client.HttpConnection = try .open(io, gpa, url, .{
            .trust = .{ .roots = &roots },
            .min_tls_version = min_tls_version,
            .spki_pins = if (pin_count == 0) null else pins[0..pin_count],
            .ssrf_policy = .{ .allow_loopback = true },
            .connect_timeout_ms = timeout_ms,
            .http2 = if (http1) null else .{
                .settings = &.{
                    .{ .id = .header_table_size, .value = 65536 },
                    .{ .id = .enable_push, .value = 0 },
                    .{ .id = .initial_window_size, .value = 6 * 1024 * 1024 },
                    .{ .id = .max_header_list_size, .value = 256 * 1024 },
                },
                .connection_window_increment = 15_663_105,
                .pseudo_header_order = .{ .method, .authority, .scheme, .path },
                .priority = .{ .exclusive = true, .weight = 255 },
            },
        });
        defer connection.close();
        try out.print("ok protocol={t}\n", .{connection.protocol});
        const job: Job = .{ .io = io, .gpa = gpa, .connection = connection, .url = url, .upload_len = upload_len, .timeout_ms = timeout_ms, .unread = unread };
        const tasks = try gpa.alloc(std.Io.Future(Job.Result), count);
        defer gpa.free(tasks);
        var started: usize = 0;
        defer for (tasks[0..started]) |*task| {
            _ = task.cancel(io);
        };
        while (started < count) : (started += 1) tasks[started] = try io.concurrent(Job.run, .{&job});
        for (tasks) |*task| {
            const result = task.await(io);
            if (result.err) |err| {
                try out.print("error={t}\n", .{err});
            } else {
                try out.print("status={d} bytes={d} sha256={x} decoded={}\n", .{ result.status, result.len, &result.digest, result.decoded });
            }
        }
        return;
    }

    if (std.mem.eql(u8, args[1], "fetch")) {
        const response = try gpa.alloc(u8, 4 * 1024 * 1024);
        defer gpa.free(response);
        var stdin_buf: [4096]u8 = undefined;
        var stdin = std.Io.File.stdin().readerStreaming(io, &stdin_buf);
        var connections: client.IdleConnections = .{ .gpa = gpa };
        defer connections.deinit(io);
        for (0..repeat orelse 1) |_| {
            const reply = try client.fetch(io, gpa, url, .{
                .method = if (upload_len == null) .GET else .POST,
                .upload = if (upload_len) |length| .{ .reader = &stdin.interface, .length = length } else null,
                .trust = .{ .roots = &roots },
                .min_tls_version = min_tls_version,
                .spki_pins = if (pin_count == 0) null else pins[0..pin_count],
                .ssrf_policy = .{ .allow_loopback = true },
                .connections = if (repeat == null) null else &connections,
            }, response);
            try out.print("ok status={d}\n", .{reply.status});
            try out.writeAll(reply.body);
        }
        return;
    }

    var path_buf: [256]u8 = undefined;
    const target: client.Url = try .parse(url, &path_buf);
    const conn = try gpa.create(client.Connection);
    defer gpa.destroy(conn);
    try conn.open(io, gpa, target, .{
        .trust = .{ .roots = &roots },
        .min_tls_version = min_tls_version,
        .spki_pins = if (pin_count == 0) null else pins[0..pin_count],
        .alpn_protocols = protocols[0..protocol_count],
        .ssrf_policy = .{ .allow_loopback = true },
    });
    defer conn.close();
    if (std.mem.eql(u8, args[1], "echo")) {
        var lines: usize = 0;
        while (try readLine(conn)) |line| : (lines += 1) {
            try conn.writer().print("<{s}>\n", .{line});
            try conn.flush();
        }
        try conn.end();
        return out.print("ok lines={d}\n", .{lines});
    }
    if (std.mem.eql(u8, args[1], "duplex")) {
        var stop: std.atomic.Value(bool) = .init(false);
        var sender = try io.concurrent(sendLines, .{ io, conn, &stop });
        defer _ = sender.cancel(io) catch {};
        var lines: usize = 0;
        while (try readLine(conn)) |line| : (lines += 1) {
            if (try std.fmt.parseInt(usize, line, 10) != lines) return error.LineOutOfOrder;
        }
        stop.store(true, .release);
        const sent = try sender.await(io);
        try conn.end();
        return out.print("ok lines={d} sent={d}\n", .{ lines, sent });
    }
    const protocol = conn.negotiatedProtocol();
    try out.print("ok version={t} protocol={s}\n", .{ conn.tls.tls_version, protocol orelse "none" });
    if (protocol != null and std.mem.eql(u8, protocol.?, "h2")) {
        // The connection preface and an empty SETTINGS frame. The server's
        // first frame must be SETTINGS too (RFC 9113 3.4).
        try conn.writer().writeAll("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" ++ "\x00\x00\x00\x04\x00\x00\x00\x00\x00");
        try conn.flush();
        const frame = conn.reader().takeArray(9) catch |err| return conn.cause(err);
        try out.print("frame={d}\n", .{frame[3]});
    } else {
        try conn.writer().print("GET {s} HTTP/1.1\r\nHost: {s}\r\nConnection: close\r\n\r\n", .{ target.target, target.host });
        try conn.flush();
        _ = conn.reader().streamRemaining(out) catch |err| return conn.cause(err);
    }
    try conn.end();
}

/// One request on a shared connection.
const Job = struct {
    io: std.Io,
    gpa: std.mem.Allocator,
    connection: *client.HttpConnection,
    url: []const u8,
    upload_len: ?u64,
    timeout_ms: u32,
    unread: bool,

    const Result = struct {
        err: ?anyerror = null,
        status: u16 = 0,
        len: u64 = 0,
        digest: [32]u8 = undefined,
        decoded: bool = false,
    };

    fn run(job: *const Job) Result {
        return job.exchange() catch |err| .{ .err = err };
    }

    fn exchange(job: *const Job) !Result {
        const request = try job.connection.start(.{
            .url = job.url,
            .method = if (job.upload_len == null) "GET" else "POST",
            .headers = &.{
                .{ .name = "User-Agent", .value = "http-client-test/1.0" },
                .{ .name = "Accept", .value = "*/*" },
            },
            .body = if (job.upload_len) |len| .{ .stream = len } else .none,
            .content_decoding = .{},
            .read_timeout_ms = job.timeout_ms,
            .total_timeout_ms = 4 * job.timeout_ms,
        });
        defer request.deinit();
        var sender: ?std.Io.Future(anyerror!void) = if (job.upload_len) |len| try job.io.concurrent(upload, .{ request, len }) else null;
        defer if (sender) |*task| {
            _ = task.cancel(job.io) catch {};
        };
        const head = try request.receiveHead();
        if (job.unread) {
            var left = job.timeout_ms / 10;
            while (job.connection.failureCause() == null) : (left -= 1) {
                // Reading now would grant more window.
                if (left == 0) return error.ConnectionDidNotFail;
                try job.io.sleep(.fromMilliseconds(10), .awake);
            }
        }
        var result: Result = .{ .status = head.status, .decoded = request.decodedCodings() != null };
        var hash: std.crypto.hash.sha2.Sha256 = .init(.{});
        while (true) {
            const bytes = request.reader().peekGreedy(1) catch |err| switch (err) {
                error.EndOfStream => break,
                error.ReadFailed => return request.cause().?,
            };
            hash.update(bytes);
            result.len += bytes.len;
            request.reader().toss(bytes.len);
        }
        hash.final(&result.digest);
        return result;
    }

    fn upload(request: *client.HttpExchange, len: u64) anyerror!void {
        const block: [10_000]u8 = @splat('u');
        var left = len;
        while (left != 0) {
            const n: usize = @intCast(@min(left, block.len));
            try request.write(block[0..n]);
            left -= n;
        }
        try request.finish(&.{});
    }
};

/// The server's next line, or null for `end`.
fn readLine(conn: *client.Connection) !?[]const u8 {
    const line = conn.reader().takeDelimiterExclusive('\n') catch |err| return conn.cause(err);
    conn.reader().toss(1);
    return if (std.mem.eql(u8, line, "end")) null else line;
}

fn sendLines(io: std.Io, conn: *client.Connection, stop: *std.atomic.Value(bool)) !usize {
    var n: usize = 0;
    while (!stop.load(.acquire)) : (n += 1) {
        try conn.writer().print("<{d}>\n", .{n});
        try conn.flush();
        try io.sleep(.fromMicroseconds(200), .awake);
    }
    return n;
}
