//! sluice-load: Multi-threaded single-binary direct-TLS 1.3 load testing CLI
//! supporting HTTP/1.1, HTTP/2 (ALPN `h2`), and HTTP/3 / QUIC v1
//! over UDP (`--proto h3`), persistent connection reuse (`--keep-alive`),
//! optional mTLS client certificates, atomic request work-stealing, and
//! real-time p50/p95/p99 latency reporting via `telemetry.LatencyHistogram`.

const std = @import("std");
const build_options = @import("build_options");
const core_io = @import("core_io");
const tls = @import("tls");
const pki = @import("pki");
const http_wire = @import("http_wire");
const telemetry = @import("telemetry");

const cli_http1 = @import("cli_http1");
const c = http_wire.c_cores.c;

const concurrency_max: u32 = 64;

const Proto = enum { h1, h2, h3 };

var g_next_req: std.atomic.Value(u32) = std.atomic.Value(u32).init(0);
var g_ok_2xx: std.atomic.Value(u32) = std.atomic.Value(u32).init(0);
var g_status_3xx: std.atomic.Value(u32) = std.atomic.Value(u32).init(0);
var g_status_4xx: std.atomic.Value(u32) = std.atomic.Value(u32).init(0);
var g_status_429: std.atomic.Value(u32) = std.atomic.Value(u32).init(0);
var g_status_5xx: std.atomic.Value(u32) = std.atomic.Value(u32).init(0);
var g_errors: std.atomic.Value(u32) = std.atomic.Value(u32).init(0);
var g_hist = telemetry.LatencyHistogram{};
var g_hist_lock: std.atomic.Value(u32) = std.atomic.Value(u32).init(0);

fn recordSample(status: u16, dur_ns: u64) void {
    if (status == 429) {
        _ = g_status_429.fetchAdd(1, .monotonic);
    } else if (status >= 200 and status < 300) {
        _ = g_ok_2xx.fetchAdd(1, .monotonic);
    } else if (status >= 300 and status < 400) {
        _ = g_status_3xx.fetchAdd(1, .monotonic);
    } else if (status >= 400 and status < 500) {
        _ = g_status_4xx.fetchAdd(1, .monotonic);
    } else if (status >= 500) {
        _ = g_status_5xx.fetchAdd(1, .monotonic);
    } else {
        _ = g_errors.fetchAdd(1, .monotonic);
    }

    while (g_hist_lock.cmpxchgWeak(0, 1, .acquire, .monotonic) != null) {
        std.atomic.spinLoopHint();
    }
    defer g_hist_lock.store(0, .release);
    g_hist.record(dur_ns);
}

fn parseIpv4(raw: []const u8) ![4]u8 {
    var out: [4]u8 = undefined;
    var it = std.mem.splitScalar(u8, raw, '.');
    var idx: usize = 0;
    while (it.next()) |part| {
        if (idx >= 4) return error.InvalidIpv4;
        out[idx] = std.fmt.parseInt(u8, part, 10) catch return error.InvalidIpv4;
        idx += 1;
    }
    if (idx != 4) return error.InvalidIpv4;
    return out;
}

const h2 = http_wire.h2_session;

fn createH2Session() !*h2.Session {
    return .create(std.heap.smp_allocator, .client, .{
        .settings = &.{.{ .id = .enable_push, .value = 0 }},
        .streams_max = 1,
    });
}

/// Longest TLS handshake and longest HTTP/2 exchange, however much arrives.
/// An HTTP/1.1 exchange has the same limit.
const io_limit_ms = 30_000;
/// How often a request that the server did not process is sent again, each time
/// on a new connection, before it counts as an error.
const h2_retries_max = 3;

const H2Outcome = union(enum) {
    /// The final status of a response that arrived completely.
    status: u16,
    failed,
    /// The server says that it did not process the request.
    refused,

    fn code(outcome: H2Outcome) u16 {
        return switch (outcome) {
            .status => |status| status,
            .failed, .refused => 0,
        };
    }
};

fn runOneH2OnSession(session: *h2.Session, tls_io: *const cli_http1.TlsIo, sni: []const u8, path: []const u8) H2Outcome {
    const NoBody = struct {
        pub fn read(_: @This(), _: h2.StreamId, _: []u8) h2.Read {
            return .failed;
        }
    };
    var response: H2Response = .{
        .stream = session.request(&.{
            .{ .name = ":method", .value = "GET" },
            .{ .name = ":scheme", .value = "https" },
            .{ .name = ":authority", .value = sni },
            .{ .name = ":path", .value = path },
        }, .{}) catch |err| return switch (err) {
            // The server lowered its limit to 0 since the last request.
            error.ConcurrencyLimit => .refused,
            else => .failed,
        },
    };

    var rx_buf: [8192]u8 = undefined;
    var can_send = true;
    while (response.outcome == null) {
        while (can_send) {
            const bytes = session.output(NoBody{}) catch return .failed;
            if (bytes.len == 0) break;
            tls_io.writeAll(bytes) catch {
                // A GOAWAY sent before the server closed can still be read.
                can_send = false;
                break;
            };
            session.sent(bytes.len);
            while (session.takeEvent()) |event| response.note(event);
        }
        if (response.outcome != null) break;
        const n = tls_io.read(&rx_buf) catch return .failed;
        if (n == 0) return .failed;
        const now_ns: i64 = @intCast(std.Io.Clock.awake.now(tls_io.io).nanoseconds);
        response.receive(session, rx_buf[0..n], now_ns) catch return .failed;
        if (session.hasFailed() and response.outcome == null) return .failed;
    }
    return response.outcome.?;
}

const H2Response = struct {
    stream: h2.StreamId,
    status: u16 = 0,
    outcome: ?H2Outcome = null,

    /// Hands all of `bytes` to the session, which can include the start of a
    /// frame after the response.
    fn receive(response: *H2Response, session: *h2.Session, bytes: []const u8, now_ns: i64) !void {
        session.now_ns = now_ns;
        var input = bytes;
        while (try session.receive(&input)) |event| response.note(event);
    }

    fn note(response: *H2Response, event: h2.Event) void {
        switch (event) {
            .field => |field| if (field.stream == response.stream and std.mem.eql(u8, field.name, ":status")) {
                response.status = std.fmt.parseInt(u16, field.value, 10) catch 0;
            },
            .closed => |closed| if (closed.stream == response.stream) {
                response.outcome = if (closed.code == .no_error and !closed.by_peer)
                    .{ .status = response.status }
                else if (closed.code == .refused_stream and closed.by_peer and response.status == 0)
                    .refused
                else
                    .failed;
            },
            else => {},
        }
    }
};

fn runOneH2(tls_io: *const cli_http1.TlsIo, sni: []const u8, path: []const u8) H2Outcome {
    const session = createH2Session() catch return .failed;
    defer session.release();
    return runOneH2OnSession(session, tls_io, sni, path);
}

fn resolveVerifyName(host: []const u8, sni: []const u8, sni_explicit: bool) []const u8 {
    if (sni_explicit) return sni;
    return host;
}

fn buildLoadTlsCtx(
    io: std.Io,
    cacert: ?[]const u8,
    cert: ?[]const u8,
    key: ?[]const u8,
    verify_peer: bool,
) !*anyopaque {
    const ssl_ctx_raw = try tls.ctx.createClientCtx(.{
        .verify_peer = verify_peer,
        .use_default_verify_paths = verify_peer and cacert == null,
        .insecure_skip_verify = !verify_peer,
    });
    errdefer tls.ctx.freeCtx(ssl_ctx_raw);
    try pki.x509.loadPemFilesIntoSslCtx(io, ssl_ctx_raw, cacert, cert, key);
    return ssl_ctx_raw;
}

fn buildLoadH3Ctx(
    io: std.Io,
    cacert: ?[]const u8,
    cert: ?[]const u8,
    key: ?[]const u8,
    verify_peer: bool,
) !http_wire.quic_h3.H3ClientContext {
    const h3_ctx = try http_wire.quic_h3.initH3ClientContext(.{
        .verify_peer = verify_peer,
        .use_default_verify_paths = verify_peer and cacert == null,
        .insecure_skip_verify = !verify_peer,
    });
    errdefer http_wire.quic_h3.deinitH3ClientContext(h3_ctx);
    try pki.x509.loadPemFilesIntoSslCtx(io, h3_ctx.rawCtx(), cacert, cert, key);
    return h3_ctx;
}

/// The socket stays non-blocking.
fn connectTls(io: std.Io, stream: *const core_io.os_driver.TcpStream, ssl: *c.SSL) bool {
    if (c.SSL_set_fd(ssl, stream.handle()) != 1 or !stream.setNonBlocking()) return false;
    cli_http1.TlsIo.init(io, stream, ssl, io_limit_ms).connect() catch return false;
    return true;
}

const WorkerCtx = struct {
    io: std.Io,
    ip: [4]u8,
    port: u16,
    verify_name: []const u8,
    verify_peer: bool,
    path: []const u8,
    proto: Proto,
    keep_alive: bool,
    total_requests: u32,
    ssl_ctx: ?*c.SSL_CTX = null,
    h3_ctx: ?http_wire.quic_h3.H3ClientContext = null,
};

fn workerH3(ctx: WorkerCtx) void {
    while (true) {
        const idx = g_next_req.fetchAdd(1, .acq_rel);
        if (idx >= ctx.total_requests) break;

        const t0 = std.Io.Clock.awake.now(ctx.io);
        const status = http_wire.quic_h3.h3GetStatus(ctx.io, ctx.port, ctx.path, .{
            .server_ip = ctx.ip,
            .server_name = ctx.verify_name,
            .verify_peer = ctx.verify_peer,
            .insecure_skip_verify = !ctx.verify_peer,
            .client_ctx = ctx.h3_ctx,
        }) catch |err| {
            _ = g_errors.fetchAdd(1, .monotonic);
            if (err == error.Canceled) break;
            continue;
        };
        const t1 = std.Io.Clock.awake.now(ctx.io);
        const dur_ns: u64 = @intCast(@max(1, t0.durationTo(t1).nanoseconds));
        recordSample(status, dur_ns);
    }
}

// Only request a replacement session after claiming and recording a sample, or
// to send a refused HTTP/2 request again. `h2_retries` is how often that was
// done for a request that is claimed and not recorded yet, or else 0.
fn workerKeepAlive(ctx: WorkerCtx, h2_retries: *u32) bool {
    var resp_buf: [http_wire.header_bytes_max]u8 = undefined;

    var stream = core_io.os_driver.TcpStream.connect(ctx.io, .{ .ip_v4 = ctx.ip, .port = ctx.port }) catch {
        while (g_next_req.fetchAdd(1, .acq_rel) < ctx.total_requests) {
            _ = g_errors.fetchAdd(1, .monotonic);
        }
        return false;
    };
    defer stream.close(ctx.io);

    const ssl = c.SSL_new(ctx.ssl_ctx orelse return false) orelse return false;
    defer c.SSL_free(ssl);
    tls.ctx.bindPeerIdentity(ssl, ctx.verify_name, ctx.verify_peer) catch {
        while (g_next_req.fetchAdd(1, .acq_rel) < ctx.total_requests) {
            _ = g_errors.fetchAdd(1, .monotonic);
        }
        return false;
    };
    if (build_options.enable_h2 and ctx.proto == .h2) {
        const alpn = "\x02h2";
        _ = c.SSL_set_alpn_protos(ssl, alpn.ptr, alpn.len);
    } else {
        const alpn = "\x08http/1.1";
        _ = c.SSL_set_alpn_protos(ssl, alpn.ptr, alpn.len);
    }

    if (!connectTls(ctx.io, &stream, ssl)) {
        while (g_next_req.fetchAdd(1, .acq_rel) < ctx.total_requests) {
            _ = g_errors.fetchAdd(1, .monotonic);
        }
        return false;
    }
    defer _ = c.SSL_shutdown(ssl);

    if (build_options.enable_h2 and ctx.proto == .h2) {
        const session = createH2Session() catch return false;
        defer session.release();

        // A new session accepts at least one request.
        while (session.acceptsRequests()) {
            if (h2_retries.* == 0 and g_next_req.fetchAdd(1, .acq_rel) >= ctx.total_requests) return false;

            const t0 = std.Io.Clock.awake.now(ctx.io);
            const outcome = runOneH2OnSession(session, &.init(ctx.io, &stream, ssl, io_limit_ms), ctx.verify_name, ctx.path);
            const t1 = std.Io.Clock.awake.now(ctx.io);
            if (outcome == .refused and h2_retries.* < h2_retries_max) {
                h2_retries.* += 1;
                break;
            }
            h2_retries.* = 0;
            const dur_ns: u64 = @intCast(@max(1, t0.durationTo(t1).nanoseconds));
            recordSample(outcome.code(), dur_ns);
            if (outcome != .status) break;
        }
        return true;
    } else {
        while (true) {
            const idx = g_next_req.fetchAdd(1, .acq_rel);
            if (idx >= ctx.total_requests) break;

            const t0 = std.Io.Clock.awake.now(ctx.io);
            const result = cli_http1.get(ctx.io, &stream, ssl, ctx.verify_name, ctx.path, true, null, &resp_buf, .discard) catch null;
            const t1 = std.Io.Clock.awake.now(ctx.io);
            const dur_ns: u64 = @intCast(@max(1, t0.durationTo(t1).nanoseconds));
            recordSample(if (result) |r| r.status else 0, dur_ns);
            if (result == null or !result.?.reusable) return true;
        }
    }
    return false;
}

// Check only after all workers have joined. A failed session allocation leaves
// work available to other workers, and an exhausted worker can claim past the end.
fn checkCompletion(total: u32, next: u32) !void {
    if (next < total) return error.IncompleteLoadRun;
}

fn workerMain(ctx: WorkerCtx) void {
    if (ctx.proto == .h3) {
        workerH3(ctx);
        return;
    }
    if (ctx.keep_alive) {
        var h2_retries: u32 = 0;
        while (h2_retries != 0 or g_next_req.load(.acquire) < ctx.total_requests) {
            if (!workerKeepAlive(ctx, &h2_retries)) break;
        }
        // The connection for another try could not be made.
        if (h2_retries != 0) _ = g_errors.fetchAdd(1, .monotonic);
        return;
    }

    var resp_buf: [http_wire.header_bytes_max]u8 = undefined;
    var h2_retries: u32 = 0;

    while (true) {
        const retries = h2_retries;
        h2_retries = 0;
        if (retries == 0 and g_next_req.fetchAdd(1, .acq_rel) >= ctx.total_requests) break;

        const t0 = std.Io.Clock.awake.now(ctx.io);
        var stream = core_io.os_driver.TcpStream.connect(ctx.io, .{ .ip_v4 = ctx.ip, .port = ctx.port }) catch {
            _ = g_errors.fetchAdd(1, .monotonic);
            continue;
        };
        defer stream.close(ctx.io);

        const ssl = c.SSL_new(ctx.ssl_ctx orelse {
            _ = g_errors.fetchAdd(1, .monotonic);
            continue;
        }) orelse {
            _ = g_errors.fetchAdd(1, .monotonic);
            continue;
        };
        defer c.SSL_free(ssl);

        tls.ctx.bindPeerIdentity(ssl, ctx.verify_name, ctx.verify_peer) catch {
            _ = g_errors.fetchAdd(1, .monotonic);
            continue;
        };
        if (build_options.enable_h2 and ctx.proto == .h2) {
            const alpn = "\x02h2";
            _ = c.SSL_set_alpn_protos(ssl, alpn.ptr, alpn.len);
        } else {
            const alpn = "\x08http/1.1";
            _ = c.SSL_set_alpn_protos(ssl, alpn.ptr, alpn.len);
        }

        if (!connectTls(ctx.io, &stream, ssl)) {
            _ = g_errors.fetchAdd(1, .monotonic);
            continue;
        }

        var status: u16 = 0;
        if (build_options.enable_h2 and ctx.proto == .h2) {
            const outcome = runOneH2(&.init(ctx.io, &stream, ssl, io_limit_ms), ctx.verify_name, ctx.path);
            if (outcome == .refused and retries < h2_retries_max) {
                _ = c.SSL_shutdown(ssl);
                h2_retries = retries + 1;
                continue;
            }
            status = outcome.code();
        } else {
            if (cli_http1.get(ctx.io, &stream, ssl, ctx.verify_name, ctx.path, false, null, &resp_buf, .discard)) |result| {
                status = result.status;
            } else |_| {}
        }
        _ = c.SSL_shutdown(ssl);

        const t1 = std.Io.Clock.awake.now(ctx.io);
        const dur_ns: u64 = @intCast(@max(1, t0.durationTo(t1).nanoseconds));
        recordSample(status, dur_ns);
    }
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    var host: []const u8 = "127.0.0.1";
    var port: u16 = 8443;
    var path: []const u8 = "/healthz";
    var sni: []const u8 = "localhost";
    var sni_explicit = false;
    var proto: Proto = .h1;
    var keep_alive = false;
    var concurrency: u32 = 4;
    var total_requests: u32 = 100;
    var insecure = false;
    var cacert: ?[]const u8 = null;
    var cert: ?[]const u8 = null;
    var key: ?[]const u8 = null;
    var show_help = false;

    var arg_buf: [8192]u8 = undefined;
    var arg_fba = std.heap.FixedBufferAllocator.init(&arg_buf);
    var args = try init.minimal.args.iterateAllocator(arg_fba.allocator());
    _ = args.next();
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            show_help = true;
        } else if (std.mem.eql(u8, arg, "--host")) {
            if (args.next()) |v| host = v;
        } else if (std.mem.eql(u8, arg, "--port")) {
            if (args.next()) |v| port = std.fmt.parseInt(u16, v, 10) catch 8443;
        } else if (std.mem.eql(u8, arg, "--path")) {
            if (args.next()) |v| path = v;
        } else if (std.mem.eql(u8, arg, "--sni")) {
            if (args.next()) |v| {
                sni = v;
                sni_explicit = true;
            }
        } else if (std.mem.eql(u8, arg, "--proto")) {
            if (args.next()) |v| {
                if (std.mem.eql(u8, v, "h2")) {
                    proto = .h2;
                } else if (std.mem.eql(u8, v, "h3")) {
                    proto = .h3;
                } else {
                    proto = .h1;
                }
            }
        } else if (std.mem.eql(u8, arg, "--keep-alive") or std.mem.eql(u8, arg, "-k")) {
            keep_alive = true;
        } else if (std.mem.eql(u8, arg, "--concurrency") or std.mem.eql(u8, arg, "-c")) {
            if (args.next()) |v| {
                const parsed = std.fmt.parseInt(u32, v, 10) catch 4;
                concurrency = std.math.clamp(parsed, 1, concurrency_max);
            }
        } else if (std.mem.eql(u8, arg, "--requests") or std.mem.eql(u8, arg, "-n")) {
            if (args.next()) |v| total_requests = @max(1, std.fmt.parseInt(u32, v, 10) catch 100);
        } else if (std.mem.eql(u8, arg, "--insecure")) {
            insecure = true;
        } else if (std.mem.eql(u8, arg, "--cacert")) {
            cacert = args.next();
        } else if (std.mem.eql(u8, arg, "--cert")) {
            cert = args.next();
        } else if (std.mem.eql(u8, arg, "--key")) {
            key = args.next();
        }
    }

    if (show_help) {
        std.debug.print(
            "sluice-load: multi-threaded direct-TLS 1.3 HTTP/1.1, HTTP/2 & HTTP/3 load testing CLI\n" ++
                "Usage: sluice-load --host <ipv4> --port <port> --path <path> [--proto h1|h2|h3]\n" ++
                "                   [-k|--keep-alive] [-c|--concurrency <1..64>] [-n|--requests <n>]\n" ++
                "                   [--insecure] [--cacert <pem>] [--cert <pem>] [--key <pem>]\n",
            .{},
        );
        return;
    }

    if (!build_options.enable_tls) return error.TlsDisabled;
    if (proto == .h2 and !build_options.enable_h2) return error.Http2Disabled;
    if (proto == .h3 and !build_options.enable_quic) return error.QuicDisabled;

    const ip = try parseIpv4(host);
    const verify_peer = (cacert != null or !insecure);
    const verify_name = resolveVerifyName(host, sni, sni_explicit);
    var ssl_ctx_raw: ?*anyopaque = null;
    defer if (ssl_ctx_raw) |raw| tls.ctx.freeCtx(raw);
    var h3_ctx: ?http_wire.quic_h3.H3ClientContext = null;
    defer if (h3_ctx) |cctx| http_wire.quic_h3.deinitH3ClientContext(cctx);
    if (proto == .h3) {
        h3_ctx = try buildLoadH3Ctx(io, cacert, cert, key, verify_peer);
    } else {
        ssl_ctx_raw = try buildLoadTlsCtx(io, cacert, cert, key, verify_peer);
    }

    const start_ts = std.Io.Clock.awake.now(io);

    var threads: [concurrency_max]?std.Thread = @splat(null);
    const wctx = WorkerCtx{
        .io = io,
        .ip = ip,
        .port = port,
        .verify_name = verify_name,
        .verify_peer = verify_peer,
        .path = path,
        .proto = proto,
        .keep_alive = keep_alive,
        .total_requests = total_requests,
        .ssl_ctx = if (ssl_ctx_raw) |raw| @ptrCast(@alignCast(raw)) else null,
        .h3_ctx = h3_ctx,
    };

    for (0..concurrency) |i| {
        threads[i] = try std.Thread.spawn(.{}, workerMain, .{wctx});
    }
    for (0..concurrency) |i| {
        if (threads[i]) |t| t.join();
    }
    try checkCompletion(total_requests, g_next_req.load(.acquire));

    const end_ts = std.Io.Clock.awake.now(io);
    const wall_ns: u64 = @intCast(@max(1, start_ts.durationTo(end_ts).nanoseconds));
    const wall_ms_whole = wall_ns / 1_000_000;
    const rps: u64 = (@as(u64, total_requests) * 1_000_000_000) / wall_ns;

    const p50_us = g_hist.percentileUpperNs(50) / 1_000;
    const p95_us = g_hist.percentileUpperNs(95) / 1_000;
    const p99_us = g_hist.percentileUpperNs(99) / 1_000;

    std.debug.print(
        "sluice-load summary ({s}, keep_alive={any}, concurrency={d}, target=https://{s}:{d}{s}):\n" ++
            "  requests : {d} completed in {d} ms ({d} req/sec)\n" ++
            "  status   : 2xx={d} 3xx={d} 4xx={d} 429={d} 5xx={d} errors={d}\n" ++
            "  latency  : p50<={d}us p95<={d}us p99<={d}us\n",
        .{
            @tagName(proto),
            keep_alive,
            concurrency,
            host,
            port,
            path,
            total_requests,
            wall_ms_whole,
            rps,
            g_ok_2xx.load(.monotonic),
            g_status_3xx.load(.monotonic),
            g_status_4xx.load(.monotonic),
            g_status_429.load(.monotonic),
            g_status_5xx.load(.monotonic),
            g_errors.load(.monotonic),
            p50_us,
            p95_us,
            p99_us,
        },
    );
}

test "sluice-load suppresses completion when replacement session setup leaves work unclaimed" {
    // The first response closed the connection. No worker claimed either
    // remaining request after replacement session allocation failed.
    try std.testing.expectError(error.IncompleteLoadRun, checkCompletion(3, 1));
    try std.testing.expectError(error.IncompleteLoadRun, checkCompletion(3, 0));
    try checkCompletion(3, 3);
    try checkCompletion(3, 4);
}

test "an HTTP/2 connection outlives reads that end inside a frame and many cheap frames" {
    const session = try createH2Session();
    defer session.release();
    const Source = struct {
        pub fn read(_: @This(), _: h2.StreamId, _: []u8) h2.Read {
            return .failed;
        }
    };
    const request = [_]h2.Field{
        .{ .name = ":method", .value = "GET" },     .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "test" }, .{ .name = ":path", .value = "/" },
    };
    const second = std.time.ns_per_s;
    const settings = "\x00\x00\x00\x04\x00\x00\x00\x00\x00";
    const ping = "\x00\x00\x08\x06\x00\x00\x00\x00\x0012345678";
    // 300 cheap frames a second are within the limit for any length of time.
    for (0..200) |round| {
        var response: H2Response = .{ .stream = try session.request(&request, .{}) };
        while (true) {
            const bytes = try session.output(Source{});
            if (bytes.len == 0) break;
            session.sent(bytes.len);
            while (session.takeEvent()) |event| response.note(event);
        }
        const now_ns: i64 = @intCast((round + 1) * second);
        // After the first response its frame continues.
        try response.receive(session, if (round == 0) settings else ping[5..], now_ns);
        for (0..300) |_| try response.receive(session, ping, now_ns);
        while (true) {
            const bytes = try session.output(Source{});
            if (bytes.len == 0) break;
            session.sent(bytes.len);
        }
        try std.testing.expectEqual(null, response.outcome);
        var head = "\x00\x00\x01\x01\x05\x00\x00\x00\x00\x89".*;
        std.mem.writeInt(u32, head[5..9], response.stream, .big);
        try response.receive(session, &(head ++ ping[0..5].*), now_ns);
        try std.testing.expectEqual(H2Outcome{ .status = 204 }, response.outcome);
        try std.testing.expect(!session.hasFailed());
    }
}

test "a peer that sends a TLS record in small pieces cannot outlast the limit" {
    if (comptime !build_options.enable_c_cores) return;
    const io = std.testing.io;
    var leaf = try pki.x509.issueLeaf(null, "localhost", "DNS:localhost", .server_auth, 1, 3600);
    defer leaf.deinit();
    const server_ctx = try tls.ctx.createServerCtx(.{});
    defer tls.ctx.freeCtx(server_ctx);
    try std.testing.expectEqual(1, c.SSL_CTX_use_certificate(@ptrCast(@alignCast(server_ctx)), @ptrCast(leaf.cert)));
    try std.testing.expectEqual(1, c.SSL_CTX_use_PrivateKey(@ptrCast(@alignCast(server_ctx)), @ptrCast(leaf.pkey)));
    const client_ctx = try buildLoadTlsCtx(io, null, null, null, false);
    defer tls.ctx.freeCtx(client_ctx);

    const address: std.Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try address.listen(io, .{});
    defer listener.deinit(io);
    const Peer = struct {
        fn run(server: *std.Io.net.Server, ctx: *anyopaque) !void {
            const accepted = try server.accept(std.testing.io);
            defer accepted.close(std.testing.io);
            const ssl = c.SSL_new(@ptrCast(@alignCast(ctx))) orelse return error.OutOfMemory;
            defer c.SSL_free(ssl);
            if (c.SSL_set_fd(ssl, @intCast(accepted.socket.handle)) != 1 or c.SSL_accept(ssl) != 1) return error.HandshakeFailed;
            // The start of a record of 16 KiB, then an octet every 10 ms.
            var writer = accepted.writer(std.testing.io, &.{});
            try writer.interface.writeAll("\x17\x03\x03\x40\x00");
            for (0..500) |_| {
                writer.interface.writeAll("x") catch return;
                try std.testing.io.sleep(.fromMilliseconds(10), .awake);
            }
        }
    };
    var peer = try io.concurrent(Peer.run, .{ &listener, server_ctx });
    defer peer.cancel(io) catch {};
    {
        var stream = try core_io.os_driver.TcpStream.connect(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = listener.socket.address.getPort() });
        defer stream.close(io);
        const ssl = c.SSL_new(@ptrCast(@alignCast(client_ctx))) orelse return error.OutOfMemory;
        defer c.SSL_free(ssl);
        try std.testing.expect(c.SSL_set_fd(ssl, stream.handle()) == 1 and stream.setNonBlocking());
        try cli_http1.TlsIo.init(io, &stream, ssl, 5_000).connect();
        const start = std.Io.Clock.awake.now(io);
        try std.testing.expectEqual(.failed, runOneH2(&.init(io, &stream, ssl, 300), "localhost", "/"));
        const elapsed_ms = @divTrunc(start.durationTo(std.Io.Clock.awake.now(io)).nanoseconds, std.time.ns_per_ms);
        try std.testing.expect(elapsed_ms >= 300 and elapsed_ms < 3_000);
    }
}

test "sluice-load resolveVerifyName uses requested host unless --sni is explicitly supplied" {
    try std.testing.expectEqualStrings("127.0.0.1", resolveVerifyName("127.0.0.1", "localhost", false));
    try std.testing.expectEqualStrings("api.internal", resolveVerifyName("127.0.0.1", "api.internal", true));
}

test "sluice-load buildLoadTlsCtx enforces peer identity verification and pins hybrid PQ groups" {
    if (comptime !build_options.enable_c_cores) return;
    const io = std.testing.io;

    var root_ca = try pki.x509.generateCa("Sluice Load Test Root", null, 1, 86400);
    defer root_ca.deinit();
    var dns_leaf = try pki.x509.issueLeaf(&root_ca, "api.sluice.test", "DNS:api.sluice.test", .server_auth, 10, 3600);
    defer dns_leaf.deinit();
    var ip_leaf = try pki.x509.issueLeaf(&root_ca, "127.0.0.1", "IP:127.0.0.1", .server_auth, 11, 3600);
    defer ip_leaf.deinit();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var pem_buf: [8192]u8 = undefined;
    const root_pem = try pki.x509.exportCertPem(root_ca.cert, &pem_buf);
    var ca_file = try tmp.dir.createFile(io, "root.pem", .{});
    try ca_file.writeStreamingAll(io, root_pem);
    ca_file.close(io);
    const ca_path = try tmp.dir.realPathFileAlloc(io, "root.pem", std.testing.allocator);
    defer std.testing.allocator.free(ca_path);

    const cli_raw = try buildLoadTlsCtx(io, ca_path, null, null, true);
    defer tls.ctx.freeCtx(cli_raw);
    const cli_ctx: *c.SSL_CTX = @ptrCast(@alignCast(cli_raw));

    const runPair = struct {
        fn check(srv_leaf: *pki.x509.KeyCertPair, client_ctx: *c.SSL_CTX, verify_name: []const u8) !void {
            const srv_raw = try tls.ctx.createServerCtx(.{});
            defer tls.ctx.freeCtx(srv_raw);
            const srv_ctx: *c.SSL_CTX = @ptrCast(@alignCast(srv_raw));
            try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_certificate(srv_ctx, @ptrCast(srv_leaf.cert)));
            try std.testing.expectEqual(@as(c_int, 1), c.SSL_CTX_use_PrivateKey(srv_ctx, @ptrCast(srv_leaf.pkey)));

            const srv_ssl = c.SSL_new(srv_ctx) orelse return error.SslInitFailed;
            defer c.SSL_free(srv_ssl);
            const cli_ssl = c.SSL_new(client_ctx) orelse return error.SslInitFailed;
            defer c.SSL_free(cli_ssl);
            try tls.ctx.bindPeerIdentity(cli_ssl, verify_name, true);

            var srv_int: ?*c.BIO = null;
            var srv_net: ?*c.BIO = null;
            var cli_int: ?*c.BIO = null;
            var cli_net: ?*c.BIO = null;
            if (c.BIO_new_bio_pair(&srv_int, 16384, &srv_net, 16384) != 1) return error.BioPairFailed;
            defer _ = c.BIO_free(srv_net);
            if (c.BIO_new_bio_pair(&cli_int, 16384, &cli_net, 16384) != 1) return error.BioPairFailed;
            defer _ = c.BIO_free(cli_net);
            c.SSL_set_bio(srv_ssl, srv_int, srv_int);
            c.SSL_set_bio(cli_ssl, cli_int, cli_int);
            c.SSL_set_accept_state(srv_ssl);
            c.SSL_set_connect_state(cli_ssl);

            var srv_done = false;
            var cli_done = false;
            var buf: [4096]u8 = undefined;
            for (0..64) |_| {
                if (!cli_done) {
                    const rc = c.SSL_do_handshake(cli_ssl);
                    if (rc == 1) {
                        cli_done = true;
                    } else {
                        const err = c.SSL_get_error(cli_ssl, rc);
                        if (err != c.SSL_ERROR_WANT_READ and err != c.SSL_ERROR_WANT_WRITE) return error.TlsHandshakeFailed;
                    }
                }
                while (true) {
                    const n = c.BIO_read(cli_net, &buf, buf.len);
                    if (n <= 0) break;
                    _ = c.BIO_write(srv_net, &buf, n);
                }
                if (!srv_done) {
                    const rc = c.SSL_do_handshake(srv_ssl);
                    if (rc == 1) {
                        srv_done = true;
                    } else {
                        const err = c.SSL_get_error(srv_ssl, rc);
                        if (err != c.SSL_ERROR_WANT_READ and err != c.SSL_ERROR_WANT_WRITE) return error.TlsHandshakeFailed;
                    }
                }
                while (true) {
                    const n = c.BIO_read(srv_net, &buf, buf.len);
                    if (n <= 0) break;
                    _ = c.BIO_write(cli_net, &buf, n);
                }
                if (srv_done and cli_done) break;
            }
            if (!srv_done or !cli_done) return error.TlsHandshakeFailed;
            try std.testing.expectEqual(tls.ctx.hybrid_x25519_mlkem768_id, tls.ctx.negotiatedGroupId(cli_ssl));
        }
    }.check;

    try runPair(&dns_leaf, cli_ctx, "api.sluice.test");
    try std.testing.expectError(error.TlsHandshakeFailed, runPair(&dns_leaf, cli_ctx, "wrong.sluice.test"));
    try runPair(&ip_leaf, cli_ctx, "127.0.0.1");
    try std.testing.expectError(error.TlsHandshakeFailed, runPair(&ip_leaf, cli_ctx, "127.0.0.2"));
}
