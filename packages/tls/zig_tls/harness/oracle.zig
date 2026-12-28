//! One backend's side of oracle.py: runs named cases in memory and prints
//! what a caller of the SSL_* functions sees. The other backend, built from
//! the same source, must print the same.
//!
//! usage: zig-tls-peer oracle <certificate dir> [seed] [text in case names]

const std = @import("std");
const c = @import("harness_c");
const tls_ctx = @import("tls_ctx");

pub const gpa = std.heap.c_allocator;

pub const Version = enum(u16) {
    tls12 = c.TLS1_2_VERSION,
    tls13 = c.TLS1_3_VERSION,
};

pub const Role = enum {
    client,
    server,

    pub fn other(role: Role) Role {
        return if (role == .client) .server else .client;
    }
};

pub fn run(arguments: []const [*:0]const u8) c_int {
    if (arguments.len == 0) fatal("usage: zig-tls-peer oracle <certificate dir> [seed] [text in case names]", .{});
    var trace: Trace = .{
        .seed = if (arguments.len > 1) std.fmt.parseInt(u32, std.mem.span(arguments[1]), 10) catch fatal("bad seed", .{}) else 1,
        .only = if (arguments.len > 2) std.mem.span(arguments[2]) else "",
    };
    const files: Files = .init(std.mem.span(arguments[0]));
    trace.print("seed {d}\n", .{trace.seed});
    @import("oracle_io.zig").run(&trace, &files);
    @import("oracle_swap.zig").run(&trace, &files);
    @import("oracle_x509.zig").run(&trace, &files);
    @import("oracle_quic.zig").run(&trace, &files);
    trace.print("ran {d}\n", .{trace.cases});
    trace.flush();
    return 0;
}

pub fn fatal(comptime format: []const u8, arguments: anytype) noreturn {
    c.printErrors();
    std.debug.print("oracle: " ++ format ++ "\n", arguments);
    std.process.exit(1);
}

pub fn check(result: anytype) void {
    if (result != 1) fatal("setup call failed", .{});
}

pub const Trace = struct {
    seed: u32,
    only: []const u8,
    text: std.ArrayList(u8) = .empty,
    cases: usize = 0,

    /// False if the case was not asked for.
    pub fn begin(trace: *Trace, comptime format: []const u8, arguments: anytype) bool {
        var buffer: [256]u8 = undefined;
        const name = std.fmt.bufPrint(&buffer, format, arguments) catch fatal("long case name", .{});
        if (std.mem.find(u8, name, trace.only) == null) return false;
        // What came before stays readable if this case ends the process.
        trace.flush();
        trace.cases += 1;
        trace.print("case {s}\n", .{name});
        return true;
    }

    pub fn line(trace: *Trace, comptime format: []const u8, arguments: anytype) void {
        trace.print("  " ++ format ++ "\n", arguments);
    }

    pub fn print(trace: *Trace, comptime format: []const u8, arguments: anytype) void {
        trace.text.print(gpa, format, arguments) catch fatal("no memory", .{});
    }

    fn flush(trace: *Trace) void {
        var rest = trace.text.items;
        while (rest.len != 0) {
            const count = c.write(1, rest.ptr, rest.len);
            if (count <= 0) fatal("cannot write", .{});
            rest = rest[@intCast(count)..];
        }
        trace.text.clearRetainingCapacity();
    }
};

/// What a call returned, what SSL_get_error made of it, and libssl's first
/// reason on the error queue. libcrypto may have put its own before that.
pub const Outcome = struct {
    result: c_int,
    code: c_int,
    queued: u32,

    pub fn of(ssl: *c.SSL, result: c_int) Outcome {
        var outcome: Outcome = .{ .result = result, .code = c.SSL_get_error(ssl, result), .queued = c.ERR_peek_error() };
        while (true) {
            const next = c.ERR_get_error();
            if (next == 0) return outcome;
            if (c.ERR_GET_LIB(next) != c.ERR_LIB_SSL) continue;
            outcome.queued = next;
            c.ERR_clear_error();
            return outcome;
        }
    }

    pub fn format(outcome: Outcome, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.print("{d}", .{outcome.result});
        switch (outcome.code) {
            c.SSL_ERROR_NONE => {},
            c.SSL_ERROR_SSL => try writer.writeAll(" SSL"),
            c.SSL_ERROR_WANT_READ => try writer.writeAll(" WANT_READ"),
            c.SSL_ERROR_WANT_WRITE => try writer.writeAll(" WANT_WRITE"),
            c.SSL_ERROR_SYSCALL => try writer.writeAll(" SYSCALL"),
            c.SSL_ERROR_ZERO_RETURN => try writer.writeAll(" ZERO_RETURN"),
            else => |code| try writer.print(" error {d}", .{code}),
        }
        if (outcome.queued == 0) return;
        const text = c.ERR_reason_error_string(outcome.queued);
        if (text != null) return writer.print(" {s}", .{std.mem.span(text)});
        try writer.print(" reason {d}", .{c.ERR_GET_REASON(outcome.queued)});
    }
};

/// One direction of a connection, without limit.
pub const Pipe = struct {
    bytes: std.ArrayList(u8) = .empty,
    taken: usize = 0,
    /// The writer has gone.
    ended: bool = false,

    pub fn waiting(pipe: *const Pipe) []u8 {
        return pipe.bytes.items[pipe.taken..];
    }

    pub fn put(pipe: *Pipe, bytes: []const u8) void {
        pipe.bytes.appendSlice(gpa, bytes) catch fatal("no memory", .{});
    }

    /// Every byte that ever passed, to see whether anything moves.
    fn moved(pipe: *const Pipe) usize {
        return pipe.taken + pipe.bytes.items.len;
    }
};

pub const unlimited = std.math.maxInt(usize);

/// The transport of one end.
pub const Wire = struct {
    in: *Pipe,
    out: *Pipe,
    /// Bytes that may still move before it blocks.
    readable: usize = unlimited,
    writable: usize = unlimited,
    /// Bytes that move at once.
    piece: usize = unlimited,
    /// Writes fail for good.
    broken: bool = false,

    fn of(bio: ?*c.BIO) *Wire {
        return @ptrCast(@alignCast(c.BIO_get_data(bio).?));
    }

    fn read(bio: ?*c.BIO, out: [*c]u8, length: c_int) callconv(.c) c_int {
        const wire = of(bio);
        c.BIO_clear_retry_flags(bio);
        const waiting = wire.in.waiting();
        if (waiting.len == 0 and wire.in.ended) return 0;
        const count = @min(waiting.len, wire.readable, wire.piece, @as(usize, @intCast(length)));
        if (count == 0) {
            c.BIO_set_retry_read(bio);
            return -1;
        }
        @memcpy(out[0..count], waiting[0..count]);
        wire.in.taken += count;
        if (wire.readable != unlimited) wire.readable -= count;
        return @intCast(count);
    }

    fn write(bio: ?*c.BIO, in: [*c]const u8, length: c_int) callconv(.c) c_int {
        const wire = of(bio);
        c.BIO_clear_retry_flags(bio);
        if (wire.broken) return -1;
        const count = @min(wire.writable, wire.piece, @as(usize, @intCast(length)));
        if (count == 0) {
            c.BIO_set_retry_write(bio);
            return -1;
        }
        wire.out.put(in[0..count]);
        if (wire.writable != unlimited) wire.writable -= count;
        return @intCast(count);
    }

    fn control(_: ?*c.BIO, command: c_int, _: c_long, _: ?*anyopaque) callconv(.c) c_long {
        return @intFromBool(command == c.BIO_CTRL_FLUSH);
    }

    var method: ?*c.BIO_METHOD = null;

    fn newBio(wire: *Wire) *c.BIO {
        if (method == null) {
            method = c.BIO_meth_new(c.BIO_get_new_index() | c.BIO_TYPE_SOURCE_SINK, "throttled pipe");
            check(c.BIO_meth_set_read(method, read));
            check(c.BIO_meth_set_write(method, write));
            check(c.BIO_meth_set_ctrl(method, control));
        }
        const bio = c.BIO_new(method) orelse fatal("no memory", .{});
        c.BIO_set_init(bio, 1);
        c.BIO_set_data(bio, wire);
        return bio;
    }
};

/// One end of a connection.
pub const End = struct {
    ssl: *c.SSL,
    wire: Wire,
    /// The end of the handshake; null while it goes on.
    result: ?Outcome = null,

    pub fn done(end: *const End) bool {
        return if (end.result) |result| result.result == 1 else false;
    }

    pub fn step(end: *End) void {
        if (end.result != null) return;
        const outcome: Outcome = .of(end.ssl, c.SSL_do_handshake(end.ssl));
        if (outcome.code != c.SSL_ERROR_WANT_READ and outcome.code != c.SSL_ERROR_WANT_WRITE) end.result = outcome;
    }

    pub fn read(end: *End, out: []u8) Outcome {
        return .of(end.ssl, c.SSL_read(end.ssl, out.ptr, @intCast(out.len)));
    }

    pub fn write(end: *End, bytes: []const u8) Outcome {
        return .of(end.ssl, c.SSL_write(end.ssl, bytes.ptr, @intCast(bytes.len)));
    }
};

pub const Pair = struct {
    client: End,
    server: End,
    up: Pipe = .{},
    down: Pipe = .{},

    /// The pair must stay where it is.
    pub fn init(pair: *Pair, client_ctx: *c.SSL_CTX, server_ctx: *c.SSL_CTX, version: ?Version) void {
        pair.* = .{ .client = undefined, .server = undefined };
        pair.client = .{ .ssl = c.SSL_new(client_ctx) orelse fatal("no memory", .{}), .wire = .{ .in = &pair.down, .out = &pair.up } };
        pair.server = .{ .ssl = c.SSL_new(server_ctx) orelse fatal("no memory", .{}), .wire = .{ .in = &pair.up, .out = &pair.down } };
        for ([_]*End{ &pair.client, &pair.server }) |end| {
            const bio = end.wire.newBio();
            c.SSL_set_bio(end.ssl, bio, bio);
            if (version) |v| {
                check(c.SSL_set_min_proto_version(end.ssl, @backingInt(v)));
                check(c.SSL_set_max_proto_version(end.ssl, @backingInt(v)));
            }
        }
        c.SSL_set_connect_state(pair.client.ssl);
        c.SSL_set_accept_state(pair.server.ssl);
    }

    pub fn deinit(pair: *Pair) void {
        c.SSL_free(pair.client.ssl);
        c.SSL_free(pair.server.ssl);
        pair.up.bytes.deinit(gpa);
        pair.down.bytes.deinit(gpa);
        c.ERR_clear_error();
    }

    pub fn side(pair: *Pair, role: Role) *End {
        return if (role == .client) &pair.client else &pair.server;
    }

    /// Goes on until both are finished or nothing moves.
    pub fn handshake(pair: *Pair) void {
        while (true) {
            const before = pair.up.moved() + pair.down.moved();
            pair.client.step();
            pair.server.step();
            if (pair.up.moved() + pair.down.moved() == before) return;
        }
    }

    /// Sends a byte each way, so that tickets and late alerts have arrived.
    /// Returns what each side read.
    pub fn exchange(pair: *Pair) struct { client: ?Outcome, server: ?Outcome } {
        var byte: [1]u8 = undefined;
        if (pair.server.done()) _ = pair.server.write("s");
        if (pair.client.done()) _ = pair.client.write("c");
        return .{
            .client = if (pair.client.done()) pair.client.read(&byte) else null,
            .server = if (pair.server.done()) pair.server.read(&byte) else null,
        };
    }
};

pub const Identity = struct {
    leaf: *c.X509,
    rest: *c.struct_stack_st_X509,
    key: *c.EVP_PKEY,

    /// False if the library does not want the certificate.
    pub fn use(identity: *const Identity, ctx: *c.SSL_CTX) bool {
        return c.SSL_CTX_use_certificate(ctx, identity.leaf) == 1 and
            c.SSL_CTX_set1_chain(ctx, identity.rest) == 1 and
            c.SSL_CTX_use_PrivateKey(ctx, identity.key) == 1;
    }

    pub fn deinit(identity: *const Identity) void {
        c.X509_free(identity.leaf);
        c.sk_X509_pop_free(identity.rest, c.X509_free);
        c.EVP_PKEY_free(identity.key);
    }
};

pub const Files = struct {
    dir: []const u8,
    server_one: Identity,
    server_two: Identity,
    server_rsa: Identity,
    server_p384: Identity,
    client_one: Identity,
    client_two: Identity,

    fn init(dir: []const u8) Files {
        var files: Files = undefined;
        files.dir = dir;
        files.server_one = files.identity("server-one.chain.pem", "server-one.key.pem");
        files.server_two = files.identity("server-two.chain.pem", "server-two.key.pem");
        files.server_rsa = files.identity("server-rsa.chain.pem", "server-rsa.key.pem");
        files.server_p384 = files.identity("server-p384.chain.pem", "server-p384.key.pem");
        files.client_one = files.identity("client-one.chain.pem", "client-one.key.pem");
        files.client_two = files.identity("client-two.chain.pem", "client-two.key.pem");
        return files;
    }

    pub fn open(files: *const Files, name: []const u8) *c.BIO {
        var buffer: [1024]u8 = undefined;
        const path = std.fmt.bufPrintSentinel(&buffer, "{s}/{s}", .{ files.dir, name }, 0) catch fatal("long path", .{});
        return c.BIO_new_file(path.ptr, "r") orelse fatal("cannot open {s}", .{path});
    }

    pub fn identity(files: *const Files, chain: []const u8, key: []const u8) Identity {
        const chain_file = files.open(chain);
        defer _ = c.BIO_free(chain_file);
        const key_file = files.open(key);
        defer _ = c.BIO_free(key_file);
        const result: Identity = .{
            .leaf = c.PEM_read_bio_X509(chain_file, null, null, null) orelse fatal("no certificate in {s}", .{chain}),
            .rest = c.sk_X509_new_null() orelse fatal("no memory", .{}),
            .key = c.PEM_read_bio_PrivateKey(key_file, null, null, null) orelse fatal("no key in {s}", .{key}),
        };
        while (c.PEM_read_bio_X509(chain_file, null, null, null)) |link| {
            if (c.sk_X509_push(result.rest, link) == 0) fatal("no memory", .{});
        }
        c.ERR_clear_error();
        return result;
    }

    pub fn store(files: *const Files, roots: []const u8) *c.X509_STORE {
        const result = c.X509_STORE_new() orelse fatal("no memory", .{});
        const file = files.open(roots);
        defer _ = c.BIO_free(file);
        while (c.PEM_read_bio_X509(file, null, null, null)) |root| {
            check(c.X509_STORE_add_cert(result, root));
            c.X509_free(root);
        }
        c.ERR_clear_error();
        return result;
    }

    pub fn trust(files: *const Files, ctx: *c.SSL_CTX, roots: []const u8) void {
        const roots_store = files.store(roots);
        defer c.X509_STORE_free(roots_store);
        c.SSL_CTX_set1_cert_store(ctx, roots_store);
    }

    /// Verifies the server, as the product's clients do.
    pub fn clientContext(files: *const Files, roots: []const u8) *c.SSL_CTX {
        const raw = tls_ctx.createClientCtx(.{ .min_version = .tls1_2, .use_default_verify_paths = false }) catch |err| fatal("no context: {t}", .{err});
        const ctx: *c.SSL_CTX = @ptrCast(raw);
        files.trust(ctx, roots);
        return ctx;
    }
};

pub fn serverContext() *c.SSL_CTX {
    return @ptrCast(tls_ctx.createServerCtx(.{ .min_version = .tls1_2 }) catch |err| fatal("no context: {t}", .{err}));
}

pub fn setName(ssl: *c.SSL, name: []const u8) void {
    tls_ctx.bindPeerIdentity(ssl, name, true) catch fatal("bad name: {s}", .{name});
}

/// The common name of a certificate's subject.
pub const Subject = struct {
    x509: ?*c.X509,

    pub fn format(subject: Subject, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        const x509 = subject.x509 orelse return writer.writeAll("none");
        var text: [64]u8 = undefined;
        const length = c.X509_NAME_get_text_by_NID(c.X509_get_subject_name(x509), c.NID_commonName, &text, text.len);
        try writer.writeAll(if (length < 0) "unnamed" else text[0..@intCast(length)]);
    }
};

/// What one end knows about its peer.
pub fn describePeer(trace: *Trace, role: Role, end: *End) void {
    const peer = c.SSL_get_peer_certificate(end.ssl);
    defer c.X509_free(peer);
    trace.line("{t} peer={f} verdict={d} resumed={d}", .{
        role,
        Subject{ .x509 = peer },
        c.SSL_get_verify_result(end.ssl),
        c.SSL_session_reused(end.ssl),
    });
}

pub fn describeOptional(trace: *Trace, role: Role, what: []const u8, outcome: ?Outcome) void {
    if (outcome) |o| trace.line("{t} {s} {f}", .{ role, what, o }) else trace.line("{t} {s} unfinished", .{ role, what });
}
