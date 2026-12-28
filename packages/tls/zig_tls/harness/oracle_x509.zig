//! Every chain of the certificate corpus, judged through the trust store of a
//! context: once as the server's and once as the client's.

const std = @import("std");
const c = @import("harness_c");
const oracle = @import("oracle.zig");

const Pair = oracle.Pair;
const Role = oracle.Role;
const Trace = oracle.Trace;
const Version = oracle.Version;

pub fn run(trace: *Trace, files: *const oracle.Files) void {
    const list = files.open("corpus.tsv");
    defer _ = c.BIO_free(list);
    var buffer: [1024]u8 = undefined;
    while (true) {
        const length = c.BIO_gets(list, &buffer, buffer.len);
        if (length <= 0) return;
        var fields = std.mem.splitScalar(u8, std.mem.trimEnd(u8, buffer[0..@intCast(length)], "\n"), '\t');
        var row: [5][]const u8 = undefined;
        for (&row) |*field| field.* = fields.next() orelse oracle.fatal("corpus.tsv has a short line", .{});
        for ([_]Role{ .server, .client }) |shown| for (std.enums.values(Version)) |version| {
            if (!trace.begin("x509/{t}/{t}/{s}", .{ shown, version, row[0] })) continue;
            judge(trace, files, shown, version, row[1], files.identity(row[2], row[3]), row[4]);
        };
    }
}

fn judge(trace: *Trace, files: *const oracle.Files, shown: Role, version: Version, host: []const u8, identity: oracle.Identity, roots: []const u8) void {
    defer identity.deinit();
    const client_ctx = files.clientContext(if (shown == .server) roots else "ca-one.pem");
    defer c.SSL_CTX_free(client_ctx);
    const server_ctx = oracle.serverContext();
    defer c.SSL_CTX_free(server_ctx);
    if (shown == .client) {
        files.trust(server_ctx, roots);
        c.SSL_CTX_set_verify(server_ctx, c.SSL_VERIFY_PEER | c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT, null);
        if (!files.server_one.use(server_ctx)) oracle.fatal("no server certificate", .{});
    }
    if (!identity.use(if (shown == .server) server_ctx else client_ctx)) {
        trace.line("cannot be used: {s}", .{std.mem.span(c.ERR_reason_error_string(c.ERR_peek_error()))});
        c.ERR_clear_error();
        return;
    }
    // Both kinds of EC certificate may be used in TLS 1.2.
    oracle.check(c.SSL_CTX_set1_groups_list(client_ctx, "X25519:P-256:P-384"));
    var pair: Pair = undefined;
    pair.init(client_ctx, server_ctx, version);
    defer pair.deinit();
    oracle.setName(pair.client.ssl, if (shown == .server) host else "one.test");
    pair.handshake();
    const last = pair.exchange();
    const verifier = pair.side(shown.other());
    const accepted = verifier.done();
    // oracle.py compares this line with the verdicts of Go and OpenSSL.
    trace.line("{s}", .{if (accepted) "accepted" else "refused"});
    oracle.describePeer(trace, shown.other(), verifier);
    for ([_]Role{ .client, .server }) |role| {
        const end = pair.side(role);
        oracle.describeOptional(trace, role, "handshake", end.result);
        if (end.done()) oracle.describeOptional(trace, role, "read", if (role == .client) last.client else last.server);
    }
}
