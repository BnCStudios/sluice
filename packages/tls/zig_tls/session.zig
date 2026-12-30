//! Resumable session state.

const std = @import("std");
const types = @import("types.zig");
const codec = @import("codec.zig");

const Error = types.Error;

pub const Session = struct {
    version: types.ProtocolVersion,
    suite: types.CipherSuite,
    /// TLS 1.2 master secret or TLS 1.3 resumption PSK.
    secret: [types.digest_length_max]u8,
    secret_length: u8,
    extended_master_secret: bool = false,
    /// Opaque server ticket; empty inside the server's own plaintext.
    ticket: []const u8 = &.{},
    /// `ticket` is a TLS 1.2 session ID: the server keeps the state itself.
    by_id: bool = false,
    ticket_age_add: u32 = 0,
    lifetime_seconds: u32 = 0,
    issued_ms: i64 = 0,
    server_name: []const u8 = &.{},
    alpn: []const u8 = &.{},
    session_context: []const u8 = &.{},
    /// DER chain the peer proved possession of in the full handshake.
    peer_chain: []const []const u8 = &.{},
    /// The chain passed `verifyChainFn`. A session from a connection that did
    /// not check its peer must not stand in for a check later.
    peer_verified: bool = false,
    /// Whom the chain was verified for (`Config.identity`). Resumption skips
    /// the check, so it is only for the same identity.
    verified_identity: []const u8 = &.{},
    /// When the peer last did a full handshake. Tickets that come out of a
    /// resumed connection keep it, so resumption cannot go on forever.
    authenticated_ms: i64 = 0,

    /// RFC 8446 section 4.6.1.
    pub const lifetime_seconds_max: u32 = 7 * 24 * 60 * 60;

    pub fn wipe(s: *Session) void {
        std.crypto.secureZero(u8, &s.secret);
    }

    pub fn secretSlice(s: *const Session) []const u8 {
        return s.secret[0..@min(s.secret_length, s.secret.len)];
    }

    /// False once the ticket or the authentication behind it is too old, or
    /// when the clock runs before the time of issue.
    pub fn isFresh(s: *const Session, now_ms: i64) bool {
        const lifetime = @min(s.lifetime_seconds, lifetime_seconds_max);
        const age = std.math.sub(i64, now_ms, s.issued_ms) catch return false;
        if (age < 0 or age >= @as(i64, lifetime) * 1000) return false;
        const since_login = std.math.sub(i64, now_ms, s.authenticated_ms) catch return false;
        return since_login >= 0 and since_login < @as(i64, lifetime_seconds_max) * 1000;
    }

    /// Deep copy. Release it with `free`.
    pub fn clone(s: *const Session, gpa: std.mem.Allocator) Error!Session {
        var out = s.*;
        out.ticket = &.{};
        out.server_name = &.{};
        out.alpn = &.{};
        out.session_context = &.{};
        out.verified_identity = &.{};
        out.peer_chain = &.{};
        errdefer out.free(gpa);
        out.ticket = try gpa.dupe(u8, s.ticket);
        out.server_name = try gpa.dupe(u8, s.server_name);
        out.alpn = try gpa.dupe(u8, s.alpn);
        out.session_context = try gpa.dupe(u8, s.session_context);
        out.verified_identity = try gpa.dupe(u8, s.verified_identity);
        out.peer_chain = try dupeChain(gpa, s.peer_chain);
        return out;
    }

    /// Only for the result of `clone`.
    pub fn free(s: *Session, gpa: std.mem.Allocator) void {
        s.wipe();
        gpa.free(s.ticket);
        gpa.free(s.server_name);
        gpa.free(s.alpn);
        gpa.free(s.session_context);
        gpa.free(s.verified_identity);
        freeChain(gpa, s.peer_chain);
        s.* = undefined;
    }

    const format: u8 = 2;

    /// Flat form for tickets and for callers that store sessions. It holds the
    /// secret: wipe it before freeing.
    pub fn encode(s: *const Session, gpa: std.mem.Allocator) Error![]u8 {
        var size: usize = 128 + s.ticket.len + s.server_name.len + s.alpn.len + s.session_context.len + s.verified_identity.len;
        for (s.peer_chain) |cert| size += cert.len + 3;
        var w = codec.Writer.init(gpa);
        errdefer w.deinitSecret();
        // Reserved up front so that growth leaves no copy of the secret.
        try w.list.ensureTotalCapacityPrecise(gpa, size);
        try w.int(u8, format);
        try w.int(u16, s.version.wire());
        try w.int(u16, @backingInt(s.suite));
        try w.vector(u8, s.secretSlice());
        try w.int(u8, @as(u8, @intFromBool(s.extended_master_secret)) | @as(u8, @intFromBool(s.peer_verified)) << 1 | @as(u8, @intFromBool(s.by_id)) << 2);
        try w.vector(u16, s.ticket);
        try w.int(u32, s.ticket_age_add);
        try w.int(u32, s.lifetime_seconds);
        try w.int(i64, s.issued_ms);
        try w.int(i64, s.authenticated_ms);
        try w.vector(u16, s.server_name);
        try w.vector(u8, s.alpn);
        try w.vector(u16, s.session_context);
        try w.vector(u16, s.verified_identity);
        const chain = try w.open(u24);
        for (s.peer_chain) |cert| try w.vector(u24, cert);
        try chain.close(&w);
        const out = try gpa.alloc(u8, w.written().len);
        @memcpy(out, w.written());
        w.deinitSecret();
        return out;
    }

    /// Reads what `encode` wrote. The slices point into `bytes` and `chain`.
    pub fn decode(bytes: []const u8, chain: *[types.limits.peer_chain_max][]const u8) Error!Session {
        var r = codec.Reader.init(bytes);
        if (try r.int(u8) != format) return error.DecodeError;
        var s: Session = .{
            .version = @fromBackingInt(try r.int(u16)),
            .suite = @fromBackingInt(try r.int(u16)),
            .secret = @splat(0),
            .secret_length = 0,
        };
        errdefer s.wipe();
        if (s.suite.version() != s.version) return error.DecodeError;
        const secret = try r.vector(u8);
        // The master secret always has 48 bytes; a PSK is as long as the hash.
        const expected: usize = if (s.version == .tls1_2) 48 else s.suite.hash().digestLength();
        if (secret.len != expected) return error.DecodeError;
        @memcpy(s.secret[0..secret.len], secret);
        s.secret_length = @intCast(secret.len);
        const flags = try r.int(u8);
        if (flags > 7) return error.DecodeError;
        s.extended_master_secret = flags & 1 != 0;
        s.peer_verified = flags & 2 != 0;
        s.by_id = flags & 4 != 0;
        s.ticket = try r.vector(u16);
        s.ticket_age_add = try r.int(u32);
        s.lifetime_seconds = try r.int(u32);
        s.issued_ms = try r.int(i64);
        s.authenticated_ms = try r.int(i64);
        s.server_name = try r.vector(u16);
        s.alpn = try r.vector(u8);
        s.session_context = try r.vector(u16);
        s.verified_identity = try r.vector(u16);
        var certs = codec.Reader.init(try r.vector(u24));
        var count: usize = 0;
        while (!certs.empty()) : (count += 1) {
            if (count == chain.len) return error.DecodeError;
            chain[count] = try certs.vectorMin(u24, 1);
        }
        s.peer_chain = chain[0..count];
        try r.finish();
        return s;
    }
};

pub fn dupeChain(gpa: std.mem.Allocator, chain: []const []const u8) Error![]const []const u8 {
    const out = try gpa.alloc([]const u8, chain.len);
    var done: usize = 0;
    errdefer {
        for (out[0..done]) |cert| gpa.free(cert);
        gpa.free(out);
    }
    for (chain) |cert| {
        out[done] = try gpa.dupe(u8, cert);
        done += 1;
    }
    return out;
}

pub fn freeChain(gpa: std.mem.Allocator, chain: []const []const u8) void {
    for (chain) |cert| gpa.free(cert);
    gpa.free(chain);
}

fn testSession() Session {
    return .{
        .version = .tls1_3,
        .suite = .aes_256_gcm_sha384,
        .secret = @splat(7),
        .secret_length = 48,
        .ticket = "ticket",
        .by_id = true,
        .ticket_age_add = 0xfffffff0,
        .lifetime_seconds = 100,
        .issued_ms = 5000,
        .authenticated_ms = 4000,
        .server_name = "example.com",
        .alpn = "h2",
        .session_context = "ctx",
        .peer_chain = &.{ "leaf", "issuer" },
        .peer_verified = true,
        .verified_identity = "192.0.2.1",
    };
}

test "sessions survive encode and decode, and every truncation fails" {
    const gpa = std.testing.allocator;
    const session = testSession();
    const bytes = try session.encode(gpa);
    defer gpa.free(bytes);
    var chain: [types.limits.peer_chain_max][]const u8 = undefined;
    const back = try Session.decode(bytes, &chain);
    try std.testing.expectEqualDeep(session, back);
    for (0..bytes.len) |length| {
        try std.testing.expectError(error.DecodeError, Session.decode(bytes[0..length], &chain));
    }
}

test "clone and encode free everything when an allocation fails" {
    const S = struct {
        fn run(gpa: std.mem.Allocator) !void {
            const session = testSession();
            var copy = try session.clone(gpa);
            defer copy.free(gpa);
            const bytes = try copy.encode(gpa);
            gpa.free(bytes);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, S.run, .{});
}

test "a session is fresh only inside its lifetime" {
    var session = testSession();
    try std.testing.expect(session.isFresh(5000));
    try std.testing.expect(session.isFresh(104_999));
    try std.testing.expect(!session.isFresh(105_000));
    try std.testing.expect(!session.isFresh(4999));
    session.issued_ms = std.math.minInt(i64);
    try std.testing.expect(!session.isFresh(std.math.maxInt(i64)));
    session.issued_ms = 8 * 24 * 60 * 60 * 1000;
    try std.testing.expect(!session.isFresh(session.issued_ms));
}
