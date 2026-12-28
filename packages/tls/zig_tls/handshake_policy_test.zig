//! Limits on what is buffered, what a session stands for, and settings that
//! change while a handshake runs.

const std = @import("std");
const types = @import("types.zig");
const codec = @import("codec.zig");
const connection = @import("connection.zig");
const handshake = @import("handshake.zig");
const messages = @import("messages.zig");
const support = @import("handshake_test_support.zig");

const Alert = types.AlertDescription;
const Connection = connection.Connection;
const Error = types.Error;
const Identity = support.Identity;
const Pair = support.Pair;
const Script = support.Script;
const expect = std.testing.expect;
const expectEqual = std.testing.expectEqual;
const expectError = std.testing.expectError;
const gpa = std.testing.allocator;

const both_versions = [_]types.ProtocolVersion{ .tls1_3, .tls1_2 };
const small = types.limits.handshake_message_max;
const large = 100 * 1024;

fn headerOf(kind: types.HandshakeType, length: u24) [4]u8 {
    return .{ @backingInt(kind), @intCast(length >> 16), @truncate(length >> 8), @truncate(length) };
}

test "each state refuses a message by its header before it buffers the body" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const Target = struct { version: types.ProtocolVersion, from: types.Role, kind: types.HandshakeType, max: u24 = small };
    const targets = [_]Target{
        .{ .version = .tls1_3, .from = .client, .kind = .client_hello },
        .{ .version = .tls1_3, .from = .server, .kind = .server_hello },
        .{ .version = .tls1_3, .from = .server, .kind = .encrypted_extensions },
        .{ .version = .tls1_3, .from = .server, .kind = .certificate_request, .max = large },
        .{ .version = .tls1_3, .from = .server, .kind = .certificate, .max = large },
        .{ .version = .tls1_3, .from = .server, .kind = .certificate_verify },
        .{ .version = .tls1_3, .from = .server, .kind = .finished },
        .{ .version = .tls1_3, .from = .client, .kind = .certificate, .max = large },
        .{ .version = .tls1_3, .from = .client, .kind = .certificate_verify },
        .{ .version = .tls1_3, .from = .client, .kind = .finished },
        .{ .version = .tls1_2, .from = .client, .kind = .client_hello },
        .{ .version = .tls1_2, .from = .server, .kind = .server_hello },
        .{ .version = .tls1_2, .from = .server, .kind = .certificate, .max = large },
        .{ .version = .tls1_2, .from = .server, .kind = .server_key_exchange },
        .{ .version = .tls1_2, .from = .server, .kind = .certificate_request, .max = large },
        .{ .version = .tls1_2, .from = .server, .kind = .server_hello_done },
        .{ .version = .tls1_2, .from = .client, .kind = .certificate, .max = large },
        .{ .version = .tls1_2, .from = .client, .kind = .client_key_exchange },
        .{ .version = .tls1_2, .from = .client, .kind = .certificate_verify },
        .{ .version = .tls1_2, .from = .client, .kind = .finished },
        .{ .version = .tls1_2, .from = .server, .kind = .new_session_ticket, .max = large },
        .{ .version = .tls1_2, .from = .server, .kind = .finished },
    };
    const Header = enum { longest, too_long, unexpected, unexpected_and_long };
    for (targets) |target| for (std.enums.values(Header)) |which| {
        errdefer std.debug.print("{t} {t} {t} {t}\n", .{ target.version, target.from, target.kind, which });
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(target.version);
        p.server_config.client_auth = .require;
        p.client_config.credential = &id.credential;
        const bytes = switch (which) {
            .longest => headerOf(target.kind, target.max),
            .too_long => headerOf(target.kind, target.max + 1),
            .unexpected => headerOf(.message_hash, 1000),
            .unexpected_and_long => headerOf(.message_hash, large),
        };
        // Nothing but the header is ever sent.
        var script: Script = .{ .kind = target.kind, .edit = .{ .replace = &bytes } };
        const tamper = script.tamper(false);
        try p.start();
        (if (target.from == .client) &p.client else &p.server).tamper = &tamper;
        const out = p.run();
        try expectEqual(@as(usize, 1), script.hits);
        const victim = if (target.from == .client) &p.server else &p.client;
        const verdict = if (target.from == .client) out.server else out.client;
        // Later messages of the same flight end up in the body of the longest.
        const want: ?Error = switch (which) {
            .longest => null,
            .too_long, .unexpected_and_long => error.MessageTooLong,
            .unexpected => error.UnexpectedMessage,
        };
        if (which == .longest) {
            // A ChangeCipherSpec may not come inside a message.
            if (verdict) |err| try expect(err == error.UnexpectedMessage or err == error.BadRecordMac);
            continue;
        }
        try expectEqual(want, verdict);
        try expectEqual(types.alertFor(want.?), victim.info().alert_sent);
        // At most the rest of a record that also held the message before it.
        try expect(victim.handshake_in.items.len - victim.handshake_in_start < types.limits.plaintext);
    };
}

test "a header in pieces is judged by its last byte" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    for ([_]bool{ false, true }) |quic| {
        const p = try Pair.create(id);
        defer p.destroy();
        var ignored: IgnoringQuic = .{};
        if (quic) p.server_config.quic = ignored.hooks();
        try p.start();
        const header = headerOf(.client_hello, small + 1);
        for (header, 0..) |byte, i| {
            var got: ?Error = null;
            if (quic) try p.server.provideCrypto(.initial, &.{byte}) else _ = p.server.feed(&.{ 22, 3, 1, 0, 1, byte });
            _ = p.server.handshake() catch |err| {
                got = err;
            };
            try expectEqual(if (i == 3) @as(?Error, error.MessageTooLong) else null, got);
        }
        try expectEqual(@as(usize, 3), p.server.handshake_in.items.len);
    }
}

/// For handshakes that fail before anything is exchanged.
const IgnoringQuic = struct {
    alert: ?Alert = null,

    fn hooks(q: *IgnoringQuic) @import("config.zig").QuicHooks {
        return .{ .ptr = q, .installSecretFn = install, .writeCryptoFn = write, .sendAlertFn = send, .transport_parameters = "x" };
    }

    fn install(_: *anyopaque, _: types.EncryptionLevel, _: types.Direction, _: types.CipherSuite, _: []const u8) Error!void {}
    fn write(_: *anyopaque, _: types.EncryptionLevel, _: []const u8) Error!void {}
    fn send(ptr: *anyopaque, _: types.EncryptionLevel, alert: Alert) void {
        @as(*IgnoringQuic, @ptrCast(@alignCast(ptr))).alert = alert;
    }
};

test "after the handshake a header alone decides, however it is split" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const Case = struct { version: types.ProtocolVersion, from: types.Role, header: [4]u8, want: ?Error };
    const cases = [_]Case{
        .{ .version = .tls1_3, .from = .client, .header = headerOf(.key_update, 1), .want = null },
        .{ .version = .tls1_3, .from = .client, .header = headerOf(.key_update, 2), .want = error.DecodeError },
        .{ .version = .tls1_3, .from = .server, .header = headerOf(.key_update, small), .want = error.DecodeError },
        .{ .version = .tls1_3, .from = .client, .header = headerOf(.new_session_ticket, 100), .want = error.UnexpectedMessage },
        .{ .version = .tls1_3, .from = .client, .header = headerOf(.client_hello, 100), .want = error.UnexpectedMessage },
        .{ .version = .tls1_3, .from = .server, .header = headerOf(.new_session_ticket, large), .want = null },
        .{ .version = .tls1_3, .from = .server, .header = headerOf(.new_session_ticket, large + 1), .want = error.MessageTooLong },
        .{ .version = .tls1_3, .from = .server, .header = headerOf(.certificate_request, 100), .want = error.UnexpectedMessage },
        .{ .version = .tls1_2, .from = .server, .header = headerOf(.hello_request, 1), .want = error.DecodeError },
        .{ .version = .tls1_2, .from = .server, .header = headerOf(.new_session_ticket, 100), .want = error.UnexpectedMessage },
        .{ .version = .tls1_2, .from = .client, .header = headerOf(.client_hello, 200), .want = error.NoRenegotiation },
        .{ .version = .tls1_2, .from = .client, .header = headerOf(.certificate, 200), .want = error.UnexpectedMessage },
    };
    for (cases) |case| for ([_]usize{ 1, 4 }) |piece| {
        errdefer std.debug.print("{t} {t} {x}\n", .{ case.version, case.from, &case.header });
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(case.version);
        try p.connect();
        try p.drainTickets();
        const liar = if (case.from == .client) &p.client else &p.server;
        const victim = if (case.from == .client) &p.server else &p.client;
        var got: ?Error = null;
        var i: usize = 0;
        while (i < 4) : (i += piece) {
            try liar.queueRecord(.handshake, case.header[i..][0..piece]);
            _ = p.move(liar, victim);
            var byte: [1]u8 = undefined;
            _ = victim.read(&byte) catch |err| {
                got = err;
            };
            if (i + piece < 4) try expectEqual(@as(?Error, null), got);
        }
        try expectEqual(case.want, got);
        const kept = victim.handshake_in.items.len - victim.handshake_in_start;
        try expect(if (case.want == null) kept == 4 else kept < 4);
    };
}

test "certificates up to the configured size pass, and no larger ones" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const filler: [30_000]u8 = @splat(0x30);
    const chain = [_][]const u8{ id.chain[0], &filler };
    var credential = id.credential;
    credential.chain = &chain;
    for (both_versions) |version| for ([_]usize{ 100 * 1024, 20_000 }) |limit| {
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(version);
        p.server_config.credential = &credential;
        p.client_config.certificate_message_max = limit;
        try p.start();
        try expectEqual(if (limit > filler.len) null else @as(?Error, error.MessageTooLong), p.run().client);
    };
}

test "a limit for certificates below that of other messages counts too" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const filler: [8000]u8 = @splat(0x30);
    const chain = [_][]const u8{ id.chain[0], &filler };
    var credential = id.credential;
    credential.chain = &chain;
    for (both_versions) |version| for ([_]usize{ 9000, 4096 }) |limit| for ([_]bool{ true, false }) |by_client| {
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(version);
        const judge = if (by_client) &p.client_config else &p.server_config;
        const presenter = if (by_client) &p.server_config else &p.client_config;
        presenter.credential = &credential;
        judge.certificate_message_max = limit;
        p.server_config.client_auth = .request;
        try p.start();
        const out = p.run();
        try expectEqual(if (limit == 9000) null else @as(?Error, error.MessageTooLong), if (by_client) out.client else out.server);
    };
}

test "QUIC data waits only up to the limit of its level" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const Case = struct { role: types.Role, level: types.EncryptionLevel, asked: bool = false, max: usize };
    const zeros: [2 * large + 1]u8 = @splat(0);
    for ([_]Case{
        .{ .role = .client, .level = .initial, .max = small },
        .{ .role = .server, .level = .initial, .max = small },
        .{ .role = .client, .level = .early_data, .max = 0 },
        .{ .role = .client, .level = .handshake, .max = 2 * large },
        .{ .role = .server, .level = .handshake, .max = small },
        .{ .role = .server, .level = .handshake, .asked = true, .max = large },
        .{ .role = .client, .level = .application, .max = small },
    }) |case| {
        errdefer std.debug.print("{t} {t} {}\n", .{ case.role, case.level, case.asked });
        const p = try Pair.create(id);
        defer p.destroy();
        var ignored: IgnoringQuic = .{};
        p.client_config.quic = ignored.hooks();
        p.server_config.quic = ignored.hooks();
        try p.start();
        const victim = if (case.role == .client) &p.client else &p.server;
        victim.read_level = case.level;
        victim.hs.?.certificate_requested = case.asked;
        // Less than a header, which would be judged on its own.
        const first = @min(3, case.max);
        try victim.provideCrypto(case.level, zeros[0..first]);
        try expectError(error.MessageTooLong, victim.provideCrypto(case.level, zeros[0 .. case.max - first + 1]));
        try expectEqual(@as(?Alert, null), ignored.alert);
        try expectEqual(@as(?Error, null), victim.info().failure);
        try expectEqual(first, victim.handshake_in.items.len);
    }
}

/// Keeps every message that one side sends.
const Recorder = struct {
    kind: types.HandshakeType,
    seen: std.ArrayList([]u8) = .empty,

    fn tamper(r: *Recorder) handshake.Tamper {
        return .{ .ptr = r, .rewriteFn = record };
    }

    fn deinit(r: *Recorder) void {
        for (r.seen.items) |bytes| gpa.free(bytes);
        r.seen.deinit(gpa);
    }

    fn record(ptr: *anyopaque, original: []const u8, out: *codec.Writer) Error!void {
        const r: *Recorder = @ptrCast(@alignCast(ptr));
        try out.bytes(original);
        if (original[0] != @backingInt(r.kind)) return;
        const copy = try gpa.dupe(u8, original);
        errdefer gpa.free(copy);
        try r.seen.append(gpa, copy);
    }
};

test "a TLS 1.2 ticket stays in the second ClientHello of a TLS 1.3 handshake" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const p = try Pair.create(id);
    defer p.destroy();
    p.setVersion(.tls1_2);
    var session = try (try p.obtainSession()).clone(gpa);
    defer session.free(gpa);
    try expect(session.ticket.len != 0);

    p.client_config.session = &session;
    p.client_config.max_version = .tls1_3;
    p.server_config.max_version = .tls1_3;
    p.client_config.groups = &.{ .secp256r1, .x25519 };
    var recorder: Recorder = .{ .kind = .client_hello };
    defer recorder.deinit();
    const tamper = recorder.tamper();
    try p.start();
    p.client.tamper = &tamper;
    const out = p.run();
    try expectEqual(@as(?Error, null), out.client);
    try expectEqual(@as(?Error, null), out.server);
    try expect(p.client.info().handshake_complete and p.server.info().handshake_complete);
    try expectEqual(types.ProtocolVersion.tls1_3, p.client.info().version.?);
    try expect(p.client.info().used_hello_retry_request and !p.client.info().resumed);

    try expectEqual(@as(usize, 2), recorder.seen.items.len);
    const first = try messages.ClientHello.parse(recorder.seen.items[0][4..]);
    const second = try messages.ClientHello.parse(recorder.seen.items[1][4..]);
    try std.testing.expectEqualSlices(u8, session.ticket, first.session_ticket.?);
    // Everything else that RFC 8446 section 4.1.2 fixes is the same too.
    var a = first.extensions.iterator();
    while (a.next()) |entry| switch (entry.kind) {
        .key_share, .padding, .pre_shared_key => {},
        else => try std.testing.expectEqualSlices(u8, entry.body, second.extensions.find(entry.kind).?),
    };
    try expect(second.psk == null);
}

test "a session of an unverified server never replaces a verification" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    for (both_versions) |version| {
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(version);
        p.client_side.chain_result = .unverified;
        p.client_config.accept_unverified = true;
        var session = try (try p.obtainSession()).clone(gpa);
        defer session.free(gpa);
        try expect(!p.client.peer_verified and !session.peer_verified);
        try expectEqual(@as(usize, 0), session.verified_identity.len);
        // One that would let the server through again may resume.
        p.client_config.session = &session;
        try p.connect();
        try expect(p.client.info().resumed and !p.client.peer_verified);
        // One that would not has to see the certificate.
        p.client_config.accept_unverified = false;
        p.client_side.chain_result = error.UnknownCa;
        try p.start();
        try expectEqual(@as(?Error, error.UnknownCa), p.run().client);
        // Not even if it names the right server.
        session.verified_identity = try gpa.dupe(u8, p.client_config.identity());
        try p.start();
        try expectEqual(@as(?Error, error.UnknownCa), p.run().client);
    }
}

test "a session is good only for the identity it was verified for" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const Case = struct { name: ?[]const u8 = null, first: []const u8 = "", second: []const u8 = "", resumes: bool };
    for (both_versions) |version| for ([_]Case{
        .{ .name = "example.com", .resumes = true },
        .{ .first = "192.0.2.1", .second = "192.0.2.1", .resumes = true },
        .{ .first = "192.0.2.1", .second = "192.0.2.2", .resumes = false },
        // The same name in SNI, but another one wanted in the certificate.
        .{ .name = "example.com", .first = "a.example", .second = "b.example", .resumes = false },
        .{ .name = "example.com", .second = "b.example", .resumes = false },
        .{ .first = "192.0.2.1", .resumes = false },
        // Nobody knows who these are.
        .{ .resumes = false },
    }) |case| {
        errdefer std.debug.print("{t} {any}\n", .{ version, case });
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(version);
        p.client_config.server_name = case.name;
        p.client_config.verify_identity = case.first;
        var session = try (try p.obtainSession()).clone(gpa);
        defer session.free(gpa);
        p.client_config.verify_identity = case.second;
        p.client_config.session = &session;
        const checks = p.client_side.chain_calls;
        try p.connect();
        try expectEqual(case.resumes, p.client.info().resumed);
        try expectEqual(checks + @intFromBool(!case.resumes), p.client_side.chain_calls);
    };
}

test "a client that does not verify cannot relabel a verified session" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const p = try Pair.create(id);
    defer p.destroy();
    p.client_config.server_name = null;
    p.client_config.verify_identity = "192.0.2.1";
    var session = try (try p.obtainSession()).clone(gpa);
    defer session.free(gpa);
    p.client_config.session = &session;
    p.client_config.accept_unverified = true;
    p.client_config.verify_identity = "192.0.2.2";
    try p.connect();
    try expect(p.client.info().resumed);
    try p.drainTickets();
    const items = p.client_side.sessions.items;
    try std.testing.expectEqualStrings("192.0.2.1", items[items.len - 1].verified_identity);
}

test "a requirement that comes late still keeps out a client without a certificate" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    for (both_versions) |version| for ([_]@import("config.zig").ClientAuth{ .none, .request }) |before| for ([_]?@import("config.zig").ClientAuth{ null, .require }) |after| {
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(version);
        p.server_config.client_auth = before;
        try p.start();
        _ = try p.client.handshake();
        _ = p.move(&p.client, &p.server);
        _ = try p.server.handshake();
        // The server's flight is out.
        p.server_side.late_auth = after;
        const out = p.run();
        const want: Error = if (version == .tls1_3) error.CertificateRequired else error.ClientCertificateMissing;
        try expectEqual(if (after == null) null else @as(?Error, want), out.server);
        try expectEqual(after == null, p.server.info().handshake_complete);
    };
}

test "a retry is answered with the settings of that moment" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const other = try Identity.create(.p256, "other");
    defer other.destroy();
    for ([_]bool{ true, false }) |presents| {
        const p = try Pair.create(id);
        defer p.destroy();
        p.client_config.groups = &.{ .secp256r1, .x25519 };
        if (presents) p.client_config.credential = &id.credential;
        try p.start();
        _ = try p.client.handshake();
        _ = p.move(&p.client, &p.server);
        _ = try p.server.handshake();
        try expect(p.server.info().used_hello_retry_request);
        p.server_side.late_auth = .require;
        p.server_side.late_credential = &other.credential;
        const out = p.run();
        try expectEqual(if (presents) null else @as(?Error, error.CertificateRequired), out.server);
        try std.testing.expectEqualSlices(u8, other.chain[0], p.client.info().peer_chain[0]);
        try expectEqual(@as(usize, @intFromBool(presents)), p.server.info().peer_chain.len);
    }
}

test "HTTP and other bytes that are not TLS are told apart" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const Case = struct { bytes: []const u8, want: Error, alert: ?Alert = null };
    for ([_]Case{
        .{ .bytes = "GET / HTTP/1.1\r\n", .want = error.HttpRequest },
        .{ .bytes = "POST /", .want = error.HttpRequest },
        .{ .bytes = "HEAD /", .want = error.HttpRequest },
        .{ .bytes = "PUT /", .want = error.HttpRequest },
        .{ .bytes = "CONNECT a:1", .want = error.HttpsProxyRequest },
        .{ .bytes = "SSH-2.0-x", .want = error.WrongVersionNumber, .alert = .protocol_version },
        .{ .bytes = "\x47\x03\x01\x00\x01x", .want = error.UnexpectedMessage, .alert = .unexpected_message },
    }) |case| {
        const p = try Pair.create(id);
        defer p.destroy();
        try p.start();
        _ = p.server.feed(case.bytes);
        try expectError(case.want, p.server.handshake());
        try expectEqual(case.alert, p.server.info().alert_sent);
    }
}

test "an ECDSA key signs with any hash in TLS 1.2 and with its own in TLS 1.3" {
    for ([_]std.meta.Tag(@FieldType(Identity, "key")){ .p256, .p384 }, [_]types.SignatureScheme{ .ecdsa_secp384r1_sha384, .ecdsa_secp256r1_sha256 }) |kind, scheme| {
        const id = try Identity.create(kind, "server");
        defer id.destroy();
        for (both_versions) |version| {
            const p = try Pair.create(id);
            defer p.destroy();
            p.setVersion(version);
            p.client_config.verify_schemes = &.{scheme};
            try p.start();
            const out = p.run();
            try expectEqual(if (version == .tls1_2) null else @as(?Error, error.NoCommonSignatureScheme), out.server);
            try expectEqual(version == .tls1_2, p.client.info().handshake_complete);
        }
    }
}

test "a binder of the wrong length is a wrong binder" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    for ([_]usize{ 0, 31, 33 }) |length| {
        const p = try Pair.create(id);
        defer p.destroy();
        var session = try (try p.obtainSession()).clone(gpa);
        defer session.free(gpa);
        var w = codec.Writer.init(gpa);
        defer w.deinit();
        const identities = try w.open(u16);
        try w.vector(u16, session.ticket);
        try w.int(u32, session.ticket_age_add);
        try identities.close(&w);
        const binders = try w.open(u16);
        const zeros: [33]u8 = @splat(0);
        try w.vector(u8, zeros[0..length]);
        try binders.close(&w);
        var script: Script = .{ .kind = .client_hello, .edit = .{ .extension = .{ .kind = .pre_shared_key, .change = .{ .set = w.written() } } } };
        const tamper = script.tamper(false);
        try p.start();
        p.client.tamper = &tamper;
        try expectEqual(@as(?Error, error.WrongDigest), p.run().server);
    }
}

/// Makes a TLS 1.2 server name its session, as one that keeps state would.
const SessionNamer = struct {
    id: []const u8,

    fn tamper(n: *const SessionNamer) handshake.Tamper {
        return .{ .ptr = @constCast(n), .rewriteFn = rewrite };
    }

    fn rewrite(ptr: *anyopaque, original: []const u8, out: *codec.Writer) Error!void {
        const n: *SessionNamer = @ptrCast(@alignCast(ptr));
        if (original[0] != @backingInt(types.HandshakeType.server_hello)) return out.bytes(original);
        const id_at = 4 + 2 + 32;
        std.debug.assert(original[id_at] == 0);
        try out.bytes(&headerOf(.server_hello, @intCast(original.len - 4 + n.id.len)));
        try out.bytes(original[4..id_at]);
        try out.vector(u8, n.id);
        try out.bytes(original[id_at + 1 ..]);
    }
};

test "a TLS 1.2 session without a ticket goes by the server's session ID" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    for ([_][]const u8{ "", "seven b", &@as([32]u8, @splat('i')) }) |name| {
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(.tls1_2);
        p.server_config.enable_tickets = false;
        const namer: SessionNamer = .{ .id = name };
        const naming = namer.tamper();
        try p.start();
        p.server.tamper = &naming;
        const first = p.run();
        try expectEqual(@as(?Error, null), first.client);
        try expectEqual(@as(?Error, null), first.server);
        const sessions = p.client_side.sessions.items;
        if (name.len == 0) {
            try expectEqual(@as(usize, 0), sessions.len);
            continue;
        }
        var session = try sessions[0].clone(gpa);
        defer session.free(gpa);
        try expect(session.by_id);
        try std.testing.expectEqualStrings(name, session.ticket);

        // Offered by its ID and never as a ticket, also next to TLS 1.3.
        p.client_config.session = &session;
        p.client_config.max_version = .tls1_3;
        var recorder: Recorder = .{ .kind = .client_hello };
        defer recorder.deinit();
        const recording = recorder.tamper();
        try p.start();
        p.client.tamper = &recording;
        const second = p.run();
        try expectEqual(@as(?Error, null), second.client);
        try expectEqual(@as(?Error, null), second.server);
        try expect(!p.client.info().resumed);
        const hello = try messages.ClientHello.parse(recorder.seen.items[0][4..]);
        try std.testing.expectEqualStrings(name, hello.session_id);
        try expectEqual(@as(usize, 0), if (hello.session_ticket) |t| t.len else 0);
    }
}

test "a session ID is offered under the rules for tickets" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const Case = struct {
        change: enum { none, identity, unverified, old, clock_back, no_ems, too_long, empty, wrong_version },
        offered: bool = false,
    };
    for ([_]Case{
        .{ .change = .none, .offered = true }, .{ .change = .identity },   .{ .change = .unverified },
        .{ .change = .old },                   .{ .change = .clock_back }, .{ .change = .no_ems },
        .{ .change = .too_long },              .{ .change = .empty },      .{ .change = .wrong_version },
    }) |case| {
        errdefer std.debug.print("{t}\n", .{case.change});
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(if (case.change == .wrong_version) .tls1_3 else .tls1_2);
        var session = (try p.obtainSession()).*;
        const long: [33]u8 = @splat('i');
        session.by_id = true;
        session.ticket = long[0..10];
        switch (case.change) {
            .none, .wrong_version => {},
            .identity => session.verified_identity = "other.example",
            .unverified => session.peer_verified = false,
            .old => session.issued_ms -= @as(i64, session.lifetime_seconds) * 1000,
            .clock_back => session.issued_ms += 60_000,
            .no_ems => session.extended_master_secret = false,
            .too_long => session.ticket = &long,
            .empty => session.ticket = "",
        }
        p.client_config.session = &session;
        try p.start();
        _ = try p.client.handshake();
        const hs = p.client.hs.?;
        try expectEqual(case.offered, std.mem.eql(u8, hs.sessionId(), long[0..10]));
        try expectEqual(case.offered, hs.offer != null);
        try expectEqual(@as(usize, 0), hs.ticket12.len);
    }
}

test "only an echo of the offered session ID resumes" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    for ([_]bool{ false, true }) |echoed| {
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(.tls1_2);
        var session = try (try p.obtainSession()).clone(gpa);
        defer session.free(gpa);
        gpa.free(session.ticket);
        session.ticket = try gpa.dupe(u8, "the session");
        session.by_id = true;
        p.client_config.session = &session;
        const namer: SessionNamer = .{ .id = if (echoed) "the session" else "the sessioN" };
        const naming = namer.tamper();
        const checks = p.client_side.chain_calls;
        try p.start();
        p.server.tamper = &naming;
        const out = p.run();
        // This server never resumes, so an echo is a lie: a certificate follows.
        try expectEqual(if (echoed) @as(?Error, error.UnexpectedMessage) else null, out.client);
        try expectEqual(!echoed, p.client.info().handshake_complete);
        try expectEqual(checks + @intFromBool(!echoed), p.client_side.chain_calls);
    }
}
