//! Handshakes and connections between two engines in memory.

const std = @import("std");
const builtin = @import("builtin");
const types = @import("types.zig");
const config = @import("config.zig");
const connection = @import("connection.zig");
const session_file = @import("session.zig");
const support = @import("handshake_test_support.zig");

const Connection = connection.Connection;
const Error = types.Error;
const Identity = support.Identity;
const NamedGroup = types.NamedGroup;
const Pair = support.Pair;
const Session = session_file.Session;
const expect = std.testing.expect;
const expectEqual = std.testing.expectEqual;
const expectError = std.testing.expectError;
const gpa = std.testing.allocator;

const both_versions = [_]types.ProtocolVersion{ .tls1_3, .tls1_2 };

test "matrix of versions, suites, groups, retries, client certificates and chunk sizes" {
    const p256 = try Identity.create(.p256, "server");
    defer p256.destroy();
    const ed = try Identity.create(.ed25519, "client");
    defer ed.destroy();
    const all_groups = [_]NamedGroup{ .x25519, .secp256r1, .secp384r1, .x25519_mlkem768 };
    var runs: usize = 0;
    for (both_versions) |version| {
        const suites: []const types.CipherSuite = if (version == .tls1_3) &config.default_tls13_suites else &.{
            .ecdhe_ecdsa_aes_128_gcm_sha256, .ecdhe_ecdsa_aes_256_gcm_sha384, .ecdhe_ecdsa_chacha20_poly1305_sha256,
        };
        for (suites) |suite| for (all_groups) |group| {
            if (!group.isAllowedIn(version)) continue;
            for ([_]bool{ false, true }) |retry| {
                if (retry and version != .tls1_3) continue;
                for ([_]bool{ false, true }) |mutual| {
                    const p = try Pair.create(p256);
                    defer p.destroy();
                    p.setVersion(version);
                    p.client_side.prng = .init(runs);
                    // Each option meets every other one often enough.
                    if (runs % 2 == 1) p.chunk = 1;
                    if (runs % 3 != 0) {
                        p.client_config.alpn = "\x02h2\x08http/1.1";
                        p.server_side.alpn = "http/1.1";
                    }
                    const one_suite = [_]types.CipherSuite{suite};
                    if (version == .tls1_3) p.server_config.tls13_suites = &one_suite else p.server_config.tls12_suites = &one_suite;
                    const server_groups = [_]NamedGroup{group};
                    const decoy: NamedGroup = if (group == .x25519) .secp256r1 else .x25519;
                    const client_groups = [_]NamedGroup{ decoy, group };
                    const share = [_]NamedGroup{if (retry) decoy else group};
                    p.server_config.groups = &server_groups;
                    p.client_config.groups = &client_groups;
                    p.client_config.key_share_groups = &share;
                    if (mutual) {
                        p.server_config.client_auth = .require;
                        p.client_config.credential = &ed.credential;
                    }
                    try p.connect();
                    for ([_]*Connection{ &p.client, &p.server }) |c| {
                        const info = c.info();
                        try expectEqual(version, info.version.?);
                        try expectEqual(suite, info.suite.?);
                        try expectEqual(group, info.group.?);
                        try expectEqual(retry, info.used_hello_retry_request);
                        try expect(!info.resumed);
                        try expectEqual(version == .tls1_2, info.extended_master_secret);
                        if (runs % 3 != 0) try std.testing.expectEqualStrings("http/1.1", info.alpn.?) else try expect(info.alpn == null);
                        try std.testing.expectEqualStrings("example.com", info.server_name.?);
                    }
                    try std.testing.expectEqualSlices(u8, p256.chain[0], p.client.info().peer_chain[0]);
                    try expectEqual(@as(usize, @intFromBool(mutual)), p.server.info().peer_chain.len);
                    if (mutual) {
                        try std.testing.expectEqualSlices(u8, ed.chain[0], p.server.info().peer_chain[0]);
                        try expectEqual(types.SignatureScheme.ed25519, p.server.info().peer_signature_scheme.?);
                    }
                    try std.testing.expectEqualSlices(u8, p.client_side.key_log.items, p.server_side.key_log.items);
                    try p.exchange(&p.client, &p.server, "from the client");
                    try p.exchange(&p.server, &p.client, "from the server");
                    runs += 1;
                }
            }
        };
    }
    try expectEqual(@as(usize, 3 * 4 * 2 * 2 + 3 * 3 * 2), runs);
}

test "a version range settles on the highest version both sides allow" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const Case = struct { client: [2]types.ProtocolVersion, server: [2]types.ProtocolVersion, want: ?types.ProtocolVersion };
    const cases = [_]Case{
        .{ .client = .{ .tls1_2, .tls1_3 }, .server = .{ .tls1_2, .tls1_3 }, .want = .tls1_3 },
        .{ .client = .{ .tls1_2, .tls1_2 }, .server = .{ .tls1_2, .tls1_3 }, .want = .tls1_2 },
        .{ .client = .{ .tls1_2, .tls1_2 }, .server = .{ .tls1_3, .tls1_3 }, .want = null },
        .{ .client = .{ .tls1_3, .tls1_3 }, .server = .{ .tls1_2, .tls1_2 }, .want = null },
        .{ .client = .{ .tls1_2, .tls1_3 }, .server = .{ .tls1_2, .tls1_2 }, .want = .tls1_2 },
    };
    for (cases) |case| {
        const p = try Pair.create(id);
        defer p.destroy();
        p.client_config.min_version, p.client_config.max_version = case.client;
        p.server_config.min_version, p.server_config.max_version = case.server;
        if (case.want) |version| {
            try p.connect();
            try expectEqual(version, p.server.info().version.?);
            try expectEqual(version, p.client.info().version.?);
        } else {
            try p.start();
            const out = p.run();
            try expectEqual(@as(?Error, error.ProtocolVersion), out.server);
            try expectEqual(@as(?Error, error.PeerAlert), out.client);
            try expectEqual(types.AlertDescription.protocol_version, p.client.info().alert_received.?);
        }
    }
}

test "sides without a common suite, group, scheme or credential fail with handshake_failure" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    for (both_versions) |version| for (0..4) |fault| {
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(version);
        switch (fault) {
            0 => {
                p.server_config.tls13_suites = &.{.aes_128_gcm_sha256};
                p.client_config.tls13_suites = &.{.aes_256_gcm_sha384};
                p.server_config.tls12_suites = &.{.ecdhe_ecdsa_aes_128_gcm_sha256};
                p.client_config.tls12_suites = &.{.ecdhe_rsa_aes_128_gcm_sha256};
            },
            1 => p.server_config.groups = &.{.secp384r1},
            2 => p.client_config.verify_schemes = &.{.ecdsa_secp256r1_sha256},
            else => p.server_config.credential = null,
        }
        try p.start();
        const out = p.run();
        try expectEqual(@as(?Error, if (fault == 2) error.NoCommonSignatureScheme else error.HandshakeFailure), out.server);
        try expectEqual(types.AlertDescription.handshake_failure, p.client.info().alert_received.?);
    };
}

test "client certificates: none, requested and required" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const client_id = try Identity.create(.p384, "client");
    defer client_id.destroy();
    const names = [_][]const u8{ "\x30\x00", "\x30\x02\x31\x00" };
    for (both_versions) |version| for ([_]config.ClientAuth{ .none, .request, .require }) |auth| for ([_]bool{ false, true }) |has| {
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(version);
        p.server_config.client_auth = auth;
        p.server_config.client_ca_names = &names;
        if (has) p.client_config.credential = &client_id.credential;
        if (auth == .require and !has) {
            try p.start();
            const out = p.run();
            const modern = version == .tls1_3;
            try expectEqual(@as(?Error, if (modern) error.CertificateRequired else error.ClientCertificateMissing), out.server);
            // A TLS 1.3 client is done before the server judges, and reads
            // the alert later.
            if (modern) {
                var none: [1]u8 = undefined;
                try expectError(error.PeerAlert, p.client.read(&none));
            }
            const alert: types.AlertDescription = if (modern) .certificate_required else .handshake_failure;
            try expectEqual(alert, p.client.info().alert_received.?);
            try expect(!p.server.info().handshake_complete);
            continue;
        }
        try p.connect();
        try expectEqual(@as(usize, @intFromBool(has and auth != .none)), p.server.info().peer_chain.len);
        try p.exchange(&p.client, &p.server, "x");
    };
}

test "a client whose certificate the server cannot use does not go on without it" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    for (both_versions) |version| {
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(version);
        p.server_config.client_auth = .request;
        p.server_config.verify_schemes = &.{.ecdsa_secp256r1_sha256};
        p.client_config.credential = &id.credential;
        try p.start();
        try expectEqual(@as(?Error, error.NoCommonSignatureScheme), p.run().client);
        try expectEqual(@as(?types.AlertDescription, .handshake_failure), p.server.info().alert_received);
        try expect(!p.server.info().handshake_complete);
    }
}

test "the chain policy decides, on both sides and in both versions" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    for (both_versions) |version| for ([_]bool{ false, true }) |server_judges| {
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(version);
        if (server_judges) {
            p.server_config.client_auth = .request;
            p.client_config.credential = &id.credential;
        }
        const judge = if (server_judges) &p.server_side else &p.client_side;
        judge.chain_result = error.CertificateExpired;
        try p.start();
        const out = p.run();
        const verdict = if (server_judges) out.server else out.client;
        try expectEqual(@as(?Error, error.CertificateExpired), verdict);
        const c = if (server_judges) &p.server else &p.client;
        try expect(!c.info().handshake_complete);
        try expectEqual(types.AlertDescription.certificate_expired, c.info().alert_sent.?);
        // Nothing moves afterwards, in either direction.
        var byte: [1]u8 = undefined;
        try expectError(error.CertificateExpired, c.read(&byte));
        try expectError(error.CertificateExpired, c.write("x"));
        try expectError(error.CertificateExpired, c.handshake());
    };
}

test "without a chain hook every peer is refused, unless checks are off" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const p = try Pair.create(id);
    defer p.destroy();
    p.client_config.hooks.verifyChainFn = null;
    try p.start();
    try expectEqual(@as(?Error, error.UnknownCa), p.run().client);
    p.client_config.verify_peer = false;
    try p.connect();
}

test "a bad signature is a decrypt_error even when the chain is not checked" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const bad = try Identity.create(.p256, "client");
    defer bad.destroy();
    for (both_versions) |version| for ([_]bool{ false, true }) |client_signs| {
        const p = try Pair.create(if (client_signs) id else bad);
        defer p.destroy();
        p.setVersion(version);
        p.client_config.verify_peer = false;
        p.server_config.verify_peer = false;
        bad.corrupt = true;
        if (client_signs) {
            p.server_config.client_auth = .request;
            p.client_config.credential = &bad.credential;
        }
        try p.start();
        const out = p.run();
        try expectEqual(@as(?Error, error.DecryptError), if (client_signs) out.server else out.client);
    };
}

test "resumption restores the peer and keeps secrets fresh" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const client_id = try Identity.create(.p256, "client");
    defer client_id.destroy();
    for (both_versions) |version| for ([_]bool{ false, true }) |retry| {
        if (retry and version == .tls1_2) continue;
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(version);
        p.server_config.client_auth = .require;
        p.client_config.credential = &client_id.credential;
        p.client_config.alpn = "\x02h2";
        p.server_side.alpn = "h2";
        p.server_config.session_context = "one";
        var session = try (try p.obtainSession()).clone(gpa);
        defer session.free(gpa);
        try expectEqual(version == .tls1_2, session.extended_master_secret);
        const chains = p.client_side.chain_calls + p.server_side.chain_calls;

        p.client_config.session = &session;
        const retry_groups = [_]NamedGroup{ .secp256r1, .x25519 };
        if (retry) p.client_config.groups = &retry_groups;
        p.client_side.now_ms += 5000;
        p.server_side.now_ms += 5500;
        try p.connect();
        for ([_]*Connection{ &p.client, &p.server }) |c| {
            try expect(c.info().resumed);
            try expectEqual(retry, c.info().used_hello_retry_request);
            try expectEqual(@as(usize, 1), c.info().peer_chain.len);
        }
        try std.testing.expectEqualSlices(u8, client_id.chain[0], p.server.info().peer_chain[0]);
        try std.testing.expectEqualSlices(u8, id.chain[0], p.client.info().peer_chain[0]);
        // The certificate is not judged a second time.
        try expectEqual(chains, p.client_side.chain_calls + p.server_side.chain_calls);
        try p.exchange(&p.client, &p.server, "again");
        try p.exchange(&p.server, &p.client, "and back");
        if (version == .tls1_3) {
            try p.drainTickets();
            const items = p.client_side.sessions.items;
            const newest = &items[items.len - 1];
            try expect(!std.mem.eql(u8, newest.secretSlice(), session.secretSlice()));
            try expectEqual(session.authenticated_ms, newest.authenticated_ms);
        }
    };
}

test "sessions that do not fit fall back to a full handshake" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const Fault = enum {
        none,
        server_name,
        alpn,
        context,
        expired,
        age,
        forged,
        hash,
        needs_certificate,
        unverified,
        tickets_off,
    };
    for (both_versions) |version| for (std.enums.values(Fault)) |fault| {
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(version);
        p.client_config.alpn = "\x02h2\x01x";
        p.server_side.alpn = "h2";
        p.client_config.session_context = "client";
        p.server_config.session_context = "one";
        if (fault == .unverified) p.client_config.verify_peer = false;
        var session = try (try p.obtainSession()).clone(gpa);
        defer session.free(gpa);
        p.client_config.session = &session;
        switch (fault) {
            .none => {},
            // The client half of these checks would hide the server's half.
            .server_name => {
                p.client_config.server_name = "other.example";
                gpa.free(session.server_name);
                session.server_name = try gpa.dupe(u8, "other.example");
            },
            .alpn => p.server_side.alpn = "x",
            .context => p.server_config.session_context = "two",
            .expired => {
                p.server_side.now_ms += 7200 * 1000;
                p.client_side.now_ms += 7199 * 1000;
            },
            .age => session.ticket_age_add +%= 120 * 1000,
            .forged => {
                const ticket = try gpa.dupe(u8, session.ticket);
                ticket[ticket.len / 2] ^= 1;
                gpa.free(session.ticket);
                session.ticket = ticket;
            },
            .hash => {
                p.server_config.tls13_suites = &.{.aes_256_gcm_sha384};
                p.server_config.tls12_suites = &.{.ecdhe_ecdsa_aes_256_gcm_sha384};
            },
            .needs_certificate => {
                p.server_config.client_auth = .require;
                p.client_config.credential = &id.credential;
            },
            .unverified => p.client_config.verify_peer = true,
            .tickets_off => p.server_config.enable_tickets = false,
        }
        try p.connect();
        // TLS 1.2 has no ticket age.
        const resumes = fault == .none or (fault == .age and version == .tls1_2);
        try expectEqual(resumes, p.client.info().resumed);
        try expectEqual(resumes, p.server.info().resumed);
        try p.exchange(&p.client, &p.server, "x");
    };
}

test "tickets stop once the login behind them is a week old" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const p = try Pair.create(id);
    defer p.destroy();
    p.server_config.ticket_lifetime_seconds = Session.lifetime_seconds_max;
    var session = try (try p.obtainSession()).clone(gpa);
    defer session.free(gpa);
    const day = 24 * 60 * 60 * 1000;
    for (0..7) |i| {
        for ([_]*support.Side{ &p.client_side, &p.server_side }) |side| side.now_ms += day - 1;
        p.client_config.session = &session;
        try p.connect();
        try expect(p.client.info().resumed);
        try p.drainTickets();
        const items = p.client_side.sessions.items;
        const next = try items[items.len - 1].clone(gpa);
        session.free(gpa);
        session = next;
        try expect(session.lifetime_seconds <= (7 - i) * 24 * 60 * 60);
    }
    for ([_]*support.Side{ &p.client_side, &p.server_side }) |side| side.now_ms += 8;
    try p.connect();
    try expect(!p.client.info().resumed);
}

test "exporters agree, depend on their input, and need a finished handshake" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    for (both_versions) |version| {
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(version);
        var a: [32]u8 = undefined;
        var b: [32]u8 = undefined;
        try p.start();
        try expectError(error.InternalError, p.client.exportKeyingMaterial("label", null, &a));
        try p.connect();
        try p.client.exportKeyingMaterial("EXPORTER-test", "context", &a);
        try p.server.exportKeyingMaterial("EXPORTER-test", "context", &b);
        try std.testing.expectEqualSlices(u8, &a, &b);
        try p.server.exportKeyingMaterial("EXPORTER-test", "other", &b);
        try expect(!std.mem.eql(u8, &a, &b));
    }
}

test "large transfers split into records and never pile up output" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const data = try gpa.alloc(u8, 100_000);
    defer gpa.free(data);
    for (data, 0..) |*byte, i| byte.* = @truncate(i *% 31);
    for (both_versions) |version| {
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(version);
        p.chunk = 1000;
        try p.connect();
        try p.exchange(&p.client, &p.server, data);
        try p.exchange(&p.server, &p.client, data);
        // One record at a time: the second write waits for the drain.
        try expectEqual(@as(usize, types.limits.plaintext), (try p.client.write(data)).bytes);
        try expect(p.client.output().len <= types.limits.sealed_record_max);
        try expectEqual(connection.WriteResult.want_write, try p.client.write(data));
    }
}

test "input is asked for one record at a time" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const p = try Pair.create(id);
    defer p.destroy();
    try p.connect();
    try p.drainTickets();
    _ = try p.server.write("one");
    var wire: [128]u8 = undefined;
    var length = p.server.output().len;
    @memcpy(wire[0..length], p.server.output());
    p.server.outputConsume(length);
    _ = try p.server.write("two!");
    @memcpy(wire[length..][0..p.server.output().len], p.server.output());
    const first = length;
    length += p.server.output().len;
    try expectEqual(@as(usize, 5), p.client.inputNeeded());
    try expectEqual(first, p.client.feed(wire[0..length]));
    try expectEqual(@as(usize, 0), p.client.inputNeeded());
    var out: [2]u8 = undefined;
    try expectEqual(@as(usize, 2), (try p.client.read(&out)).bytes);
    try expectEqual(@as(usize, 1), p.client.pendingPlaintext());
    try expectEqual(@as(usize, 0), p.client.inputNeeded());
    try expectEqual(@as(usize, 1), (try p.client.read(&out)).bytes);
    try expectEqual(length - first, p.client.feed(wire[first..length]));
    try expectEqual(@as(usize, 2), (try p.client.read(&out)).bytes);
    try std.testing.expectEqualStrings("tw", &out);
}

test "key updates in both directions, with replies under the old key" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    for (config.default_tls13_suites) |suite| {
        const p = try Pair.create(id);
        defer p.destroy();
        const suites = [_]types.CipherSuite{suite};
        p.client_config.tls13_suites = &suites;
        try p.connect();
        const before = p.server.write_secret;
        for (0..3) |_| {
            try p.client.requestKeyUpdate(true);
            try p.exchange(&p.client, &p.server, "after the update");
            // The reply is sealed before the server's key moves, so the
            // client can read it and what follows.
            try p.exchange(&p.server, &p.client, "answer");
            try p.server.requestKeyUpdate(false);
            try p.exchange(&p.server, &p.client, "one way");
        }
        try expect(!std.mem.eql(u8, before.slice(), p.server.write_secret.slice()));
        try std.testing.expectEqualSlices(u8, p.client.write_secret.slice(), p.server.read_secret.slice());
        try std.testing.expectEqualSlices(u8, p.server.write_secret.slice(), p.client.read_secret.slice());
    }
}

test "a writer near its key limit updates by itself" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const p = try Pair.create(id);
    defer p.destroy();
    try p.connect();
    try p.drainTickets();
    const old = p.client.write_secret;
    p.client.writer.sequence = 1 << 24;
    p.server.reader.sequence = 1 << 24;
    try expect(p.client.writer.needsKeyUpdate());
    try p.exchange(&p.client, &p.server, "still here");
    try expect(!std.mem.eql(u8, old.slice(), p.client.write_secret.slice()));
    try expectEqual(@as(u64, 1), p.client.writer.sequence);
}

test "requests that pile up while output is stuck get one reply" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const p = try Pair.create(id);
    defer p.destroy();
    try p.connect();
    var none: [1]u8 = undefined;
    for (0..10) |i| {
        try p.client.requestKeyUpdate(true);
        try expect(p.move(&p.client, &p.server));
        _ = try p.server.read(&none);
        if (i == 0) try expect(p.server.output().len != 0);
    }
    try expect(p.server.output().len < 64);
    try p.exchange(&p.server, &p.client, "in step");
    try p.exchange(&p.client, &p.server, "in step");
}

test "close_notify, half close and a cut transport" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    for (both_versions) |version| {
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(version);
        try p.connect();
        try p.client.sendCloseNotify();
        const length = p.client.output().len;
        try p.client.sendCloseNotify();
        try expectEqual(length, p.client.output().len);
        try expectError(error.InternalError, p.client.write("late"));
        _ = p.move(&p.client, &p.server);
        var out: [8]u8 = undefined;
        try expectEqual(connection.ReadResult.closed, try p.server.read(&out));
        try expect(p.server.info().close_notify_received);
        p.server.inputEnd();
        try expectEqual(connection.ReadResult.closed, try p.server.read(&out));
        try expectEqual(@as(usize, 2), (try p.server.write("ok")).bytes);

        try p.connect();
        try p.exchange(&p.client, &p.server, "x");
        p.server.inputEnd();
        try expectError(error.TruncatedStream, p.server.read(&out));
        try expectError(error.TruncatedStream, p.server.read(&out));
        try expectEqual(@as(usize, 4), (try p.server.write("more")).bytes);
        try expectEqual(@as(?Error, error.TruncatedStream), p.server.info().failure);

        // Cut in the middle of a record.
        try p.connect();
        _ = try p.client.write("partial");
        _ = p.server.feed(p.client.output()[0..9]);
        p.server.inputEnd();
        try expectError(error.TruncatedStream, p.server.read(&out));
        // And during a handshake.
        try p.start();
        _ = try p.client.handshake();
        p.server.inputEnd();
        try expectError(error.TruncatedStream, p.server.handshake());
        try expectEqual(@as(usize, 0), p.server.output().len);
    }
}

test "a fatal alert ends both sides" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const p = try Pair.create(id);
    defer p.destroy();
    try p.connect();
    try p.drainTickets();
    p.server.sendFatalAlert(.access_denied);
    var out: [1]u8 = undefined;
    _ = p.move(&p.server, &p.client);
    try expectError(error.PeerAlert, p.client.read(&out));
    try expectEqual(types.AlertDescription.access_denied, p.client.info().alert_received.?);
    try expectEqual(@as(usize, 0), p.client.output().len);
    try expectError(error.Closed, p.server.write("x"));
    try expectError(error.Closed, p.server.read(&out));
}

test "hook errors and the server name reach the right places" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    for (both_versions) |version| {
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(version);
        p.server_side.acknowledge_name = true;
        try p.connect();
        try std.testing.expectEqualStrings("example.com", p.server_side.seen_name[0..p.server_side.seen_name_length]);
        p.server_side.hello_error = error.UnrecognizedName;
        try p.start();
        try expectEqual(@as(?Error, error.UnrecognizedName), p.run().server);
        try expectEqual(types.AlertDescription.unrecognized_name, p.client.info().alert_received.?);
        p.server_side.hello_error = null;
        p.server_side.alpn = "h2";
        p.client_config.alpn = "\x01y";
        try p.start();
        try expectEqual(@as(?Error, error.NoApplicationProtocol), p.run().server);
        try expectEqual(types.AlertDescription.no_application_protocol, p.client.info().alert_received.?);
    }
}

test "configurations that cannot work are refused" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const p = try Pair.create(id);
    defer p.destroy();
    var c: Connection = undefined;
    const good = p.client_config;
    var cfg = good;
    cfg.min_version = .tls1_3;
    cfg.max_version = .tls1_2;
    try expectError(error.InternalError, c.init(gpa, &cfg));
    cfg = good;
    cfg.groups = &.{};
    try expectError(error.InternalError, c.init(gpa, &cfg));
    cfg = good;
    cfg.key_share_groups = &.{.secp384r1};
    try expectError(error.InternalError, c.init(gpa, &cfg));
    cfg = good;
    cfg.alpn = "\x05h2";
    try expectError(error.InternalError, c.init(gpa, &cfg));
    cfg = good;
    cfg.tls13_suites = &.{.ecdhe_rsa_aes_128_gcm_sha256};
    try expectError(error.InternalError, c.init(gpa, &cfg));
}

fn allocationRun(allocator: std.mem.Allocator, p: *Pair) !void {
    p.allocator = allocator;
    p.client_side.prng = .init(1);
    p.server_side.prng = .init(2);
    defer p.stop();
    try p.start();
    const out = p.run();
    // The peer of the side that ran out sees only an alert.
    for ([_]?Error{ out.client, out.server }) |failure| {
        if (failure) |err| if (err == error.OutOfMemory) return err;
    }
    for ([_]?Error{ out.client, out.server }) |failure| {
        if (failure) |err| return err;
    }
    try p.exchange(&p.client, &p.server, "x");
    try p.exchange(&p.server, &p.client, "y");
    if (p.client.version == .tls1_3) {
        try p.client.requestKeyUpdate(true);
        try p.exchange(&p.client, &p.server, "x");
    }
    try p.server.sendCloseNotify();
}

test "every allocation failure is reported and leaks nothing" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    for (both_versions) |version| for ([_]bool{ false, true }) |resume_it| {
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(version);
        p.server_config.client_auth = .require;
        p.client_config.credential = &id.credential;
        p.client_config.alpn = "\x02h2";
        p.server_side.alpn = "h2";
        // A retry touches more code.
        p.client_config.groups = &.{ .secp256r1, .x25519 };
        var session = try (try p.obtainSession()).clone(gpa);
        defer session.free(gpa);
        if (resume_it) p.client_config.session = &session;
        try std.testing.checkAllAllocationFailures(gpa, allocationRun, .{p});
    };
}

test "garbage and mangled records never crash or complete a handshake" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    var prng: std.Random.DefaultPrng = .init(0x5eed);
    const random = prng.random();
    const p = try Pair.create(id);
    defer p.destroy();
    const rounds: usize = if (builtin.mode == .debug) 1500 else 10_000;
    var buffer: [2048]u8 = undefined;
    for (0..rounds) |round| {
        p.client_config.min_version = if (round & 1 == 0) .tls1_2 else .tls1_3;
        p.server_config.min_version = p.client_config.min_version;
        p.server_config.max_version = if (round & 2 == 0) .tls1_2 else .tls1_3;
        if (p.server_config.max_version.wire() < p.server_config.min_version.wire()) p.server_config.max_version = .tls1_3;
        try p.start();
        const victim = if (round & 4 == 0) &p.client else &p.server;
        _ = try victim.handshake();
        victim.outputConsume(victim.output().len);
        for (0..8) |_| {
            const length = random.uintLessThan(usize, 600);
            var used: usize = 0;
            if (random.boolean()) {
                // Plausible framing gets further than noise.
                const kinds = [_]u8{ 1, 2, 4, 8, 11, 12, 13, 14, 15, 16, 20, 24 };
                buffer[0..3].* = .{ random.intRangeAtMost(u8, 20, 23), 3, 3 };
                std.mem.writeInt(u16, buffer[3..5], @intCast(length + 4), .big);
                buffer[5] = kinds[random.uintLessThan(usize, kinds.len)];
                std.mem.writeInt(u24, buffer[6..9], @intCast(length), .big);
                used = 9;
            }
            random.bytes(buffer[used..][0..length]);
            const wire = buffer[0 .. used + length];
            var fed: usize = 0;
            while (fed < wire.len) {
                const count = victim.feed(wire[fed..]);
                fed += count;
                _ = victim.handshake() catch break;
                victim.outputConsume(victim.output().len);
                if (count == 0) break;
            }
        }
        try expect(!victim.info().handshake_complete);
    }
}

// QUIC.

const QuicEnd = struct {
    const Chunk = struct { level: types.EncryptionLevel, bytes: []u8 };
    const Key = struct { level: types.EncryptionLevel, direction: types.Direction, secret: [48]u8, length: usize };

    out: std.ArrayList(Chunk) = .empty,
    keys: std.ArrayList(Key) = .empty,
    alert: ?types.AlertDescription = null,
    alert_level: types.EncryptionLevel = .initial,
    /// Sizes of the messages sent at the Initial level.
    initial: [2]usize = @splat(0),
    initial_count: usize = 0,

    fn deinit(q: *QuicEnd) void {
        for (q.out.items) |chunk| gpa.free(chunk.bytes);
        q.out.deinit(gpa);
        q.keys.deinit(gpa);
    }

    fn hooks(q: *QuicEnd, parameters: []const u8) config.QuicHooks {
        return .{ .ptr = q, .installSecretFn = install, .writeCryptoFn = writeCrypto, .sendAlertFn = sendAlert, .transport_parameters = parameters };
    }

    fn from(ptr: *anyopaque) *QuicEnd {
        return @ptrCast(@alignCast(ptr));
    }

    fn install(ptr: *anyopaque, level: types.EncryptionLevel, direction: types.Direction, _: types.CipherSuite, secret: []const u8) Error!void {
        var key: Key = .{ .level = level, .direction = direction, .secret = @splat(0), .length = secret.len };
        @memcpy(key.secret[0..secret.len], secret);
        try from(ptr).keys.append(gpa, key);
    }

    fn writeCrypto(ptr: *anyopaque, level: types.EncryptionLevel, data: []const u8) Error!void {
        const q = from(ptr);
        if (level != .initial and q.find(level, .write) == null) return error.InternalError;
        const bytes = try gpa.dupe(u8, data);
        errdefer gpa.free(bytes);
        try q.out.append(gpa, .{ .level = level, .bytes = bytes });
        if (level != .initial) return;
        if (q.initial_count < q.initial.len) q.initial[q.initial_count] = data.len;
        q.initial_count += 1;
    }

    fn sendAlert(ptr: *anyopaque, level: types.EncryptionLevel, alert: types.AlertDescription) void {
        from(ptr).alert = alert;
        from(ptr).alert_level = level;
    }

    fn find(q: *const QuicEnd, level: types.EncryptionLevel, direction: types.Direction) ?[]const u8 {
        for (q.keys.items) |*key| {
            if (key.level == level and key.direction == direction) return key.secret[0..key.length];
        }
        return null;
    }

    fn deliver(q: *QuicEnd, to: *Connection, step: usize) !bool {
        if (q.out.items.len == 0) return false;
        const chunk = q.out.orderedRemove(0);
        defer gpa.free(chunk.bytes);
        var rest: []const u8 = chunk.bytes;
        while (rest.len != 0) {
            const count = @min(step, rest.len);
            try to.provideCrypto(chunk.level, rest[0..count]);
            _ = try to.handshake();
            rest = rest[count..];
        }
        return true;
    }
};

const QuicPair = struct {
    p: *Pair,
    client: QuicEnd = .{},
    server: QuicEnd = .{},

    fn setUp(q: *QuicPair, id: *const Identity) !void {
        q.* = .{ .p = try Pair.create(id) };
        q.p.client_config.quic = q.client.hooks("client parameters");
        q.p.server_config.quic = q.server.hooks("server parameters");
        q.p.client_config.alpn = "\x02h3";
        q.p.server_side.alpn = "h3";
    }

    fn deinit(q: *QuicPair) void {
        q.p.destroy();
        q.client.deinit();
        q.server.deinit();
    }

    /// New connections, with nothing noted yet.
    fn restart(q: *QuicPair) !void {
        q.client.deinit();
        q.server.deinit();
        q.client = .{};
        q.server = .{};
        try q.p.start();
    }

    fn run(q: *QuicPair, step: usize) !void {
        _ = try q.p.client.handshake();
        while (true) {
            const a = try q.client.deliver(&q.p.server, step);
            const b = try q.server.deliver(&q.p.client, step);
            if (!a and !b) break;
        }
    }
};

test "QUIC handshakes go through the hooks, with matching secrets at each level" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    for ([_]usize{ 1, 7, 100_000 }) |step| for ([_]bool{ false, true }) |retry| {
        var q: QuicPair = undefined;
        try q.setUp(id);
        defer q.deinit();
        if (retry) q.p.client_config.groups = &.{ .secp256r1, .x25519 };
        try q.p.start();
        try q.run(step);
        try expect(q.p.client.info().handshake_complete and q.p.server.info().handshake_complete);
        try std.testing.expectEqualStrings("server parameters", q.p.client.peerTransportParameters().?);
        try std.testing.expectEqualStrings("client parameters", q.p.server.peerTransportParameters().?);
        for ([_]types.EncryptionLevel{ .handshake, .application }) |level| {
            try std.testing.expectEqualSlices(u8, q.client.find(level, .write).?, q.server.find(level, .read).?);
            try std.testing.expectEqualSlices(u8, q.server.find(level, .write).?, q.client.find(level, .read).?);
        }
        try expectEqual(@as(usize, 0), q.p.client.output().len + q.p.server.output().len);
        try expectEqual(@as(usize, 2), q.p.client_side.sessions.items.len);
    };
}

test "QUIC refuses data at the wrong level, KeyUpdate and missing parameters" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    var q: QuicPair = undefined;
    try q.setUp(id);
    defer q.deinit();
    try q.p.start();
    _ = try q.p.client.handshake();
    // Refused without harm to the connection.
    try expectError(error.UnexpectedMessage, q.p.client.provideCrypto(.handshake, "x"));
    try expectEqual(@as(?types.AlertDescription, null), q.client.alert);
    try q.run(100_000);
    try expect(q.p.client.info().handshake_complete and q.p.server.info().handshake_complete);
    try q.p.client.provideCrypto(.application, &.{ 24, 0, 0, 1, 0 });
    try expectError(error.UnexpectedMessage, q.p.client.handshake());
    try expectEqual(types.EncryptionLevel.application, q.client.alert_level);

    // A TLS client without QUIC meets a QUIC server.
    var plain = q.p.client_config;
    plain.quic = null;
    var c: Connection = undefined;
    try c.init(gpa, &plain);
    defer c.deinit();
    _ = try c.handshake();
    try q.p.start();
    try q.p.server.provideCrypto(.initial, c.output()[5..]);
    try expectError(error.UnexpectedCompatibilityMode, q.p.server.handshake()); // session id

    q.p.server_side.alpn = null;
    try q.p.start();
    try expectError(error.NoApplicationProtocol, q.run(100_000));
}

test "both QUIC sides insist on parameters and a protocol, and buffer only so much" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const Fault = enum { client_parameters, server_parameters, server_alpn, no_protocol, flood };
    for (std.enums.values(Fault)) |fault| {
        errdefer std.debug.print("{t}\n", .{fault});
        var q: QuicPair = undefined;
        try q.setUp(id);
        defer q.deinit();
        const kind: types.ExtensionType = if (fault == .server_alpn) .application_layer_protocol_negotiation else .quic_transport_parameters;
        var script: support.Script = .{
            .kind = if (fault == .client_parameters) .client_hello else .encrypted_extensions,
            .edit = .{ .extension = .{ .kind = kind, .change = .remove } },
        };
        const tamper = script.tamper(false);
        if (fault == .no_protocol) q.p.server_side.alpn = null;
        try q.p.start();
        switch (fault) {
            .client_parameters => q.p.client.tamper = &tamper,
            .server_parameters, .server_alpn => q.p.server.tamper = &tamper,
            else => {},
        }
        if (fault == .flood) {
            // The header of the longest ClientHello over TCP, and its body.
            // Here the header counts too, so its end is refused.
            var chunk: [types.limits.handshake_message_max]u8 = @splat(1);
            chunk[0..4].* = .{ 1, 0, 0x40, 0 };
            try q.p.server.provideCrypto(.initial, chunk[0..10_000]);
            try q.p.server.provideCrypto(.initial, chunk[10_000..]);
            try expectError(error.MessageTooLong, q.p.server.provideCrypto(.initial, "x"));
            try expectEqual(chunk.len, q.p.server.handshake_in.items.len);
            try expectEqual(@as(?types.AlertDescription, null), q.server.alert);
            continue;
        }
        const want: Error = if (fault == .server_alpn or fault == .no_protocol) error.NoApplicationProtocol else error.MissingExtension;
        try expectError(want, q.run(100_000));
        const refuses = if (fault == .client_parameters or fault == .no_protocol) &q.server else &q.client;
        try expectEqual(types.alertFor(want), refuses.alert);
    }
}

test "a QUIC ClientHello is at most as long as what the server buffers, header included" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const most = types.limits.handshake_message_max;
    for ([_]bool{ false, true }) |retry| for ([_]bool{ false, true }) |ticket| for ([_]usize{ 0, 1 }) |extra| {
        errdefer std.debug.print("retry {}, ticket {}, {d} over\n", .{ retry, ticket, extra });
        var q: QuicPair = undefined;
        try q.setUp(id);
        defer q.deinit();
        var session: ?Session = null;
        defer if (session) |*s| s.free(gpa);
        if (ticket) {
            try q.p.start();
            try q.run(100_000);
            session = try q.p.client_side.sessions.items[0].clone(gpa);
            q.p.client_config.session = &session.?;
        }
        // The share of the second hello is 33 bytes longer.
        q.p.client_config.groups = &.{ .x25519, .secp256r1 };
        q.p.client_config.key_share_groups = &.{.x25519};
        if (retry) q.p.server_config.groups = &.{.secp256r1};
        // The longest first hello from which the rest follows.
        const longest: usize = if (ticket) most - 33 - 518 else if (retry) most - 33 else most;

        const parameters: [most]u8 = @splat('p');
        const sent = &q.p.client_config.quic.?.transport_parameters;
        sent.* = parameters[0..1000];
        try q.restart();
        _ = try q.p.client.handshake();
        sent.* = parameters[0 .. 1000 + longest - q.client.initial[0] + extra];
        try q.restart();
        const result = q.run(1200);
        if (extra == 1 and !ticket) {
            try expectError(error.ClientHelloTooLong, result);
            try expectEqual(types.AlertDescription.internal_error, q.client.alert.?);
            try expectEqual(types.EncryptionLevel.initial, q.client.alert_level);
            try expectEqual(@as(usize, @intFromBool(retry)), q.client.initial_count);
            continue;
        }
        try result;
        try expect(q.p.client.info().handshake_complete and q.p.server.info().handshake_complete);
        try expectEqual(retry, q.p.server.info().used_hello_retry_request);
        try expectEqual(@as(usize, if (retry) 2 else 1), q.client.initial_count);
        try std.testing.expectEqualStrings(sent.*, q.p.server.peerTransportParameters().?);
        // One byte more leaves the ticket out.
        try expectEqual(ticket and extra == 0, q.p.client.info().resumed);
        try expectEqual(ticket and extra == 0, q.p.server.info().resumed);
        if (extra == 0) try expectEqual(longest, q.client.initial[0]);
        if (!ticket) try expectEqual(@as(usize, most), q.client.initial[q.client.initial_count - 1]);
    };
}

/// Counts secrets that are still readable in memory when it is freed.
const LeakScanner = struct {
    side: *support.Side,
    leaks: usize = 0,

    fn allocator(s: *LeakScanner) std.mem.Allocator {
        return .{ .ptr = s, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }

    fn scan(s: *LeakScanner, bytes: []const u8) void {
        for (s.side.secrets.items) |*secret| {
            if (std.mem.find(u8, bytes, secret) != null) s.leaks += 1;
        }
    }

    fn alloc(_: *anyopaque, length: usize, alignment: std.mem.Alignment, address: usize) ?[*]u8 {
        return gpa.rawAlloc(length, alignment, address);
    }

    fn resize(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) bool {
        return false;
    }

    fn remap(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) ?[*]u8 {
        return null;
    }

    fn free(ptr: *anyopaque, memory: []u8, alignment: std.mem.Alignment, address: usize) void {
        const s: *LeakScanner = @ptrCast(@alignCast(ptr));
        s.scan(memory);
        gpa.rawFree(memory, alignment, address);
    }
};

test "no secret is left in freed memory, after success or failure" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    for (both_versions) |version| for ([_]bool{ false, true }) |fails| {
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(version);
        var scanner: LeakScanner = .{ .side = &p.server_side };
        p.allocator = scanner.allocator();
        id.corrupt = fails;
        defer id.corrupt = false;
        try p.start();
        const out = p.run();
        try expectEqual(fails, out.client != null);
        if (version == .tls1_3 or !fails) try expect(p.server_side.secrets.items.len != 0);
        const connections = [_]*Connection{ &p.client, &p.server };
        if (fails) for (connections) |c| scanner.scan(std.mem.asBytes(c));
        for (connections) |c| {
            c.deinit();
            scanner.scan(std.mem.asBytes(c));
        }
        p.started = false;
        try expectEqual(@as(usize, 0), scanner.leaks);
    };
}

const SignatureHook = struct {
    var versions: [2]?types.ProtocolVersion = @splat(null);
    var calls: usize = 0;

    fn verify(_: *anyopaque, version: types.ProtocolVersion, _: types.SignatureScheme, _: []const u8, _: []const u8, _: []const u8) Error!void {
        versions[calls] = version;
        calls += 1;
    }
};

test "a P-384 key may sign with SHA-256 in TLS 1.2 only, and hooks learn the version" {
    const id = try Identity.create(.p384, "server");
    defer id.destroy();
    id.short_hash = true;
    id.credential.key_type = .ecdsa_p256;
    SignatureHook.calls = 0;
    for (both_versions) |version| {
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(version);
        try p.start();
        const out = p.run();
        try expectEqual(if (version == .tls1_3) @as(?Error, error.IllegalParameter) else null, out.client);
        try expectEqual(version == .tls1_2, p.client.info().handshake_complete);
        p.client_config.hooks.verifySignatureFn = SignatureHook.verify;
        try p.connect();
    }
    try std.testing.expectEqualSlices(?types.ProtocolVersion, &.{ .tls1_3, .tls1_2 }, &SignatureHook.versions);
}

test "handshake messages split over many records are put together" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    for (both_versions) |version| {
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(version);
        // A chain longer than two records, sealed ones included.
        const filler = try gpa.alloc(u8, 40_000);
        defer gpa.free(filler);
        @memset(filler, 0x30);
        const chain = [_][]const u8{ id.chain[0], filler };
        var credential = id.credential;
        credential.chain = &chain;
        p.server_config.credential = &credential;
        p.server_config.client_auth = .require;
        p.client_config.credential = &credential;
        try p.start();
        // The first hello arrives one byte per record.
        _ = try p.client.handshake();
        for (p.client.output()[5..]) |byte| {
            _ = p.server.feed(&.{ 22, 3, 3, 0, 1, byte });
            _ = try p.server.handshake();
        }
        p.client.outputConsume(p.client.output().len);
        const out = p.run();
        try expectEqual(@as(?Error, null), out.client);
        try expectEqual(@as(?Error, null), out.server);
        try std.testing.expectEqualSlices(u8, filler, p.client.info().peer_chain[1]);
        try std.testing.expectEqualSlices(u8, filler, p.server.info().peer_chain[1]);
        try p.exchange(&p.client, &p.server, "x");
    }
}

test "signature schemes follow the key, the version and the modulus" {
    const handshake = @import("handshake.zig");
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const p = try Pair.create(id);
    defer p.destroy();
    try p.start();
    var rsa = id.credential;
    rsa.key_type = .rsa;
    rsa.rsa_modulus_length = 256;
    const S = types.SignatureScheme;
    const all = [_]S{ .rsa_pkcs1_sha256, .rsa_pss_rsae_sha512, .rsa_pss_pss_sha256, .ecdsa_secp256r1_sha256 };
    try expectEqual(@as(?S, .rsa_pss_rsae_sha512), handshake.chooseScheme(&p.server, &rsa, .tls1_3, &all));
    // SHA-512 with its salt does not fit 1024 bits.
    rsa.rsa_modulus_length = 128;
    try expectEqual(@as(?S, null), handshake.chooseScheme(&p.server, &rsa, .tls1_3, &all));
    try expectEqual(@as(?S, .rsa_pkcs1_sha256), handshake.chooseScheme(&p.server, &rsa, .tls1_2, &all));
    rsa.key_type = .rsa_pss;
    try expectEqual(@as(?S, .rsa_pss_pss_sha256), handshake.chooseScheme(&p.server, &rsa, .tls1_3, &all));
    // The configured list limits the choice, whatever the key could do.
    p.server_config.signing_schemes = &.{.rsa_pss_pss_sha384};
    try expectEqual(@as(?S, null), handshake.chooseScheme(&p.server, &rsa, .tls1_3, &all));
}
