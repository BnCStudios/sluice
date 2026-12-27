//! Record protection through a caller's AEAD: same bytes, and every key context
//! is destroyed exactly once.

const std = @import("std");
const types = @import("types.zig");
const aead = @import("aead.zig");
const config = @import("config.zig");
const record = @import("record.zig");
const support = @import("handshake_test_support.zig");

const CountingAead = support.CountingAead;
const Error = types.Error;
const Identity = support.Identity;
const Pair = support.Pair;
const Script = support.Script;
const expect = std.testing.expect;
const expectEqual = std.testing.expectEqual;
const expectError = std.testing.expectError;
const gpa = std.testing.allocator;

const both_versions = [_]types.ProtocolVersion{ .tls1_3, .tls1_2 };

test "a provider writes the same records as std" {
    var counter: CountingAead = .{};
    const provider = counter.provider();
    const secret: [48]u8 = @splat(5);
    for (config.default_tls13_suites ++ config.default_tls12_suites) |suite| {
        const modern = suite.version() == .tls1_3;
        const algorithm = suite.aead();
        const key = secret[0..algorithm.keyLength()];
        const iv = secret[0..algorithm.tls12FixedIvLength()];
        const traffic = secret[0..suite.hash().digestLength()];
        var plain: record.Protection = if (modern) .initTls13(suite, traffic) else .initTls12(suite, key, iv);
        var given: record.Protection = if (modern) try .createTls13(&provider, suite, traffic) else try .createTls12(&provider, suite, key, iv);
        const zero: [aead.key_length_max]u8 = @splat(0);
        try std.testing.expectEqualSlices(u8, &zero, &given.key);
        for ([_][]const u8{ "", "one", "another record" }) |content| {
            var a: [64]u8 = undefined;
            var b: [64]u8 = undefined;
            const length = try plain.seal(.application_data, content, &a);
            try expectEqual(length, try given.seal(.application_data, content, &b));
            try std.testing.expectEqualSlices(u8, a[0..length], b[0..length]);
        }
        given.wipe();
        given.wipe();
        var out: [64]u8 = undefined;
        given.sequence = 0;
        try expectError(error.InternalError, given.seal(.application_data, "x", &out));
    }
    try expectEqual(@as(usize, 9), counter.created);
    try expectEqual(@as(usize, 0), counter.live());
}

test "contexts follow the keys through handshakes, updates and resumption" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    for (both_versions) |version| {
        const suites: []const types.CipherSuite = if (version == .tls1_3) &config.default_tls13_suites else &.{
            .ecdhe_ecdsa_aes_128_gcm_sha256, .ecdhe_ecdsa_aes_256_gcm_sha384, .ecdhe_ecdsa_chacha20_poly1305_sha256,
        };
        for (suites) |suite| {
            var counter: CountingAead = .{};
            const provider = counter.provider();
            const p = try Pair.create(id);
            defer p.destroy();
            p.setVersion(version);
            const one = [_]types.CipherSuite{suite};
            if (version == .tls1_3) p.server_config.tls13_suites = &one else p.server_config.tls12_suites = &one;
            // The server stays on std, so both have to agree on every byte.
            p.client_config.aead = &provider;
            var session = try (try p.obtainSession()).clone(gpa);
            defer session.free(gpa);
            p.client_config.session = &session;
            for (0..2) |_| {
                try expectEqual(@as(usize, 2), counter.live());
                if (version == .tls1_3) for (0..3) |_| {
                    try p.client.requestKeyUpdate(true);
                    try p.exchange(&p.client, &p.server, "x");
                    try p.exchange(&p.server, &p.client, "y");
                    try expectEqual(@as(usize, 2), counter.live());
                };
                try p.exchange(&p.client, &p.server, "x");
                try p.connect();
                try expect(p.client.info().resumed);
            }
            p.stop();
            try expectEqual(@as(usize, 0), counter.live());
        }
    }
}

test "contexts are gone as soon as a connection fails" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    for (both_versions) |version| for ([_]types.HandshakeType{ .certificate, .finished }) |kind| {
        var counter: CountingAead = .{};
        const provider = counter.provider();
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(version);
        p.client_config.aead = &provider;
        p.server_config.aead = &provider;
        // A changed certificate stops the client, a changed Finished the server.
        var script: Script = .{ .kind = kind, .edit = .{ .flip = 8 } };
        const tamper = script.tamper(true);
        try p.start();
        (if (kind == .certificate) &p.server else &p.client).tamper = &tamper;
        const out = p.run();
        try expect((if (kind == .certificate) out.client else out.server) != null);
        // The other side fails once it has read the alert.
        var byte: [1]u8 = undefined;
        for ([_]*@import("connection.zig").Connection{ &p.client, &p.server }) |c| _ = c.read(&byte) catch {};
        try expect(p.client.info().failure != null and p.server.info().failure != null);
        try expectEqual(@as(usize, 0), counter.live());
        p.stop();
        try expectEqual(@as(usize, 0), counter.live());
    };
}

test "a provider that fails ends the connection cleanly" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    for (both_versions) |version| {
        var failed: usize = 0;
        for (0..10) |number| {
            var counter: CountingAead = .{ .fail_create = number };
            const provider = counter.provider();
            const p = try Pair.create(id);
            defer p.destroy();
            p.setVersion(version);
            p.client_config.aead = &provider;
            p.server_config.aead = &provider;
            try p.start();
            const out = p.run();
            if (out.client == null and out.server == null) continue;
            failed += 1;
            const client_failed = if (out.client) |err| err == error.InternalError else false;
            const server_failed = if (out.server) |err| err == error.InternalError else false;
            try expect(client_failed or server_failed);
            p.stop();
            try expectEqual(@as(usize, 0), counter.live());
        }
        // TLS 1.3 makes a handshake and an application key for each of the
        // four directions, TLS 1.2 one key each.
        try expectEqual(@as(usize, if (version == .tls1_3) 8 else 4), failed);

        var counter: CountingAead = .{};
        const provider = counter.provider();
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(version);
        p.server_config.aead = &provider;
        try p.connect();
        try p.exchange(&p.client, &p.server, "fine");
        counter.fail_open = true;
        _ = try p.client.write("x");
        _ = p.move(&p.client, &p.server);
        var byte: [1]u8 = undefined;
        try expectError(error.BadRecordMac, p.server.read(&byte));
        try expectEqual(types.AlertDescription.bad_record_mac, p.server.info().alert_sent.?);
        try expectEqual(@as(usize, 0), counter.live());

        counter.fail_open = false;
        try p.connect();
        while (p.server.output().len != 0) p.server.outputConsume(p.server.output().len);
        counter.fail_seal = true;
        try expectError(error.InternalError, p.server.write("x"));
        try expectEqual(@as(usize, 0), p.server.output().len);
        try expectEqual(@as(usize, 0), counter.live());
    }
}

const Shared = struct { p: *Pair, counter: *CountingAead };

fn allocationRun(allocator: std.mem.Allocator, s: Shared) !void {
    const p = s.p;
    p.allocator = allocator;
    s.counter.allocator = allocator;
    p.client_side.prng = .init(1);
    p.server_side.prng = .init(2);
    defer p.stop();
    try p.start();
    const out = p.run();
    for ([_]?Error{ out.client, out.server }) |failure| {
        if (failure) |err| if (err == error.OutOfMemory) return err;
    }
    for ([_]?Error{ out.client, out.server }) |failure| {
        if (failure) |err| return err;
    }
    if (p.client.version == .tls1_3) try p.client.requestKeyUpdate(true);
    try p.exchange(&p.client, &p.server, "x");
    try p.exchange(&p.server, &p.client, "y");
}

test "allocation failures inside a provider leak nothing" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    for (both_versions) |version| {
        var counter: CountingAead = .{};
        const provider = counter.provider();
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(version);
        p.client_config.aead = &provider;
        p.server_config.aead = &provider;
        try std.testing.checkAllAllocationFailures(gpa, allocationRun, .{Shared{ .p = p, .counter = &counter }});
        try expectEqual(@as(usize, 0), counter.live());
    }
}
