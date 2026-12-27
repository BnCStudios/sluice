//! Known answers and hostile inputs for the record layer, the key schedules,
//! the key exchange and the signature checks.

const std = @import("std");
const types = @import("types.zig");
const aead = @import("aead.zig");
const record = @import("record.zig");
const key_schedule = @import("key_schedule.zig");
const kx = @import("kx.zig");
const prf12 = @import("prf12.zig");
const signature = @import("signature.zig");
const Transcript = @import("transcript.zig").Transcript;

const CipherSuite = types.CipherSuite;
const ContentType = types.ContentType;
const Error = types.Error;
const NamedGroup = types.NamedGroup;
const Protection = record.Protection;
const SignatureScheme = types.SignatureScheme;
const limits = types.limits;

const expect = std.testing.expect;
const expectEqual = std.testing.expectEqual;
const expectEqualSlices = std.testing.expectEqualSlices;
const expectError = std.testing.expectError;

/// A file of `name hex` lines. Lines that start with `#` are comments.
pub const Vectors = struct {
    arena: std.heap.ArenaAllocator,
    text: []const u8,

    pub fn init(text: []const u8) Vectors {
        return .{ .arena = .init(std.testing.allocator), .text = text };
    }

    pub fn deinit(v: *Vectors) void {
        v.arena.deinit();
    }

    pub fn find(v: *Vectors, comptime format: []const u8, args: anytype) ?[]const u8 {
        var buffer: [128]u8 = undefined;
        const name = std.mem.print(&buffer, format, args) catch @panic("vector name too long");
        var lines = std.mem.tokenizeScalar(u8, v.text, '\n');
        while (lines.next()) |line| {
            if (line[0] == '#') continue;
            const space = std.mem.findScalar(u8, line, ' ') orelse continue;
            if (!std.mem.eql(u8, line[0..space], name)) continue;
            const hex = line[space + 1 ..];
            const bytes = v.arena.allocator().alloc(u8, hex.len / 2) catch @panic("out of memory");
            return std.fmt.hexToBytes(bytes, hex) catch @panic("bad hex in vectors");
        }
        return null;
    }

    pub fn get(v: *Vectors, comptime format: []const u8, args: anytype) []const u8 {
        return v.find(format, args) orelse std.debug.panic("no vector " ++ format, args);
    }
};

pub const signatures_text = @embedFile("testdata/signatures.txt");
const vectors_text = @embedFile("testdata/vectors.txt");
const rfc8448_text = @embedFile("testdata/rfc8448.txt");

/// Hands out given bytes, then zeros.
const Script = struct {
    bytes: []const u8,

    fn random(s: *Script) kx.Random {
        return .{ .ptr = s, .fill = fill };
    }

    fn fill(ptr: *anyopaque, out: []u8) void {
        const s: *Script = @ptrCast(@alignCast(ptr));
        @memset(out, 0);
        const count = @min(out.len, s.bytes.len);
        @memcpy(out[0..count], s.bytes[0..count]);
        s.bytes = s.bytes[count..];
    }
};

const Seeded = struct {
    prng: std.Random.DefaultPrng,

    fn random(s: *Seeded) kx.Random {
        return .{ .ptr = s, .fill = fill };
    }

    fn fill(ptr: *anyopaque, out: []u8) void {
        const s: *Seeded = @ptrCast(@alignCast(ptr));
        s.prng.random().bytes(out);
    }
};

fn sequence(comptime length: usize) [length]u8 {
    var out: [length]u8 = undefined;
    for (&out, 0..) |*byte, i| byte.* = @intCast(i);
    return out;
}

// ---- RFC 8448 ----

const finished_length = 4 + 32;

fn expectSecret(v: *Vectors, name: []const u8, field: []const u8, actual: key_schedule.Secret) !void {
    try expectEqualSlices(u8, v.get("{s}.{s}", .{ name, field }), actual.slice());
}

/// Opens the record of a trace, and seals its content to the same bytes.
fn expectRecord(p: *Protection, sealed: []const u8, content_type: ContentType, content: []const u8) !void {
    var buffer: [1024]u8 = undefined;
    var writer = p.*;
    try expectEqual(sealed.len, writer.sealedLength(content.len));
    const length = try writer.seal(content_type, content, &buffer);
    try expectEqualSlices(u8, sealed, buffer[0..length]);
    const opened = try p.open(buffer[0..length]);
    try expectEqual(content_type, opened.content_type);
    try expectEqualSlices(u8, content, opened.content);
}

fn checkTrace(v: *Vectors, name: []const u8, group: NamedGroup) !void {
    const suite: CipherSuite = .aes_128_gcm_sha256;
    const resumed = v.find("{s}.psk", .{name}) != null;
    var transcript: Transcript = .init();
    var schedule: key_schedule.Schedule = .init(.sha256, v.find("{s}.psk", .{name}));
    defer schedule.wipe();
    try expectSecret(v, name, "early_secret", schedule.secret);

    if (v.find("{s}.client_hello_1", .{name})) |first| {
        transcript.update(first);
        transcript.replaceWithMessageHash();
        transcript.update(v.get("{s}.hello_retry_request", .{name}));
    }
    if (resumed) {
        var partial = transcript;
        partial.update(v.get("{s}.client_hello_prefix", .{name}));
        partial.select(.sha256);
        try expectEqualSlices(u8, v.get("{s}.binder_hash", .{name}), partial.current().slice());
        const binder_key = schedule.binderKey(.resumption);
        try expectSecret(v, name, "binder_key", binder_key);
        const binder = key_schedule.finishedMac(.sha256, binder_key.slice(), partial.current().slice());
        try expectEqualSlices(u8, v.get("{s}.binder", .{name}), binder.slice());
    }
    transcript.update(v.get("{s}.client_hello", .{name}));
    transcript.select(.sha256);
    if (resumed) {
        const early = schedule.earlyTraffic(transcript.current().slice());
        try expectSecret(v, name, "c_e_traffic", early);
        var p: Protection = .initTls13(suite, early.slice());
        try expectRecord(&p, v.get("{s}.early_data_record", .{name}), .application_data, v.get("{s}.early_data", .{name}));
        try expectRecord(&p, v.get("{s}.end_of_early_data_record", .{name}), .handshake, v.get("{s}.end_of_early_data", .{name}));
    }

    var client_random: Script = .{ .bytes = v.get("{s}.client_private", .{name}) };
    var pair: kx.KeyPair = try .generate(group, client_random.random());
    defer pair.wipe();
    try expectEqualSlices(u8, v.get("{s}.client_public", .{name}), pair.publicKey());
    var server_random: Script = .{ .bytes = v.get("{s}.server_private", .{name}) };
    var share: [kx.public_length_max]u8 = undefined;
    const response = try kx.respond(group, pair.publicKey(), server_random.random(), &share);
    try expectEqualSlices(u8, v.get("{s}.server_public", .{name}), share[0..response.public_length]);
    try expectEqualSlices(u8, v.get("{s}.shared_secret", .{name}), response.secret.slice());
    const shared = try pair.clientFinish(share[0..response.public_length]);
    try expectEqualSlices(u8, response.secret.slice(), shared.slice());

    transcript.update(v.get("{s}.server_hello", .{name}));
    const hello_hash = transcript.current();
    try expectEqualSlices(u8, v.get("{s}.server_hello_hash", .{name}), hello_hash.slice());
    schedule.enterHandshake(shared.slice());
    try expectSecret(v, name, "handshake_secret", schedule.secret);
    const client_handshake = schedule.handshakeTraffic(.client, hello_hash.slice());
    const server_handshake = schedule.handshakeTraffic(.server, hello_hash.slice());
    try expectSecret(v, name, "c_hs_traffic", client_handshake);
    try expectSecret(v, name, "s_hs_traffic", server_handshake);
    schedule.enterMaster();
    try expectSecret(v, name, "master_secret", schedule.secret);

    const flight = v.get("{s}.server_flight", .{name});
    var server: Protection = .initTls13(suite, server_handshake.slice());
    try expectEqualSlices(u8, v.get("{s}.server_key", .{name}), server.key[0..16]);
    try expectEqualSlices(u8, v.get("{s}.server_iv", .{name}), &server.iv);
    try expectRecord(&server, v.get("{s}.server_flight_record", .{name}), .handshake, flight);

    const before_finished = flight.len - finished_length;
    transcript.update(flight[0..before_finished]);
    const server_mac = key_schedule.finishedMac(.sha256, server_handshake.slice(), transcript.current().slice());
    try expectEqualSlices(u8, flight[before_finished + 4 ..], server_mac.slice());
    transcript.update(flight[before_finished..]);

    const finished_hash = transcript.current();
    try expectEqualSlices(u8, v.get("{s}.server_finished_hash", .{name}), finished_hash.slice());
    const client_application = schedule.applicationTraffic(.client, finished_hash.slice());
    const server_application = schedule.applicationTraffic(.server, finished_hash.slice());
    try expectSecret(v, name, "c_ap_traffic", client_application);
    try expectSecret(v, name, "s_ap_traffic", server_application);
    try expectSecret(v, name, "exp_master", schedule.exporterMaster(finished_hash.slice()));

    if (resumed) transcript.update(v.get("{s}.end_of_early_data", .{name}));
    const client_finished = v.get("{s}.client_finished", .{name});
    const client_mac = key_schedule.finishedMac(.sha256, client_handshake.slice(), transcript.current().slice());
    try expectEqualSlices(u8, client_finished[4..], client_mac.slice());
    var client: Protection = .initTls13(suite, client_handshake.slice());
    try expectRecord(&client, v.get("{s}.client_finished_record", .{name}), .handshake, client_finished);
    transcript.update(client_finished);
    try expectEqualSlices(u8, v.get("{s}.client_finished_hash", .{name}), transcript.current().slice());
    const resumption_master = schedule.resumptionMaster(transcript.current().slice());
    try expectSecret(v, name, "res_master", resumption_master);

    client = .initTls13(suite, client_application.slice());
    server = .initTls13(suite, server_application.slice());
    if (v.find("{s}.ticket", .{name})) |ticket| {
        try expectRecord(&server, v.get("{s}.ticket_record", .{name}), .handshake, ticket);
        try expectSecret(v, name, "resumption_psk", key_schedule.resumptionPsk(.sha256, resumption_master.slice(), &.{ 0, 0 }));
    }
    if (v.find("{s}.client_data", .{name})) |data| {
        try expectRecord(&client, v.get("{s}.client_data_record", .{name}), .application_data, data);
        try expectRecord(&server, v.get("{s}.server_data_record", .{name}), .application_data, v.get("{s}.server_data", .{name}));
    }
    const close_notify = [_]u8{ 1, 0 };
    try expectRecord(&client, v.get("{s}.client_alert_record", .{name}), .alert, &close_notify);
    try expectRecord(&server, v.get("{s}.server_alert_record", .{name}), .alert, &close_notify);
}

test "RFC 8448 section 3: simple 1-RTT handshake" {
    var v: Vectors = .init(rfc8448_text);
    defer v.deinit();
    try checkTrace(&v, "simple", .x25519);
}

test "RFC 8448 section 4: resumed 0-RTT handshake" {
    var v: Vectors = .init(rfc8448_text);
    defer v.deinit();
    try checkTrace(&v, "resumed", .x25519);
}

test "RFC 8448 section 5: HelloRetryRequest" {
    var v: Vectors = .init(rfc8448_text);
    defer v.deinit();
    try checkTrace(&v, "retry", .secp256r1);
}

// ---- Key derivation ----

test "SHA-384 key schedule" {
    var v: Vectors = .init(vectors_text);
    defer v.deinit();
    const th = key_schedule.digest(.sha384, "transcript");
    const psk = sequence(48);
    var schedule: key_schedule.Schedule = .init(.sha384, &psk);
    try expectSecret2(&v, "sha384_early", schedule.secret);
    try expectSecret2(&v, "sha384_ext_binder", schedule.binderKey(.external));
    try expectSecret2(&v, "sha384_res_binder", schedule.binderKey(.resumption));
    try expectSecret2(&v, "sha384_c_e_traffic", schedule.earlyTraffic(th.slice()));
    const shared = sequence(132)[100..];
    schedule.enterHandshake(shared);
    const client = schedule.handshakeTraffic(.client, th.slice());
    try expectSecret2(&v, "sha384_c_hs_traffic", client);
    try expectSecret2(&v, "sha384_s_hs_traffic", schedule.handshakeTraffic(.server, th.slice()));
    schedule.enterMaster();
    try expectSecret2(&v, "sha384_c_ap_traffic", schedule.applicationTraffic(.client, th.slice()));
    try expectSecret2(&v, "sha384_s_ap_traffic", schedule.applicationTraffic(.server, th.slice()));
    const exporter = schedule.exporterMaster(th.slice());
    try expectSecret2(&v, "sha384_exp_master", exporter);
    const resumption = schedule.resumptionMaster(th.slice());
    try expectSecret2(&v, "sha384_res_master", resumption);
    try expectEqualSlices(u8, v.get("sha384_finished", .{}), key_schedule.finishedMac(.sha384, client.slice(), th.slice()).slice());
    try expectSecret2(&v, "sha384_next", key_schedule.nextTraffic(.sha384, client.slice()));
    try expectSecret2(&v, "sha384_psk", key_schedule.resumptionPsk(.sha384, resumption.slice(), &.{ 1, 2 }));
    var exported: [100]u8 = undefined;
    try key_schedule.exportSecret(.sha384, exporter.slice(), "EXPORTER-test", "context", &exported);
    try expectEqualSlices(u8, v.get("sha384_export", .{}), &exported);
}

fn expectSecret2(v: *Vectors, comptime name: []const u8, actual: key_schedule.Secret) !void {
    try expectEqualSlices(u8, v.get(name, .{}), actual.slice());
}

test "TLS 1.2 key derivation" {
    var v: Vectors = .init(vectors_text);
    defer v.deinit();
    const premaster = sequence(32);
    const master = sequence(48);
    const client_random: [32]u8 = @splat(0xc1);
    const server_random: [32]u8 = @splat(0x5e);
    for (std.enums.values(types.HashAlgorithm)) |hash| {
        const name = @tagName(hash);
        const th = key_schedule.digest(hash, "transcript");
        try expectEqualSlices(u8, v.get("{s}_tls12_master", .{name}), &prf12.masterSecret(hash, &premaster, &client_random, &server_random));
        try expectEqualSlices(u8, v.get("{s}_tls12_extended_master", .{name}), &prf12.extendedMasterSecret(hash, &premaster, th.slice()));
        try expectEqualSlices(u8, v.get("{s}_tls12_client_finished", .{name}), &prf12.verifyData(hash, &master, .client, th.slice()));
        try expectEqualSlices(u8, v.get("{s}_tls12_server_finished", .{name}), &prf12.verifyData(hash, &master, .server, th.slice()));
        var out: [40]u8 = undefined;
        for ([_]struct { []const u8, ?[]const u8 }{ .{ "export", null }, .{ "export_empty", "" }, .{ "export_context", "context" } }) |case| {
            try prf12.exportSecret(hash, &master, &client_random, &server_random, "EXPORTER-test", case[1], &out);
            try expectEqualSlices(u8, v.get("{s}_tls12_{s}", .{ name, case[0] }), &out);
        }
        for ([_][]const u8{ "client finished", "server finished", "master secret", "extended master secret", "key expansion" }) |label| {
            try expectError(error.InternalError, prf12.exportSecret(hash, &master, &client_random, &server_random, label, null, &out));
        }
        const long: [65536]u8 = @splat(0);
        try expectError(error.InternalError, prf12.exportSecret(hash, &master, &client_random, &server_random, "l", &long, &out));
    }
    const suites = [_]struct { CipherSuite, usize, usize }{
        .{ .ecdhe_rsa_aes_128_gcm_sha256, 16, 4 },
        .{ .ecdhe_ecdsa_aes_256_gcm_sha384, 32, 4 },
        .{ .ecdhe_rsa_chacha20_poly1305_sha256, 32, 12 },
    };
    for (suites) |case| {
        const suite, const key_length, const iv_length = case;
        var block = prf12.keyBlock(suite, &master, &client_random, &server_random);
        var expected = v.get("{s}_tls12_key_block", .{@tagName(suite.hash())});
        for ([_][]const u8{ block.clientKey(), block.serverKey(), block.clientIv(), block.serverIv() }, [_]usize{ key_length, key_length, iv_length, iv_length }) |part, length| {
            try expectEqualSlices(u8, expected[0..length], part);
            expected = expected[length..];
        }
        block.wipe();
        try expect(std.mem.allEqual(u8, &block.bytes, 0));
    }
}

// ---- Records ----

/// Below the AES-GCM limit of TLS 1.3 where that applies.
fn knownSequence(suite: CipherSuite) u64 {
    const limited = suite.version().? == .tls1_3 and suite.aead() != .chacha20_poly1305;
    return if (limited) 0x010203 else 0x0102030405060708;
}

const all_suites = [_]CipherSuite{
    .aes_128_gcm_sha256,           .aes_256_gcm_sha384,           .chacha20_poly1305_sha256,
    .ecdhe_rsa_aes_128_gcm_sha256, .ecdhe_rsa_aes_256_gcm_sha384, .ecdhe_rsa_chacha20_poly1305_sha256,
};

fn protectionFor(suite: CipherSuite) Protection {
    const bytes = sequence(48);
    if (suite.version().? == .tls1_3) return .initTls13(suite, bytes[0..suite.hash().digestLength()]);
    var iv: [12]u8 = undefined;
    for (&iv, 0xa0..) |*byte, i| byte.* = @intCast(i);
    const algorithm = suite.aead();
    return .initTls12(suite, bytes[0..algorithm.keyLength()], iv[0..algorithm.tls12FixedIvLength()]);
}

test "records match an independent implementation" {
    var v: Vectors = .init(vectors_text);
    defer v.deinit();
    for (all_suites) |suite| {
        const tls13 = suite.version().? == .tls1_3;
        const sealed = v.get("record1{s}_{s}", .{ if (tls13) "3" else "2", @tagName(suite.aead()) });
        const known_sequence = knownSequence(suite);
        var p = protectionFor(suite);
        p.sequence = known_sequence;
        var out: [64]u8 = undefined;
        const length = try p.seal(.handshake, "known answer content", &out);
        try expectEqualSlices(u8, sealed, out[0..length]);
        try expectEqual(known_sequence + 1, p.sequence);

        p.sequence = known_sequence;
        const opened = try p.open(out[0..length]);
        try expectEqual(ContentType.handshake, opened.content_type);
        try expectEqualSlices(u8, "known answer content", opened.content);
        try expectEqual(known_sequence + 1, p.sequence);

        if (!tls13) continue;
        const padded = v.get("record13_{s}_padded", .{@tagName(suite.aead())});
        @memcpy(out[0..padded.len], padded);
        p.sequence = known_sequence;
        const unpadded = try p.open(out[0..padded.len]);
        try expectEqual(ContentType.handshake, unpadded.content_type);
        try expectEqualSlices(u8, "known answer content", unpadded.content);
    }
}

test "TLS 1.2 GCM opens with the nonce in the record, not the sequence number" {
    // Peers may choose the explicit part freely (RFC 5288 section 3).
    var p = protectionFor(.ecdhe_rsa_aes_128_gcm_sha256);
    const explicit = [8]u8{ 9, 8, 7, 6, 5, 4, 3, 2 };
    const content = "chosen nonce";
    var sealed: [5 + 8 + content.len + 16]u8 = undefined;
    sealed[0..5].* = .{ 23, 3, 3, 0, sealed.len - 5 };
    sealed[5..13].* = explicit;
    const additional = @as([8]u8, @splat(0)) ++ [_]u8{ 23, 3, 3, 0, content.len };
    try aead.seal(.aes_128_gcm, &p.key, p.iv[0..4].* ++ explicit, &additional, content, sealed[13..][0..content.len], sealed[13 + content.len ..][0..16]);
    const opened = try p.open(&sealed);
    try expectEqualSlices(u8, content, opened.content);
}

test "a change to any byte of a record is refused" {
    for (all_suites) |suite| {
        var writer = protectionFor(suite);
        var sealed: [64]u8 = undefined;
        const length = try writer.seal(.application_data, "short", &sealed);
        for (0..length) |i| {
            for (0..8) |bit| {
                var copy = sealed;
                copy[i] ^= @as(u8, 1) << @intCast(bit);
                var reader = protectionFor(suite);
                const result = reader.open(copy[0..length]);
                switch (i) {
                    // Another valid type still fails authentication.
                    0 => switch (@as(ContentType, @fromBackingInt(copy[0]))) {
                        _ => try expectError(error.UnexpectedMessage, result),
                        else => try expectError(if (suite.version().? == .tls1_3) error.UnexpectedMessage else error.BadRecordMac, result),
                    },
                    1, 2 => try expectError(error.WrongVersionNumber, result),
                    3 => try expectError(if (copy[3] >= 0x80) error.RecordOverflow else error.DecodeError, result),
                    4 => try expectError(error.DecodeError, result),
                    else => try expectError(error.BadRecordMac, result),
                }
                try expectEqual(0, reader.sequence);
            }
        }
        var reader = protectionFor(suite);
        _ = try reader.open(sealed[0..length]);
    }
}

test "every truncated or extended record is refused" {
    for (all_suites) |suite| {
        var writer = protectionFor(suite);
        var sealed: [64]u8 = @splat(0);
        const length = try writer.seal(.application_data, "short", &sealed);
        for (0..sealed.len + 1) |cut| {
            if (cut == length) continue;
            var copy = sealed;
            var reader = protectionFor(suite);
            try expectError(error.DecodeError, reader.open(copy[0..cut]));
            if (cut < 5) continue;
            copy = sealed;
            std.mem.writeInt(u16, copy[3..5], @intCast(cut - 5), .big);
            try expectError(error.BadRecordMac, reader.open(copy[0..cut]));
        }
    }
}

test "records of random length and type open to what was sealed" {
    var prng: std.Random.DefaultPrng = .init(0x5ea1);
    const random = prng.random();
    const gpa = std.testing.allocator;
    const content = try gpa.alloc(u8, limits.plaintext);
    defer gpa.free(content);
    const out = try gpa.alloc(u8, limits.sealed_record_max);
    defer gpa.free(out);
    const lengths = [_]usize{ 0, 1, 15, 16, 17, limits.plaintext - 1, limits.plaintext };
    for (all_suites ++ [_]?CipherSuite{null}) |maybe_suite| {
        var writer: Protection = if (maybe_suite) |suite| protectionFor(suite) else .none;
        writer.sequence = random.int(u20);
        var reader = writer;
        for (0..60) |round| {
            const length = if (round < lengths.len) lengths[round] else random.uintAtMost(usize, 600);
            random.bytes(content[0..length]);
            var content_type: ContentType = .application_data;
            if (length != 0 and random.boolean()) content_type = .handshake;
            const total = writer.sealedLength(length);
            try expect(total <= limits.sealed_record_max);
            try expectError(error.InternalError, writer.seal(content_type, content[0..length], out[0 .. total - 1]));
            try expectEqual(total, try writer.seal(content_type, content[0..length], out));
            const limit: record.Limit = if (maybe_suite) |suite| (if (suite.version().? == .tls1_3) .tls13 else .tls12) else .plaintext;
            try expectEqual(0, try record.missing(out[0..total], limit));
            const opened = try reader.open(out[0..total]);
            try expectEqual(content_type, opened.content_type);
            try expectEqualSlices(u8, content[0..length], opened.content);
        }
        try expectEqual(writer.sequence, reader.sequence);
    }
}

test "content over 2^14 bytes is not sealed" {
    const content: [limits.plaintext + 1]u8 = @splat(0);
    var out: [limits.record_max]u8 = undefined;
    var p: Protection = .none;
    try expectError(error.InternalError, p.seal(.application_data, &content, &out));
    p = protectionFor(.aes_128_gcm_sha256);
    try expectError(error.InternalError, p.seal(.application_data, &content, &out));
}

/// Seals any TLSInnerPlaintext as record 0 of `suite`.
fn sealInner(suite: CipherSuite, inner: []const u8, out: []u8) ![]u8 {
    const p = protectionFor(suite);
    const total = 5 + inner.len + 16;
    out[0..3].* = .{ 23, 3, 3 };
    std.mem.writeInt(u16, out[3..5], @intCast(total - 5), .big);
    try aead.seal(suite.aead(), &p.key, p.iv, out[0..5], inner, out[5..][0..inner.len], out[5 + inner.len ..][0..16]);
    return out[0..total];
}

fn openInner(suite: CipherSuite, inner: []const u8, out: []u8) !record.Opened {
    var p = protectionFor(suite);
    return p.open(try sealInner(suite, inner, out));
}

test "TLS 1.3 padding" {
    var out: [limits.record_max]u8 = undefined;
    for ([_]CipherSuite{ .aes_128_gcm_sha256, .aes_256_gcm_sha384, .chacha20_poly1305_sha256 }) |suite| {
        // Zeros inside the content are not padding.
        const content = [_]u8{ 1, 0, 0 };
        for ([_]usize{ 0, 1, 2, 15, 16, 200 }) |padding| {
            var inner: [content.len + 1 + 200]u8 = @splat(0);
            inner[0..content.len].* = content;
            inner[content.len] = @backingInt(ContentType.handshake);
            const opened = try openInner(suite, inner[0 .. content.len + 1 + padding], &out);
            try expectEqual(ContentType.handshake, opened.content_type);
            try expectEqualSlices(u8, &content, opened.content);
        }
        // Nothing but padding, which includes an empty inner plaintext.
        const zeros: [64]u8 = @splat(0);
        for (0..zeros.len + 1) |length| {
            try expectError(error.UnexpectedMessage, openInner(suite, zeros[0..length], &out));
        }
        // Only application data may be empty.
        try expectEqual(0, (try openInner(suite, &.{ 23, 0, 0 }, &out)).content.len);
        try expectError(error.UnexpectedMessage, openInner(suite, &.{ 22, 0 }, &out));
        try expectError(error.UnexpectedMessage, openInner(suite, &.{21}, &out));
        for (0..256) |kind| switch (kind) {
            0, 21, 22, 23 => {},
            else => try expectError(error.UnexpectedMessage, openInner(suite, &.{ 1, @intCast(kind) }, &out)),
        };
    }
}

test "TLS 1.3 plaintext limit includes the padding" {
    var out: [limits.record_max]u8 = undefined;
    var inner: [limits.plaintext + 256]u8 = @splat(0);
    @memset(inner[0..limits.plaintext], 'x');
    inner[limits.plaintext] = 23;
    const opened = try openInner(.aes_128_gcm_sha256, inner[0 .. limits.plaintext + 1], &out);
    try expectEqual(limits.plaintext, opened.content.len);
    // One byte of padding or of content too many.
    try expectError(error.RecordOverflow, openInner(.aes_128_gcm_sha256, inner[0 .. limits.plaintext + 2], &out));
    try expectError(error.RecordOverflow, openInner(.aes_128_gcm_sha256, inner[0 .. limits.plaintext + 240], &out));
    inner[limits.plaintext + 1] = 23;
    try expectError(error.RecordOverflow, openInner(.aes_128_gcm_sha256, inner[0 .. limits.plaintext + 2], &out));
    // Past the ciphertext limit the header alone is enough.
    try expectError(error.RecordOverflow, openInner(.aes_128_gcm_sha256, inner[0 .. limits.plaintext + 241], &out));
}

test "TLS 1.2 plaintext limit" {
    const content: [limits.plaintext + 1]u8 = @splat('x');
    const suite: CipherSuite = .ecdhe_rsa_chacha20_poly1305_sha256;
    for ([_]usize{ limits.plaintext, limits.plaintext + 1 }) |length| {
        var p = protectionFor(suite);
        var out: [limits.record_max]u8 = undefined;
        const total = 5 + length + 16;
        out[0..3].* = .{ 23, 3, 3 };
        std.mem.writeInt(u16, out[3..5], @intCast(total - 5), .big);
        var additional: [13]u8 = @splat(0);
        additional[8..11].* = .{ 23, 3, 3 };
        std.mem.writeInt(u16, additional[11..13], @intCast(length), .big);
        try aead.seal(suite.aead(), &p.key, p.iv, &additional, content[0..length], out[5..][0..length], out[5 + length ..][0..16]);
        const result = p.open(out[0..total]);
        if (length == limits.plaintext) {
            try expectEqual(length, (try result).content.len);
        } else try expectError(error.RecordOverflow, result);
    }
}

test "the last sequence number is never used" {
    const last = std.math.maxInt(u64);
    for (all_suites ++ [_]?CipherSuite{null}) |maybe_suite| {
        var writer: Protection = if (maybe_suite) |suite| protectionFor(suite) else .none;
        // AES-GCM under TLS 1.3 stops sealing long before.
        const stops_early = maybe_suite != null and maybe_suite.?.version().? == .tls1_3 and maybe_suite.?.aead() != .chacha20_poly1305;
        var out: [64]u8 = undefined;
        writer.sequence = last - 1;
        var reader = writer;
        if (!stops_early) {
            const length = try writer.seal(.application_data, "x", &out);
            try expectEqual(last, writer.sequence);
            _ = try reader.open(out[0..length]);
            try expectEqual(last, reader.sequence);
        } else {
            writer.sequence = last;
            reader.sequence = last;
        }
        for (0..2) |_| {
            out = @splat(0xee);
            try expectError(error.KeyLimitReached, writer.seal(.application_data, "x", &out));
            // Not even the start of a record is left behind.
            try expect(std.mem.allEqual(u8, &out, 0xee));
            try expectEqual(last, writer.sequence);
            // A record under the number that a wrapped counter would use.
            var fresh = writer;
            fresh.sequence = 0;
            const length = try fresh.seal(.application_data, "x", &out);
            try expectError(error.KeyLimitReached, reader.open(out[0..length]));
            try expectEqual(last, reader.sequence);
        }
    }
}

test "AES-GCM usage limit of TLS 1.3" {
    var out: [64]u8 = undefined;
    for ([_]CipherSuite{ .aes_128_gcm_sha256, .aes_256_gcm_sha384 }) |suite| {
        var p = protectionFor(suite);
        try expect(!p.needsKeyUpdate());
        p.sequence = (1 << 23) - 1;
        try expect(!p.needsKeyUpdate());
        _ = try p.seal(.application_data, "x", &out);
        try expect(p.needsKeyUpdate());
        // floor(2^24.5) records
        p.sequence = 23_726_565;
        const length = try p.seal(.application_data, "x", &out);
        try expectError(error.KeyLimitReached, p.seal(.application_data, "x", &out));
        // The limit is the sender's: a peer that goes past it is still read.
        p.sequence = 23_726_565;
        _ = try p.open(out[0..length]);
    }
    var chacha = protectionFor(.chacha20_poly1305_sha256);
    chacha.sequence = 1 << 40;
    try expect(!chacha.needsKeyUpdate());
    _ = try chacha.seal(.application_data, "x", &out);
    chacha.sequence = 1 << 63;
    try expect(chacha.needsKeyUpdate());
    var tls12 = protectionFor(.ecdhe_rsa_aes_128_gcm_sha256);
    tls12.sequence = 1 << 40;
    try expect(!tls12.needsKeyUpdate());
    _ = try tls12.seal(.application_data, "x", &out);
}

test "a wiped protection does nothing" {
    var p = protectionFor(.aes_128_gcm_sha256);
    p.wipe();
    try expect(std.mem.allEqual(u8, &p.key, 0) and std.mem.allEqual(u8, &p.iv, 0));
    var out: [64]u8 = undefined;
    try expectError(error.KeyLimitReached, p.seal(.application_data, "x", &out));
}

test "missing counts the header, then the body" {
    const whole = [_]u8{ 22, 3, 3, 0, 3, 'a', 'b', 'c', 'n' };
    for (0..5) |length| try expectEqual(5 - length, try record.missing(whole[0..length], .plaintext));
    for (5..9) |length| try expectEqual(8 - length, try record.missing(whole[0..length], .plaintext));
    try expectEqual(0, try record.missing(&whole, .plaintext));
    try expectEqual(0, try record.missing(&.{ 23, 3, 3, 0, 0 }, .tls13));
}

test "missing judges the header alone" {
    for (std.enums.values(record.Limit)) |limit| {
        const body_max: u16 = switch (limit) {
            .plaintext => 16384,
            .tls12 => 16384 + 2048,
            .tls13 => 16384 + 256,
        };
        for (0..256) |kind| {
            const header = [_]u8{ @intCast(kind), 3, 3, 0, 1 };
            if (kind >= 20 and kind <= 23) {
                try expectEqual(1, try record.missing(&header, limit));
            } else try expectError(error.UnexpectedMessage, record.missing(&header, limit));
        }
        for (0..65536) |version| {
            const header = [_]u8{ 22, @intCast(version >> 8), @truncate(version), 0, 1 };
            if (version == 0x0303 or (version >> 8 == 3 and limit == .plaintext)) {
                try expectEqual(1, try record.missing(&header, limit));
            } else try expectError(error.WrongVersionNumber, record.missing(&header, limit));
        }
        for (0..65536) |length| {
            const header = [_]u8{ 22, 3, 3, @intCast(length >> 8), @truncate(length) };
            if (length <= body_max) {
                try expectEqual(length, try record.missing(&header, limit));
            } else try expectError(error.RecordOverflow, record.missing(&header, limit));
        }
    }
}

// ---- Key exchange ----

const all_groups = [_]NamedGroup{ .x25519, .secp256r1, .secp384r1, .x25519_mlkem768 };

fn hexBytes(comptime hex: []const u8) [hex.len / 2]u8 {
    var out: [hex.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch unreachable;
    return out;
}

test "X25519 of RFC 7748 section 6.1" {
    const alice = hexBytes("77076d0a7318a57d3c16c17251b26645" ++ "df4c2f87ebc0992ab177fba51db92c2a");
    const alice_public = hexBytes("8520f0098930a754748b7ddcb43ef75a" ++ "0dbf3a0d26381af4eba4a98eaa9b4e6a");
    const bob = hexBytes("5dab087e624a8a4b79e17f8b83800ee6" ++ "6f3bb1292618b6fd1c2f8b27ff88e0eb");
    const bob_public = hexBytes("de9edb7d7b7dc1b4d35b61c2ece43537" ++ "3f8343c85b78674dadfc7e146f882b4f");
    const shared = hexBytes("4a5d9d5ba4ce2de1728e3bf480350f25" ++ "e07e21c947d19e3376f09b3c1e161742");
    var alice_random: Script = .{ .bytes = &alice };
    var pair: kx.KeyPair = try .generate(.x25519, alice_random.random());
    try expectEqualSlices(u8, &alice_public, pair.publicKey());
    try expectEqualSlices(u8, &shared, (try pair.clientFinish(&bob_public)).slice());
    var bob_random: Script = .{ .bytes = &bob };
    var share: [kx.public_length_max]u8 = undefined;
    const response = try kx.respond(.x25519, &alice_public, bob_random.random(), &share);
    try expectEqualSlices(u8, &bob_public, share[0..response.public_length]);
    try expectEqualSlices(u8, &shared, response.secret.slice());
}

test "ECDH against OpenSSL" {
    var v: Vectors = .init(vectors_text);
    defer v.deinit();
    for ([_]struct { NamedGroup, []const u8 }{ .{ .secp256r1, "p256" }, .{ .secp384r1, "p384" } }) |case| {
        const group, const name = case;
        const peer = v.get("ecdh_{s}_peer", .{name});
        const shared = v.get("ecdh_{s}_shared", .{name});
        const public = v.get("ecdh_{s}_our_public", .{name});
        var random: Script = .{ .bytes = v.get("ecdh_{s}_ours", .{name}) };
        var share: [kx.public_length_max]u8 = undefined;
        var again = random;
        const pair: kx.KeyPair = try .generate(group, random.random());
        try expectEqualSlices(u8, public, pair.publicKey());
        try expectEqualSlices(u8, shared, (try pair.clientFinish(peer)).slice());
        const response = try kx.respond(group, peer, again.random(), &share);
        try expectEqualSlices(u8, public, share[0..response.public_length]);
        try expectEqualSlices(u8, shared, response.secret.slice());
    }
}

test "the hybrid puts ML-KEM first in shares and secret" {
    var v: Vectors = .init(vectors_text);
    defer v.deinit();
    var random: Script = .{ .bytes = v.get("hybrid_random", .{}) };
    const pair: kx.KeyPair = try .generate(.x25519_mlkem768, random.random());
    try expectEqualSlices(u8, v.get("hybrid_client_share", .{}), pair.publicKey());
    const secret = try pair.clientFinish(v.get("hybrid_server_share", .{}));
    try expectEqual(64, secret.slice().len);
    try expectEqualSlices(u8, v.get("hybrid_mlkem_secret", .{}), secret.slice()[0..32]);
    try expectEqualSlices(u8, v.get("hybrid_x25519_secret", .{}), secret.slice()[32..]);

    // The server's side, taken apart by hand.
    var seeded: Seeded = .{ .prng = .init(7) };
    var share: [kx.public_length_max]u8 = undefined;
    const response = try kx.respond(.x25519_mlkem768, pair.publicKey(), seeded.random(), &share);
    try expectEqual(1088 + 32, response.public_length);
    const MlKem = std.crypto.kem.ml_kem.MLKem768;
    const keys = try MlKem.KeyPair.generateDeterministic(v.get("hybrid_random", .{})[0..64].*);
    try expectEqualSlices(u8, &try keys.secret_key.decaps(share[0..1088]), response.secret.slice()[0..32]);
    const classical = try std.crypto.dh.X25519.scalarmult(v.get("hybrid_random", .{})[64..96].*, share[1088..1120].*);
    try expectEqualSlices(u8, &classical, response.secret.slice()[32..]);
}

test "both sides of every group agree" {
    var seeded: Seeded = .{ .prng = .init(1) };
    for (all_groups) |group| {
        for (0..3) |_| {
            var pair: kx.KeyPair = try .generate(group, seeded.random());
            var share: [kx.public_length_max]u8 = undefined;
            var response = try kx.respond(group, pair.publicKey(), seeded.random(), &share);
            const secret = try pair.clientFinish(share[0..response.public_length]);
            try expectEqualSlices(u8, response.secret.slice(), secret.slice());
            pair.wipe();
            response.secret.wipe();
            try expect(std.mem.allEqual(u8, &pair.secret, 0));
            try expect(std.mem.allEqual(u8, &response.secret.bytes, 0));
        }
    }
}

/// Neither side may accept `peer`.
fn expectBadShare(group: NamedGroup, peer: []const u8) !void {
    var seeded: Seeded = .{ .prng = .init(2) };
    var share: [kx.public_length_max]u8 = undefined;
    try expectError(error.IllegalParameter, kx.respond(group, peer, seeded.random(), &share));
    const pair: kx.KeyPair = try .generate(group, seeded.random());
    try expectError(error.IllegalParameter, pair.clientFinish(peer));
}

test "shares of any wrong length are refused" {
    var seeded: Seeded = .{ .prng = .init(3) };
    for (all_groups) |group| {
        const pair: kx.KeyPair = try .generate(group, seeded.random());
        var share: [kx.public_length_max]u8 = undefined;
        const from_server = (try kx.respond(group, pair.publicKey(), seeded.random(), &share)).public_length;
        var long: [kx.public_length_max + 2]u8 = @splat(4);
        for (0..long.len + 1) |length| {
            var out: [kx.public_length_max]u8 = undefined;
            @memcpy(long[0..pair.publicKey().len], pair.publicKey());
            if (length != pair.publicKey().len)
                try expectError(error.IllegalParameter, kx.respond(group, long[0..length], seeded.random(), &out));
            @memcpy(long[0..from_server], share[0..from_server]);
            if (length != from_server)
                try expectError(error.IllegalParameter, pair.clientFinish(long[0..length]));
        }
    }
}

test "bad points are refused" {
    var seeded: Seeded = .{ .prng = .init(4) };
    inline for (.{ .{ NamedGroup.secp256r1, std.crypto.ecc.P256 }, .{ NamedGroup.secp384r1, std.crypto.ecc.P384 } }) |case| {
        const group, const C = case;
        const n = C.Fe.encoded_length;
        const pair: kx.KeyPair = try .generate(group, seeded.random());
        const good = pair.publicKey()[0 .. 1 + 2 * n].*;

        // The identity, alone and padded to the length of a point.
        try expectBadShare(group, &.{0});
        var bad: [1 + 2 * n]u8 = @splat(0);
        try expectBadShare(group, &bad);
        bad[0] = 4;
        try expectBadShare(group, &bad);
        // Compressed and hybrid forms.
        const compressed = (try C.fromSec1(&good)).toCompressedSec1();
        try expectBadShare(group, &compressed);
        for ([_]u8{ 0, 1, 2, 3, 5, 6, 7, 0xff }) |form| {
            bad = good;
            bad[0] = form;
            try expectBadShare(group, &bad);
        }
        // Off the curve.
        for ([_]usize{ 1, n, n + 1, 2 * n }) |i| {
            bad = good;
            bad[i] ^= 1;
            try expectBadShare(group, &bad);
        }
        // Coordinates that are not reduced.
        bad = good;
        @memset(bad[1..][0..n], 0xff);
        try expectBadShare(group, &bad);
        bad = good;
        std.mem.writeInt(@Int(.unsigned, n * 8), bad[1 + n ..][0..n], C.Fe.field_order, .big);
        try expectBadShare(group, &bad);
    }
}

// Little-endian u values whose order divides 8, on the curve or its twist,
// with the encodings that are not reduced.
const small_order_points = [_][32]u8{
    hexBytes("0000000000000000000000000000000000000000000000000000000000000000"),
    hexBytes("0100000000000000000000000000000000000000000000000000000000000000"),
    hexBytes("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
    hexBytes("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
    hexBytes("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    hexBytes("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    hexBytes("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
};

test "X25519 values that give an all-zero secret are refused, in the hybrid too" {
    var seeded: Seeded = .{ .prng = .init(5) };
    const pair: kx.KeyPair = try .generate(.x25519_mlkem768, seeded.random());
    var server_share: [kx.public_length_max]u8 = undefined;
    const response = try kx.respond(.x25519_mlkem768, pair.publicKey(), seeded.random(), &server_share);
    for (small_order_points) |point| {
        for ([_]u8{ 0, 0x80 }) |high_bit| {
            var peer = point;
            // The top bit is ignored (RFC 7748 section 5).
            peer[31] |= high_bit;
            try expectBadShare(.x25519, &peer);

            var client_share = pair.publicKey()[0..1216].*;
            client_share[1184..].* = peer;
            var out: [kx.public_length_max]u8 = undefined;
            try expectError(error.IllegalParameter, kx.respond(.x25519_mlkem768, &client_share, seeded.random(), &out));
            var tampered = server_share;
            tampered[1088..1120].* = peer;
            try expectError(error.IllegalParameter, pair.clientFinish(tampered[0..response.public_length]));
        }
    }
}

test "ML-KEM keys with a coefficient of 3329 or more are refused" {
    var seeded: Seeded = .{ .prng = .init(6) };
    const pair: kx.KeyPair = try .generate(.x25519_mlkem768, seeded.random());
    var out: [kx.public_length_max]u8 = undefined;
    for ([_]usize{ 0, 1, 2, 255, 256, 511, 767 }) |index| {
        for ([_]struct { u12, bool }{ .{ 0, true }, .{ 3328, true }, .{ 3329, false }, .{ 3330, false }, .{ 4095, false } }) |case| {
            const value, const allowed = case;
            var share = pair.publicKey()[0..1216].*;
            // Two coefficients of 12 bits in three bytes.
            const bytes = share[index / 2 * 3 ..][0..3];
            if (index % 2 == 0) {
                bytes[0] = @truncate(value);
                bytes[1] = bytes[1] & 0xf0 | @as(u8, @intCast(value >> 8));
            } else {
                bytes[1] = bytes[1] & 0x0f | @as(u8, @truncate(value)) << 4;
                bytes[2] = @intCast(value >> 4);
            }
            const result = kx.respond(.x25519_mlkem768, &share, seeded.random(), &out);
            if (allowed) _ = try result else try expectError(error.IllegalParameter, result);
        }
    }
}

test "a changed ML-KEM ciphertext gives another secret" {
    var seeded: Seeded = .{ .prng = .init(8) };
    const pair: kx.KeyPair = try .generate(.x25519_mlkem768, seeded.random());
    var share: [kx.public_length_max]u8 = undefined;
    const response = try kx.respond(.x25519_mlkem768, pair.publicKey(), seeded.random(), &share);
    for ([_]usize{ 0, 500, 1087 }) |i| {
        var tampered = share;
        tampered[i] ^= 1;
        const secret = try pair.clientFinish(tampered[0..response.public_length]);
        try expect(!std.mem.eql(u8, response.secret.slice()[0..32], secret.slice()[0..32]));
        try expectEqualSlices(u8, response.secret.slice()[32..], secret.slice()[32..]);
    }
}

const Stuck = struct {
    fn fill(ptr: *anyopaque, out: []u8) void {
        const byte: *u8 = @ptrCast(ptr);
        @memset(out, byte.*);
    }
};

test "scalars out of range are drawn again, but not forever" {
    var v: Vectors = .init(vectors_text);
    defer v.deinit();
    for ([_]struct { NamedGroup, []const u8 }{ .{ .secp256r1, "p256" }, .{ .secp384r1, "p384" } }) |case| {
        const group, const name = case;
        const scalar = v.get("ecdh_{s}_ours", .{name});
        // Zero, then a value above the group order, then a good one.
        var bytes: [3 * 48]u8 = @splat(0);
        @memset(bytes[scalar.len..][0..scalar.len], 0xff);
        @memcpy(bytes[2 * scalar.len ..][0..scalar.len], scalar);
        var script: Script = .{ .bytes = bytes[0 .. 3 * scalar.len] };
        const pair: kx.KeyPair = try .generate(group, script.random());
        try expectEqualSlices(u8, v.get("ecdh_{s}_our_public", .{name}), pair.publicKey());
        for ([_]u8{ 0, 0xff }) |stuck| {
            var byte = stuck;
            try expectError(error.InternalError, kx.KeyPair.generate(group, .{ .ptr = &byte, .fill = Stuck.fill }));
        }
    }
}

test "groups that are not supported" {
    var seeded: Seeded = .{ .prng = .init(9) };
    var out: [kx.public_length_max]u8 = undefined;
    const unknown: NamedGroup = @fromBackingInt(25);
    try expectError(error.InternalError, kx.KeyPair.generate(unknown, seeded.random()));
    try expectError(error.InternalError, kx.respond(unknown, "", seeded.random(), &out));
}

// ---- Signatures ----

const all_schemes = std.enums.values(SignatureScheme);

const Valid = struct { scheme: SignatureScheme, key: []const u8, sig: []const u8, tls12_only: bool = false };

const valid_signatures = [_]Valid{
    .{ .scheme = .ecdsa_secp256r1_sha256, .key = "p256", .sig = "p256_sha256" },
    .{ .scheme = .ecdsa_secp384r1_sha384, .key = "p384", .sig = "p384_sha384" },
    .{ .scheme = .ecdsa_secp384r1_sha384, .key = "p256", .sig = "p256_sha384", .tls12_only = true },
    .{ .scheme = .ecdsa_secp256r1_sha256, .key = "p384", .sig = "p384_sha256", .tls12_only = true },
    .{ .scheme = .ed25519, .key = "ed25519", .sig = "ed25519" },
    .{ .scheme = .rsa_pkcs1_sha256, .key = "rsa2048", .sig = "rsa2048_pkcs1_sha256" },
    .{ .scheme = .rsa_pkcs1_sha384, .key = "rsa2048", .sig = "rsa2048_pkcs1_sha384" },
    .{ .scheme = .rsa_pkcs1_sha512, .key = "rsa2048", .sig = "rsa2048_pkcs1_sha512" },
    .{ .scheme = .rsa_pss_rsae_sha256, .key = "rsa2048", .sig = "rsa2048_pss_sha256" },
    .{ .scheme = .rsa_pss_rsae_sha384, .key = "rsa2048", .sig = "rsa2048_pss_sha384" },
    .{ .scheme = .rsa_pss_rsae_sha512, .key = "rsa2048", .sig = "rsa2048_pss_sha512" },
    .{ .scheme = .rsa_pkcs1_sha256, .key = "rsa2049", .sig = "rsa2049_pkcs1_sha256" },
    .{ .scheme = .rsa_pss_rsae_sha512, .key = "rsa2049", .sig = "rsa2049_pss_sha512" },
    .{ .scheme = .rsa_pkcs1_sha256, .key = "rsa2055", .sig = "rsa2055_pkcs1_sha256" },
    .{ .scheme = .rsa_pss_rsae_sha512, .key = "rsa2055", .sig = "rsa2055_pss_sha512" },
    .{ .scheme = .rsa_pkcs1_sha256, .key = "rsa3072", .sig = "rsa3072_pkcs1_sha256" },
    .{ .scheme = .rsa_pss_rsae_sha512, .key = "rsa3072", .sig = "rsa3072_pss_sha512" },
    .{ .scheme = .rsa_pkcs1_sha256, .key = "rsa4096", .sig = "rsa4096_pkcs1_sha256" },
    .{ .scheme = .rsa_pss_rsae_sha512, .key = "rsa4096", .sig = "rsa4096_pss_sha512" },
    .{ .scheme = .rsa_pkcs1_sha256, .key = "rsa8192", .sig = "rsa8192_pkcs1_sha256" },
    .{ .scheme = .rsa_pss_rsae_sha512, .key = "rsa8192", .sig = "rsa8192_pss_sha512" },
    .{ .scheme = .rsa_pss_pss_sha256, .key = "pss2048", .sig = "pss2048_pss_sha256" },
    .{ .scheme = .rsa_pss_pss_sha384, .key = "pss2048", .sig = "pss2048_pss_sha384" },
    .{ .scheme = .rsa_pss_pss_sha512, .key = "pss2048", .sig = "pss2048_pss_sha512" },
    .{ .scheme = .rsa_pss_pss_sha256, .key = "pss_sha256", .sig = "pss_sha256_pss_sha256" },
    .{ .scheme = .rsa_pss_pss_sha384, .key = "pss_sha384", .sig = "pss_sha384_pss_sha384" },
};

test "OpenSSL signatures verify, and only with their own message, scheme and key" {
    var v: Vectors = .init(signatures_text);
    defer v.deinit();
    const message = v.get("message", .{});
    for (valid_signatures) |case| {
        const leaf = v.get("cert_{s}", .{case.key});
        const sig = v.get("{s}", .{case.sig});
        try signature.verifyTls12(case.scheme, leaf, message, sig);
        if (case.tls12_only) {
            try expectError(error.IllegalParameter, signature.verify(case.scheme, leaf, message, sig));
        } else try signature.verify(case.scheme, leaf, message, sig);
        try expectError(error.DecryptError, signature.verifyTls12(case.scheme, leaf, message[1..], sig));
        for (all_schemes) |scheme| {
            if (scheme == case.scheme) continue;
            if (signature.verify(scheme, leaf, message, sig)) |_| {
                return error.TestUnexpectedResult;
            } else |err| try expect(err == error.IllegalParameter or err == error.DecryptError);
        }
    }
    // The same key type, but another key.
    try expectError(error.DecryptError, signature.verify(.rsa_pss_rsae_sha256, v.get("cert_rsa4096", .{}), message, v.get("rsa2048_pss_sha256", .{})));
    try expectError(error.DecryptError, signature.verify(.rsa_pss_pss_sha256, v.get("cert_pss_sha256", .{}), message, v.get("pss2048_pss_sha256", .{})));
}

test "a scheme must fit the key type and the key's own limits" {
    var v: Vectors = .init(signatures_text);
    defer v.deinit();
    const message = v.get("message", .{});
    const rsae = [_]SignatureScheme{ .rsa_pkcs1_sha256, .rsa_pkcs1_sha384, .rsa_pkcs1_sha512, .rsa_pss_rsae_sha256, .rsa_pss_rsae_sha384, .rsa_pss_rsae_sha512 };
    const cases = [_]struct { []const u8, []const SignatureScheme }{
        .{ "p256", &.{.ecdsa_secp256r1_sha256} },
        .{ "p384", &.{.ecdsa_secp384r1_sha384} },
        .{ "ed25519", &.{.ed25519} },
        .{ "rsa2048", &rsae },
        .{ "pss2048", &.{ .rsa_pss_pss_sha256, .rsa_pss_pss_sha384, .rsa_pss_pss_sha512 } },
        .{ "pss_sha256", &.{.rsa_pss_pss_sha256} },
        .{ "pss_sha384", &.{.rsa_pss_pss_sha384} },
    };
    for (cases) |case| {
        const name, const usable = case;
        const leaf = v.get("cert_{s}", .{name});
        for (all_schemes) |scheme| {
            const wanted: Error = if (std.mem.findScalar(SignatureScheme, usable, scheme) != null) error.DecryptError else error.IllegalParameter;
            try expectError(wanted, signature.verify(scheme, leaf, message, "not a signature"));
        }
        try expectError(error.IllegalParameter, signature.verify(@fromBackingInt(0x0203), leaf, message, ""));
    }
    // Keys that nothing here can use.
    for ([_][]const u8{ "p521", "rsa1024", "pss_long_salt" }) |name| {
        for (all_schemes) |scheme| {
            try expectError(error.UnsupportedCertificate, signature.verify(scheme, v.get("cert_{s}", .{name}), message, ""));
        }
    }
}

test "RSA encodings with one fault are refused" {
    var v: Vectors = .init(signatures_text);
    defer v.deinit();
    const message = v.get("message", .{});
    const leaf = v.get("cert_rsa2048", .{});
    try signature.verify(.rsa_pss_rsae_sha256, leaf, message, v.get("forged_pss_ok", .{}));
    for ([_][]const u8{ "forged_pss_dirty_padding", "forged_pss_separator", "forged_pss_trailer", "forged_pss_top_bit", "rsa2048_pss_sha256_salt20", "rsa2048_pss_sha256_salt33" }) |name| {
        try expectError(error.DecryptError, signature.verify(.rsa_pss_rsae_sha256, leaf, message, v.get("{s}", .{name})));
    }
    try signature.verify(.rsa_pkcs1_sha256, leaf, message, v.get("forged_pkcs1_ok", .{}));
    for ([_][]const u8{ "forged_pkcs1_no_null", "forged_pkcs1_trailing", "forged_pkcs1_type2" }) |name| {
        try expectError(error.DecryptError, signature.verify(.rsa_pkcs1_sha256, leaf, message, v.get("{s}", .{name})));
    }
}

test "changed signatures of every length are refused" {
    var v: Vectors = .init(signatures_text);
    defer v.deinit();
    const message = v.get("message", .{});
    for (valid_signatures) |case| {
        if (case.tls12_only) continue;
        const leaf = v.get("cert_{s}", .{case.key});
        const sig = v.get("{s}", .{case.sig});
        var buffer: [1025]u8 = @splat(0);
        @memcpy(buffer[0..sig.len], sig);
        for (0..sig.len + 2) |length| {
            if (length != sig.len) try expectError(error.DecryptError, signature.verify(case.scheme, leaf, message, buffer[0..length]));
        }
        // The same number with a zero in front.
        const padded = try std.mem.concat(std.testing.allocator, u8, &.{ "\x00", sig });
        defer std.testing.allocator.free(padded);
        try expectError(error.DecryptError, signature.verify(case.scheme, leaf, message, padded));
        // Every byte where that is cheap, a few where it is not.
        const step: usize = if (sig.len <= 110) 1 else sig.len / 2 - 1;
        var i: usize = 0;
        while (i < sig.len) : (i += step) {
            buffer[i] ^= 1;
            try expectError(error.DecryptError, signature.verify(case.scheme, leaf, message, buffer[0..sig.len]));
            buffer[i] ^= 1;
        }
        // As large as any number of that length: not below the modulus.
        @memset(buffer[0..sig.len], 0xff);
        try expectError(error.DecryptError, signature.verify(case.scheme, leaf, message, buffer[0..sig.len]));
        @memset(buffer[0..sig.len], 0);
        try expectError(error.DecryptError, signature.verify(case.scheme, leaf, message, buffer[0..sig.len]));
    }
}

test "ECDSA signatures are strict DER" {
    var v: Vectors = .init(signatures_text);
    defer v.deinit();
    const message = v.get("message", .{});
    const leaf = v.get("cert_p256", .{});
    const Signature = std.crypto.sign.ecdsa.EcdsaP256Sha256.Signature;
    const parsed: Signature = try .fromDer(v.get("p256_sha256", .{}));
    const order = comptime blk: {
        var bytes: [32]u8 = undefined;
        std.mem.writeInt(u256, &bytes, std.crypto.ecc.P256.scalar.field_order, .big);
        break :blk bytes;
    };
    // Always one leading zero more than needed, or a sign bit left set.
    const long_r = [_]u8{ 0x30, 2 + 34 + 2 + 33, 2, 34, 0, 0 } ++ parsed.r ++ [_]u8{ 2, 33, 0 } ++ parsed.s;
    try expectError(error.DecryptError, signature.verify(.ecdsa_secp256r1_sha256, leaf, message, &long_r));
    const zero_r = [_]u8{ 0x30, 6, 2, 1, 0, 2, 1, 1 };
    try expectError(error.DecryptError, signature.verify(.ecdsa_secp256r1_sha256, leaf, message, &zero_r));
    const empty_r = [_]u8{ 0x30, 5, 2, 0, 2, 1, 1 };
    try expectError(error.DecryptError, signature.verify(.ecdsa_secp256r1_sha256, leaf, message, &empty_r));
    const negative_r = [_]u8{ 0x30, 6, 2, 1, 0x80, 2, 1, 1 };
    try expectError(error.DecryptError, signature.verify(.ecdsa_secp256r1_sha256, leaf, message, &negative_r));
    const order_r = [_]u8{ 0x30, 2 + 33 + 3, 2, 33, 0 } ++ order ++ [_]u8{ 2, 1, 1 };
    try expectError(error.DecryptError, signature.verify(.ecdsa_secp256r1_sha256, leaf, message, &order_r));
    const indefinite = [_]u8{ 0x30, 0x80, 2, 1, 1, 2, 1, 1, 0, 0 };
    try expectError(error.DecryptError, signature.verify(.ecdsa_secp256r1_sha256, leaf, message, &indefinite));
}

test "the TLS 1.3 CertificateVerify message" {
    var v: Vectors = .init(signatures_text);
    defer v.deinit();
    var out: [signature.certificate_verify_message_max]u8 = undefined;
    const th = key_schedule.digest(.sha256, "transcript");
    try expectEqualSlices(u8, v.get("message", .{}), signature.certificateVerifyMessage(.server, th.slice(), &out));
    const client = signature.certificateVerifyMessage(.client, th.slice(), &out);
    try expectEqualSlices(u8, "TLS 1.3, client CertificateVerify\x00", client[64..98]);
    const long = key_schedule.digest(.sha384, "transcript");
    try expectEqual(out.len, signature.certificateVerifyMessage(.client, long.slice(), &out).len);
}

test "leaf certificates that are cut short are refused" {
    var v: Vectors = .init(signatures_text);
    defer v.deinit();
    const leaf = v.get("cert_p256", .{});
    for (0..leaf.len) |length| {
        // A copy of its own, so that a read past the end is a heap overflow.
        const copy = try std.testing.allocator.dupe(u8, leaf[0..length]);
        defer std.testing.allocator.free(copy);
        for ([_]SignatureScheme{ .ecdsa_secp256r1_sha256, .rsa_pss_rsae_sha256 }) |scheme| {
            try expectError(error.BadCertificate, signature.verify(scheme, copy, "", ""));
        }
    }
    const extended = try std.mem.concat(std.testing.allocator, u8, &.{ leaf, "\x00" });
    defer std.testing.allocator.free(extended);
    try expectError(error.BadCertificate, signature.verify(.ecdsa_secp256r1_sha256, extended, "", ""));
}
