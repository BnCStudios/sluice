//! A short seeded run of `fuzz.zig` over certificates made here, which is part
//! of every test run, and entry points for the coverage-guided fuzzer
//! (`zig build test-pki-zig --fuzz`).

const std = @import("std");
const builder = @import("builder.zig");
const der = @import("der.zig");
const extensions = @import("extensions.zig");
const fuzz = @import("fuzz.zig");
const key = @import("key.zig");
const mutate = @import("mutate.zig");
const pem = @import("pem.zig");
const signer = @import("signer.zig");

const testing = std.testing;
const KeyUsage = extensions.KeyUsage;
const now = 1_800_000_000;

/// Point arithmetic takes far longer in Debug, which gets fewer rounds.
const slow = if (@import("builtin").mode == .debug) 5 else 1;

/// One or two inputs for each parser, made from fixed keys so that a seed
/// always gives the same run.
const Corpus = struct {
    buffers: [16][2048]u8 = undefined,
    used: usize = 0,
    lists: [std.enums.values(fuzz.Target).len][4][]const u8 = undefined,
    counts: [std.enums.values(fuzz.Target).len]usize = @splat(0),
    root: []const u8 = "",
    inter: []const u8 = "",
    leaf: []const u8 = "",
    crl: []const u8 = "",

    fn add(self: *Corpus, target: fuzz.Target, bytes: []const u8) void {
        const i = @backingInt(target);
        self.lists[i][self.counts[i]] = bytes;
        self.counts[i] += 1;
    }

    fn buffer(self: *Corpus) *[2048]u8 {
        self.used += 1;
        return &self.buffers[self.used - 1];
    }

    fn get(self: *const Corpus, target: fuzz.Target) []const []const u8 {
        const i = @backingInt(target);
        return self.lists[i][0..self.counts[i]];
    }

    fn init(self: *Corpus) !void {
        const Certificate = @import("certificate.zig").Certificate;
        const root_key: signer.KeyPair = try .fromSecret(.p256, &@as([32]u8, @splat(1)));
        const inter_key: signer.KeyPair = try .fromSecret(.p384, &@as([48]u8, @splat(2)));
        const leaf_key: signer.KeyPair = try .fromSecret(.ed25519, &@as([32]u8, @splat(3)));
        var template: builder.Template = .{
            .serial = "\x01",
            .common_name = "root",
            .not_before = now - 1000,
            .not_after = now + 1000,
            .ca = .{ .path_len = 1 },
            .key_usage = KeyUsage.key_cert_sign | KeyUsage.crl_sign,
            .permitted = &.{ .{ .dns = "example.com" }, .{ .ip = "\x0a\x00\x00\x00\xff\x00\x00\x00" } },
            .excluded = &.{.{ .dns = "bad.example.com" }},
        };
        self.root = try builder.issue(self.buffer(), &template, try self.spki(&root_key), null, &root_key);
        const root: Certificate = try .parse(self.root);
        template = .{
            .serial = "\x02",
            .common_name = "inter",
            .not_before = now - 1000,
            .not_after = now + 4_000_000_000,
            .ca = .{ .path_len = 0 },
            .key_usage = KeyUsage.key_cert_sign | KeyUsage.crl_sign,
        };
        self.inter = try builder.issue(self.buffer(), &template, try self.spki(&inter_key), &root, &root_key);
        const inter: Certificate = try .parse(self.inter);
        template = .{
            .serial = &@as([20]u8, @splat(0x7a)),
            .common_name = "a.example.com",
            .not_before = now - 1000,
            .not_after = now + 1000,
            .key_usage = KeyUsage.digital_signature,
            .server_auth = true,
            .client_auth = true,
            .alternative_names = &.{ .{ .dns = "a.example.com" }, .{ .dns = "*.w.example.com" }, .{ .ip = "\x0a\x01\x02\x03" } },
        };
        self.leaf = try builder.issue(self.buffer(), &template, try self.spki(&leaf_key), &inter, &inter_key);
        self.crl = try builder.issueCrl(self.buffer(), &.{ .number = 3, .this_update = now - 1000, .next_update = now + 1000, .revoked = &.{
            .{ .serial = "\x05", .at = now - 2000 }, .{ .serial = "\x06", .at = now - 1000 },
        } }, &inter, &inter_key);
        for ([_][]const u8{ self.root, self.inter, self.leaf }) |bytes| {
            self.add(.certificate, bytes);
            self.add(.der, bytes);
        }
        self.add(.crl, self.crl);
        self.add(.csr, try builder.request(self.buffer(), "a.example.com", &inter_key));
        self.add(.pem, try pem.encode(self.buffer(), "CERTIFICATE", self.inter));
        for ([_]*const signer.KeyPair{ &root_key, &inter_key, &leaf_key }) |pair| {
            var w: der.Writer = .init(self.buffer());
            try key.writePkcs8(&w, pair);
            self.add(.key, w.written());
        }
        var w: der.Writer = .init(self.buffer());
        try key.writeSec1(&w, &root_key);
        self.add(.key, w.written());
        for (std.enums.values(fuzz.Target)) |target| for (self.get(target)) |bytes| try testing.expect(try fuzz.parse(target, bytes));
    }

    fn spki(self: *Corpus, pair: *const signer.KeyPair) ![]const u8 {
        var w: der.Writer = .init(self.buffer());
        try key.writePublic(&w, pair);
        return w.written();
    }

    fn chain(self: *const Corpus, parts: *const [4][]const u8) fuzz.Chain {
        _ = self;
        return .{
            .leaf = parts[0],
            .intermediates = parts[1..2],
            .anchors = parts[2..3],
            .crls = parts[3..4],
            .options = .{ .profile = .web_pki, .usage = .server_auth, .now = now, .identity = .{ .dns = "a.example.com" } },
        };
    }
};

test "a PEM block counts as accepted only if all of it decodes" {
    const good = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    try testing.expect(try fuzz.parse(.pem, good));
    try testing.expect(!try fuzz.parse(.pem, good ++ "-----BEGIN CERTIFICATE-----\n" ++ @as([8192]u8, @splat('A')) ++ "!\n-----END CERTIFICATE-----\n"));
}

test "fuzz: damaged input to every parser" {
    var corpus: Corpus = .{};
    try corpus.init();
    for (std.enums.values(fuzz.Target)) |target| {
        const seeds = corpus.get(target);
        var accepted: usize = 0;
        // Each accepted private key costs point multiplications.
        const rounds: usize = (if (target == .key) @as(usize, 500) else 15_000) / slow;
        for ([_]u64{ 1, 0x5280 }) |seed| {
            var prng: std.Random.DefaultPrng = .init(seed);
            for (0..rounds) |i| {
                var buffer: [2100]u8 = undefined;
                const original = seeds[i % seeds.len];
                @memcpy(buffer[0..original.len], original);
                const n = mutate.bytes(prng.random(), &buffer, original.len);
                accepted += @intFromBool(try fuzz.parse(target, buffer[0..n]));
            }
        }
        // Damage that nothing survives would test only the first check.
        try testing.expect(accepted > rounds / 50);
    }
    // Every cut of every input.
    for (std.enums.values(fuzz.Target)) |target| for (corpus.get(target)) |bytes| {
        for (0..bytes.len) |cut| _ = try fuzz.parse(target, bytes[0..cut]);
    };
}

test "fuzz: damaged chains are refused, also when memory runs out" {
    var corpus: Corpus = .{};
    try corpus.init();
    const whole = [_][]const u8{ corpus.leaf, corpus.inter, corpus.root, corpus.crl };
    const leaf = try @import("certificate.zig").Certificate.parse(corpus.leaf);
    const genuine = [_][]const u8{leaf.signed.body};
    var memory: [fuzz.memoryMax(1)]u8 = undefined;
    try testing.expect(try fuzz.validate(&corpus.chain(&whole), &memory, &genuine));
    var prng: std.Random.DefaultPrng = .init(6125);
    for (0..1_500 / slow) |i| {
        var buffer: [2100]u8 = undefined;
        var parts = whole;
        const damaged = &parts[i % parts.len];
        const original = damaged.*;
        @memcpy(buffer[0..original.len], original);
        damaged.* = buffer[0..mutate.bytes(prng.random(), &buffer, original.len)];
        const size = if (i % 5 == 0) prng.random().uintLessThan(usize, memory.len) else memory.len;
        _ = try fuzz.validate(&corpus.chain(&parts), memory[0..size], &genuine);
    }
}

fn fuzzOne(target: fuzz.Target, smith: *testing.Smith) anyerror!void {
    var buffer: [2048]u8 = undefined;
    const n = smith.slice(&buffer);
    _ = try fuzz.parse(target, buffer[0..n]);
}

fn fuzzTarget(target: fuzz.Target) !void {
    var corpus: Corpus = .{};
    try corpus.init();
    try testing.fuzz(target, fuzzOne, .{ .corpus = corpus.get(target) });
}

test "fuzz entry: der" {
    try fuzzTarget(.der);
}
test "fuzz entry: pem" {
    try fuzzTarget(.pem);
}
test "fuzz entry: private key" {
    try fuzzTarget(.key);
}
test "fuzz entry: certificate" {
    try fuzzTarget(.certificate);
}
test "fuzz entry: certification request" {
    try fuzzTarget(.csr);
}
test "fuzz entry: revocation list" {
    try fuzzTarget(.crl);
}
