//! Runs the Zig PKI over the certificates of x509-limbo and of `openssl`.
//!   limbo <limbo.json> <expectations>    compares every decision with the suite
//!   fuzz <limbo.json> <runs> <seed>      damages its certificates, `runs` per target
//!   make <dir>, check <dir> <host>       PEM files for and from `interop.py`
//! `zig build pki-check -- limbo ...` starts it. The file has to be
//! https://raw.githubusercontent.com/C2SP/x509-limbo/<suite_commit>/limbo.json.

const std = @import("std");
const builder = @import("builder.zig");
const Certificate = @import("certificate.zig").Certificate;
const Crl = @import("crl.zig").Crl;
const csr = @import("csr.zig");
const der = @import("der.zig");
const fuzz = @import("fuzz.zig");
const key = @import("key.zig");
const mutate = @import("mutate.zig");
const names = @import("names.zig");
const path = @import("path.zig");
const pem = @import("pem.zig");
const signer = @import("signer.zig");
const time = @import("time.zig");

const suite_commit = "5a527272010712a5f27ba70eaacb3cc3e72f30cd";
const suite_sha256 = "5251fb2c621b3d3e46fb2ed618ee4a93097751479eb2d234306d487d99fac540";
const suite_bytes_max = 64 * 1024 * 1024;

/// For cases without a time of their own: the date of the pinned commit.
const default_time = 1_797_552_000; // 2026-12-18

/// Features of cases that this library cannot decide.
const unsupported = [_]struct { feature: []const u8, reason: []const u8 }{
    .{ .feature = "has-mldsa", .reason = "no ML-DSA signatures" },
    .{ .feature = "pedantic-public-suffix-wildcard", .reason = "no public suffix list" },
};

const Suite = struct { version: u32, testcases: []const Case };

const Case = struct {
    id: []const u8,
    features: []const []const u8,
    validation_kind: enum { SERVER, CLIENT },
    trusted_certs: []const []const u8,
    untrusted_intermediates: []const []const u8,
    peer_certificate: []const u8,
    peer_certificate_key: ?[]const u8,
    validation_time: ?[]const u8,
    signature_algorithms: []const std.json.Value,
    expected_result: enum { SUCCESS, FAILURE },
    expected_peer_name: ?struct { kind: enum { DNS, IP, RFC822 }, value: []const u8 },
    max_chain_depth: ?u8,
    crls: []const []const u8,

    fn skipped(case: *const Case) ?usize {
        for (unsupported, 0..) |entry, i| for (case.features) |feature| if (std.mem.eql(u8, feature, entry.feature)) return i;
        return null;
    }

    /// The DER of everything in the case. Nothing but damaged PEM is an error.
    fn chain(case: *const Case, arena: std.mem.Allocator, profile: path.Profile) !fuzz.Chain {
        if (case.signature_algorithms.len != 0) return error.UnknownCaseFormat;
        return .{
            .leaf = try decode(arena, case.peer_certificate, "CERTIFICATE"),
            .intermediates = try decodeAll(arena, case.untrusted_intermediates, "CERTIFICATE"),
            .anchors = try decodeAll(arena, case.trusted_certs, "CERTIFICATE"),
            .crls = try decodeAll(arena, case.crls, "X509 CRL"),
            .options = .{
                .profile = profile,
                .usage = if (case.validation_kind == .SERVER) .server_auth else .client_auth,
                .now = if (case.validation_time) |text| try epoch(text) else default_time,
                .max_chain_depth = case.max_chain_depth,
                // Clients in the suite have email addresses, which `Identity` has not.
                .identity = if (case.expected_peer_name) |name| switch (name.kind) {
                    .DNS, .IP => try .parse(name.value),
                    .RFC822 => null,
                } else null,
            },
        };
    }
};

fn decode(arena: std.mem.Allocator, text: []const u8, label: []const u8) ![]const u8 {
    const block = try pem.only(text, &.{label});
    return block.decode(try arena.alloc(u8, block.decodedLenMax()));
}

fn decodeAll(arena: std.mem.Allocator, texts: []const []const u8, label: []const u8) ![]const []const u8 {
    const out = try arena.alloc([]const u8, texts.len);
    for (out, texts) |*bytes, text| bytes.* = try decode(arena, text, label);
    return out;
}

/// `2024-03-01T00:00:00.999+00:00` without the fraction.
fn epoch(text: []const u8) !i64 {
    if (text.len < 20 or !(std.mem.endsWith(u8, text, "+00:00") or std.mem.endsWith(u8, text, "Z"))) return error.UnknownCaseFormat;
    var buffer: [17]u8 = "\x18\x0f00000000000000Z".*;
    for ([_][2]usize{ .{ 0, 4 }, .{ 5, 7 }, .{ 8, 10 }, .{ 11, 13 }, .{ 14, 16 }, .{ 17, 19 } }, [_]usize{ 2, 6, 8, 10, 12, 14 }) |from, to|
        @memcpy(buffer[to..][0 .. from[1] - from[0]], text[from[0]..from[1]]);
    var r: der.Reader = .init(&buffer);
    return time.read(&r);
}

/// Null if the chain is accepted, or else why it is not.
fn decide(gpa: std.mem.Allocator, chain: *const fuzz.Chain) !?anyerror {
    const leaf = Certificate.parse(chain.leaf) catch |err| return @as(?anyerror, err);
    var anchors: [8]Certificate = undefined;
    var count: usize = 0;
    if (chain.anchors.len > anchors.len) return error.UnknownCaseFormat;
    for (chain.anchors) |bytes| {
        anchors[count] = Certificate.parse(bytes) catch continue;
        count += 1;
    }
    var crls: [4]Crl = undefined;
    if (chain.crls.len > crls.len) return error.UnknownCaseFormat;
    for (crls[0..chain.crls.len], chain.crls) |*crl, bytes| crl.* = Crl.parse(bytes) catch return @as(?anyerror, error.InvalidCrl);
    var options = chain.options;
    options.crls = crls[0..chain.crls.len];
    _ = path.verify(gpa, &leaf, chain.intermediates, anchors[0..count], &options) catch |err| switch (err) {
        error.OutOfMemory => |fatal| return fatal,
        else => return @as(?anyerror, err),
    };
    return null;
}

/// A line of the expectations file: `<profile> <accepts|refuses> <id> | <reason>`.
const Expectation = struct { profile: path.Profile, accepts: bool, id: []const u8, used: bool = false };

fn readExpectations(arena: std.mem.Allocator, text: []const u8) ![]Expectation {
    var list: std.ArrayList(Expectation) = .empty;
    var lines = std.mem.tokenizeScalar(u8, text, '\n');
    while (lines.next()) |line| {
        if (line[0] == '#') continue;
        const bar = std.mem.indexOf(u8, line, " | ") orelse return error.BadExpectation;
        if (std.mem.trim(u8, line[bar + 3 ..], " ").len == 0) return error.BadExpectation;
        var words = std.mem.tokenizeScalar(u8, line[0..bar], ' ');
        const profile = std.meta.stringToEnum(path.Profile, words.next() orelse "") orelse return error.BadExpectation;
        const verb = std.meta.stringToEnum(enum { accepts, refuses }, words.next() orelse "") orelse return error.BadExpectation;
        const id = words.next() orelse return error.BadExpectation;
        if (words.next() != null) return error.BadExpectation;
        try list.append(arena, .{ .profile = profile, .accepts = verb == .accepts, .id = id });
    }
    return list.items;
}

fn limbo(gpa: std.mem.Allocator, arena: std.mem.Allocator, out: *std.Io.Writer, suite: *const Suite, expectations: []Expectation) !void {
    var failures: usize = 0;
    for (std.enums.values(path.Profile)) |profile| {
        var passed: usize = 0;
        var explained: usize = 0;
        var unexpected: usize = 0;
        var skips: [unsupported.len]usize = @splat(0);
        for (suite.testcases) |*case| {
            if (case.skipped()) |i| {
                skips[i] += 1;
                continue;
            }
            const chain = try case.chain(arena, profile);
            const reason = try decide(gpa, &chain);
            if ((reason == null) == (case.expected_result == .SUCCESS)) {
                passed += 1;
                continue;
            }
            for (expectations) |*entry| {
                if (entry.used or entry.profile != profile or entry.accepts != (reason == null) or !std.mem.eql(u8, entry.id, case.id)) continue;
                entry.used = true;
                explained += 1;
                break;
            } else {
                unexpected += 1;
                if (reason) |err| try out.print("unexpected: {t} refuses {s} ({t})\n", .{ profile, case.id, err }) else try out.print("unexpected: {t} accepts {s}\n", .{ profile, case.id });
            }
        }
        try out.print("{t}: {d} cases, {d} as the suite expects, {d} different as listed, {d} unexpected", .{ profile, suite.testcases.len, passed, explained, unexpected });
        for (skips, unsupported) |count, entry| try out.print(", {d} skipped ({s})", .{ count, entry.reason });
        try out.writeAll("\n");
        if (passed == 0) return error.NoCases;
        failures += unexpected;
    }
    for (expectations) |entry| if (!entry.used) {
        failures += 1;
        try out.print("stale: {t} {s} {s}\n", .{ entry.profile, if (entry.accepts) "accepts" else "refuses", entry.id });
    };
    if (failures != 0) return error.LimboFailed;
}

const Corpus = struct {
    lists: [std.enums.values(fuzz.Target).len]std.ArrayList([]const u8) = @splat(.empty),
    chains: std.ArrayList(Valid) = .empty,

    const Valid = struct { chain: fuzz.Chain, body: []const u8 };

    fn add(self: *Corpus, arena: std.mem.Allocator, target: fuzz.Target, bytes: []const u8) !void {
        try self.lists[@backingInt(target)].append(arena, bytes);
    }

    /// Every distinct object of the suite. Its requests are made here from the
    /// keys it has, because it has none.
    fn init(self: *Corpus, gpa: std.mem.Allocator, arena: std.mem.Allocator, suite: *const Suite) !void {
        var seen: std.StringHashMapUnmanaged(void) = .empty;
        for (suite.testcases, 0..) |*case, i| {
            const chain = try case.chain(arena, .private);
            if (try decide(gpa, &chain) == null)
                try self.chains.append(arena, .{ .chain = chain, .body = (try Certificate.parse(chain.leaf)).signed.body });
            for ([_][]const []const u8{ &.{chain.leaf}, chain.intermediates, chain.anchors }) |list| for (list) |bytes| {
                if ((try seen.getOrPut(arena, bytes)).found_existing) continue;
                try self.add(arena, .certificate, bytes);
                try self.add(arena, .der, bytes);
            };
            for (chain.crls) |bytes| {
                try self.add(arena, .crl, bytes);
                try self.add(arena, .der, bytes);
            }
            if (i % 16 != 0) continue; // enough of the rest
            try self.add(arena, .pem, case.peer_certificate);
            const text = case.peer_certificate_key orelse continue;
            var pair = key.fromPem(text) catch continue;
            defer pair.deinit();
            const block = try pem.only(text, &.{ "PRIVATE KEY", "EC PRIVATE KEY" });
            try self.add(arena, .key, try block.decode(try arena.alloc(u8, block.decodedLenMax())));
            var w: der.Writer = .init(try arena.alloc(u8, 512));
            try key.writePkcs8(&w, &pair);
            try self.add(arena, .key, w.written());
            try self.add(arena, .csr, try builder.request(try arena.alloc(u8, 1024), "limbo.example.com", &pair));
        }
    }
};

fn runFuzz(io: std.Io, gpa: std.mem.Allocator, arena: std.mem.Allocator, out: *std.Io.Writer, suite: *const Suite, runs: u64, seed: u64) !void {
    var corpus: Corpus = .{};
    try corpus.init(gpa, arena, suite);
    var prng: std.Random.DefaultPrng = .init(seed);
    const random = prng.random();
    const buffer = try gpa.alloc(u8, 128 * 1024);
    defer gpa.free(buffer);
    for (std.enums.values(fuzz.Target)) |target| {
        const seeds = corpus.lists[@backingInt(target)].items;
        if (seeds.len == 0) return error.NoCases;
        // An accepted private key costs point multiplications.
        const count = if (target == .key) runs / 10 else runs;
        var accepted: u64 = 0;
        const start = std.Io.Clock.awake.now(io).nanoseconds;
        for (0..count) |_| {
            const original = seeds[random.uintLessThan(usize, seeds.len)];
            const kept = @min(original.len, buffer.len);
            @memcpy(buffer[0..kept], original[0..kept]);
            const n = mutate.bytes(random, buffer, kept);
            accepted += @intFromBool(try fuzz.parse(target, buffer[0..n]));
        }
        try report(io, out, @tagName(target), seeds.len, count, accepted, start);
    }
    // A search with signatures costs far more than a parser run.
    const count = runs / 50;
    const memory = try gpa.alloc(u8, fuzz.memoryMax((path.Limits{}).intermediates));
    defer gpa.free(memory);
    var accepted: u64 = 0;
    const start = std.Io.Clock.awake.now(io).nanoseconds;
    for (0..count) |i| {
        const valid = corpus.chains.items[random.uintLessThan(usize, corpus.chains.items.len)];
        var chain = valid.chain;
        if (chain.intermediates.len > 16) continue;
        var parts: [16][]const u8 = undefined;
        @memcpy(parts[0..chain.intermediates.len], chain.intermediates);
        const which = random.uintAtMost(usize, chain.intermediates.len);
        const damaged = if (which == 0) &chain.leaf else &parts[which - 1];
        const original = damaged.*;
        @memcpy(buffer[0..original.len], original);
        damaged.* = buffer[0..mutate.bytes(random, buffer, original.len)];
        chain.intermediates = parts[0..chain.intermediates.len];
        const size = if (i % 5 == 0) random.uintLessThan(usize, fuzz.memoryMax(chain.intermediates.len)) else memory.len;
        accepted += @intFromBool(try fuzz.validate(&chain, memory[0..size], &.{valid.body}));
    }
    try report(io, out, "path", corpus.chains.items.len, count, accepted, start);
}

fn report(io: std.Io, out: *std.Io.Writer, name: []const u8, seeds: usize, count: u64, accepted: u64, start: i96) !void {
    const ms = @divFloor(std.Io.Clock.awake.now(io).nanoseconds - start, std.time.ns_per_ms);
    try out.print("{s}: {d} runs from {d} inputs, {d} accepted, {d} ms\n", .{ name, count, seeds, accepted, ms });
    try out.flush();
}

/// Writes a chain, a key and a request of each kind, and a list that revokes
/// the P-384 leaf.
fn make(io: std.Io, dir: std.Io.Dir) !void {
    const now = std.Io.Clock.real.now(io).toSeconds();
    const root = try builder.generateCa(io, "root", null, 1, now, 3600);
    const inter = try builder.generateCa(io, "inter", &root, 2, now, 3600);
    var buffer: [2048]u8 = undefined;
    var text: [4096]u8 = undefined;
    try write(io, dir, "root.pem", try pem.encode(&text, "CERTIFICATE", root.encoded()));
    try write(io, dir, "inter.pem", try pem.encode(&text, "CERTIFICATE", inter.encoded()));
    for (std.enums.values(signer.Kind)) |kind| {
        var pair: signer.KeyPair = try .generate(io, kind);
        defer pair.deinit();
        var spki_buffer: [128]u8 = undefined;
        var spki: der.Writer = .init(&spki_buffer);
        try key.writePublic(&spki, &pair);
        const leaf = try builder.issue(&buffer, &.{
            .serial = &.{@as(u8, @backingInt(kind)) + 16},
            .common_name = "a.example.com",
            .not_before = now - 60,
            .not_after = now + 3600,
            .key_usage = 0x80,
            .server_auth = true,
            .alternative_names = &.{ .{ .dns = "a.example.com" }, .{ .ip = "\x0a\x00\x00\x01" } },
        }, spki.written(), &inter.certificate(), &inter.key);
        var name: [32]u8 = undefined;
        try write(io, dir, try std.fmt.bufPrint(&name, "leaf-{t}.pem", .{kind}), try pem.encode(&text, "CERTIFICATE", leaf));
        try write(io, dir, try std.fmt.bufPrint(&name, "key-{t}.pem", .{kind}), try key.toPem(&pair, &text));
        const request = try builder.request(&buffer, "a.example.com", &pair);
        try write(io, dir, try std.fmt.bufPrint(&name, "req-{t}.pem", .{kind}), try pem.encode(&text, "CERTIFICATE REQUEST", request));
    }
    const list = try builder.issueCrl(&buffer, &.{
        .number = 1,
        .this_update = now - 60,
        .next_update = now + 3600,
        .revoked = &.{.{ .serial = &.{@as(u8, @backingInt(signer.Kind.p384)) + 16}, .at = now - 60 }},
    }, &inter.certificate(), &inter.key);
    try write(io, dir, "crl.pem", try pem.encode(&text, "X509 CRL", list));
}

fn write(io: std.Io, dir: std.Io.Dir, name: []const u8, text: []const u8) !void {
    try dir.writeFile(io, .{ .sub_path = name, .data = text });
}

/// Reads leaf.pem, inter.pem, root.pem, crl.pem, req.pem and, unless the key
/// is RSA, key.pem. Fails with the error of the library. Without a host the
/// leaf is a client.
fn check(io: std.Io, gpa: std.mem.Allocator, arena: std.mem.Allocator, dir: std.Io.Dir, host: ?[]const u8) !void {
    const read = struct {
        io: std.Io,
        arena: std.mem.Allocator,
        dir: std.Io.Dir,

        fn text(self: @This(), name: []const u8) ![]const u8 {
            return self.dir.readFileAlloc(self.io, name, self.arena, .limited(64 * 1024));
        }
    }{ .io = io, .arena = arena, .dir = dir };
    const leaf: Certificate = try .parse(try decode(arena, try read.text("leaf.pem"), "CERTIFICATE"));
    const inter = try decode(arena, try read.text("inter.pem"), "CERTIFICATE");
    const anchors = [_]Certificate{try .parse(try decode(arena, try read.text("root.pem"), "CERTIFICATE"))};
    const crls = [_]Crl{try .parse(try decode(arena, try read.text("crl.pem"), "X509 CRL"))};
    const request: csr.Request = try .parse(try decode(arena, try read.text("req.pem"), "CERTIFICATE REQUEST"));
    try request.verify();
    if (!std.mem.eql(u8, request.spki, leaf.spki)) return error.KeyMismatch;
    if (leaf.key != .rsa) {
        var pair = try key.fromPem(try read.text("key.pem"));
        defer pair.deinit();
        var buffer: [128]u8 = undefined;
        var spki: der.Writer = .init(&buffer);
        try key.writePublic(&spki, &pair);
        if (!std.mem.eql(u8, spki.written(), leaf.spki)) return error.KeyMismatch;
    }
    _ = try path.verify(gpa, &leaf, &.{inter}, &anchors, &.{
        .profile = .private,
        .usage = if (host == null) .client_auth else .server_auth,
        .now = std.Io.Clock.real.now(io).toSeconds(),
        .identity = if (host) |name| try .parse(name) else null,
        .crls = &crls,
    });
}

pub fn main(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    var buffer: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(init.io, &buffer);
    const out = &stdout.interface;
    defer out.flush() catch {};
    const cwd = std.Io.Dir.cwd();
    if (args.len == 3 and std.mem.eql(u8, args[1], "make")) return make(init.io, try cwd.openDir(init.io, args[2], .{}));
    if (args.len == 3 and std.mem.eql(u8, args[1], "check-client")) return check(init.io, init.gpa, arena, try cwd.openDir(init.io, args[2], .{}), null);
    if (args.len < 4) return error.Usage;
    if (std.mem.eql(u8, args[1], "check")) return check(init.io, init.gpa, arena, try cwd.openDir(init.io, args[2], .{}), args[3]);
    const text = try cwd.readFileAlloc(init.io, args[2], arena, .limited(suite_bytes_max));
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(text, &digest, .{});
    if (!std.mem.eql(u8, &std.fmt.bytesToHex(digest, .lower), suite_sha256)) {
        try out.print("{s} is not limbo.json of x509-limbo {s}\n", .{ args[2], suite_commit });
        return error.WrongSuite;
    }
    const suite = try std.json.parseFromSliceLeaky(Suite, arena, text, .{ .ignore_unknown_fields = true });
    if (std.mem.eql(u8, args[1], "limbo")) {
        const expected = try cwd.readFileAlloc(init.io, args[3], arena, .limited(1024 * 1024));
        return limbo(init.gpa, arena, out, &suite, try readExpectations(arena, expected));
    }
    if (std.mem.eql(u8, args[1], "fuzz") and args.len == 5)
        return runFuzz(init.io, init.gpa, arena, out, &suite, try std.fmt.parseInt(u64, args[3], 10), try std.fmt.parseInt(u64, args[4], 10));
    return error.Usage;
}
