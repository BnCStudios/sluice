//! What must hold for any input to the parsers and the path search. Used by
//! `fuzz_test.zig` and, for long runs over real certificates, by `harness.zig`.

const std = @import("std");
const certificate = @import("certificate.zig");
const csr = @import("csr.zig");
const Crl = @import("crl.zig").Crl;
const der = @import("der.zig");
const extensions = @import("extensions.zig");
const key = @import("key.zig");
const names = @import("names.zig");
const path = @import("path.zig");
const pem = @import("pem.zig");
const signer = @import("signer.zig");

const Certificate = certificate.Certificate;

pub const Target = enum { der, pem, key, certificate, csr, crl };

/// Runs one parser. Returns whether it accepted `input`.
pub fn parse(target: Target, input: []const u8) !bool {
    switch (target) {
        .der => {
            var stack: [32]der.Reader = undefined;
            stack[0] = .init(input);
            var depth: usize = 1;
            var last = false;
            while (depth > 0) {
                const r = &stack[depth - 1];
                if (r.isEmpty()) {
                    last = depth == 1;
                    depth -= 1;
                    continue;
                }
                const before = r.rest;
                const found = r.next() catch return false;
                try within(before, found.encoded);
                try within(found.encoded, found.value);
                try expect(found.encoded.len + r.rest.len == before.len);
                if (found.tag & 0x20 != 0 and depth < stack.len) {
                    stack[depth] = .init(found.value);
                    depth += 1;
                }
            }
            return last;
        },
        .pem => {
            var blocks: pem.Blocks = .init(input);
            var count: usize = 0;
            while (blocks.next() catch return false) |block| : (count += 1) {
                try within(input, block.body);
                var out: [4096]u8 = undefined;
                const contents = block.decode(&out) catch |err| switch (err) {
                    error.NoSpaceLeft => continue, // of this buffer alone
                    error.Malformed, error.Encrypted => return false,
                };
                try expect(contents.len <= block.decodedLenMax());
            }
            return count != 0;
        },
        .key => {
            var accepted = false;
            for ([_]key.ParseError!signer.KeyPair{ key.parsePkcs8(input), key.parseSec1(input) }) |result| {
                var pair = result catch continue;
                defer pair.deinit();
                accepted = true;
                // An accepted key is written and read back as the same key.
                var buffer: [512]u8 = undefined;
                var w: der.Writer = .init(&buffer);
                try key.writePkcs8(&w, &pair);
                var again = try key.parsePkcs8(w.written());
                defer again.deinit();
                var secrets: [2][signer.secret_len_max]u8 = undefined;
                try expect(std.mem.eql(u8, pair.secret(&secrets[0]), again.secret(&secrets[1])));
            }
            return accepted;
        },
        .certificate => {
            const cert = Certificate.parse(input) catch return false;
            for ([_][]const u8{ cert.serial, cert.issuer.encoded, cert.subject.encoded, cert.spki, cert.signed.body, cert.signed.signature }) |part|
                try within(input, part);
            try expect(cert.not_before <= cert.not_after and cert.serial.len >= 1 and cert.serial.len <= certificate.serial_len_max);
            _ = cert.subject.constraintSubject();
            _ = cert.serial64() catch 0;
            cert.key.check() catch {};
            try checkExtensions(input, &cert.ext);
        },
        .csr => {
            const request = csr.Request.parse(input) catch return false;
            try within(input, request.spki);
            try checkExtensions(input, &request.ext);
        },
        .crl => {
            const crl = Crl.parse(input) catch return false;
            var it = crl.entries();
            while (it.next()) |entry| {
                try within(input, entry.serial);
                _ = crl.isRevoked("\x01");
            }
        },
    }
    return true;
}

fn checkExtensions(input: []const u8, ext: *const extensions.Extensions) !void {
    var budget: names.Budget = .{ .left = 10_000 };
    const alternative = if (ext.alternative_names) |present| present.list else null;
    if (alternative) |list| {
        var it = list.iterate();
        while (it.next()) |name| switch (name) {
            .dns, .ip, .uri, .email => |bytes| try within(input, bytes),
            else => {},
        };
        _ = list.match(.{ .dns = "example.com" });
        _ = list.hasWildcard("*.example.com");
    }
    if (ext.name_constraints) |constraints| constraints.check(.{ .empty = false, .has_email = false }, alternative, &budget) catch {};
    if (ext.subject_key_id) |id| try within(input, id.bytes);
}

fn within(outer: []const u8, inner: []const u8) !void {
    if (inner.len == 0) return;
    const start = @intFromPtr(inner.ptr);
    try expect(start >= @intFromPtr(outer.ptr) and start + inner.len <= @intFromPtr(outer.ptr) + outer.len);
}

fn expect(ok: bool) !void {
    if (!ok) return error.FuzzInvariant;
}

/// A chain that validates, to be damaged.
pub const Chain = struct {
    leaf: []const u8,
    intermediates: []const []const u8,
    anchors: []const []const u8,
    crls: []const []const u8 = &.{},
    options: path.Options,
};

/// More than the search may allocate for `intermediates` certificates.
pub fn memoryMax(intermediates: usize) usize {
    return (@sizeOf(Certificate) + intermediates + 1) * intermediates + 64;
}

/// Validates `chain` with at most `memory`. A leaf whose signed part is not one
/// of `genuine` must not be accepted. Returns whether the chain was.
pub fn validate(chain: *const Chain, memory: []u8, genuine: []const []const u8) !bool {
    const leaf = Certificate.parse(chain.leaf) catch return false;
    var anchors: [8]Certificate = undefined;
    var count: usize = 0;
    for (chain.anchors) |bytes| {
        if (count == anchors.len) break;
        anchors[count] = Certificate.parse(bytes) catch continue;
        count += 1;
    }
    var crls: [4]Crl = undefined;
    var crl_count: usize = 0;
    for (chain.crls) |bytes| {
        if (crl_count == crls.len) break;
        // A caller that cannot read a list has to fail.
        crls[crl_count] = Crl.parse(bytes) catch return false;
        crl_count += 1;
    }
    var options = chain.options;
    options.crls = crls[0..crl_count];
    var fixed: std.heap.FixedBufferAllocator = .init(memory);
    const verified = path.verify(fixed.allocator(), &leaf, chain.intermediates, anchors[0..count], &options) catch |err| switch (err) {
        error.OutOfMemory => return if (memory.len >= memoryMax(chain.intermediates.len)) error.FuzzMemory else false,
        else => return false,
    };
    try expect(verified.length >= 2 and verified.anchor < count);
    for (genuine) |body| {
        if (std.mem.eql(u8, body, leaf.signed.body)) return true;
    }
    return error.FuzzForgedLeaf;
}
