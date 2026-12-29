//! Whatever `builder.zig` issues, the parsers of this package read again. If
//! they did not, `Identity.certificate` would reach its `unreachable`.

const std = @import("std");
const builder = @import("builder.zig");
const certificate = @import("certificate.zig");
const csr = @import("csr.zig");
const extensions = @import("extensions.zig");
const key = @import("key.zig");
const signer = @import("signer.zig");
const Crl = @import("crl.zig").Crl;

const testing = std.testing;
const Certificate = certificate.Certificate;
const now = 1_800_000_000;

/// Signing takes far longer in Debug.
const rounds: usize = if (@import("builtin").mode == .debug) 400 else 10_000;

const plain: builder.Template = .{ .serial = "\x01", .common_name = "a.test", .not_before = now, .not_after = now + 10, .key_usage = 0x80 };

fn with(comptime field: []const u8, value: @FieldType(builder.Template, field)) builder.Template {
    var template = plain;
    @field(template, field) = value;
    return template;
}

test "nothing is issued that the certificate parser would refuse" {
    const san = [_]builder.AlternativeName{.{ .dns = "a.test" }};
    const io = testing.io;
    try testing.expectError(error.InvalidName, builder.issueLeaf(io, null, "", &san, .server_auth, 1, now, 3600));
    try testing.expectError(error.InvalidTime, builder.make(io, &with("not_after", now - 1), null));
    for ([_]i64{ std.math.minInt(i64), std.math.maxInt(i64) }) |time| {
        try testing.expectError(error.InvalidTime, builder.generateCa(io, "root", null, 1, time, 3600));
        try testing.expectError(error.InvalidTime, builder.issueLeaf(io, null, "a.test", &san, .server_auth, 1, time, 3600));
    }
    // An extension that is there already, and one that is malformed.
    for ([_]u8{ extensions.Id.basic_constraints, extensions.Id.ext_key_usage }) |id| {
        const extra: extensions.Extension = .{ .id = &.{ 0x55, 0x1d, id }, .critical = false, .value = "\x30\x00" };
        try testing.expectError(error.Malformed, builder.make(io, &with("extra", extra), null));
    }

    const root = try builder.generateCa(io, "root", null, 1, now, 3600);
    var nameless_template = with("common_name", "");
    nameless_template.alternative_names = &san;
    const nameless = try builder.make(io, &nameless_template, &root);
    try testing.expect(nameless.certificate().subject.isEmpty());
    try testing.expectError(error.InvalidName, builder.make(io, &plain, &nameless));

    // Longer than `Certificate.parse` reads, whatever the buffer holds.
    const buffer = try testing.allocator.alloc(u8, 2 * certificate.len_max);
    defer testing.allocator.free(buffer);
    const uri: [10_000]u8 = @splat('a');
    const long: [7]builder.AlternativeName = @splat(.{ .uri = &uri });
    const spki = root.certificate().spki;
    try testing.expectError(error.NoSpaceLeft, builder.issue(buffer, &with("alternative_names", &long), spki, null, &root.key));
    _ = try builder.issue(buffer, &with("alternative_names", long[0..6]), spki, null, &root.key);
    try testing.expectError(error.Malformed, builder.issue(buffer, &plain, "\x30\x00", null, &root.key));
}

test "nothing is issued that the revocation list parser would refuse" {
    const root = try builder.generateCa(testing.io, "root", null, 1, now, 3600);
    var template: builder.CrlTemplate = .{ .number = 1, .this_update = now, .next_update = now, .revoked = &.{} };
    var buffer: [1024]u8 = undefined;
    const issuer = root.certificate();
    const long: [21]u8 = @splat(1);
    template.revoked = &.{.{ .serial = &long, .at = now }};
    try testing.expectError(error.InvalidSerial, builder.issueCrl(&buffer, &template, &issuer, &root.key));
    const padded = "\x00".* ++ long[0..20].*;
    template.revoked = &.{.{ .serial = &padded, .at = now }};
    const crl: Crl = try .parse(try builder.issueCrl(&buffer, &template, &issuer, &root.key));
    try testing.expect(crl.isRevoked(long[0..20]));
    template.next_update = now - 1;
    try testing.expectError(error.InvalidTime, builder.issueCrl(&buffer, &template, &issuer, &root.key));
    template.next_update = now;
    template.extra = .{ .id = &.{ 0x55, 0x1d, extensions.Id.crl_number }, .critical = false, .value = "\x02\x01\x01" };
    try testing.expectError(error.Malformed, builder.issueCrl(&buffer, &template, &issuer, &root.key));

    template.extra = null;
    var end = with("common_name", "");
    end.alternative_names = &.{.{ .dns = "a.test" }};
    const nameless = try builder.make(testing.io, &end, &root);
    try testing.expectError(error.InvalidName, builder.issueCrl(&buffer, &template, &nameless.certificate(), &nameless.key));
}

fn pick(random: std.Random, choices: anytype) @TypeOf(choices[0]) {
    return choices[random.uintLessThan(usize, choices.len)];
}

test "whatever is issued from any template reads back" {
    var prng: std.Random.DefaultPrng = .init(2986);
    const random = prng.random();
    const root = try builder.generateCa(testing.io, "root", null, 1, now, 3600);
    var nameless_template = with("common_name", "");
    nameless_template.alternative_names = &.{.{ .dns = "a.test" }};
    const nameless = try builder.make(testing.io, &nameless_template, &root);
    const issuers = [_]?Certificate{ null, root.certificate(), root.certificate(), nameless.certificate() };
    const kinds = std.enums.values(signer.Kind);
    var keys: [3]signer.KeyPair = undefined;
    for (kinds, &keys) |kind, *pair| pair.* = try .generate(testing.io, kind);

    const long: [70]u8 = @splat(0xa5);
    const text: [70]u8 = @splat('b');
    const serials = [_][]const u8{ "\x01", "\x80", long[0..20], long[0..19], "\x00\x00\x07", "", "\x00", long[0..21] };
    const common_names = [_][]const u8{ "a.test", "b", text[0..64], "with space", "", text[0..65], "a\nb" };
    const times = [_]i64{ now, now, now + 1, -1, 2_524_607_999, 2_524_608_000, 253_402_300_799, 253_402_300_800, std.math.minInt(i64) };
    const all_names = [_]builder.AlternativeName{
        .{ .dns = "a.test" },   .{ .dns = "*.b.test" },                        .{ .ip = "\x0a\x00\x00\x01" }, .{ .uri = "spiffe://a/b" }, .{ .email = "a@b.test" },
        .{ .dns = "x_y.test" }, .{ .ip = long[0..16] },                        .{ .dns = "bad name" },        .{ .ip = "\x0a" },          .{ .uri = "a\x80" },
        .{ .dns = "" },         .{ .ip = "\x0a\x00\x00\x00\xff\x00\x00\x00" },
    };
    const extras = [_]extensions.Extension{
        .{ .id = "\x2a\x03\x04", .critical = true, .value = "" },
        .{ .id = "\x55\x1d\x20", .critical = false, .value = "\x30\x00" },
        .{ .id = "\x55\x1d\x11", .critical = false, .value = "\x30\x00" },
        .{ .id = "\x55\x1d\x14", .critical = false, .value = "\x02\x01\x01" },
        .{ .id = "", .critical = false, .value = "" },
        .{ .id = "\x2a\x80", .critical = false, .value = "" },
    };

    var issued: [3]usize = @splat(0);
    for (0..rounds) |_| {
        var lists: [3][2]builder.AlternativeName = undefined;
        // Mostly good names, or hardly a certificate would be issued.
        for (&lists) |*list| for (list) |*name| {
            name.* = pick(random, all_names[0..if (random.uintLessThan(u8, 8) == 0) all_names.len else 5]);
        };
        const extra = if (random.uintLessThan(u8, 4) == 0) pick(random, extras) else null;
        const issuer = pick(random, issuers);
        const pair = &keys[random.uintLessThan(usize, keys.len)];
        var spki_buffer: [128]u8 = undefined;
        var spki: @import("der.zig").Writer = .init(&spki_buffer);
        try key.writePublic(&spki, pair);
        const template: builder.Template = .{
            .serial = pick(random, serials),
            .common_name = pick(random, common_names),
            .not_before = pick(random, times),
            .not_after = pick(random, times),
            .ca = if (random.boolean()) .{ .path_len = if (random.boolean()) random.int(u32) else null } else null,
            .key_usage = random.int(u8),
            .server_auth = random.boolean(),
            .client_auth = random.boolean(),
            .alternative_names = lists[0][0..random.uintAtMost(usize, 2)],
            .permitted = lists[1][0 .. random.uintAtMost(usize, 4) / 4],
            .excluded = lists[2][0 .. random.uintAtMost(usize, 4) / 4],
            .extra = extra,
        };
        var buffer: [2048]u8 = undefined;
        if (builder.issue(&buffer, &template, spki.written(), if (issuer) |*ca| ca else null, pair)) |bytes| {
            const cert: Certificate = try .parse(bytes);
            try testing.expectEqual(template.not_after, cert.not_after);
            try testing.expectEqual(template.ca != null, cert.isCa());
            issued[0] += 1;
        } else |err| try expectNamed(err, extra);

        const list: builder.CrlTemplate = .{
            .number = random.int(u64),
            .this_update = pick(random, times),
            .next_update = pick(random, times),
            .revoked = &.{ .{ .serial = pick(random, serials), .at = pick(random, times[0..4]) }, .{ .serial = pick(random, serials), .at = now } },
            .extra = extra,
        };
        if (builder.issueCrl(&buffer, &list, &(issuer orelse issuers[1].?), pair)) |bytes| {
            const crl: Crl = try .parse(bytes);
            try testing.expectEqual(list.next_update, crl.next_update);
            issued[1] += 1;
        } else |err| try expectNamed(err, extra);

        if (builder.request(&buffer, pick(random, common_names), pair)) |bytes| {
            try (try csr.Request.parse(bytes)).verify();
            issued[2] += 1;
        } else |err| try testing.expectEqual(error.InvalidName, err);
    }
    for (issued) |count| try testing.expect(count > rounds / 50);
}

/// Only an extension from outside gives the general error.
fn expectNamed(err: builder.Error, extra: ?extensions.Extension) !void {
    if (err == error.Malformed and extra != null) return;
    switch (err) {
        error.InvalidName, error.InvalidSerial, error.InvalidTime, error.InvalidConstraint => {},
        else => return err,
    }
}
