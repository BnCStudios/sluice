//! Path validation on certificates made by `builder.zig`. The rules are also
//! covered by x509-limbo, see `harness.zig`.

const std = @import("std");
const builder = @import("builder.zig");
const certificate = @import("certificate.zig");
const csr = @import("csr.zig");
const Crl = @import("crl.zig").Crl;
const der = @import("der.zig");
const extensions = @import("extensions.zig");
const names = @import("names.zig");
const path = @import("path.zig");
const signer = @import("signer.zig");

const testing = std.testing;
const Certificate = certificate.Certificate;
const Identity = builder.Identity;
const KeyUsage = extensions.KeyUsage;

const now = 1_800_000_000;
const day = 86_400;

fn ca(common_name: []const u8, parent: ?*const Identity, path_len: ?u32) !Identity {
    return builder.make(testing.io, &caTemplate(common_name, path_len), parent);
}

fn caTemplate(common_name: []const u8, path_len: ?u32) builder.Template {
    return .{
        .serial = "\x01",
        .common_name = common_name,
        .not_before = now - day,
        .not_after = now + day,
        .ca = .{ .path_len = path_len },
        .key_usage = KeyUsage.key_cert_sign | KeyUsage.crl_sign,
    };
}

const server_names = [_]builder.AlternativeName{ .{ .dns = "a.example.com" }, .{ .dns = "*.wild.example.com" }, .{ .ip = "\x0a\x00\x00\x01" } };

fn leafTemplate() builder.Template {
    return .{
        .serial = "\x10\x01",
        .common_name = "a.example.com",
        .not_before = now - day,
        .not_after = now + day,
        .key_usage = KeyUsage.digital_signature,
        .server_auth = true,
        .alternative_names = &server_names,
    };
}

fn leaf(parent: *const Identity) !Identity {
    return builder.make(testing.io, &leafTemplate(), parent);
}

fn web(host: ?[]const u8) path.Options {
    return .{ .profile = .web_pki, .usage = .server_auth, .now = now, .identity = if (host) |h| names.Identity.parse(h) catch unreachable else null };
}

fn validate(end: *const Identity, sent: []const *const Identity, root: *const Identity, options: path.Options) !path.Verified {
    var intermediates: [80][]const u8 = undefined;
    for (sent, intermediates[0..sent.len]) |cert, *bytes| bytes.* = cert.encoded();
    const anchors = [_]Certificate{root.certificate()};
    return path.verify(testing.allocator, &end.certificate(), intermediates[0..sent.len], &anchors, &options);
}

test "a chain is found in any order, for the name, use and time it is meant for" {
    const root = try ca("root", null, null);
    const inter = try ca("inter", &root, 0);
    const other = try ca("other", null, null);
    const end = try leaf(&inter);
    for ([_][]const u8{ "a.example.com", "x.wild.example.com", "10.0.0.1" }) |host| {
        const verified = try validate(&end, &.{ &other, &root, &inter, &inter }, &root, web(host));
        try testing.expectEqual(3, verified.length);
    }
    for ([_][]const u8{ "example.com", "wild.example.com", "x.y.wild.example.com", "10.0.0.2" }) |host|
        try testing.expectError(error.NameMismatch, validate(&end, &.{&inter}, &root, web(host)));
    try testing.expectError(error.UnknownIssuer, validate(&end, &.{}, &root, web(null)));
    try testing.expectError(error.UnknownIssuer, validate(&end, &.{&inter}, &other, web(null)));
    // An intermediate can be the trust anchor.
    try testing.expectEqual(2, (try validate(&end, &.{}, &inter, web(null))).length);

    var options = web(null);
    options.usage = .client_auth;
    try testing.expectError(error.WrongUsage, validate(&end, &.{&inter}, &root, options));
    // Both ends of the validity period belong to it.
    for ([_]i64{ now - day, now + day }) |at| {
        options = web(null);
        options.now = at;
        _ = try validate(&end, &.{&inter}, &root, options);
    }
    options.now = now + day + 1;
    try testing.expectError(error.Expired, validate(&end, &.{&inter}, &root, options));
    options.now = now - day - 1;
    try testing.expectError(error.NotYetValid, validate(&end, &.{&inter}, &root, options));
}

test "a path length counts the intermediates below that are not self-issued" {
    const root = try ca("root", null, 1);
    const first = try ca("first", &root, null);
    const rolled = try ca("first", &first, null);
    const second = try ca("second", &rolled, null);
    const below_first = try leaf(&rolled);
    const below_second = try leaf(&second);
    try testing.expectEqual(4, (try validate(&below_first, &.{ &first, &rolled }, &root, web(null))).length);
    try testing.expectError(error.PathLengthExceeded, validate(&below_second, &.{ &first, &rolled, &second }, &root, web(null)));

    const none = try ca("none", null, 0);
    const inter = try ca("inter", &none, null);
    try testing.expectError(error.PathLengthExceeded, validate(&try leaf(&inter), &.{&inter}, &none, web(null)));
    _ = try validate(&try leaf(&none), &.{}, &none, web(null));

    var options = web(null);
    options.max_chain_depth = 0;
    try testing.expectError(error.PathLengthExceeded, validate(&below_first, &.{ &first, &rolled }, &root, options));
    options.max_chain_depth = 1;
    _ = try validate(&below_first, &.{ &first, &rolled }, &root, options);
}

test "only a CA that may sign certificates issues one" {
    const root = try ca("root", null, null);
    var template = caTemplate("inter", null);
    template.ca = null;
    const not_ca = try builder.make(testing.io, &template, &root);
    try testing.expectError(error.NotCertificateAuthority, validate(&try leaf(&not_ca), &.{&not_ca}, &root, web(null)));
    template = caTemplate("inter", null);
    template.key_usage = KeyUsage.crl_sign;
    const no_signing = try builder.make(testing.io, &template, &root);
    try testing.expectError(error.NotCertificateAuthority, validate(&try leaf(&no_signing), &.{&no_signing}, &root, web(null)));

    // The same name and another key.
    const inter = try ca("inter", &root, null);
    const impostor = try ca("inter", &root, null);
    var end = try leaf(&inter);
    try testing.expectError(error.UnknownIssuer, validate(&end, &.{&impostor}, &root, web(null)));
    // One bit of the signature.
    end.buffer[end.len - 1] ^= 1;
    try testing.expectError(error.BadSignature, validate(&end, &.{&inter}, &root, web(null)));
}

test "name constraints of every CA apply to names of each supported kind" {
    var template = caTemplate("root", null);
    template.permitted = &.{ .{ .dns = "example.com" }, .{ .ip = "\x0a\x00\x00\x00\xff\x00\x00\x00" } };
    template.excluded = &.{.{ .dns = "bad.example.com" }};
    const root = try builder.make(testing.io, &template, null);
    const inter = try ca("inter", &root, null);
    _ = try validate(&try leaf(&inter), &.{&inter}, &root, web(null));

    const Case = struct { name: builder.AlternativeName, wanted: path.Error };
    for ([_]Case{
        .{ .name = .{ .dns = "a.example.org" }, .wanted = error.NameConstraintViolation },
        .{ .name = .{ .dns = "x.bad.example.com" }, .wanted = error.NameConstraintViolation },
        .{ .name = .{ .dns = "*.example.com" }, .wanted = error.NameConstraintViolation },
        .{ .name = .{ .ip = "\x0b\x00\x00\x01" }, .wanted = error.NameConstraintViolation },
        .{ .name = .{ .ip = &@as([16]u8, @splat(1)) }, .wanted = error.NameConstraintViolation },
    }) |case| {
        var end = leafTemplate();
        end.alternative_names = &.{ server_names[0], case.name };
        const cert = try builder.make(testing.io, &end, &inter);
        try testing.expectError(case.wanted, validate(&cert, &.{&inter}, &root, web(null)));
    }

    // A kind that is not supported refuses only a chain with such a name.
    template.permitted = &.{.{ .uri = "example.com" }};
    template.excluded = &.{};
    const uri_root = try builder.make(testing.io, &template, null);
    _ = try validate(&try leaf(&uri_root), &.{}, &uri_root, web(null));
    var end = leafTemplate();
    end.alternative_names = &.{ server_names[0], .{ .uri = "https://example.com/" } };
    const cert = try builder.make(testing.io, &end, &uri_root);
    try testing.expectError(error.UnsupportedNameConstraint, validate(&cert, &.{}, &uri_root, web(null)));
}

test "an unknown critical extension anywhere on the path refuses it" {
    const unknown: extensions.Extension = .{ .id = "\x2a\x03\x04", .critical = true, .value = "\x05\x00" };
    const root = try ca("root", null, null);
    var end = leafTemplate();
    end.extra = unknown;
    const critical_leaf = try builder.make(testing.io, &end, &root);
    try testing.expectError(error.UnhandledCriticalExtension, validate(&critical_leaf, &.{}, &root, web(null)));
    end.extra.?.critical = false;
    _ = try validate(&try builder.make(testing.io, &end, &root), &.{}, &root, web(null));

    var template = caTemplate("inter", null);
    template.extra = unknown;
    const inter = try builder.make(testing.io, &template, &root);
    try testing.expectError(error.UnhandledCriticalExtension, validate(&try leaf(&inter), &.{&inter}, &root, web(null)));
    try testing.expectError(error.UnhandledCriticalExtension, validate(&try leaf(&inter), &.{}, &inter, web(null)));
}

test "the profiles differ in form, not in what decides about trust" {
    const root = try ca("root", null, null);
    var options = web(null);
    options.profile = .private;
    var template = leafTemplate();
    template.alternative_names = &.{ .{ .dns = "a.example.com" }, .{ .dns = "my_worker.example.com" } };
    const worker = try builder.make(testing.io, &template, &root);
    try testing.expectError(error.ProfileViolation, validate(&worker, &.{}, &root, web(null)));
    _ = try validate(&worker, &.{}, &root, options);
    // No server without an extended key usage, and none that is a CA.
    template.server_auth = false;
    try testing.expectError(error.ProfileViolation, validate(&try builder.make(testing.io, &template, &root), &.{}, &root, options));
    template = leafTemplate();
    template.ca = .{ .path_len = null };
    try testing.expectError(error.ProfileViolation, validate(&try builder.make(testing.io, &template, &root), &.{}, &root, options));
    // The common name never identifies a server.
    template = leafTemplate();
    template.alternative_names = &.{.{ .dns = "b.example.com" }};
    options.identity = .{ .dns = "a.example.com" };
    try testing.expectError(error.NameMismatch, validate(&try builder.make(testing.io, &template, &root), &.{}, &root, options));
}

test "a weak key issues nothing" {
    // An RSA key of 1024 bits. The key is looked at before the signature, which
    // is not one of this key.
    const rsa_1024 = "\x30\x81\x9f\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00\x03\x81\x8d\x00" ++
        "\x30\x81\x89\x02\x81\x81\x00" ++ @as([128]u8, @splat(0xff)) ++ "\x02\x03\x01\x00\x01";
    const signing = try ca("root", null, null);
    var buffer: [2048]u8 = undefined;
    const weak: Certificate = try .parse(try builder.issue(&buffer, &caTemplate("root", null), rsa_1024, null, &signing.key));
    var end_buffer: [2048]u8 = undefined;
    const end: Certificate = try .parse(try builder.issue(&end_buffer, &leafTemplate(), signing.certificate().spki, &weak, &signing.key));
    const options = web(null);
    try testing.expectError(error.UnsupportedKey, path.verify(testing.allocator, &end, &.{}, &.{weak}, &options));
}

test "client certificates chain to their own anchors" {
    const root = try ca("clients", null, null);
    const inter = try ca("clients 1", &root, 0);
    const client = try builder.issueLeaf(testing.io, &inter, "worker-1", &.{.{ .uri = "spiffe://example/worker-1" }}, .client_auth, 200, now, 3600);
    var options: path.Options = .{ .profile = .private, .usage = .client_auth, .now = now, .identity = null };
    _ = try validate(&client, &.{&inter}, &root, options);
    try testing.expectEqual(200, try client.certificate().serial64());
    options.usage = .server_auth;
    try testing.expectError(error.WrongUsage, validate(&client, &.{&inter}, &root, options));
}

fn list(buffer: []u8, issuer: *const Identity, template: builder.CrlTemplate) !Crl {
    return Crl.parse(try builder.issueCrl(buffer, &template, &issuer.certificate(), &issuer.key));
}

test "a revocation list revokes, and one that is not valid refuses what it covers" {
    const root = try ca("root", null, null);
    const inter = try ca("inter", &root, 0);
    const end = try leaf(&inter);
    var buffers: [3][1024]u8 = undefined;
    const current: builder.CrlTemplate = .{ .number = 7, .this_update = now - 10, .next_update = now + 10, .revoked = &.{.{ .serial = "\x10\x02", .at = now - 20 }} };
    var options = web(null);

    // No list: allowed by default, as with libcrypto.
    _ = try validate(&end, &.{&inter}, &root, options);
    options.revocation = .required;
    try testing.expectError(error.RevocationUnknown, validate(&end, &.{&inter}, &root, options));
    const of_root = try list(&buffers[0], &root, current);
    const of_inter = try list(&buffers[1], &inter, current);
    options.crls = &.{of_inter};
    try testing.expectError(error.RevocationUnknown, validate(&end, &.{&inter}, &root, options));
    options.crls = &.{ of_inter, of_root };
    _ = try validate(&end, &.{&inter}, &root, options);

    options.revocation = .if_covered;
    var changed = current;
    // Also with a date that is still to come.
    changed.revoked = &.{ .{ .serial = "\x01\x00", .at = now }, .{ .serial = "\x10\x01", .at = now + day } };
    options.crls = &.{try list(&buffers[2], &inter, changed)};
    try testing.expectError(error.Revoked, validate(&end, &.{&inter}, &root, options));
    // The same serial number from another issuer is another certificate.
    options.crls = &.{try list(&buffers[2], &root, changed)};
    _ = try validate(&end, &.{&inter}, &root, options);

    changed = current;
    changed.next_update = now - 1;
    options.crls = &.{try list(&buffers[2], &inter, changed)};
    try testing.expectError(error.InvalidCrl, validate(&end, &.{&inter}, &root, options));
    changed = current;
    changed.this_update = now + 1;
    options.crls = &.{try list(&buffers[2], &inter, changed)};
    try testing.expectError(error.InvalidCrl, validate(&end, &.{&inter}, &root, options));
    changed = current;
    changed.extra = .{ .id = "\x2a\x03\x04", .critical = true, .value = "\x05\x00" };
    options.crls = &.{try list(&buffers[2], &inter, changed)};
    try testing.expectError(error.InvalidCrl, validate(&end, &.{&inter}, &root, options));
    var forged = try list(&buffers[2], &inter, current);
    buffers[2][forged.der.len - 1] ^= 1;
    forged = try .parse(forged.der);
    options.crls = &.{forged};
    try testing.expectError(error.InvalidCrl, validate(&end, &.{&inter}, &root, options));
}

test "a hostile set of intermediates runs into a limit" {
    const root = try ca("root", null, null);
    // Every one of these can issue every other, and none leads to the root.
    // Without authority key identifiers only the signature tells them apart.
    var sent: [80]*const Identity = undefined;
    var tangled: [12]Identity = undefined;
    for (&tangled) |*cert| cert.* = try withoutAuthorityKeyId("same", null);
    for (sent[0..tangled.len], &tangled) |*slot, *cert| slot.* = cert;
    var options = web(null);
    options.profile = .private;
    options.limits.signature_checks = 5;
    try testing.expectError(error.LimitExceeded, validate(&try leaf(&tangled[0]), sent[0..tangled.len], &root, options));
    options.limits = .{ .steps = 5 };
    try testing.expectError(error.LimitExceeded, validate(&try leaf(&tangled[0]), sent[0..tangled.len], &root, options));
    for (&sent) |*slot| slot.* = &tangled[0];
    try testing.expectError(error.LimitExceeded, validate(&try leaf(&tangled[0]), &sent, &root, web(null)));

    // Ten in a row are deeper than the limit, but not than a raised one.
    var deep: [10]Identity = undefined;
    var parent: *const Identity = &root;
    for (&deep, 0..) |*cert, i| {
        cert.* = try ca(&.{ 'd', 'a' + @as(u8, @intCast(i)) }, parent, null);
        sent[i] = cert;
        parent = cert;
    }
    const end = try leaf(parent);
    try testing.expectError(error.UnknownIssuer, validate(&end, sent[0..deep.len], &root, web(null)));
    options = web(null);
    options.limits.depth = 10;
    try testing.expectEqual(12, (try validate(&end, sent[0..deep.len], &root, options)).length);
    options.limits.depth = 9;
    try testing.expectError(error.UnknownIssuer, validate(&end, sent[0..deep.len], &root, options));
}

/// Renames the two key identifier extensions and signs again.
fn withoutAuthorityKeyId(common_name: []const u8, parent: ?*const Identity) !Identity {
    var cert = try ca(common_name, parent, null);
    const body = @constCast(cert.certificate().signed.body);
    const at = std.mem.indexOf(u8, body, &.{ 0x06, 0x03, 0x55, 0x1d, extensions.Id.authority_key_id }).?;
    body[at + 4] = 100; // unknown and not critical
    var signature: [signer.signature_len_max]u8 = undefined;
    const signing_key = if (parent) |p| &p.key else &cert.key;
    const sig = try signing_key.sign(body, &signature);
    var buffer: [Identity.len_max]u8 = undefined;
    var w: der.Writer = .init(&buffer);
    const outer = try w.open(der.Tag.sequence);
    try w.bytes(body);
    try w.bytes(signing_key.algorithm().toDer());
    try w.wholeBytes(sig);
    try w.close(outer);
    cert.buffer = buffer;
    cert.len = w.len;
    return cert;
}

test "requests name the host, prove the key and fall back to the alternative name alone" {
    var buffer: [1024]u8 = undefined;
    const made = try builder.generateCsr(testing.io, "example.test", &buffer);
    const request: csr.Request = try .parse(made.der);
    try request.verify();
    try testing.expect(request.ext.alternative_names.?.list.match(.{ .dns = "example.test" }));
    try testing.expect(!request.subject.isEmpty());
    const long = @as([60]u8, @splat('a')) ++ ".example.test";
    var long_buffer: [1024]u8 = undefined;
    const unnamed: csr.Request = try .parse((try builder.generateCsr(testing.io, long, &long_buffer)).der);
    try testing.expect(unnamed.subject.isEmpty());
    for ([_][]const u8{ "", "a b", "*.example.test", "a\x00b" }) |bad|
        try testing.expectError(error.InvalidName, builder.generateCsr(testing.io, bad, &long_buffer));
    buffer[made.der.len - 1] ^= 1;
    try testing.expectError(error.BadSignature, (try csr.Request.parse(made.der)).verify());
}

test "running out of memory is an error and leaks nothing" {
    const root = try ca("root", null, null);
    const inter = try ca("inter", &root, 0);
    const end = try leaf(&inter);
    const Check = struct {
        fn run(gpa: std.mem.Allocator, leaf_cert: *const Certificate, sent: []const []const u8, anchors: []const Certificate) !void {
            _ = try path.verify(gpa, leaf_cert, sent, anchors, &web(null));
        }
    };
    const anchors = [_]Certificate{root.certificate()};
    try testing.checkAllAllocationFailures(testing.allocator, Check.run, .{ &end.certificate(), &.{ root.encoded(), inter.encoded() }, &anchors });
}
