//! Path validation on certificates made by `builder.zig`. The rules are also
//! covered by x509-limbo, see `harness.zig`.

const std = @import("std");
const builder = @import("builder.zig");
const certificate = @import("certificate.zig");
const csr = @import("csr.zig");
const Crl = @import("crl.zig").Crl;
const der = @import("der.zig");
const extensions = @import("extensions.zig");
const key = @import("key.zig");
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
    const Id = extensions.Id;
    const root = try ca("root", null, null);
    var options = web(null);
    options.profile = .private;
    var template = leafTemplate();
    template.alternative_names = &.{ .{ .dns = "a.example.com" }, .{ .dns = "my_worker.example.com" } };
    const worker = try builder.make(testing.io, &template, &root);
    try testing.expectError(error.AlternativeNameForm, validate(&worker, &.{}, &root, web(null)));
    _ = try validate(&worker, &.{}, &root, options);

    const inter = try ca("inter", &root, 0);
    const end = try leaf(&inter);
    const no_id = try amended(&inter, &root, Id.subject_key_id, .remove);
    try testing.expectError(error.KeyIdentifierForm, validate(&end, &.{&no_id}, &root, web(null)));
    _ = try validate(&end, &.{&no_id}, &root, options);
    const root_without_id = try amended(&root, null, Id.subject_key_id, .remove);
    try testing.expectError(error.KeyIdentifierForm, validate(&end, &.{&inter}, &root_without_id, web(null)));
    _ = try validate(&end, &.{&inter}, &root_without_id, options);

    // The common name never identifies a server.
    template = leafTemplate();
    template.alternative_names = &.{.{ .dns = "b.example.com" }};
    options.identity = .{ .dns = "a.example.com" };
    try testing.expectError(error.NameMismatch, validate(&try builder.make(testing.io, &template, &root), &.{}, &root, options));
}

test "constraints that are not critical apply in full" {
    const Id = extensions.Id;
    var options = web(null);
    options.profile = .private;
    const root = try ca("root", null, null);

    // cA is TRUE, then FALSE.
    const inter = try ca("inter", &root, null);
    const loose = try amended(&inter, &root, Id.basic_constraints, .not_critical);
    try testing.expect(!loose.certificate().ext.basic_constraints.?.critical);
    try testing.expectError(error.BasicConstraintsNotCritical, validate(&try leaf(&loose), &.{&loose}, &root, web(null)));
    _ = try validate(&try leaf(&loose), &.{&loose}, &root, options);
    var template = caTemplate("inter", null);
    template.ca = null;
    const no_ca = try amended(&try builder.make(testing.io, &template, &root), &root, Id.basic_constraints, .not_critical);
    try testing.expectError(error.NotCertificateAuthority, validate(&try leaf(&no_ca), &.{&no_ca}, &root, options));
    const none = try amended(&inter, &root, Id.basic_constraints, .remove);
    try testing.expectError(error.NotCertificateAuthority, validate(&try leaf(&none), &.{&none}, &root, options));

    // One intermediate too many below a path length of 0.
    const short = try amended(&try ca("short", &root, 0), &root, Id.basic_constraints, .not_critical);
    const below = try ca("below", &short, null);
    _ = try validate(&try leaf(&short), &.{&short}, &root, options);
    try testing.expectError(error.PathLengthExceeded, validate(&try leaf(&below), &.{ &below, &short }, &root, options));

    // Names inside and outside, also when the trust anchor has the constraint.
    template = caTemplate("named", null);
    template.permitted = &.{ .{ .dns = "example.com" }, .{ .ip = "\x0a\x00\x00\x00\xff\x00\x00\x00" } };
    const named = try amended(&try builder.make(testing.io, &template, &root), &root, Id.name_constraints, .not_critical);
    const named_root = try amended(&try builder.make(testing.io, &template, null), null, Id.name_constraints, .not_critical);
    for ([_]*const Identity{ &named, &named_root }) |issuer| {
        const sent: []const *const Identity = if (issuer == &named) &.{&named} else &.{};
        const anchor = if (issuer == &named) &root else &named_root;
        try testing.expectError(error.NameConstraintForm, validate(&try leaf(issuer), sent, anchor, web(null)));
        _ = try validate(&try leaf(issuer), sent, anchor, options);
        for ([_]builder.AlternativeName{ .{ .dns = "example.org" }, .{ .ip = "\x0b\x00\x00\x01" } }) |outside| {
            var end = leafTemplate();
            end.alternative_names = &.{outside};
            try testing.expectError(error.NameConstraintViolation, validate(&try builder.make(testing.io, &end, issuer), sent, anchor, options));
        }
    }
}

test "both profiles name the form that they refuse" {
    const Id = extensions.Id;
    const root = try ca("root", null, null);
    const good = try leaf(&root);
    var template = leafTemplate();
    template.ca = .{ .path_len = null };
    const is_ca = try builder.make(testing.io, &template, &root);
    template = leafTemplate();
    template.server_auth = false;
    template.extra = .{ .id = "\x55\x1d\x25", .critical = false, .value = "\x30\x10\x06\x08" ++ extensions.purpose.server_auth ++ "\x06\x04" ++ extensions.purpose.any };
    const any = try builder.make(testing.io, &template, &root);
    template.extra = .{ .id = "\x55\x1d\x25", .critical = true, .value = "\x30\x0a\x06\x08" ++ extensions.purpose.server_auth };
    const critical_usage = try builder.make(testing.io, &template, &root);
    template = leafTemplate();
    template.alternative_names = &.{};
    template.extra = .{ .id = "\x55\x1d\x11", .critical = true, .value = "\x30\x0f\x82\x0da.example.com" };
    const critical_name = try builder.make(testing.io, &template, &root);
    template.extra = .{ .id = "\x55\x1d\x11", .critical = false, .value = "\x30\x05\x82\x03a b" };
    const no_host_name = try builder.make(testing.io, &template, &root);

    var with_usage = caTemplate("root", null);
    with_usage.server_auth = true;
    const usage_root = try builder.make(testing.io, &with_usage, null);
    var dotted = caTemplate("root", null);
    dotted.extra = .{ .id = "\x55\x1d\x1e", .critical = true, .value = "\x30\x12\xa0\x10\x30\x0e\x82\x0c.example.com" };
    const dotted_root = try builder.make(testing.io, &dotted, null);
    const no_authority = try amended(&root, null, Id.authority_key_id, .remove);

    for ([_]path.Profile{ .web_pki, .private }) |profile| {
        var options = web(null);
        options.profile = profile;
        _ = try validate(&good, &.{}, &root, options);
        _ = try validate(&good, &.{}, &no_authority, options);
        try testing.expectError(error.ExtendedKeyUsageMissing, validate(&try amended(&good, &root, Id.ext_key_usage, .remove), &.{}, &root, options));
        for ([_]struct { *const Identity, path.Error }{
            .{ &is_ca, error.CertificateAuthorityAsLeaf },
            .{ &any, error.ExtendedKeyUsageForm },
            .{ &critical_usage, error.ExtendedKeyUsageForm },
            .{ &critical_name, error.AlternativeNameForm },
            .{ &no_host_name, error.AlternativeNameForm },
        }) |case| try testing.expectError(case[1], validate(case[0], &.{}, &root, options));
        try testing.expectError(error.ExtendedKeyUsageForm, validate(&try leaf(&usage_root), &.{}, &usage_root, options));
        try testing.expectError(error.NameConstraintForm, validate(&try leaf(&dotted_root), &.{}, &dotted_root, options));
    }
}

/// An authority key identifier that names `issuer`, with parts left out or wrong.
const Authority = struct {
    issuer: *const Certificate,
    key: enum { right, wrong, missing } = .right,
    name: enum { right, wrong, missing } = .right,
    serial: enum { right, wrong, missing } = .right,

    fn write(self: *const Authority, buffer: []u8) ![]const u8 {
        var w: der.Writer = .init(buffer);
        const fields = try w.open(der.Tag.sequence);
        var id: [20]u8 = self.issuer.ext.subject_key_id.?.bytes[0..20].*;
        if (self.key == .wrong) id[19] ^= 1;
        if (self.key != .missing) try w.element(der.Tag.primitive(0), &id);
        if (self.name != .missing) {
            const sequence = try w.open(der.Tag.constructed(1));
            // The subject instead of the issuer is the likely mistake, but a
            // root has the same name twice.
            const other = "\x30\x0c\x31\x0a\x30\x08\x06\x03\x55\x04\x03\x0c\x01x";
            try w.element(der.Tag.constructed(4), if (self.name == .right) self.issuer.issuer.encoded else other);
            try w.close(sequence);
        }
        if (self.serial != .missing) try w.element(der.Tag.primitive(2), if (self.serial == .right) self.issuer.serial else "\x7f");
        try w.close(fields);
        return w.written();
    }
};

test "an authority key identifier may state the issuing certificate, and only that one" {
    const root = try ca("root", null, null);
    var template = caTemplate("inter", null);
    template.serial = "\x02";
    const inter = try builder.make(testing.io, &template, &root);
    const end = try leaf(&inter);
    var options = web(null);
    options.profile = .private;
    const root_cert = root.certificate();
    const inter_cert = inter.certificate();

    for ([_]struct { Authority, ?path.Error }{
        .{ .{ .issuer = undefined }, null },
        .{ .{ .issuer = undefined, .key = .missing }, null },
        .{ .{ .issuer = undefined, .name = .missing, .serial = .missing }, null },
        .{ .{ .issuer = undefined, .key = .wrong }, error.UnknownIssuer },
        .{ .{ .issuer = undefined, .name = .wrong }, error.UnknownIssuer },
        .{ .{ .issuer = undefined, .serial = .wrong }, error.UnknownIssuer },
        .{ .{ .issuer = undefined, .key = .missing, .name = .wrong }, error.UnknownIssuer },
        .{ .{ .issuer = undefined, .key = .missing, .serial = .wrong }, error.UnknownIssuer },
        .{ .{ .issuer = undefined, .name = .missing }, error.KeyIdentifierForm },
        .{ .{ .issuer = undefined, .serial = .missing }, error.KeyIdentifierForm },
        .{ .{ .issuer = undefined, .key = .missing, .name = .missing, .serial = .missing }, error.KeyIdentifierForm },
    }) |case| {
        var buffer: [128]u8 = undefined;
        var authority = case[0];
        const wanted = case[1];
        const id = extensions.Id.authority_key_id;

        authority.issuer = &root_cert;
        const own = try amended(&root, null, id, .{ .value = try authority.write(&buffer) });
        const own_result = validate(&end, &.{&inter}, &own, options);
        const middle = try amended(&inter, &root, id, .{ .value = try authority.write(&buffer) });
        const middle_result = validate(&end, &.{&middle}, &root, options);
        authority.issuer = &inter_cert;
        const last = try amended(&end, &inter, id, .{ .value = try authority.write(&buffer) });
        const last_result = validate(&last, &.{&inter}, &root, options);
        if (wanted) |err| {
            // A root that names another issuer is no root.
            try testing.expectError(error.KeyIdentifierForm, own_result);
            try testing.expectError(err, middle_result);
            try testing.expectError(err, last_result);
        } else {
            _ = try own_result;
            _ = try middle_result;
            _ = try last_result;
        }
        const plain = authority.key == .right and authority.name == .missing and authority.serial == .missing;
        if (!plain) try testing.expectError(error.KeyIdentifierForm, validate(&end, &.{&inter}, &own, web(null)));
    }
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

test "a large RSA key counts as eight signatures" {
    const root = try ca("root", null, null);
    for ([_]struct { usize, []const u8, u32 }{ .{ 512, "\x01\x00\x01", 1 }, .{ 513, "\x01\x00\x01", 8 }, .{ 256, "\x01\x00\x00\x01", 8 } }) |case| {
        const length, const exponent, const cost = case;
        const modulus: [513]u8 = @splat(0xff);
        var numbers_buffer: [600]u8 = undefined;
        var numbers: der.Writer = .init(&numbers_buffer);
        const pair = try numbers.open(der.Tag.sequence);
        try numbers.unsigned(modulus[0..length]);
        try numbers.unsigned(exponent);
        try numbers.close(pair);
        var spki_buffer: [700]u8 = undefined;
        var spki: der.Writer = .init(&spki_buffer);
        const info = try spki.open(der.Tag.sequence);
        try spki.bytes("\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00");
        try spki.wholeBytes(numbers.written());
        try spki.close(info);
        var buffer: [2048]u8 = undefined;
        const issuer: Certificate = try .parse(try builder.issue(&buffer, &caTemplate("root", null), spki.written(), null, &root.key));
        var end_buffer: [2048]u8 = undefined;
        const end: Certificate = try .parse(try builder.issue(&end_buffer, &leafTemplate(), root.certificate().spki, &issuer, &root.key));
        var options = web(null);
        options.limits.signature_checks = cost - 1;
        try testing.expectError(error.LimitExceeded, path.verify(testing.allocator, &end, &.{}, &.{issuer}, &options));
        // Enough for one. The signature is ECDSA, which is not one of this key.
        options.limits.signature_checks = cost;
        try testing.expectError(error.UnsupportedSignature, path.verify(testing.allocator, &end, &.{}, &.{issuer}, &options));
    }
}

/// `original` with other names, signed again.
fn renamed(original: *const Identity, issuer: []const u8, subject: []const u8, signing_key: *const signer.KeyPair) !Identity {
    var out: Identity = .{ .key = original.key, .buffer = undefined, .len = 0 };
    var w: der.Writer = .init(&out.buffer);
    const outer = try w.open(der.Tag.sequence);
    const body = try w.open(der.Tag.sequence);
    var fields: der.Reader = .init(original.certificate().signed.contents);
    // Version, serial number, algorithm, issuer, validity, subject.
    for (0..6) |i| {
        const field = try fields.next();
        try w.bytes(if (i == 3) issuer else if (i == 5) subject else field.encoded);
    }
    try w.bytes(fields.rest);
    try w.close(body);
    var signature: [signer.signature_len_max]u8 = undefined;
    const sig = try signing_key.sign(w.buffer[outer..w.len], &signature);
    try w.bytes(signing_key.algorithm().toDer());
    try w.wholeBytes(sig);
    try w.close(outer);
    out.len = w.len;
    return out;
}

test "a step costs little however long the names on the path are" {
    // Each CA of a layer can stand for the others, so that 3^6 paths come from
    // few signatures. The names differ only at their end.
    const attributes = 80;
    var buffers: [8][1200]u8 = undefined;
    var long: [8][]const u8 = undefined;
    for (&long, &buffers, 'a'..) |*name, *buffer, letter| {
        var w: der.Writer = .init(buffer);
        const all = try w.open(der.Tag.sequence);
        for (0..attributes) |i| try w.bytes("\x31\x0a\x30\x08\x06\x03\x55\x04\x03\x0c\x01" ++ [_]u8{if (i + 1 == attributes) @intCast(letter) else 'x'});
        try w.close(all);
        name.* = w.written();
    }
    const root = try ca("root", null, null);
    var layers: [18]Identity = undefined;
    var sent: [18]*const Identity = undefined;
    var signing = try ca("unknown", null, null);
    var layer: usize = 7;
    while (layer > 1) {
        layer -= 1;
        const own: signer.KeyPair = try .generate(testing.io, .p256);
        var spki_buffer: [128]u8 = undefined;
        var spki: der.Writer = .init(&spki_buffer);
        try key.writePublic(&spki, &own);
        for (0..3) |i| {
            var template = caTemplate("layer", null);
            template.serial = &.{@intCast(i + 1)};
            template.excluded = &.{.{ .dns = "example.org" }};
            var cert: Identity = .{ .key = own, .buffer = undefined, .len = 0 };
            cert.len = (try builder.issue(&cert.buffer, &template, spki.written(), &signing.certificate(), &signing.key)).len;
            const at = 3 * (layer - 1) + i;
            layers[at] = try renamed(&cert, long[layer + 1], long[layer], &signing.key);
            sent[at] = &layers[at];
        }
        signing = layers[3 * (layer - 1)];
    }
    var options = web(null);
    options.profile = .private;
    const end = try renamed(&try leaf(&signing), long[1], long[0], &signing.key);
    der.work = 0;
    try testing.expectError(error.UnknownIssuer, validate(&end, &sent, &root, options));
    const steps = 3 + 9 + 27 + 81 + 243 + 729;
    // Mostly the comparison of two names of 962 bytes in each step.
    try testing.expect(der.work < 150 * steps);
}

test "a hostile set of intermediates runs into a limit" {
    const root = try ca("root", null, null);
    // Every one of these can issue every other, and none leads to the root.
    // Without authority key identifiers only the signature tells them apart.
    var sent: [80]*const Identity = undefined;
    var tangled: [12]Identity = undefined;
    for (&tangled) |*cert| cert.* = try amended(&try ca("same", null, null), null, extensions.Id.authority_key_id, .remove);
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

const Change = union(enum) { remove, not_critical, value: []const u8 };

/// `original` with one extension changed, signed again by `parent` or itself.
fn amended(original: *const Identity, parent: ?*const Identity, id: u8, change: Change) !Identity {
    var out = original.*;
    var w: der.Writer = .init(&out.buffer);
    const outer = try w.open(der.Tag.sequence);
    const body = try w.open(der.Tag.sequence);
    var found = false;
    var fields: der.Reader = .init(original.certificate().signed.contents);
    while (!fields.isEmpty()) {
        const field = try fields.next();
        if (field.tag != der.Tag.constructed(3)) {
            try w.bytes(field.encoded);
            continue;
        }
        const wrapped = try w.open(field.tag);
        const all = try w.open(der.Tag.sequence);
        var it: der.Reader = .init(try der.single(field.value, der.Tag.sequence));
        while (!it.isEmpty()) {
            const whole = try it.next();
            var ext: der.Reader = .init(whole.value);
            const name = try ext.takeElement(der.Tag.object_identifier);
            if (!std.mem.eql(u8, name.value, &.{ 0x55, 0x1d, id })) {
                try w.bytes(whole.encoded);
                continue;
            }
            found = true;
            if (change == .remove) continue;
            const again = try w.open(der.Tag.sequence);
            try w.bytes(name.encoded);
            switch (change) {
                .remove => unreachable, // left out above
                .not_critical => {
                    try testing.expect(try ext.flag());
                    try w.bytes(ext.rest);
                },
                .value => |value| try w.element(der.Tag.octet_string, value),
            }
            try w.close(again);
        }
        try w.close(all);
        try w.close(wrapped);
    }
    try testing.expect(found);
    try w.close(body);
    const signing_key = if (parent) |issuer| &issuer.key else &original.key;
    var signature: [signer.signature_len_max]u8 = undefined;
    const sig = try signing_key.sign(w.buffer[outer..w.len], &signature);
    try w.bytes(signing_key.algorithm().toDer());
    try w.wholeBytes(sig);
    try w.close(outer);
    out.len = w.len;
    return out;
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
