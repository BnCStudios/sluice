//! Peers that break the protocol. Each case names the exact alert.

const std = @import("std");
const builtin = @import("builtin");
const types = @import("types.zig");
const config = @import("config.zig");
const connection = @import("connection.zig");
const messages = @import("messages.zig");
const support = @import("handshake_test_support.zig");

const Alert = types.AlertDescription;
const Connection = connection.Connection;
const Edit = support.Edit;
const Error = types.Error;
const Identity = support.Identity;
const Pair = support.Pair;
const Script = support.Script;
const expect = std.testing.expect;
const expectEqual = std.testing.expectEqual;
const expectError = std.testing.expectError;
const gpa = std.testing.allocator;

const both_versions = [_]types.ProtocolVersion{ .tls1_3, .tls1_2 };

const Setup = struct {
    version: types.ProtocolVersion = .tls1_3,
    /// Both sides also allow the other version.
    range: bool = false,
    retry: bool = false,
    mutual: bool = false,
    resumed: bool = false,
    alpn: bool = false,

    fn apply(s: Setup, p: *Pair, id: *const Identity) void {
        p.setVersion(s.version);
        if (s.range) {
            p.client_config.min_version = .tls1_2;
            p.client_config.max_version = .tls1_3;
            p.server_config.min_version = .tls1_2;
        }
        if (s.retry) p.client_config.groups = &.{ .secp256r1, .x25519 };
        if (s.mutual) {
            p.server_config.client_auth = .require;
            p.client_config.credential = &id.credential;
        }
        if (s.alpn) {
            p.client_config.alpn = "\x02h2";
            p.server_side.alpn = "h2";
        }
    }
};

const Case = struct {
    name: []const u8,
    setup: Setup = .{},
    from: types.Role,
    kind: ?types.HandshakeType,
    skip: usize = 0,
    edit: Edit,
    /// The sender hashes the message it meant to send.
    on_path: bool = false,
    alert: Alert,
};

/// The peer of `case.from` must send exactly `case.alert` and not complete.
fn runCase(case: Case, id: *const Identity) !void {
    errdefer std.debug.print("case: {s}\n", .{case.name});
    const p = try Pair.create(id);
    defer p.destroy();
    case.setup.apply(p, id);
    var session: ?types_session = null;
    defer if (session) |*s| s.free(gpa);
    if (case.setup.resumed) {
        session = try (try p.obtainSession()).clone(gpa);
        p.client_config.session = &session.?;
    }
    var script: Script = .{ .kind = case.kind, .skip = case.skip, .edit = case.edit };
    const tamper = script.tamper(case.on_path);
    try p.start();
    const liar = if (case.from == .client) &p.client else &p.server;
    const victim = if (case.from == .client) &p.server else &p.client;
    liar.tamper = &tamper;
    const out = p.run();
    try expect(script.hits > case.skip);
    const verdict = if (case.from == .client) out.server else out.client;
    try expect(verdict != null);
    try expect(verdict.? != error.PeerAlert);
    try expectEqual(@as(?Alert, case.alert), victim.info().alert_sent);
    try expect(!victim.info().handshake_complete);
    var byte: [1]u8 = undefined;
    try expectError(verdict.?, victim.read(&byte));
    try expectError(verdict.?, victim.write("x"));
    // The other side can read the alert, whichever keys are in use.
    _ = liar.read(&byte) catch {};
    while (p.move(victim, liar)) _ = liar.read(&byte) catch {};
    try expectEqual(@as(?Alert, case.alert), liar.info().alert_received);
}

const types_session = @import("session.zig").Session;

fn set(kind: types.ExtensionType, body: []const u8) Edit {
    return .{ .extension = .{ .kind = kind, .change = .{ .set = body } } };
}

fn remove(kind: types.ExtensionType) Edit {
    return .{ .extension = .{ .kind = kind, .change = .remove } };
}

fn twice(kind: types.ExtensionType) Edit {
    return .{ .extension = .{ .kind = kind, .change = .duplicate } };
}

const tls12: Setup = .{ .version = .tls1_2 };
const empty_finished = "\x14\x00\x00\x00";
const random_offset = 4 + 2;

/// Body of pre_shared_key with a ticket that no server opens.
const foreign_key = "\x00\x07\x00\x01x\x00\x00\x00\x00\x00\x21\x20" ++ zeros(32);

const from_server = [_]Case{
    .{ .name = "hello with a duplicate extension", .from = .server, .kind = .server_hello, .edit = twice(.key_share), .alert = .illegal_parameter },
    .{ .name = "retry with a duplicate extension", .setup = .{ .retry = true }, .from = .server, .kind = .server_hello, .edit = twice(.key_share), .alert = .illegal_parameter },
    .{ .name = "encrypted extensions with a duplicate", .setup = .{ .alpn = true }, .from = .server, .kind = .encrypted_extensions, .edit = twice(.application_layer_protocol_negotiation), .alert = .decode_error },
    .{ .name = "certificate request with a duplicate extension", .setup = .{ .mutual = true }, .from = .server, .kind = .certificate_request, .edit = twice(.signature_algorithms), .alert = .illegal_parameter },
    .{ .name = "1.2 hello with a duplicate extension", .setup = tls12, .from = .server, .kind = .server_hello, .edit = twice(.extended_master_secret), .alert = .decode_error },
    .{ .name = "hello with an unknown extension", .from = .server, .kind = .server_hello, .edit = set(@fromBackingInt(0x1234), ""), .alert = .unsupported_extension },
    .{ .name = "hello with an extension of another message", .setup = .{ .alpn = true }, .from = .server, .kind = .server_hello, .edit = set(.application_layer_protocol_negotiation, "\x00\x03\x02h2"), .alert = .illegal_parameter },
    .{ .name = "hello without a key share", .from = .server, .kind = .server_hello, .edit = remove(.key_share), .alert = .missing_extension },
    .{ .name = "hello with a share of another group", .from = .server, .kind = .server_hello, .edit = set(.key_share, "\x00\x17\x00\x01\x04"), .alert = .illegal_parameter },
    .{ .name = "hello with an all-zero X25519 share", .from = .server, .kind = .server_hello, .edit = set(.key_share, "\x00\x1d\x00\x20" ++ zeros(32)), .alert = .illegal_parameter },
    .{ .name = "hello that takes a key nobody offered", .from = .server, .kind = .server_hello, .edit = set(.pre_shared_key, "\x00\x00"), .alert = .unsupported_extension },
    .{ .name = "hello that takes a key out of range", .setup = .{ .resumed = true }, .from = .server, .kind = .server_hello, .edit = set(.pre_shared_key, "\x00\x01"), .alert = .illegal_parameter },
    .{ .name = "hello with trailing bytes", .from = .server, .kind = .server_hello, .edit = .{ .trailing = "\x00" }, .alert = .decode_error },
    .{ .name = "hello with another session id", .from = .server, .kind = .server_hello, .edit = .{ .flip = 4 + 35 }, .alert = .illegal_parameter },
    .{ .name = "hello with a suite nobody offered", .from = .server, .kind = .server_hello, .edit = .{ .patch = .{ .offset = 4 + 35 + 32, .bytes = "\x13\x04" } }, .alert = .illegal_parameter },
    .{ .name = "hello with compression", .from = .server, .kind = .server_hello, .edit = .{ .flip = 4 + 35 + 32 + 2 }, .alert = .decode_error },
    .{ .name = "retry with compression", .setup = .{ .retry = true }, .from = .server, .kind = .server_hello, .edit = .{ .flip = 4 + 35 + 32 + 2 }, .alert = .decode_error },
    .{ .name = "hello choosing TLS 1.2 in supported_versions", .setup = .{ .range = true }, .from = .server, .kind = .server_hello, .edit = set(.supported_versions, "\x03\x03"), .alert = .illegal_parameter },
    .{ .name = "hello falling back to TLS 1.2 by itself", .from = .server, .kind = .server_hello, .edit = remove(.supported_versions), .alert = .protocol_version },
    .{ .name = "message glued to the server hello", .from = .server, .kind = .server_hello, .edit = .{ .append = "\x08\x00\x00\x02\x00\x00" }, .alert = .unexpected_message },
    .{ .name = "encrypted extensions before the hello", .from = .server, .kind = .server_hello, .edit = .{ .insert = "\x08\x00\x00\x02\x00\x00" }, .alert = .unexpected_message },

    .{ .name = "second retry", .setup = .{ .retry = true }, .from = .server, .kind = .server_hello, .skip = 1, .edit = .{ .patch = .{ .offset = random_offset, .bytes = &messages.hello_retry_random } }, .alert = .unexpected_message },
    .{ .name = "retry for a share already sent", .setup = .{ .retry = true }, .from = .server, .kind = .server_hello, .edit = set(.key_share, "\x00\x17"), .alert = .illegal_parameter },
    .{ .name = "retry for a group nobody offered", .setup = .{ .retry = true }, .from = .server, .kind = .server_hello, .edit = set(.key_share, "\x00\x18"), .alert = .illegal_parameter },
    .{ .name = "retry that changes nothing", .setup = .{ .retry = true }, .from = .server, .kind = .server_hello, .edit = remove(.key_share), .alert = .illegal_parameter },
    .{ .name = "retry with a foreign extension", .setup = .{ .retry = true }, .from = .server, .kind = .server_hello, .edit = set(@fromBackingInt(0x1234), ""), .alert = .unsupported_extension },
    .{ .name = "suite changed after a retry", .setup = .{ .retry = true }, .from = .server, .kind = .server_hello, .skip = 1, .edit = .{ .patch = .{ .offset = 4 + 35 + 32, .bytes = "\x13\x03" } }, .alert = .illegal_parameter },

    .{ .name = "unsolicited ALPN", .from = .server, .kind = .encrypted_extensions, .edit = set(.application_layer_protocol_negotiation, "\x00\x03\x02h2"), .alert = .unsupported_extension },
    .{ .name = "ALPN nobody offered", .setup = .{ .alpn = true }, .from = .server, .kind = .encrypted_extensions, .edit = set(.application_layer_protocol_negotiation, "\x00\x03\x02h9"), .alert = .illegal_parameter },
    .{ .name = "two ALPN names", .setup = .{ .alpn = true }, .from = .server, .kind = .encrypted_extensions, .edit = set(.application_layer_protocol_negotiation, "\x00\x06\x02h2\x02h2"), .alert = .decode_error },
    .{ .name = "key share in encrypted extensions", .from = .server, .kind = .encrypted_extensions, .edit = set(.key_share, ""), .alert = .unsupported_extension },
    .{ .name = "early data accepted without an offer", .from = .server, .kind = .encrypted_extensions, .edit = set(.early_data, ""), .alert = .unsupported_extension },
    .{ .name = "server name echoed with a body", .from = .server, .kind = .encrypted_extensions, .edit = set(.server_name, "x"), .alert = .decode_error },
    .{ .name = "missing encrypted extensions", .from = .server, .kind = .encrypted_extensions, .edit = .drop, .alert = .unexpected_message },

    .{ .name = "missing certificate", .from = .server, .kind = .certificate, .edit = .drop, .alert = .unexpected_message },
    .{ .name = "empty certificate list", .from = .server, .kind = .certificate, .edit = .{ .replace = "\x0b\x00\x00\x04\x00\x00\x00\x00" }, .alert = .decode_error },
    .{ .name = "certificate with a request context", .from = .server, .kind = .certificate, .edit = .{ .replace = "\x0b\x00\x00\x0b\x01\x01\x00\x00\x06\x00\x00\x01\x01\x00\x00" }, .alert = .illegal_parameter },
    .{ .name = "certificate with a staple nobody asked for", .from = .server, .kind = .certificate, .edit = .{ .replace = "\x0b\x00\x00\x0e\x00\x00\x00\x0a\x00\x00\x01\x01\x00\x04\x00\x05\x00\x00" }, .alert = .unsupported_extension },
    .{ .name = "missing certificate verify", .from = .server, .kind = .certificate_verify, .edit = .drop, .alert = .unexpected_message },
    .{ .name = "signature scheme nobody offered", .from = .server, .kind = .certificate_verify, .edit = .{ .patch = .{ .offset = 4, .bytes = "\x08\x04" } }, .alert = .illegal_parameter },
    .{ .name = "signature scheme of another key type", .from = .server, .kind = .certificate_verify, .edit = .{ .patch = .{ .offset = 4, .bytes = "\x04\x03" } }, .alert = .illegal_parameter },
    .{ .name = "changed signature", .from = .server, .kind = .certificate_verify, .edit = .{ .flip = 20 }, .alert = .decrypt_error },
    .{ .name = "missing finished, then a second flight", .from = .server, .kind = .finished, .edit = .{ .replace = "\x04\x00\x00\x00" }, .alert = .unexpected_message },
    .{ .name = "empty finished", .from = .server, .kind = .finished, .edit = .{ .replace = empty_finished }, .alert = .decrypt_error },
    .{ .name = "longer finished", .from = .server, .kind = .finished, .edit = .{ .trailing = "\x00" }, .alert = .decrypt_error },
    .{ .name = "changed finished", .from = .server, .kind = .finished, .edit = .{ .flip = 10 }, .alert = .decrypt_error },
    .{ .name = "message glued to finished", .from = .server, .kind = .finished, .edit = .{ .append = "\x18\x00\x00\x01\x00" }, .alert = .unexpected_message },
    .{ .name = "certificate request after resumption", .setup = .{ .resumed = true }, .from = .server, .kind = .finished, .edit = .{ .insert = "\x0d\x00\x00\x03\x00\x00\x00" }, .alert = .unexpected_message },
    .{ .name = "certificate request without schemes", .setup = .{ .mutual = true }, .from = .server, .kind = .certificate_request, .edit = remove(.signature_algorithms), .alert = .missing_extension },
    .{ .name = "second certificate request", .setup = .{ .mutual = true }, .from = .server, .kind = .certificate_request, .edit = .duplicate, .alert = .unexpected_message },
    .{ .name = "oversized message", .from = .server, .kind = .encrypted_extensions, .edit = .{ .replace = "\x08\x02\x00\x00" }, .alert = .illegal_parameter },

    .{ .name = "hello with a legacy version of its own", .from = .server, .kind = .server_hello, .edit = .{ .patch = .{ .offset = 4, .bytes = "\x03\x04" } }, .alert = .illegal_parameter },

    .{ .name = "1.2 hello with supported_versions nobody sent", .setup = tls12, .from = .server, .kind = .server_hello, .edit = set(.supported_versions, "\x03\x04"), .alert = .unsupported_extension },
    .{ .name = "1.2 hello with a suite nobody offered", .setup = tls12, .from = .server, .kind = .server_hello, .edit = .{ .patch = .{ .offset = 4 + 34 + 1, .bytes = "\xc0\x13" } }, .alert = .illegal_parameter },
    .{ .name = "1.2 hello with an unknown extension", .setup = tls12, .from = .server, .kind = .server_hello, .edit = set(@fromBackingInt(0x1234), ""), .alert = .unsupported_extension },
    .{ .name = "1.2 hello with a server name", .setup = tls12, .from = .server, .kind = .server_hello, .edit = set(.server_name, "x"), .alert = .decode_error },
    .{ .name = "1.2 hello with a body in extended_master_secret", .setup = tls12, .from = .server, .kind = .server_hello, .edit = set(.extended_master_secret, "x"), .alert = .decode_error },
    .{ .name = "1.2 hello with a ticket", .setup = tls12, .from = .server, .kind = .server_hello, .edit = set(.session_ticket, "x"), .alert = .decode_error },
    .{ .name = "1.2 resumption with another suite", .setup = .{ .version = .tls1_2, .resumed = true }, .from = .server, .kind = .server_hello, .edit = .{ .patch = .{ .offset = 4 + 34 + 33, .bytes = "\xc0\x2f" } }, .alert = .illegal_parameter },
    .{ .name = "1.2 other message in place of hello done", .setup = tls12, .from = .server, .kind = .server_hello_done, .edit = .{ .replace = "\x00\x00\x00\x00" }, .alert = .unexpected_message },
    .{ .name = "1.2 empty finished", .setup = tls12, .from = .server, .kind = .finished, .edit = .{ .replace = empty_finished }, .alert = .decrypt_error },
    .{ .name = "1.2 hello with an extension nobody offered", .setup = tls12, .from = .server, .kind = .server_hello, .edit = set(.application_layer_protocol_negotiation, "\x00\x03\x02h2"), .alert = .unsupported_extension },
    .{ .name = "1.2 hello with schemes", .setup = tls12, .from = .server, .kind = .server_hello, .edit = set(.signature_algorithms, "\x00\x02\x08\x07"), .alert = .illegal_parameter },
    .{ .name = "1.2 hello with old renegotiation data", .setup = tls12, .from = .server, .kind = .server_hello, .edit = set(.renegotiation_info, "\x01\x00"), .alert = .handshake_failure },
    .{ .name = "1.2 hello without uncompressed points", .setup = tls12, .from = .server, .kind = .server_hello, .edit = set(.ec_point_formats, "\x01\x01"), .alert = .illegal_parameter },
    .{ .name = "1.2 resumption that lost the extended secret", .setup = .{ .version = .tls1_2, .resumed = true }, .from = .server, .kind = .server_hello, .edit = remove(.extended_master_secret), .alert = .handshake_failure },
    .{ .name = "1.2 hello echoing a session id for nothing", .setup = .{ .version = .tls1_2, .range = true }, .from = .server, .kind = .server_hello, .edit = .{ .flip = 4 + 34 }, .alert = .decode_error },
    .{ .name = "1.2 missing certificate", .setup = tls12, .from = .server, .kind = .certificate, .edit = .drop, .alert = .unexpected_message },
    .{ .name = "1.2 empty certificate list", .setup = tls12, .from = .server, .kind = .certificate, .edit = .{ .replace = "\x0b\x00\x00\x03\x00\x00\x00" }, .alert = .decode_error },
    .{ .name = "1.2 missing key exchange", .setup = tls12, .from = .server, .kind = .server_key_exchange, .edit = .drop, .alert = .unexpected_message },
    .{ .name = "1.2 explicit curve", .setup = tls12, .from = .server, .kind = .server_key_exchange, .edit = .{ .patch = .{ .offset = 4, .bytes = "\x01" } }, .alert = .illegal_parameter },
    .{ .name = "1.2 group nobody offered", .setup = tls12, .from = .server, .kind = .server_key_exchange, .edit = .{ .patch = .{ .offset = 5, .bytes = "\x00\x18" } }, .alert = .illegal_parameter },
    .{ .name = "1.2 hybrid group", .setup = tls12, .from = .server, .kind = .server_key_exchange, .edit = .{ .patch = .{ .offset = 5, .bytes = "\x11\xec" } }, .alert = .illegal_parameter },
    .{ .name = "1.2 changed share", .setup = tls12, .from = .server, .kind = .server_key_exchange, .edit = .{ .flip = 12 }, .alert = .decrypt_error },
    .{ .name = "1.2 scheme nobody offered", .setup = tls12, .from = .server, .kind = .server_key_exchange, .edit = .{ .patch = .{ .offset = 4 + 4 + 32, .bytes = "\x02\x03" } }, .alert = .illegal_parameter },
    .{ .name = "1.2 hello done with a body", .setup = tls12, .from = .server, .kind = .server_hello_done, .edit = .{ .trailing = "x" }, .alert = .decode_error },
    .{ .name = "1.2 message glued to hello done", .setup = tls12, .from = .server, .kind = .server_hello_done, .edit = .duplicate, .alert = .unexpected_message },
    .{ .name = "1.2 ticket in place of finished", .setup = tls12, .from = .server, .kind = .new_session_ticket, .edit = .duplicate, .alert = .unexpected_message },
    .{ .name = "1.2 promised ticket missing", .setup = tls12, .from = .server, .kind = .new_session_ticket, .edit = .drop, .alert = .unexpected_message },
    .{ .name = "1.2 changed finished", .setup = tls12, .from = .server, .kind = .finished, .edit = .{ .flip = 8 }, .alert = .decrypt_error },
    .{ .name = "1.2 message glued to finished", .setup = tls12, .from = .server, .kind = .finished, .edit = .{ .append = "\x00\x00\x00\x00" }, .alert = .unexpected_message },
};

fn zeros(comptime count: usize) *const [count]u8 {
    return comptime &@as([count]u8, @splat(0));
}

const from_client = [_]Case{
    .{ .name = "hello with a duplicate extension", .from = .client, .kind = .client_hello, .edit = twice(.supported_groups), .alert = .decode_error },
    .{ .name = "hello with trailing bytes", .from = .client, .kind = .client_hello, .edit = .{ .trailing = "\x00" }, .alert = .decode_error },
    .{ .name = "hello without groups", .from = .client, .kind = .client_hello, .edit = remove(.supported_groups), .alert = .missing_extension },
    .{ .name = "hello without shares", .from = .client, .kind = .client_hello, .edit = remove(.key_share), .alert = .missing_extension },
    .{ .name = "hello without schemes", .from = .client, .kind = .client_hello, .edit = remove(.signature_algorithms), .alert = .missing_extension },
    .{ .name = "hello without a known version", .from = .client, .kind = .client_hello, .edit = set(.supported_versions, "\x02\x03\x05"), .alert = .protocol_version },
    .{ .name = "hello with a share outside its groups", .from = .client, .kind = .client_hello, .edit = set(.key_share, "\x00\x05\x00\x17\x00\x01\x04"), .alert = .illegal_parameter },
    .{ .name = "hello with a short share", .from = .client, .kind = .client_hello, .edit = set(.key_share, "\x00\x05\x00\x1d\x00\x01\x04"), .alert = .illegal_parameter },
    .{ .name = "hello with a cookie nobody sent", .from = .client, .kind = .client_hello, .edit = set(.cookie, "\x00\x01x"), .alert = .illegal_parameter },
    .{ .name = "hello with QUIC parameters over TCP", .from = .client, .kind = .client_hello, .edit = set(.quic_transport_parameters, ""), .alert = .unsupported_extension },
    .{ .name = "hello with an extension after the key", .setup = .{ .resumed = true }, .from = .client, .kind = .client_hello, .edit = set(@fromBackingInt(0x1234), ""), .alert = .illegal_parameter },
    .{ .name = "key without exchange modes", .setup = .{ .resumed = true }, .from = .client, .kind = .client_hello, .edit = remove(.psk_key_exchange_modes), .alert = .missing_extension },
    .{ .name = "changed hello under a binder", .setup = .{ .resumed = true }, .from = .client, .kind = .client_hello, .edit = .{ .flip = random_offset }, .alert = .decrypt_error },
    .{ .name = "message glued to the hello", .from = .client, .kind = .client_hello, .edit = .duplicate, .alert = .unexpected_message },
    .{ .name = "finished in place of the hello", .from = .client, .kind = .client_hello, .edit = .{ .replace = empty_finished }, .alert = .unexpected_message },

    .{ .name = "second hello with another random", .setup = .{ .retry = true }, .from = .client, .kind = .client_hello, .skip = 1, .edit = .{ .flip = random_offset }, .alert = .illegal_parameter },
    .{ .name = "second hello with another name", .setup = .{ .retry = true }, .from = .client, .kind = .client_hello, .skip = 1, .edit = set(.server_name, "\x00\x04\x00\x00\x01x"), .alert = .illegal_parameter },
    .{ .name = "second hello without the name", .setup = .{ .retry = true }, .from = .client, .kind = .client_hello, .skip = 1, .edit = remove(.server_name), .alert = .illegal_parameter },
    .{ .name = "second hello with a new extension", .setup = .{ .retry = true }, .from = .client, .kind = .client_hello, .skip = 1, .edit = set(@fromBackingInt(0x1234), ""), .alert = .illegal_parameter },
    .{ .name = "second hello without its last extension", .setup = .{ .retry = true }, .from = .client, .kind = .client_hello, .skip = 1, .edit = remove(.psk_key_exchange_modes), .alert = .illegal_parameter },
    .{ .name = "second hello with the old share", .setup = .{ .retry = true }, .from = .client, .kind = .client_hello, .skip = 1, .edit = set(.key_share, "\x00\x05\x00\x17\x00\x01\x04"), .alert = .illegal_parameter },

    .{ .name = "missing client certificate", .setup = .{ .mutual = true }, .from = .client, .kind = .certificate, .edit = .drop, .alert = .unexpected_message },
    .{ .name = "empty client certificate", .setup = .{ .mutual = true }, .from = .client, .kind = .certificate, .edit = .{ .replace = "\x0b\x00\x00\x04\x00\x00\x00\x00" }, .alert = .certificate_required },
    .{ .name = "client certificate without proof", .setup = .{ .mutual = true }, .from = .client, .kind = .certificate_verify, .edit = .drop, .alert = .unexpected_message },
    .{ .name = "changed client signature", .setup = .{ .mutual = true }, .from = .client, .kind = .certificate_verify, .edit = .{ .flip = 20 }, .alert = .decrypt_error },
    .{ .name = "certificate nobody asked for", .from = .client, .kind = .finished, .edit = .{ .insert = "\x0b\x00\x00\x04\x00\x00\x00\x00" }, .alert = .unexpected_message },
    .{ .name = "end of early data nobody accepted", .from = .client, .kind = .finished, .edit = .{ .insert = "\x05\x00\x00\x00" }, .alert = .unexpected_message },
    .{ .name = "changed client finished", .from = .client, .kind = .finished, .edit = .{ .flip = 30 }, .alert = .decrypt_error },
    .{ .name = "message glued to the client finished", .from = .client, .kind = .finished, .edit = .{ .append = "\x18\x00\x00\x01\x00" }, .alert = .unexpected_message },

    .{ .name = "hello with compression", .from = .client, .kind = .client_hello, .edit = .{ .flip = 4 + 34 + 33 + 8 + 1 }, .alert = .illegal_parameter },
    .{ .name = "hello with compression methods besides null", .from = .client, .kind = .client_hello, .edit = .{ .patch = .{ .offset = 4 + 34 + 33, .bytes = "\x00\x04\x13\x01\x13\x02\x03\x00\x01\x02" } }, .alert = .illegal_parameter },
    .{ .name = "second hello with another legacy version", .setup = .{ .retry = true }, .from = .client, .kind = .client_hello, .skip = 1, .edit = .{ .patch = .{ .offset = 4, .bytes = "\x03\x02" } }, .alert = .illegal_parameter },
    .{ .name = "second hello with another session id", .setup = .{ .retry = true }, .from = .client, .kind = .client_hello, .skip = 1, .edit = .{ .flip = 4 + 34 + 1 }, .alert = .illegal_parameter },
    .{ .name = "second hello with other suites", .setup = .{ .retry = true }, .from = .client, .kind = .client_hello, .skip = 1, .edit = .{ .patch = .{ .offset = 4 + 34 + 33 + 2 + 4, .bytes = "\x13\x04" } }, .alert = .illegal_parameter },
    .{ .name = "second hello with a new key", .setup = .{ .retry = true }, .from = .client, .kind = .client_hello, .skip = 1, .edit = set(.pre_shared_key, foreign_key), .alert = .illegal_parameter },
    .{ .name = "second hello without a share", .setup = .{ .retry = true }, .from = .client, .kind = .client_hello, .skip = 1, .edit = remove(.key_share), .alert = .missing_extension },
    .{ .name = "second hello with two shares", .setup = .{ .retry = true }, .from = .client, .kind = .client_hello, .skip = 1, .edit = set(.key_share, "\x00\x29\x00\x1d\x00\x20\x09" ++ zeros(31) ++ "\x00\x17\x00\x01\x04"), .alert = .illegal_parameter },

    .{ .name = "1.2 hello without null compression", .setup = tls12, .from = .client, .kind = .client_hello, .edit = .{ .flip = 4 + 34 + 1 + 2 + 12 + 1 }, .alert = .illegal_parameter },
    .{ .name = "1.2 hello with QUIC parameters", .setup = tls12, .from = .client, .kind = .client_hello, .edit = set(.quic_transport_parameters, ""), .alert = .unsupported_extension },
    .{ .name = "1.2 hello without groups", .setup = tls12, .from = .client, .kind = .client_hello, .edit = remove(.supported_groups), .alert = .handshake_failure },
    .{ .name = "1.2 key exchange under another name", .setup = tls12, .from = .client, .kind = .client_key_exchange, .edit = .{ .patch = .{ .offset = 0, .bytes = "\x0f" } }, .alert = .unexpected_message },
    .{ .name = "1.2 message before ChangeCipherSpec", .setup = tls12, .from = .client, .kind = .client_key_exchange, .edit = .duplicate, .alert = .unexpected_message },
    .{ .name = "1.2 start of a message before ChangeCipherSpec", .setup = tls12, .from = .client, .kind = .client_key_exchange, .edit = .{ .append = "\x14\x00" }, .alert = .unexpected_message },
    .{ .name = "1.2 certificate verify under another name", .setup = .{ .version = .tls1_2, .mutual = true }, .from = .client, .kind = .certificate_verify, .edit = .{ .patch = .{ .offset = 0, .bytes = "\x10" } }, .alert = .unexpected_message },
    .{ .name = "1.2 empty client finished", .setup = tls12, .from = .client, .kind = .finished, .edit = .{ .replace = empty_finished }, .alert = .decrypt_error },
    .{ .name = "longer client finished", .from = .client, .kind = .finished, .edit = .{ .trailing = "\x00" }, .alert = .decrypt_error },
    .{ .name = "1.2 message glued to the client finished", .setup = tls12, .from = .client, .kind = .finished, .edit = .{ .append = "\x00\x00\x00\x00" }, .on_path = true, .alert = .unexpected_message },
    .{ .name = "1.2 hello without uncompressed points", .setup = tls12, .from = .client, .kind = .client_hello, .edit = set(.ec_point_formats, "\x01\x01"), .alert = .illegal_parameter },
    .{ .name = "1.2 hello with old renegotiation data", .setup = tls12, .from = .client, .kind = .client_hello, .edit = set(.renegotiation_info, "\x01\x00"), .alert = .handshake_failure },
    .{ .name = "1.2 hello without schemes", .setup = tls12, .from = .client, .kind = .client_hello, .edit = remove(.signature_algorithms), .alert = .handshake_failure },
    .{ .name = "1.2 resumption that lost the extended secret", .setup = .{ .version = .tls1_2, .resumed = true }, .from = .client, .kind = .client_hello, .edit = remove(.extended_master_secret), .alert = .handshake_failure },
    .{ .name = "1.2 missing key exchange", .setup = tls12, .from = .client, .kind = .client_key_exchange, .edit = .drop, .alert = .unexpected_message },
    .{ .name = "1.2 empty share", .setup = tls12, .from = .client, .kind = .client_key_exchange, .edit = .{ .replace = "\x10\x00\x00\x01\x00" }, .alert = .decode_error },
    .{ .name = "1.2 all-zero share", .setup = tls12, .from = .client, .kind = .client_key_exchange, .edit = .{ .replace = "\x10\x00\x00\x21\x20" ++ zeros(32) }, .alert = .illegal_parameter },
    .{ .name = "1.2 empty client certificate", .setup = .{ .version = .tls1_2, .mutual = true }, .from = .client, .kind = .certificate, .edit = .{ .replace = "\x0b\x00\x00\x03\x00\x00\x00" }, .alert = .handshake_failure },
    .{ .name = "1.2 client certificate without proof", .setup = .{ .version = .tls1_2, .mutual = true }, .from = .client, .kind = .certificate_verify, .edit = .drop, .alert = .unexpected_message },
    .{ .name = "1.2 changed client signature", .setup = .{ .version = .tls1_2, .mutual = true }, .from = .client, .kind = .certificate_verify, .edit = .{ .flip = 20 }, .alert = .decrypt_error },
    .{ .name = "1.2 changed client finished", .setup = tls12, .from = .client, .kind = .finished, .edit = .{ .flip = 8 }, .alert = .decrypt_error },
};

test "a server that breaks the rules gets the exact alert" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    for (from_server) |case| try runCase(case, id);
}

test "a client that breaks the rules gets the exact alert" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    for (from_client) |case| try runCase(case, id);
}

test "a retry with a cookie alone is answered with the cookie and the same share" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const p = try Pair.create(id);
    defer p.destroy();
    try p.start();
    _ = try p.client.handshake();
    const share = (try messages.ClientHello.parse(p.client.output()[9..])).key_shares.?.find(.x25519).?[0..32].*;
    p.client.outputConsume(p.client.output().len);
    var hello = "\x02\x00\x00\x00\x03\x03".* ++ messages.hello_retry_random ++ [_]u8{32} ++ p.client.hs.?.session_id_bytes ++
        "\x13\x01\x00\x00\x0f\x00\x2b\x00\x02\x03\x04\x00\x2c\x00\x05\x00\x03abc".*;
    hello[3] = @intCast(hello.len - 4);
    try p.server.queueRecord(.handshake, &hello);
    try expect(p.move(&p.server, &p.client));
    _ = try p.client.handshake();
    const out = p.client.output();
    try std.testing.expectEqualSlices(u8, &.{ 20, 3, 3, 0, 1, 1 }, out[0..6]);
    const second = try messages.ClientHello.parse(out[6 + 9 ..]);
    try std.testing.expectEqualStrings("abc", second.cookie.?);
    try std.testing.expectEqualSlices(u8, &share, second.key_shares.?.find(.x25519).?);
}

test "the downgrade marker is written by the server and stops the client" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const p = try Pair.create(id);
    defer p.destroy();
    p.client_config.min_version = .tls1_2;
    p.server_config.min_version = .tls1_2;
    // An attacker hides TLS 1.3 from the server.
    var script: Script = .{ .kind = .client_hello, .edit = remove(.supported_versions) };
    const tamper = script.tamper(true);
    try p.start();
    p.client.tamper = &tamper;
    const out = p.run();
    try expectEqual(@as(?Error, error.Downgrade), out.client);
    try expectEqual(@as(?Alert, .illegal_parameter), p.client.info().alert_sent);
    // The older marker counts as well.
    var older: Script = .{ .kind = .server_hello, .edit = .{ .patch = .{ .offset = random_offset + 24, .bytes = &messages.downgrade_tls11 } } };
    const patch = older.tamper(false);
    script.hits = 0;
    try p.start();
    p.client.tamper = &tamper;
    p.server.tamper = &patch;
    try expectEqual(@as(?Error, error.Downgrade), p.run().client);
    older.edit.patch.bytes = &messages.downgrade_jdk11;
    older.hits = 0;
    script.hits = 0;
    try p.start();
    p.client.tamper = &tamper;
    p.server.tamper = &patch;
    try expectEqual(@as(?Error, error.Downgrade), p.run().client);
    // A server that never had TLS 1.3 writes no marker.
    p.server_config.max_version = .tls1_2;
    try p.connect();
    try expect(!std.mem.eql(u8, p.client.server_random[24..], &messages.downgrade_tls12));
}

test "the fallback signal is refused by a server that could do better" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    for ([_]bool{ false, true }) |newer| {
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(.tls1_2);
        if (newer) p.server_config.max_version = .tls1_3;
        // Overwrites the last suite of the list.
        var script: Script = .{ .kind = .client_hello, .edit = .{ .patch = .{ .offset = 4 + 34 + 1 + 2 + 10, .bytes = "\x56\x00" } } };
        const tamper = script.tamper(false);
        try p.start();
        p.client.tamper = &tamper;
        const out = p.run();
        try expectEqual(if (newer) @as(?Error, error.InappropriateFallback) else null, out.server);
        try expectEqual(!newer, p.client.info().handshake_complete);
    }
}

test "the fallback signal wins over a version that is too old" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const p = try Pair.create(id);
    defer p.destroy();
    p.setVersion(.tls1_2);
    p.server_config.min_version = .tls1_3;
    p.server_config.max_version = .tls1_3;
    for ([_]bool{ true, false }) |signalled| {
        var script: Script = .{ .kind = .client_hello, .edit = .{ .patch = .{ .offset = 4 + 34 + 1 + 2 + 10, .bytes = "\x56\x00" } } };
        const tamper = script.tamper(false);
        try p.start();
        if (signalled) p.client.tamper = &tamper;
        try expectEqual(@as(?Error, if (signalled) error.InappropriateFallback else error.ProtocolVersion), p.run().server);
    }
}

test "a valid signature with a scheme that was not offered is refused" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    for (both_versions) |version| {
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(version);
        p.client_config.verify_schemes = &.{.ecdsa_secp256r1_sha256};
        // The server is told that Ed25519 is fine.
        var script: Script = .{ .kind = .client_hello, .edit = set(.signature_algorithms, "\x00\x02\x08\x07") };
        const tamper = script.tamper(false);
        try p.start();
        p.client.tamper = &tamper;
        try expectEqual(@as(?Error, error.WrongSignatureScheme), p.run().client);
        try expect(!p.client.info().handshake_complete);
    }
}

test "a TLS 1.2 suite must fit the kind of key that signs" {
    const id = try Identity.create(.p256, "server");
    defer id.destroy();
    const p = try Pair.create(id);
    defer p.destroy();
    p.setVersion(.tls1_2);
    p.client_config.tls12_suites = &.{ .ecdhe_ecdsa_aes_128_gcm_sha256, .ecdhe_rsa_aes_128_gcm_sha256 };
    p.server_config.tls12_suites = &.{.ecdhe_ecdsa_aes_128_gcm_sha256};
    // Both suites make the same keys, and the server hashes what it sends, so
    // nothing but the name of the suite is wrong.
    for ([_][]const u8{ "\xc0\x2b", "\xc0\x2f" }, [_]?Error{ null, error.WrongSignatureScheme }) |suite, want| {
        var script: Script = .{ .kind = .server_hello, .edit = .{ .patch = .{ .offset = 4 + 34 + 1, .bytes = suite } } };
        const tamper = script.tamper(false);
        try p.start();
        p.server.tamper = &tamper;
        const out = p.run();
        try expectEqual(want, out.client);
        try expectEqual(@as(usize, 1), script.hits);
        try expectEqual(want == null, p.client.info().handshake_complete);
        if (want != null) try expectEqual(@as(?Alert, .illegal_parameter), p.client.info().alert_sent);
    }
}

test "record versions of the first hello, and tolerated oddities" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    for ([_]u8{ 0, 1, 2, 3, 4, 0xff }) |minor| {
        const p = try Pair.create(id);
        defer p.destroy();
        try p.start();
        _ = try p.client.handshake();
        try expectEqual(@as(u8, 1), p.client.out.items[2]);
        p.client.out.items[2] = minor;
        const out = p.run();
        try expectEqual(@as(?Error, null), out.server);
        try expectEqual(@as(?Error, null), out.client);
    }
    const Odd = struct { version: types.ProtocolVersion, kind: types.HandshakeType, edit: Edit };
    const cases = [_]Odd{
        // Early data without a key: skipped like any other.
        .{ .version = .tls1_3, .kind = .client_hello, .edit = set(.early_data, "") },
        .{ .version = .tls1_2, .kind = .server_hello, .edit = set(.supported_groups, "\x00\x02\x00\x1d") },
    };
    for (cases) |case| {
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(case.version);
        var script: Script = .{ .kind = case.kind, .edit = case.edit };
        const tamper = script.tamper(false);
        try p.start();
        (if (case.kind == .client_hello) &p.client else &p.server).tamper = &tamper;
        const out = p.run();
        try expectEqual(@as(?Error, null), out.server);
        try expectEqual(@as(?Error, null), out.client);
        try expectEqual(@as(usize, 1), script.hits);
    }
}

test "no hello has a length that old middleboxes hang on" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const p = try Pair.create(id);
    defer p.destroy();
    var session = try (try p.obtainSession()).clone(gpa);
    defer session.free(gpa);
    p.client_config.min_version = .tls1_2;
    const name: [255]u8 = @splat('a');
    var padded: usize = 0;
    for ([_]bool{ false, true }) |with_session| for (1..name.len + 1) |length| {
        p.client_config.server_name = name[0..length];
        if (with_session) {
            gpa.free(session.server_name);
            session.server_name = &.{};
            session.server_name = try gpa.dupe(u8, name[0..length]);
            p.client_config.session = &session;
        }
        try p.start();
        _ = try p.client.handshake();
        const size = p.client.output().len - types.limits.record_header;
        try expect(size < 256 or size >= 512);
        if (size == 512) padded += 1;
    };
    try expect(padded > 100);
}

test "key updates without end cost no memory" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const p = try Pair.create(id);
    defer p.destroy();
    try stopAt(p, .connected);
    for (0..100) |_| {
        for (0..types.limits.key_updates_max) |_| {
            try p.client.requestKeyUpdate(true);
            _ = p.move(&p.client, &p.server);
            try step(&p.server);
            try expect(p.server.out.items.len < 64);
        }
        // Data in between is what makes so many of them legitimate.
        try p.exchange(&p.client, &p.server, "in step");
    }
    for (0..types.limits.key_updates_max + 1) |i| {
        try p.client.requestKeyUpdate(false);
        _ = p.move(&p.client, &p.server);
        const last = i == types.limits.key_updates_max;
        if (last) try expectError(error.TooManyKeyUpdates, step(&p.server)) else try step(&p.server);
    }
}

test "a HelloRequest during the handshake is refused" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    for ([_]types.HandshakeType{ .server_hello, .certificate, .server_key_exchange, .server_hello_done, .new_session_ticket, .finished }) |kind| {
        try runCase(.{ .name = @tagName(kind), .setup = tls12, .from = .server, .kind = kind, .edit = .{ .insert = "\x00\x00\x00\x00" }, .alert = .unexpected_message }, id);
    }
}

test "a key may leave the second hello only when it no longer fits" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    for ([_]bool{ true, false }) |usable| {
        const p = try Pair.create(id);
        defer p.destroy();
        var session = try (try p.obtainSession()).clone(gpa);
        defer session.free(gpa);
        p.client_config.session = &session;
        p.client_config.groups = &.{ .secp256r1, .x25519 };
        if (!usable) p.server_config.session_context = "changed";
        var script: Script = .{ .kind = .client_hello, .skip = 1, .edit = remove(.pre_shared_key) };
        const tamper = script.tamper(false);
        try p.start();
        p.client.tamper = &tamper;
        const out = p.run();
        try expectEqual(if (usable) @as(?Error, error.InconsistentClientHello) else null, out.server);
        try expectEqual(!usable, p.server.info().handshake_complete);
        try expect(!p.server.info().resumed);
    }
}

test "an Encrypted ClientHello that the server ignores may change after a retry" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    for ([_]types.ExtensionType{ .encrypted_client_hello, @fromBackingInt(0xfe0e) }) |kind| {
        const p = try Pair.create(id);
        defer p.destroy();
        p.client_config.groups = &.{ .secp256r1, .x25519 };
        var first: Script = .{ .kind = .client_hello, .edit = set(kind, "one payload") };
        var second: Script = .{ .kind = .client_hello, .skip = 1, .edit = set(kind, "another") };
        var chain: Chain = .{ .first = first.tamper(false), .second = second.tamper(false) };
        const tamper = chain.tamper();
        try p.start();
        p.client.tamper = &tamper;
        const out = p.run();
        const may_change = kind == .encrypted_client_hello;
        try expectEqual(if (may_change) null else @as(?Error, error.InconsistentClientHello), out.server);
        try expectEqual(may_change, p.server.info().handshake_complete);
        try expect(p.server.info().used_hello_retry_request);
    }
}

test "a session whose suite is no longer offered is not resumed" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    for (both_versions) |version| for ([_]bool{ false, true }) |offered| {
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(version);
        p.client_config.tls13_suites = &.{.chacha20_poly1305_sha256};
        p.client_config.tls12_suites = &.{.ecdhe_ecdsa_chacha20_poly1305_sha256};
        var session = try (try p.obtainSession()).clone(gpa);
        defer session.free(gpa);
        p.client_config.session = &session;
        const modern = version == .tls1_3;
        const other = if (modern) "\x13\x01" else "\xc0\x2b";
        var script: Script = .{ .kind = .client_hello, .edit = .{ .patch = .{ .offset = 4 + 34 + 33 + 2, .bytes = other } } };
        const tamper = script.tamper(false);
        try p.start();
        if (!offered) p.client.tamper = &tamper;
        _ = try p.client.handshake();
        try expect(p.move(&p.client, &p.server));
        // The binder does not cover the changed list, so a server that looked
        // at the key at all would fail here.
        _ = try p.server.handshake();
        try expectEqual(offered, p.server.hs.?.resumed);
    };
}

test "a second hello may not swap one extension for another" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const p = try Pair.create(id);
    defer p.destroy();
    p.client_config.groups = &.{ .secp256r1, .x25519 };
    // Same place among the fixed ones and same body, but another name.
    var gone: Script = .{ .kind = .client_hello, .skip = 1, .edit = remove(.psk_key_exchange_modes) };
    var added: Script = .{ .kind = .client_hello, .skip = 1, .edit = set(@fromBackingInt(0x1234), "\x01\x01") };
    var chain: Chain = .{ .first = gone.tamper(false), .second = added.tamper(false) };
    const tamper = chain.tamper();
    try p.start();
    p.client.tamper = &tamper;
    try expectEqual(@as(?Error, error.InconsistentClientHello), p.run().server);
}

test "a second hello may move its extensions and drop status_request_v2" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    for ([_]bool{ false, true }) |kept| {
        const p = try Pair.create(id);
        defer p.destroy();
        p.client_config.groups = &.{ .secp256r1, .x25519 };
        var before: Script = .{ .kind = .client_hello, .edit = set(.status_request_v2, if (kept) "a" else "") };
        var gone: Script = .{ .kind = .client_hello, .skip = 1, .edit = remove(.psk_key_exchange_modes) };
        var moved: Script = .{ .kind = .client_hello, .skip = 1, .edit = set(.psk_key_exchange_modes, "\x01\x01") };
        var other: Script = .{ .kind = .client_hello, .skip = 1, .edit = set(.status_request_v2, "b") };
        var last: Chain = .{ .first = moved.tamper(false), .second = other.tamper(false) };
        var rest: Chain = .{ .first = gone.tamper(false), .second = if (kept) last.tamper() else moved.tamper(false) };
        var chain: Chain = .{ .first = before.tamper(false), .second = rest.tamper() };
        const tamper = chain.tamper();
        try p.start();
        p.client.tamper = &tamper;
        try expectEqual(if (kept) @as(?Error, error.InconsistentClientHello) else null, p.run().server);
        try expectEqual(!kept, p.server.info().handshake_complete);
    }
}

test "a TLS 1.2 client honours the certificate types it is asked for" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    for ([_]u8{ 64, 1 }) |wanted| {
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(.tls1_2);
        p.server_config.client_auth = .request;
        p.client_config.credential = &id.credential;
        // Both entries of the list: ecdsa_sign, or rsa_sign.
        var script: Script = .{ .kind = .certificate_request, .edit = .{ .patch = .{ .offset = 5, .bytes = &.{ wanted, wanted } } } };
        const tamper = script.tamper(false);
        try p.start();
        p.server.tamper = &tamper;
        const out = p.run();
        try expectEqual(if (wanted == 64) null else @as(?Error, error.UnknownCertificateType), out.client);
        try expectEqual(wanted == 64, p.server.info().handshake_complete);
        try expectEqual(@as(usize, @intFromBool(wanted == 64)), p.server.info().peer_chain.len);
    }
}

test "every message cut at each length or with a flipped bit fails and never completes" {
    const id = try Identity.create(.ed25519, "s");
    defer id.destroy();
    const Target = struct { from: types.Role, kind: types.HandshakeType };
    const targets13 = [_]Target{
        .{ .from = .client, .kind = .client_hello },         .{ .from = .server, .kind = .server_hello },
        .{ .from = .server, .kind = .encrypted_extensions }, .{ .from = .server, .kind = .certificate_request },
        .{ .from = .server, .kind = .certificate },          .{ .from = .server, .kind = .certificate_verify },
        .{ .from = .server, .kind = .finished },             .{ .from = .client, .kind = .certificate },
        .{ .from = .client, .kind = .certificate_verify },   .{ .from = .client, .kind = .finished },
    };
    const targets12 = [_]Target{
        .{ .from = .client, .kind = .client_hello },        .{ .from = .server, .kind = .server_hello },
        .{ .from = .server, .kind = .certificate },         .{ .from = .server, .kind = .server_key_exchange },
        .{ .from = .server, .kind = .certificate_request }, .{ .from = .server, .kind = .server_hello_done },
        .{ .from = .client, .kind = .certificate },         .{ .from = .client, .kind = .client_key_exchange },
        .{ .from = .client, .kind = .certificate_verify },  .{ .from = .client, .kind = .finished },
        .{ .from = .server, .kind = .new_session_ticket },  .{ .from = .server, .kind = .finished },
    };
    // Debug is too slow for every offset; the release modes cover them all.
    const stride: usize = if (builtin.mode == .debug) 7 else 1;
    const p = try Pair.create(id);
    defer p.destroy();
    for (both_versions) |version| for (if (version == .tls1_3) &targets13 else @as([]const Target, &targets12)) |target| {
        for ([_]bool{ false, true }) |cut| {
            (Setup{ .version = version, .mutual = true, .alpn = true }).apply(p, id);
            var length: usize = 1;
            var offset: usize = 0;
            while (offset < length) : (offset += stride) {
                var script: Script = .{ .kind = target.kind, .edit = if (cut) .{ .truncate = offset } else .{ .flip = offset } };
                const tamper = script.tamper(true);
                try p.start();
                (if (target.from == .client) &p.client else &p.server).tamper = &tamper;
                const out = p.run();
                errdefer std.debug.print("{t} {t} {t} cut={} offset={}\n", .{ version, target.from, target.kind, cut, offset });
                try expect(script.hits != 0);
                length = script.seen_length - @as(usize, if (cut) 4 else 0);
                if (length == 0) break;
                const victim = if (target.from == .client) &p.server else &p.client;
                try expect(!victim.info().handshake_complete);
                // A flipped length may leave the victim waiting for more.
                if (cut or offset >= 4) try expect((if (target.from == .client) out.server else out.client) != null);
            }
        }
    };
}

// Records.

const Moment = enum { start, hello_sent, flight_sent, connected };

/// Stops the handshake at a moment where `victim` waits for input.
fn stopAt(p: *Pair, moment: Moment) !void {
    try p.start();
    if (moment == .start) return;
    if (moment == .connected) {
        try p.connect();
        return p.drainTickets();
    }
    _ = try p.client.handshake();
    _ = p.move(&p.client, &p.server);
    if (moment == .hello_sent) return;
    _ = try p.server.handshake();
    while (p.move(&p.server, &p.client)) _ = try p.client.handshake();
}

fn step(c: *Connection) Error!void {
    var byte: [1]u8 = undefined;
    _ = try c.read(&byte);
}

test "application data before the handshake is over is refused" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    for (both_versions) |version| {
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(version);
        // In the clear, instead of a hello.
        try p.start();
        try p.client.queueRecord(.application_data, "early");
        _ = p.move(&p.client, &p.server);
        try expectError(error.UnexpectedRecord, step(&p.server));
        try p.start();
        _ = try p.client.handshake();
        p.client.outputConsume(p.client.output().len);
        try p.server.queueRecord(.application_data, "early");
        _ = p.move(&p.server, &p.client);
        try expectError(error.DataInsteadOfHandshake, step(&p.client));
        // Under the handshake keys, just before the client's Finished.
        if (version == .tls1_3) {
            try stopAt(p, .hello_sent);
            _ = try p.server.handshake();
            const keys = p.server.hs.?.client_secret;
            p.client.writer = .initTls13(p.server.suite.?, keys.slice());
            p.client.outputConsume(p.client.output().len);
            try p.client.queueRecord(.application_data, "early");
            _ = p.move(&p.client, &p.server);
            p.server.outputConsume(p.server.output().len);
            try expectError(error.UnexpectedRecord, step(&p.server));
            try expect(!p.server.info().handshake_complete);
        }
    }
}

test "TLS 1.2 application data between ChangeCipherSpec and Finished is refused" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const p = try Pair.create(id);
    defer p.destroy();
    p.setVersion(.tls1_2);
    var script: Script = .{ .kind = .finished, .edit = .drop };
    const tamper = script.tamper(false);
    try p.start();
    p.client.tamper = &tamper;
    _ = p.run();
    try expect(!p.server.info().handshake_complete);
    try p.client.queueRecord(.application_data, "early");
    _ = p.move(&p.client, &p.server);
    try expectError(error.UnexpectedRecord, step(&p.server));
}

test "ChangeCipherSpec is dropped or refused by place, count and content" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const Case2 = struct { version: types.ProtocolVersion, moment: Moment, to: types.Role, body: []const u8 = "\x01", count: usize = 1, want: ?Error };
    const cases = [_]Case2{
        .{ .version = .tls1_3, .moment = .start, .to = .server, .want = error.UnexpectedRecord },
        .{ .version = .tls1_3, .moment = .hello_sent, .to = .client, .want = null },
        .{ .version = .tls1_3, .moment = .hello_sent, .to = .client, .body = "\x02", .want = error.UnexpectedRecord },
        .{ .version = .tls1_3, .moment = .hello_sent, .to = .client, .body = "\x01\x01", .want = error.UnexpectedRecord },
        .{ .version = .tls1_3, .moment = .hello_sent, .to = .client, .body = "", .want = error.UnexpectedRecord },
        .{ .version = .tls1_3, .moment = .hello_sent, .to = .client, .count = 33, .want = error.TooManyEmptyRecords },
        .{ .version = .tls1_3, .moment = .connected, .to = .client, .want = error.UnexpectedRecord },
        .{ .version = .tls1_3, .moment = .connected, .to = .server, .want = error.UnexpectedRecord },
        .{ .version = .tls1_2, .moment = .start, .to = .server, .want = error.UnexpectedRecord },
        .{ .version = .tls1_2, .moment = .hello_sent, .to = .client, .want = error.UnexpectedRecord },
        .{ .version = .tls1_2, .moment = .hello_sent, .to = .server, .want = error.UnexpectedRecord },
    };
    for (cases) |case| {
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(case.version);
        try stopAt(p, case.moment);
        const victim = if (case.to == .client) &p.client else &p.server;
        if (case.moment == .hello_sent and case.to == .server) _ = try p.server.handshake();
        victim.outputConsume(victim.output().len);
        var record: [16]u8 = undefined;
        record[0..5].* = .{ 20, 3, 3, 0, @intCast(case.body.len) };
        @memcpy(record[5..][0..case.body.len], case.body);
        var got: ?Error = null;
        for (0..case.count) |_| {
            _ = victim.feed(record[0 .. 5 + case.body.len]);
            step(victim) catch |err| {
                got = err;
            };
        }
        try expectEqual(case.want, got);
    }
}

test "floods of empty records and warnings end the connection" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const Flood = enum { empty, warning };
    for (both_versions) |version| for (std.enums.values(Flood)) |flood| {
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(version);
        try stopAt(p, .connected);
        const limit: usize = switch (flood) {
            .empty => types.limits.empty_records_max,
            .warning => types.limits.warning_alerts_max,
        };
        for (0..2) |_| {
            // Real data in between resets the count.
            for (0..limit) |_| try sendFlood(p, flood);
            try p.exchange(&p.client, &p.server, "data");
        }
        for (0..limit) |_| try sendFlood(p, flood);
        try expectError(if (flood == .empty) error.TooManyEmptyRecords else error.TooManyWarningAlerts, sendFlood(p, flood));
        try expectEqual(@as(?Alert, .unexpected_message), p.server.info().alert_sent);
    };
}

fn sendFlood(p: *Pair, flood: anytype) Error!void {
    switch (flood) {
        .empty => try p.client.queueRecord(.application_data, ""),
        .warning => try p.client.queueRecord(.alert, &.{ 1, 90 }),
    }
    _ = p.move(&p.client, &p.server);
    try step(&p.server);
}

test "alerts are read strictly" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const Case3 = struct { version: types.ProtocolVersion, body: []const u8, want: ?Error };
    const cases = [_]Case3{
        .{ .version = .tls1_3, .body = &.{ 1, 100 }, .want = error.BadAlert },
        .{ .version = .tls1_2, .body = &.{ 1, 100 }, .want = null },
        .{ .version = .tls1_3, .body = &.{ 2, 40 }, .want = error.PeerAlert },
        .{ .version = .tls1_3, .body = &.{ 3, 40 }, .want = error.UnknownAlertLevel },
        .{ .version = .tls1_3, .body = &.{2}, .want = error.BadAlert },
        .{ .version = .tls1_2, .body = &.{ 1, 0, 1, 0 }, .want = error.BadAlert },
    };
    for (cases) |case| {
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(case.version);
        try stopAt(p, .connected);
        try p.client.queueRecord(.alert, case.body);
        _ = p.move(&p.client, &p.server);
        if (case.want) |err| try expectError(err, step(&p.server)) else try step(&p.server);
    }
}

test "messages after the handshake: only what the version allows" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const Case4 = struct { version: types.ProtocolVersion, from: types.Role, content: []const u8, want: Error };
    const cases = [_]Case4{
        .{ .version = .tls1_2, .from = .server, .content = "\x00\x00\x00\x00", .want = error.NoRenegotiation },
        .{ .version = .tls1_2, .from = .server, .content = "\x00\x00\x00\x01x", .want = error.DecodeError },
        .{ .version = .tls1_2, .from = .client, .content = "\x01\x00\x00\x00", .want = error.NoRenegotiation },
        .{ .version = .tls1_2, .from = .client, .content = "\x18\x00\x00\x01\x00", .want = error.UnexpectedMessage },
        .{ .version = .tls1_3, .from = .client, .content = "\x01\x00\x00\x00", .want = error.UnexpectedMessage },
        .{ .version = .tls1_3, .from = .client, .content = "\x04\x00\x00\x00", .want = error.UnexpectedMessage },
        .{ .version = .tls1_3, .from = .server, .content = "\x00\x00\x00\x00", .want = error.UnexpectedMessage },
        .{ .version = .tls1_3, .from = .server, .content = "\x04\x00\x00\x00", .want = error.DecodeError },
        .{ .version = .tls1_3, .from = .server, .content = "\x0d\x00\x00\x03\x00\x00\x00", .want = error.UnexpectedMessage },
        .{ .version = .tls1_3, .from = .client, .content = "\x18\x00\x00\x01\x02", .want = error.IllegalParameter },
        .{ .version = .tls1_3, .from = .client, .content = "\x18\x00\x00\x00", .want = error.DecodeError },
        // Bytes after a KeyUpdate would be under the wrong key.
        .{ .version = .tls1_3, .from = .client, .content = "\x18\x00\x00\x01\x00\x18", .want = error.ExcessHandshakeData },
    };
    for (cases) |case| {
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(case.version);
        try stopAt(p, .connected);
        const liar = if (case.from == .client) &p.client else &p.server;
        const victim = if (case.from == .client) &p.server else &p.client;
        try liar.queueRecord(.handshake, case.content);
        _ = p.move(liar, victim);
        try expectError(case.want, step(victim));
        try expectEqual(types.alertFor(case.want), victim.info().alert_sent);
    }
}

test "data inside a split handshake message is refused" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const p = try Pair.create(id);
    defer p.destroy();
    try stopAt(p, .connected);
    try p.client.queueRecord(.handshake, "\x18\x00");
    try p.client.queueRecord(.application_data, "x");
    while (p.move(&p.client, &p.server)) step(&p.server) catch |err| {
        try expectEqual(@as(Error, error.UnexpectedRecord), err);
        return;
    };
    return error.TestExpectedError;
}

test "a changed record is bad_record_mac" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    for (both_versions) |version| {
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(version);
        try stopAt(p, .connected);
        _ = try p.client.write("data");
        p.client.out.items[p.client.out.items.len - 1] ^= 1;
        _ = p.move(&p.client, &p.server);
        try expectError(error.BadRecordMac, step(&p.server));
        try expectEqual(@as(?Alert, .bad_record_mac), p.server.info().alert_sent);
    }
}

test "refused early data is skipped, up to a limit" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const Volume = struct { records: usize, size: usize, fine: bool };
    const volumes = [_]Volume{
        .{ .records = 0, .size = 0, .fine = true },
        .{ .records = 3, .size = 1000, .fine = true },
        .{ .records = 2, .size = 12_000, .fine = false },
    };
    for ([_]bool{ false, true }) |retry| for (volumes) |volume| {
        const p = try Pair.create(id);
        defer p.destroy();
        var session = try (try p.obtainSession()).clone(gpa);
        defer session.free(gpa);
        // Offer the extension by hand, with a ticket the server cannot open,
        // so that no binder has to be made for it.
        if (retry) p.client_config.groups = &.{ .secp256r1, .x25519 };
        try p.start();
        var early: Script = .{ .kind = .client_hello, .edit = set(.early_data, "") };
        const with_early = early.tamper(false);
        var key: Script = .{ .kind = .client_hello, .edit = set(.pre_shared_key, foreign_key) };
        var chain: Chain = .{ .first = with_early, .second = key.tamper(false) };
        const both = chain.tamper();
        p.client.tamper = &both;
        _ = try p.client.handshake();
        try expect(p.move(&p.client, &p.server));
        const junk = try gpa.alloc(u8, 5 + volume.size);
        defer gpa.free(junk);
        @memset(junk, 0xab);
        junk[0..3].* = .{ 23, 3, 3 };
        std.mem.writeInt(u16, junk[3..5], @intCast(volume.size), .big);
        var failure: ?Error = null;
        _ = try p.server.handshake();
        // The answer reaches the client only after the early data has left.
        const answer = try gpa.dupe(u8, p.server.output());
        defer gpa.free(answer);
        p.server.outputConsume(answer.len);
        for (0..volume.records) |_| {
            _ = p.server.feed(junk);
            _ = p.server.handshake() catch |err| {
                failure = err;
            };
        }
        if (volume.fine) {
            try expectEqual(@as(?Error, null), failure);
            var fed: usize = 0;
            while (fed < answer.len) {
                fed += p.client.feed(answer[fed..]);
                while (try p.client.handshake() == .want_write) if (!p.move(&p.client, &p.server)) {
                    _ = try p.server.handshake();
                };
            }
            const out = p.run();
            try expectEqual(@as(?Error, null), out.client);
            try expectEqual(@as(?Error, null), out.server);
            try expect(p.server.info().handshake_complete);
            try p.exchange(&p.client, &p.server, "real data");
        } else {
            try expect(failure != null);
        }
    };
}

/// Two edits of the first message, one after the other.
const Chain = struct {
    first: @import("handshake.zig").Tamper,
    second: @import("handshake.zig").Tamper,

    fn tamper(c: *Chain) @import("handshake.zig").Tamper {
        return .{ .ptr = c, .rewriteFn = rewrite };
    }

    fn rewrite(ptr: *anyopaque, original: []const u8, out: *@import("codec.zig").Writer) Error!void {
        const c: *Chain = @ptrCast(@alignCast(ptr));
        var middle = @import("codec.zig").Writer.init(gpa);
        defer middle.deinit();
        try c.first.rewriteFn(c.first.ptr, original, &middle);
        try c.second.rewriteFn(c.second.ptr, middle.written(), out);
    }
};

test "a key update request that arrives after ours has left gets its own reply" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const p = try Pair.create(id);
    defer p.destroy();
    try stopAt(p, .connected);
    try p.server.requestKeyUpdate(false);
    const update = p.server.output().len;
    _ = p.client.feed(p.server.output());
    p.server.outputConsume(update - 1);
    try p.client.requestKeyUpdate(true);
    _ = p.move(&p.client, &p.server);
    try step(&p.server);
    try expect(p.server.output().len > 1);
    p.server.outputConsume(1);
    try step(&p.client);
    try p.exchange(&p.server, &p.client, "in step");
    try std.testing.expectEqualSlices(u8, p.server.write_secret.slice(), p.client.read_secret.slice());
}

test "every cut of a post-handshake ticket or KeyUpdate is a decode_error" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const ticket = "\x04\x00\x00\x18" ++ "\x00\x00\x0e\x10" ++ "\x00\x00\x00\x07" ++ "\x01\x00" ++ "\x00\x02tt" ++ "\x00\x08" ++ "\x00\x2a\x00\x04\x00\x00\x00\x00";
    for ([_][]const u8{ ticket, "\x18\x00\x00\x01\x00" }) |whole| {
        for (0..whole.len - 4 + 1) |length| {
            const p = try Pair.create(id);
            defer p.destroy();
            try stopAt(p, .connected);
            const before = p.client_side.sessions.items.len;
            var message: [64]u8 = undefined;
            @memcpy(message[0 .. 4 + length], whole[0 .. 4 + length]);
            message[3] = @intCast(length);
            try p.server.queueRecord(.handshake, message[0 .. 4 + length]);
            _ = p.move(&p.server, &p.client);
            if (length == whole.len - 4) {
                try step(&p.client);
                continue;
            }
            try expectError(error.DecodeError, step(&p.client));
            try expectEqual(before, p.client_side.sessions.items.len);
        }
    }
}

/// Sends a ServerHello of TLS 1.2 made by hand and lets the client read it.
fn answer12(p: *Pair, version: u16, random: [32]u8, session_id: []const u8) Error!void {
    var w = @import("codec.zig").Writer.init(gpa);
    defer w.deinit();
    try w.int(u8, 2);
    const length = try w.open(u24);
    try w.int(u16, version);
    try w.bytes(&random);
    try w.vector(u8, session_id);
    try w.bytes("\xc0\x2b\x00");
    try length.close(&w);
    try p.server.queueRecord(.handshake, w.written());
    // A record may still wait in the client.
    try step(&p.client);
    while (p.move(&p.server, &p.client)) try step(&p.client);
}

test "a TLS 1.2 answer to a client that also offers TLS 1.3 is checked on its own" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const Fault = enum { none, retry_random, old_version, echo, early_change_cipher_spec, after_retry };
    for (std.enums.values(Fault)) |fault| {
        errdefer std.debug.print("{t}\n", .{fault});
        const p = try Pair.create(id);
        defer p.destroy();
        p.client_config.min_version = .tls1_2;
        p.client_config.groups = &.{ .secp256r1, .x25519 };
        try p.start();
        _ = try p.client.handshake();
        if (fault == .after_retry) {
            _ = p.move(&p.client, &p.server);
            _ = try p.server.handshake();
            while (p.move(&p.server, &p.client)) try step(&p.client);
            try expect(p.client.info().used_hello_retry_request);
        }
        p.client.outputConsume(p.client.output().len);
        if (fault == .early_change_cipher_spec) {
            _ = p.client.feed("\x14\x03\x03\x00\x01\x01");
            try step(&p.client);
        }
        const session_id = p.client.hs.?.session_id_bytes;
        const got = answer12(
            p,
            if (fault == .old_version) 0x0301 else 0x0303,
            if (fault == .retry_random) messages.hello_retry_random else @splat(5),
            if (fault == .echo) &session_id else "",
        );
        switch (fault) {
            .none => {
                try got;
                try expectEqual(types.ProtocolVersion.tls1_2, p.client.info().version.?);
            },
            .retry_random => try expectError(error.IllegalParameter, got),
            .echo => try expectError(error.UnknownSessionId, got),
            .after_retry => try expectError(error.SecondHelloVersion, got),
            .old_version => try expectError(error.ProtocolVersion, got),
            .early_change_cipher_spec => try expectError(error.UnexpectedMessage, got),
        }
    }
}

test "a hybrid group is refused in TLS 1.2 even when it was offered" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const p = try Pair.create(id);
    defer p.destroy();
    p.setVersion(.tls1_2);
    p.client_config.groups = &.{ .x25519_mlkem768, .x25519 };
    var script: Script = .{ .kind = .server_key_exchange, .edit = .{ .patch = .{ .offset = 5, .bytes = "\x11\xec" } } };
    const tamper = script.tamper(false);
    try p.start();
    p.server.tamper = &tamper;
    try expectEqual(@as(?Error, error.WrongCurve), p.run().client);
}

fn acceptSignature(_: *anyopaque, _: types.ProtocolVersion, _: types.SignatureScheme, _: []const u8, _: []const u8, _: []const u8) Error!void {}

test "PKCS#1 v1.5 is refused in TLS 1.3 even when offered and the hook accepts it" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    for ([_]bool{ false, true }) |old| {
        const p = try Pair.create(id);
        defer p.destroy();
        p.client_config.verify_schemes = &.{ .ed25519, .rsa_pkcs1_sha256 };
        p.client_config.hooks.verifySignatureFn = acceptSignature;
        var script: Script = .{ .kind = .certificate_verify, .edit = .{ .patch = .{ .offset = 4, .bytes = if (old) "\x04\x01" else "\x08\x07" } } };
        const tamper = script.tamper(false);
        try p.start();
        p.server.tamper = &tamper;
        try expectEqual(if (old) @as(?Error, error.WrongSignatureScheme) else null, p.run().client);
    }
}

test "a key is refused under a suite with another hash" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const p = try Pair.create(id);
    defer p.destroy();
    var session = try (try p.obtainSession()).clone(gpa);
    defer session.free(gpa);
    p.client_config.session = &session;
    p.server_config.tls13_suites = &.{.aes_256_gcm_sha384};
    var script: Script = .{ .kind = .server_hello, .edit = set(.pre_shared_key, "\x00\x00") };
    const tamper = script.tamper(false);
    try p.start();
    p.server.tamper = &tamper;
    try expectEqual(@as(?Error, error.SessionHashMismatch), p.run().client);
    try expectEqual(@as(?Alert, .illegal_parameter), p.client.info().alert_sent);
}

test "a key that is not taken does not excuse what a full handshake needs" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const p = try Pair.create(id);
    defer p.destroy();
    var session = try (try p.obtainSession()).clone(gpa);
    defer session.free(gpa);
    p.client_config.session = &session;
    p.server_config.enable_tickets = false;
    var script: Script = .{ .kind = .client_hello, .edit = remove(.signature_algorithms) };
    const tamper = script.tamper(false);
    try p.start();
    p.client.tamper = &tamper;
    try expectEqual(@as(?Error, error.MissingExtension), p.run().server);
}

test "a client that only wants keys without a key exchange gets a full handshake and no ticket" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const p = try Pair.create(id);
    defer p.destroy();
    var session = try (try p.obtainSession()).clone(gpa);
    defer session.free(gpa);
    p.client_config.session = &session;
    const before = p.client_side.sessions.items.len;
    var script: Script = .{ .kind = .client_hello, .edit = set(.psk_key_exchange_modes, "\x01\x00") };
    const tamper = script.tamper(false);
    try p.start();
    p.client.tamper = &tamper;
    const out = p.run();
    try expectEqual(@as(?Error, null), out.server);
    try expectEqual(@as(?Error, null), out.client);
    try p.drainTickets();
    try expect(p.server.info().handshake_complete and !p.server.info().resumed);
    try expectEqual(before, p.client_side.sessions.items.len);
}

test "a second hello may change nothing that the first one settled" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const Change = struct { kind: types.ExtensionType, body: []const u8 };
    for ([_]Change{
        .{ .kind = .server_name, .body = "\x00\x04\x00\x00\x01x" },
        .{ .kind = .application_layer_protocol_negotiation, .body = "\x00\x03\x02h3" },
        .{ .kind = .signature_algorithms, .body = "\x00\x02\x08\x04" },
        .{ .kind = .supported_groups, .body = "\x00\x02\x00\x1d" },
        .{ .kind = .psk_key_exchange_modes, .body = "\x01\x00" },
        .{ .kind = .supported_versions, .body = "\x04\x03\x04\x03\x03" },
        .{ .kind = .quic_transport_parameters, .body = "x" },
    }) |change| for ([_]bool{ false, true }) |removed| {
        errdefer std.debug.print("{t} {}\n", .{ change.kind, removed });
        if (removed and change.kind == .quic_transport_parameters) continue;
        const p = try Pair.create(id);
        defer p.destroy();
        p.client_config.groups = &.{ .secp256r1, .x25519 };
        p.client_config.alpn = "\x02h2";
        p.server_side.alpn = "h2";
        var script: Script = .{ .kind = .client_hello, .skip = 1, .edit = if (removed) remove(change.kind) else set(change.kind, change.body) };
        const tamper = script.tamper(false);
        try p.start();
        p.client.tamper = &tamper;
        const out = p.run();
        try expect(out.server != null and out.client != null);
        try expectEqual(@as(usize, 2), script.hits);
        try expect(!p.server.info().handshake_complete and p.server.info().peer_chain.len == 0);
        try std.testing.expectEqualStrings("example.com", p.server.info().server_name.?);
    };
}

test "known schemes count wherever they stand in the peer's list" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    var body: [2 + 2 * 1001]u8 = @splat(0x44);
    std.mem.writeInt(u16, body[0..2], 2 * 1001, .big);
    for ([_][2]u8{ .{ 0x44, 0x44 }, .{ 4, 1 } }) |filler| {
        for (0..1000) |i| body[2 + 2 * i ..][0..2].* = filler;
        body[2 + 2 * 1000 ..][0..2].* = .{ 8, 7 };
        for (both_versions) |version| for ([_]types.HandshakeType{ .client_hello, .certificate_request }) |kind| {
            if (version == .tls1_2 and kind == .certificate_request) continue;
            const p = try Pair.create(id);
            defer p.destroy();
            (Setup{ .version = version, .mutual = true }).apply(p, id);
            var script: Script = .{ .kind = kind, .edit = set(.signature_algorithms, &body) };
            const tamper = script.tamper(false);
            try p.start();
            (if (kind == .client_hello) &p.client else &p.server).tamper = &tamper;
            const out = p.run();
            try expectEqual(@as(?Error, null), out.server);
            try expectEqual(@as(?Error, null), out.client);
            try expectEqual(@as(usize, 1), p.server.info().peer_chain.len);
        };
    }
}

test "any number of unknown shares is legal, but none may come twice" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const count = 500;
    var groups: [2 + 2 * (count + 1)]u8 = undefined;
    std.mem.writeInt(u16, groups[0..2], groups.len - 2, .big);
    groups[2..4].* = .{ 0, 0x1d };
    var shares: [2 + 5 * count]u8 = undefined;
    std.mem.writeInt(u16, shares[0..2], shares.len - 2, .big);
    for (0..count) |i| {
        const group: [2]u8 = .{ 0x44, @truncate(i) };
        const other: [2]u8 = .{ 0x45, @truncate(i) };
        const name = if (i < 256) group else other;
        groups[4 + 2 * i ..][0..2].* = name;
        shares[2 + 5 * i ..][0..5].* = .{ name[0], name[1], 0, 1, 1 };
    }
    for ([_]bool{ false, true }) |double| {
        if (double) shares[2 + 5 * (count - 1) ..][0..2].* = shares[2..4].*;
        const p = try Pair.create(id);
        defer p.destroy();
        var first: Script = .{ .kind = .client_hello, .edit = set(.supported_groups, &groups) };
        var second: Script = .{ .kind = .client_hello, .edit = set(.key_share, &shares) };
        var chain: Chain = .{ .first = first.tamper(false), .second = second.tamper(false) };
        const tamper = chain.tamper();
        try p.start();
        p.client.tamper = &tamper;
        _ = try p.client.handshake();
        while (p.move(&p.client, &p.server)) {}
        if (double) {
            try expectError(error.DuplicateKeyShare, p.server.handshake());
        } else {
            // None of them is usable, so the server asks for one that is.
            _ = try p.server.handshake();
            try expect(p.server.info().used_hello_retry_request);
        }
    }
}

test "the server's policy on unchecked clients also covers their tickets" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    for (both_versions) |version| {
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(version);
        p.client_config.credential = &id.credential;
        p.server_config.client_auth = .request;
        p.server_config.verify_peer = false;
        var session = try (try p.obtainSession()).clone(gpa);
        defer session.free(gpa);
        p.client_config.session = &session;
        try p.connect();
        try expect(p.server.info().resumed);
        p.server_config.verify_peer = true;
        try p.connect();
        try expect(!p.server.info().resumed);
    }
}

test "a client chain too large for a ticket gets none" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const filler: [20_000]u8 = @splat(0x30);
    for (both_versions) |version| for ([_]usize{ 100, filler.len }) |size| {
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(version);
        const chain = [_][]const u8{ id.chain[0], filler[0..size] };
        var credential = id.credential;
        credential.chain = &chain;
        p.client_config.credential = &credential;
        p.server_config.client_auth = .require;
        try p.connect();
        try p.drainTickets();
        try expectEqual(size == filler.len, p.client_side.sessions.items.len == 0);
    };
}

test "every ticket the server issues to a client with a long chain resumes" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const filler: [16 * 1024]u8 = @splat(0x30);
    var issued: usize = 0;
    var withheld: usize = 0;
    for (both_versions) |version| for ([_]usize{ 11_000, 11_700, 12_300, 13_000, 14_000, 15_000, 15_500, 16_000 }) |size| {
        errdefer std.debug.print("{t} {d}\n", .{ version, size });
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(version);
        // As much beside the ticket as a client usually sends, and a retry.
        for ([_]*config.Config{ &p.client_config, &p.server_config }) |cfg| cfg.groups = &.{ .x25519_mlkem768, .x25519, .secp256r1 };
        if (version == .tls1_3) p.server_config.groups = &.{.secp256r1};
        p.client_config.alpn = "\x02h2\x08http/1.1";
        const chain = [_][]const u8{ id.chain[0], filler[0..size] };
        var credential = id.credential;
        credential.chain = &chain;
        p.client_config.credential = &credential;
        p.server_config.client_auth = .require;
        try p.connect();
        try p.drainTickets();
        if (p.client_side.sessions.items.len == 0) {
            withheld += 1;
            continue;
        }
        issued += 1;
        var session = try p.client_side.sessions.items[0].clone(gpa);
        defer session.free(gpa);
        try expect(session.ticket.len <= @import("server.zig").ticket_max);
        p.client_config.session = &session;
        try p.connect();
        try expect(p.client.info().resumed and p.server.info().resumed);
    };
    try expect(issued >= 4 and withheld >= 4);
}

/// Opens tickets that a test has made longer.
const Padded = struct {
    var length: usize = 0;
    var inner: @FieldType(config.Hooks, "openTicketFn") = null;

    fn open(ptr: *anyopaque, ticket: []const u8, out: []u8) ?usize {
        return inner.?(ptr, ticket[0..@min(ticket.len, length)], out);
    }

    /// Gives `session` a ticket of `size` bytes. Its first bytes are `real`.
    fn resize(session: *types_session, buffer: []u8, real: []const u8, size: usize) void {
        @memset(buffer, 't');
        @memcpy(buffer[0..real.len], real);
        length = real.len;
        session.ticket = buffer[0..size];
    }
};

/// Notes the size of each ClientHello and whether it offers a session.
const Hellos = struct {
    sizes: [2]usize = @splat(0),
    offered: [2]bool = @splat(false),
    count: usize = 0,

    fn tamper(h: *Hellos) @import("handshake.zig").Tamper {
        return .{ .ptr = h, .rewriteFn = record };
    }

    fn record(ptr: *anyopaque, original: []const u8, out: *@import("codec.zig").Writer) Error!void {
        const h: *Hellos = @ptrCast(@alignCast(ptr));
        try out.bytes(original);
        if (original[0] != @backingInt(types.HandshakeType.client_hello)) return;
        const hello = try messages.ClientHello.parse(original[4..]);
        h.sizes[h.count] = original.len - 4;
        const ticket: []const u8 = hello.session_ticket orelse "";
        h.offered[h.count] = hello.psk != null or ticket.len != 0;
        h.count += 1;
    }
};

test "a session goes along as long as the whole hello fits, and is left out after that" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const most = types.limits.handshake_message_max;
    const Shape = struct { version: types.ProtocolVersion, newest: types.ProtocolVersion, retry: bool = false, reserve: usize };
    for ([_]Shape{
        .{ .version = .tls1_3, .newest = .tls1_3, .reserve = 518 },
        .{ .version = .tls1_3, .newest = .tls1_3, .retry = true, .reserve = 518 + 1184 },
        .{ .version = .tls1_2, .newest = .tls1_2, .reserve = 0 },
        .{ .version = .tls1_2, .newest = .tls1_3, .reserve = 518 },
    }) |shape| {
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(shape.version);
        var owned = try (try p.obtainSession()).clone(gpa);
        defer owned.free(gpa);
        Padded.inner = p.server_config.hooks.openTicketFn;
        p.server_config.hooks.openTicketFn = Padded.open;
        p.client_config.max_version = shape.newest;
        if (shape.retry) {
            p.client_config.groups = &.{ .x25519, .x25519_mlkem768 };
            p.client_config.key_share_groups = &.{.x25519};
            p.server_config.groups = &.{.x25519_mlkem768};
        }
        var session = owned;
        var buffer: [most + 1]u8 = undefined;
        p.client_config.session = &session;
        // The largest ticket that goes along follows from any smaller one.
        var fits: usize = 1000;
        for (0..8) |step_number| {
            const size = switch (step_number) {
                0 => 1000,
                1 => fits - 1,
                2 => fits,
                3 => fits + 1,
                4 => fits + (most - fits) / 2,
                5 => most - 300,
                6 => most,
                else => most + 1,
            };
            errdefer std.debug.print("{any} ticket of {d}, limit {d}\n", .{ shape, size, fits });
            Padded.resize(&session, &buffer, owned.ticket, size);
            var hellos: Hellos = .{};
            const tamper = hellos.tamper();
            try p.start();
            p.client.tamper = &tamper;
            const out = p.run();
            try expectEqual(@as(?Error, null), out.client);
            try expectEqual(@as(?Error, null), out.server);
            try expect(p.client.info().handshake_complete and p.server.info().handshake_complete);
            try expectEqual(@as(usize, if (shape.retry) 2 else 1), hellos.count);
            for (hellos.sizes[0..hellos.count], hellos.offered[0..hellos.count]) |length, offered| {
                try expect(length <= most);
                try expectEqual(size <= fits, offered);
            }
            try expectEqual(size <= fits, p.client.info().resumed);
            try expectEqual(size <= fits, p.server.info().resumed);
            if (step_number == 0) fits = most - shape.reserve - (hellos.sizes[0] - size);
        }
    }
}

/// Lets a server that never asks for a cookie finish a retry with one: its
/// client's second hello is noted, then loses the cookie. That server checks
/// the rest of it against the first hello.
const CookieStripper = struct {
    client: *Connection,
    hellos: Hellos = .{},
    strip: Script = .{ .kind = .client_hello, .skip = 1, .edit = remove(.cookie) },

    fn tamper(s: *CookieStripper) @import("handshake.zig").Tamper {
        return .{ .ptr = s, .rewriteFn = rewrite };
    }

    fn rewrite(ptr: *anyopaque, original: []const u8, out: *@import("codec.zig").Writer) Error!void {
        const s: *CookieStripper = @ptrCast(@alignCast(ptr));
        var noted = @import("codec.zig").Writer.init(gpa);
        defer noted.deinit();
        try Hellos.record(&s.hellos, original, &noted);
        const start = out.written().len;
        try s.strip.tamper(false).rewriteFn(&s.strip, original, out);
        if (original[0] != @backingInt(types.HandshakeType.client_hello) or s.strip.hits != 2) return;
        const hs = s.client.hs.?;
        if (hs.offer) |session| @import("client.zig").signBinder(hs, session, out.written()[start..]);
    }
};

test "a retry repeats the offered session, or fails here if the hello gets too long" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const most = types.limits.handshake_message_max;
    // What the first hello keeps free: a cookie, and P-256 instead of X25519.
    const reserve = 6 + 512 + 33;
    const Shape = struct { full: bool, cookie: usize, fits: bool };
    for (both_versions) |version| for ([_]Shape{
        .{ .full = true, .cookie = 512, .fits = true },
        .{ .full = true, .cookie = 513, .fits = false },
        .{ .full = true, .cookie = 4000, .fits = false },
        .{ .full = false, .cookie = 4000, .fits = true },
    }) |shape| {
        errdefer std.debug.print("{t} {any}\n", .{ version, shape });
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(version);
        var owned = try (try p.obtainSession()).clone(gpa);
        defer owned.free(gpa);
        Padded.inner = p.server_config.hooks.openTicketFn;
        p.server_config.hooks.openTicketFn = Padded.open;
        var session = owned;
        var buffer: [most]u8 = undefined;
        p.client_config.session = &session;
        p.client_config.max_version = .tls1_3;
        p.client_config.groups = &.{ .x25519, .secp256r1 };
        p.client_config.key_share_groups = &.{.x25519};
        p.server_config.max_version = .tls1_3;
        p.server_config.groups = &.{.secp256r1};

        var stripper: CookieStripper = .{ .client = &p.client };
        const client_tamper = stripper.tamper();
        // The first run measures.
        var size: usize = 1000;
        Padded.resize(&session, &buffer, owned.ticket, size);
        try p.start();
        p.client.tamper = &client_tamper;
        _ = try p.client.handshake();
        if (shape.full) size += most - reserve - stripper.hellos.sizes[0];
        Padded.resize(&session, &buffer, owned.ticket, size);

        var cookie: [2 + 4000]u8 = @splat('c');
        std.mem.writeInt(u16, cookie[0..2], @intCast(shape.cookie), .big);
        var ask: Script = .{ .kind = .server_hello, .edit = set(.cookie, cookie[0 .. 2 + shape.cookie]) };
        const server_tamper = ask.tamper(false);
        stripper = .{ .client = &p.client };
        try p.start();
        p.client.tamper = &client_tamper;
        p.server.tamper = &server_tamper;
        const out = p.run();
        const hellos = &stripper.hellos;
        try expect(hellos.offered[0]);
        if (shape.fits) {
            try expectEqual(@as(?Error, null), out.client);
            try expectEqual(@as(?Error, null), out.server);
            try expect(p.client.info().handshake_complete and p.server.info().handshake_complete);
            try expect(p.server.info().used_hello_retry_request);
            try expectEqual(version == .tls1_3, p.client.info().resumed);
            try expectEqual(version == .tls1_3, p.server.info().resumed);
            try expectEqual(@as(usize, 2), hellos.count);
            try expect(hellos.offered[1]);
            if (shape.full) try expectEqual(@as(usize, most), hellos.sizes[1]);
        } else {
            try expectEqual(@as(?Error, error.ClientHelloTooLong), out.client);
            try expectEqual(@as(?Error, error.PeerAlert), out.server);
            try expectEqual(Alert.internal_error, p.server.info().alert_received.?);
            try expectEqual(@as(usize, 1), hellos.count);
        }
    };
}

/// A list of protocol names that is exactly `size` bytes long.
fn protocolNames(buffer: []u8, size: usize) []const u8 {
    @memset(buffer[0..size], 'n');
    var at: usize = 0;
    while (at < size) {
        // A name takes two bytes at least, so never leave a single one.
        const entry = if (size - at == 101) 101 else @min(size - at, 100);
        buffer[at] = @intCast(entry - 1);
        at += entry;
    }
    return buffer[0..size];
}

test "a hello without a session has the same limit" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const most = types.limits.handshake_message_max;
    for (both_versions) |version| for ([_]usize{ 0, 1 }) |extra| {
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(version);
        var buffer: [most]u8 = undefined;
        p.client_config.alpn = protocolNames(&buffer, 1000);
        var hellos: Hellos = .{};
        const tamper = hellos.tamper();
        try p.start();
        p.client.tamper = &tamper;
        _ = try p.client.handshake();
        p.client_config.alpn = protocolNames(&buffer, 1000 + most - hellos.sizes[0] + extra);
        hellos = .{};
        try p.start();
        p.client.tamper = &tamper;
        const out = p.run();
        if (extra == 0) {
            try expectEqual(@as(?Error, null), out.client);
            try expect(p.server.info().handshake_complete);
            try expectEqual(@as(usize, most), hellos.sizes[0]);
        } else {
            try expectEqual(@as(?Error, error.ClientHelloTooLong), out.client);
            try expectEqual(@as(usize, 0), hellos.count);
        }
    };
}

test "a client offers a session only where it fits" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const huge: [types.limits.handshake_message_max + 1]u8 = @splat('t');
    const Fault = enum { none, tickets_off, no_ticket, huge_ticket, wrong_suite, expired, server_name, context, alpn, version, secret, suite, no_extended_secret };
    for (both_versions) |version| for (std.enums.values(Fault)) |fault| {
        if (fault == .no_extended_secret and version == .tls1_3) continue;
        errdefer std.debug.print("{t} {t}\n", .{ version, fault });
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(version);
        p.client_config.alpn = "\x02h2";
        p.server_side.alpn = "h2";
        var owned = try (try p.obtainSession()).clone(gpa);
        defer owned.free(gpa);
        var session = owned;
        p.client_config.session = &session;
        switch (fault) {
            .none => {},
            .tickets_off => p.client_config.enable_tickets = false,
            .no_ticket => session.ticket = "",
            .huge_ticket => session.ticket = &huge,
            .wrong_suite => session.suite = if (version == .tls1_3) .ecdhe_ecdsa_aes_128_gcm_sha256 else .aes_128_gcm_sha256,
            .expired => p.client_side.now_ms += 7200 * 1000,
            .server_name => p.client_config.server_name = "other.example",
            .context => p.client_config.session_context = "other",
            .alpn => p.client_config.alpn = "\x01x",
            .version => p.setVersion(if (version == .tls1_3) .tls1_2 else .tls1_3),
            .secret => session.secret_length -= 1,
            .suite => {
                p.client_config.tls13_suites = &.{.aes_256_gcm_sha384};
                p.client_config.tls12_suites = &.{.ecdhe_ecdsa_aes_256_gcm_sha384};
            },
            .no_extended_secret => session.extended_master_secret = false,
        }
        try p.start();
        _ = try p.client.handshake();
        var whole = std.ArrayList(u8).empty;
        defer whole.deinit(gpa);
        var rest = p.client.output();
        while (rest.len != 0) {
            const length = std.mem.readInt(u16, rest[3..5], .big);
            try whole.appendSlice(gpa, rest[5..][0..length]);
            rest = rest[5 + length ..];
        }
        const hello = try messages.ClientHello.parse(whole.items[4..]);
        const ticket = hello.session_ticket orelse "";
        try expectEqual(fault == .none, hello.psk != null or ticket.len != 0);
    };
}

test "a TLS 1.2 ChangeCipherSpec holds exactly one byte of value 1" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const bodies = [_][]const u8{ "\x01", "\x02", "\x01\x01", "" };
    for (bodies, [_]?Error{ null, error.BadChangeCipherSpec, error.BadChangeCipherSpec, error.BadChangeCipherSpec }) |body, want| {
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(.tls1_2);
        try stopAt(p, .flight_sent);
        const out = p.client.output();
        const at = std.mem.find(u8, out, "\x14\x03\x03\x00\x01\x01").?;
        var fed: usize = 0;
        while (fed < at) {
            fed += p.server.feed(out[fed..at]);
            try step(&p.server);
        }
        var record: [8]u8 = undefined;
        record[0..5].* = .{ 20, 3, 3, 0, @intCast(body.len) };
        @memcpy(record[5..][0..body.len], body);
        _ = p.server.feed(record[0 .. 5 + body.len]);
        if (want) |err| try expectError(err, step(&p.server)) else try step(&p.server);
        try expect(!p.server.info().handshake_complete);
    }
}

test "ChangeCipherSpec inside a split handshake message is refused" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const p = try Pair.create(id);
    defer p.destroy();
    try p.start();
    _ = try p.client.handshake();
    p.client.outputConsume(p.client.output().len);
    _ = p.client.feed("\x16\x03\x03\x00\x02\x02\x00");
    try step(&p.client);
    _ = p.client.feed("\x14\x03\x03\x00\x01\x01");
    try expectError(error.UnexpectedRecord, step(&p.client));
}

test "records of an unknown type are refused" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    for (both_versions) |version| for ([_]Moment{ .start, .connected }) |moment| {
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(version);
        try stopAt(p, moment);
        try p.client.queueRecord(@fromBackingInt(24), "x");
        _ = p.move(&p.client, &p.server);
        try expectError(error.UnexpectedRecord, step(&p.server));
        try expectEqual(@as(?Alert, .unexpected_message), p.server.info().alert_sent);
    };
}

test "close_notify during the handshake ends it" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    for (both_versions) |version| {
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(version);
        try stopAt(p, .start);
        _ = try p.client.handshake();
        p.client.outputConsume(p.client.output().len);
        try p.server.queueRecord(.alert, &.{ 1, 0 });
        _ = p.move(&p.server, &p.client);
        try expectError(error.PeerAlert, p.client.handshake());
        try expectError(error.PeerAlert, step(&p.client));
        try expect(!p.client.info().handshake_complete);
    }
}

test "a retry with more behind it is refused before it is answered" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const p = try Pair.create(id);
    defer p.destroy();
    p.client_config.groups = &.{ .secp256r1, .x25519 };
    var script: Script = .{ .kind = .server_hello, .edit = .{ .append = "\x02\x00" } };
    const tamper = script.tamper(false);
    try p.start();
    p.server.tamper = &tamper;
    _ = try p.client.handshake();
    _ = p.move(&p.client, &p.server);
    _ = try p.server.handshake();
    _ = p.move(&p.server, &p.client);
    try expectError(error.ExcessHandshakeData, p.client.handshake());
}

test "a failed connection repeats its first error whatever is called" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    for (both_versions) |version| {
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(version);
        try stopAt(p, .connected);
        _ = try p.client.write("data");
        p.client.out.items[p.client.out.items.len - 1] ^= 1;
        _ = p.move(&p.client, &p.server);
        try expectError(error.BadRecordMac, step(&p.server));
        const sent = p.server.output().len;
        var key: [16]u8 = undefined;
        try expectError(error.BadRecordMac, step(&p.server));
        try expectError(error.BadRecordMac, p.server.handshake());
        try expectError(error.BadRecordMac, p.server.write("x"));
        try expectError(error.BadRecordMac, p.server.requestKeyUpdate(true));
        try expectError(error.BadRecordMac, p.server.exportKeyingMaterial("label", null, &key));
        try expectError(error.BadRecordMac, p.server.provideCrypto(.application, "x"));
        try expectEqual(sent, p.server.output().len);
    }
}

test "a cleartext alert that answers the server hello is read strictly" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    for ([_][]const u8{ "\x15\x03\x03\x00\x02\x02\x28", "\x15\x03\x03\x00\x01\x02", "\x15\x03\x03\x00\x03\x02\x28\x00" }, [_]Error{ error.PeerAlert, error.BadAlert, error.BadAlert }) |bytes, want| {
        const p = try Pair.create(id);
        defer p.destroy();
        try stopAt(p, .hello_sent);
        _ = try p.server.handshake();
        p.server.outputConsume(p.server.output().len);
        _ = p.server.feed(bytes);
        try expectError(want, step(&p.server));
        try expectEqual(@as(?Alert, if (want == error.PeerAlert) .handshake_failure else null), p.server.info().alert_received);
    }
}

test "only records that do not decrypt count as refused early data" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    const p = try Pair.create(id);
    defer p.destroy();
    try stopAt(p, .hello_sent);
    _ = try p.server.handshake();
    p.server.outputConsume(p.server.output().len);
    p.server.hs.?.skip_early_data = 1000;
    p.client.writer = .initTls13(p.server.suite.?, p.server.hs.?.client_secret.slice());
    p.client.outputConsume(p.client.output().len);
    // Nothing but padding.
    try p.client.queueRecord(@fromBackingInt(0), "");
    _ = p.move(&p.client, &p.server);
    try expectError(error.UnexpectedMessage, step(&p.server));
}

test "empty handshake records are refused, protected or not" {
    const id = try Identity.create(.ed25519, "server");
    defer id.destroy();
    for (both_versions) |version| for ([_]Moment{ .start, .connected }) |moment| {
        const p = try Pair.create(id);
        defer p.destroy();
        p.setVersion(version);
        try stopAt(p, moment);
        try p.client.queueRecord(.handshake, "");
        _ = p.move(&p.client, &p.server);
        try expectError(error.UnexpectedMessage, step(&p.server));
    };
}
