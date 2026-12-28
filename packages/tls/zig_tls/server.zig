//! The server side of the TLS 1.3 and TLS 1.2 handshakes.

const std = @import("std");
const types = @import("types.zig");
const config = @import("config.zig");
const connection = @import("connection.zig");
const handshake = @import("handshake.zig");
const messages = @import("messages.zig");
const session_file = @import("session.zig");
const key_schedule = @import("key_schedule.zig");
const kx = @import("kx.zig");
const codec = @import("codec.zig");
const client = @import("client.zig");

const CipherSuite = types.CipherSuite;
const ClientHello = messages.ClientHello;
const Connection = connection.Connection;
const Draft = handshake.Draft;
const Error = types.Error;
const Handshake = handshake.Handshake;
const Message = handshake.Message;
const NamedGroup = types.NamedGroup;
const Session = session_file.Session;
const SignatureScheme = types.SignatureScheme;

/// Tickets tried per ClientHello, since each one costs a decryption.
const identities_max = 4;
/// Ciphertext dropped from a client that sent early data anyway.
const skipped_early_data_max = 16 * 1024;
/// How far the client's idea of a ticket's age may be off.
const age_tolerance_ms = 60 * 1000;
/// Room for what sealing adds to a ticket.
const ticket_overhead = 512;
/// The largest ticket sent. It comes back inside a ClientHello, which has
/// `handshake_message_max` for everything, so a quarter is left for the rest.
pub const ticket_max = types.limits.handshake_message_max / 4 * 3;

pub fn onMessage(c: *Connection, hs: *Handshake, m: Message) Error!void {
    switch (hs.state) {
        .server_wait_client_hello, .server_wait_second_client_hello => try receiveClientHello(c, hs, m),
        .server_wait_certificate, .server12_wait_certificate => try receiveCertificate(c, hs, m),
        .server_wait_certificate_verify => {
            try handshake.receiveCertificateVerify13(c, hs, m);
            hs.state = .server_wait_finished;
        },
        .server_wait_finished => try finish13(c, hs, m),
        .server12_wait_client_key_exchange => try receiveClientKeyExchange(c, hs, m),
        .server12_wait_certificate_verify => try receiveCertificateVerify12(c, hs, m),
        .server12_wait_finished => try finish12(c, hs, m),
        else => return error.UnexpectedMessage,
    }
}

fn receiveClientHello(c: *Connection, hs: *Handshake, m: Message) Error!void {
    try m.expect(.client_hello);
    const hello = try ClientHello.parse(m.body());
    // Our answer changes the keys or restarts the exchange.
    try c.requireMessageBoundary();
    if (hs.state == .server_wait_second_client_hello) {
        try checkSecondHello(hs, &hello);
        if (c.config.hooks.updateSelectionFn) |hook| {
            const first = try ClientHello.parse(hs.first_hello);
            try hook(c.config.hooks.ptr, &viewOf(&first), &hs.selection);
        }
        return serve13(c, hs, m, &hello);
    }

    hs.client_random = hello.random.*;
    @memcpy(hs.session_id_bytes[0..hello.session_id.len], hello.session_id);
    hs.session_id_length = @intCast(hello.session_id.len);
    if (hello.server_name) |name| c.server_name = try c.gpa.dupe(u8, name);
    try select(c, hs, &hello);

    const version = chooseVersion(c, &hello) catch |err| {
        // Even when there is nothing to fall back to.
        return if (hello.offersSuite(types.fallback_scsv) and newestOffered(&hello) < c.config.max_version.wire())
            error.InappropriateFallback
        else
            err;
    };
    c.version = version;
    // RFC 7507 section 3.
    if (hello.offersSuite(types.fallback_scsv) and version.wire() < c.config.max_version.wire()) return error.InappropriateFallback;
    if (hello.signature_algorithms) |list| client.storePeerSchemes(hs, list);
    if (version == .tls1_3) return serve13(c, hs, m, &hello);
    try serve12(c, hs, m, &hello);
}

/// Runs the caller's hook over the defaults from the config.
fn select(c: *Connection, hs: *Handshake, hello: *const ClientHello) Error!void {
    hs.selection = .{
        .credential = c.config.credential,
        .client_auth = c.config.client_auth,
        .client_ca_names = c.config.client_ca_names,
        .session_context = c.config.session_context,
    };
    const hook = c.config.hooks.onClientHelloFn orelse return;
    try hook(c.config.hooks.ptr, &viewOf(hello), hello.server_name, &hs.selection);
}

fn viewOf(hello: *const ClientHello) config.ClientHelloView {
    return .{
        .legacy_version = hello.legacy_version,
        .random = hello.random,
        .session_id = hello.session_id,
        .cipher_suites = hello.cipher_suites.bytes,
        .compression_methods = hello.compression_methods,
        .extensions = hello.extensions.bytes,
    };
}

/// Refuses a client without a certificate if the caller requires one by now.
/// libssl looks again only when it had asked for one; a caller that starts to
/// require it later must not get an unknown client either.
fn admitWithoutCertificate(c: *Connection, hs: *Handshake) Error!void {
    if (c.peer_chain.len != 0) return;
    if (c.config.hooks.updateSelectionFn) |hook| try hook(c.config.hooks.ptr, null, &hs.selection);
    if (hs.selection.client_auth != .require) return;
    return if (c.version == .tls1_3) error.CertificateRequired else error.ClientCertificateMissing;
}

fn newestOffered(hello: *const ClientHello) u16 {
    const list = hello.supported_versions orelse return hello.legacy_version;
    var newest: u16 = 0;
    // Leaves out draft and GREASE values.
    for (0..list.count()) |i| if (list.at(i) >> 8 == 3) {
        newest = @max(newest, list.at(i));
    };
    return newest;
}

fn chooseVersion(c: *const Connection, hello: *const ClientHello) Error!types.ProtocolVersion {
    const cfg = c.config;
    const allows12 = cfg.min_version == .tls1_2 and cfg.quic == null;
    const allows13 = cfg.max_version == .tls1_3;
    if (hello.supported_versions) |list| {
        // The legacy field counts for nothing then (RFC 8446 section 4.2.1).
        if (allows13 and list.contains(types.ProtocolVersion.tls1_3.wire())) return .tls1_3;
        if (allows12 and list.contains(types.ProtocolVersion.tls1_2.wire())) return .tls1_2;
        return error.ProtocolVersion;
    }
    if (allows12 and hello.legacy_version >= types.ProtocolVersion.tls1_2.wire()) return .tls1_2;
    return error.ProtocolVersion;
}

fn chooseSuite(c: *const Connection, hello: *const ClientHello, ours: []const CipherSuite, authentication: ?types.Tls12Authentication) ?CipherSuite {
    if (c.config.prefer_server_order) {
        for (ours) |suite| {
            if (suite.tls12Authentication() == authentication and hello.offersSuite(@backingInt(suite))) return suite;
        }
        return null;
    }
    for (0..hello.cipher_suites.count()) |i| {
        const suite: CipherSuite = @fromBackingInt(hello.cipher_suites.at(i));
        if (std.mem.findScalar(CipherSuite, ours, suite) != null and suite.tls12Authentication() == authentication) return suite;
    }
    return null;
}

fn chooseGroup(c: *const Connection, version: types.ProtocolVersion, offered: codec.List16) ?NamedGroup {
    const ours = c.config.groups;
    if (c.config.prefer_server_order) {
        for (ours) |group| {
            if (group.isAllowedIn(version) and offered.contains(@backingInt(group))) return group;
        }
        return null;
    }
    for (0..offered.count()) |i| {
        const group: NamedGroup = @fromBackingInt(offered.at(i));
        if (group.isAllowedIn(version) and std.mem.findScalar(NamedGroup, ours, group) != null) return group;
    }
    return null;
}

fn chooseAlpn(c: *Connection, hello: *const ClientHello) Error!void {
    if (hello.alpn) |offered| if (c.config.hooks.selectAlpnFn) |hook| {
        if (try hook(c.config.hooks.ptr, offered)) |name| {
            if (name.len == 0 or !messages.offersProtocol(offered, name)) return error.InternalError;
            try c.setAlpn(name);
        }
    };
    // RFC 9001 section 8.1: QUIC needs an application protocol.
    if (c.config.quic != null and c.config.hooks.selectAlpnFn != null and c.alpnName() == null) return error.NoApplicationProtocol;
}

/// Whether a session from a ticket fits this connection. Anything else than a
/// fit means a full handshake, never a failure.
fn fits(c: *Connection, hs: *const Handshake, s: *const Session) bool {
    if (s.version != c.version.? or !s.isFresh(handshake.nowMs(c))) return false;
    if (!std.mem.eql(u8, s.server_name, c.server_name)) return false;
    if (!std.mem.eql(u8, s.alpn, c.alpnName() orelse &.{})) return false;
    if (!std.mem.eql(u8, s.session_context, hs.selection.session_context)) return false;
    return switch (hs.selection.client_auth) {
        // The client was never asked for a certificate, or gave none.
        .require => s.peer_chain.len != 0 and (s.peer_verified or !c.config.verify_peer),
        .request, .none => s.peer_chain.len == 0 or s.peer_verified or !c.config.verify_peer,
    };
}

/// Opens a ticket into `hs.session`. False for a ticket that is not ours.
fn openTicket(c: *Connection, hs: *Handshake, ticket: []const u8) Error!bool {
    hs.dropSession(c.gpa);
    if (!c.config.enable_tickets or ticket.len == 0) return false;
    const open = c.config.hooks.openTicketFn orelse return false;
    hs.ticket_plaintext = try c.gpa.alloc(u8, ticket.len);
    @memset(hs.ticket_plaintext, 0);
    if (open(c.config.hooks.ptr, ticket, hs.ticket_plaintext)) |length| {
        if (length <= hs.ticket_plaintext.len) {
            hs.session = Session.decode(hs.ticket_plaintext[0..length], &hs.ticket_chain) catch null;
        }
    }
    if (hs.session != null) return true;
    hs.dropSession(c.gpa);
    return false;
}

/// Seals a session, or returns null when no ticket can be sent.
fn sealTicket(c: *Connection, s: *const Session) Error!?[]u8 {
    const seal = c.config.hooks.sealTicketFn orelse return null;
    const plaintext = try s.encode(c.gpa);
    defer {
        std.crypto.secureZero(u8, plaintext);
        c.gpa.free(plaintext);
    }
    const out = try c.gpa.alloc(u8, plaintext.len + ticket_overhead);
    defer c.gpa.free(out);
    const length = seal(c.config.hooks.ptr, plaintext, out) orelse return null;
    if (length == 0 or length > out.len or length > ticket_max) return null;
    return try c.gpa.dupe(u8, out[0..length]);
}

/// Seconds a new ticket may live: no longer than the login behind it.
fn ticketLifetime(c: *Connection) u32 {
    const age = std.math.sub(i64, handshake.nowMs(c), c.authenticated_ms) catch return 0;
    const limit = @as(i64, Session.lifetime_seconds_max) * 1000;
    if (age < 0 or age >= limit) return 0;
    const left: u32 = @intCast(@divTrunc(limit - age, 1000));
    return @min(left, c.config.ticket_lifetime_seconds);
}

// TLS 1.3.

/// RFC 8446 section 4.1.2: only these extensions may differ after a retry.
/// A client encrypts its Encrypted ClientHello again for the second hello, also
/// when the server knows nothing of it (RFC 9849 section 6.1.5).
fn mayChange(kind: types.ExtensionType) bool {
    return switch (kind) {
        .key_share, .early_data, .cookie, .pre_shared_key, .padding, .encrypted_client_hello => true,
        else => false,
    };
}

fn nextFixed(it: *messages.Extensions.Iterator) ?messages.Extensions.Entry {
    while (it.next()) |entry| {
        if (!mayChange(entry.kind)) return entry;
    }
    return null;
}

/// Searches for extensions that moved are bounded, since a hello holds
/// thousands of them.
const moved_extensions_max = 100;

/// All other extensions must be the same in both. libssl does not compare
/// them. Two differences without meaning are let through, because BoGo's
/// Server-JDK11-NoWorkaround-9 has them: another order, and a second hello
/// without status_request_v2, which nothing here reads.
fn sameExtensions(first: messages.Extensions, second: messages.Extensions) bool {
    var a = first.iterator();
    var b = second.iterator();
    var ahead = nextFixed(&b);
    var matched: usize = 0;
    var searches: usize = 0;
    while (nextFixed(&a)) |entry| {
        const other = if (ahead != null and ahead.?.kind == entry.kind) in_place: {
            defer ahead = nextFixed(&b);
            break :in_place ahead.?.body;
        } else moved: {
            searches += 1;
            if (searches > moved_extensions_max) return false;
            break :moved second.find(entry.kind) orelse {
                if (entry.kind == .status_request_v2) continue;
                return false;
            };
        };
        if (!std.mem.eql(u8, entry.body, other)) return false;
        matched += 1;
    }
    // No kind comes twice, so an equal number leaves nothing new.
    var it = second.iterator();
    while (nextFixed(&it)) |_| {
        if (matched == 0) return false;
        matched -= 1;
    }
    return true;
}

fn checkSecondHello(hs: *const Handshake, second: *const ClientHello) Error!void {
    const first = try ClientHello.parse(hs.first_hello);
    if (first.legacy_version != second.legacy_version or
        !std.mem.eql(u8, first.random, second.random) or
        !std.mem.eql(u8, first.session_id, second.session_id) or
        !std.mem.eql(u8, first.cipher_suites.bytes, second.cipher_suites.bytes) or
        !std.mem.eql(u8, first.compression_methods, second.compression_methods)) return error.InconsistentClientHello;
    if (!sameExtensions(first.extensions, second.extensions)) return error.InconsistentClientHello;
    // BoGo's SkipEarlyData-SecondClientHelloEarlyData sends early_data again,
    // which like libssl we ignore: no early data is accepted.
    if (second.psk != null and first.psk == null) return error.InconsistentClientHello;
    // Only keys that do not fit the chosen suite may be dropped.
    if (second.psk == null and hs.first_hello_resumed) return error.InconsistentClientHello;
    const shares = second.key_shares orelse return error.MissingKeyShare;
    if (shares.count() != 1 or shares.find(hs.retry_group.?) == null) return error.WrongCurve;
}

fn serve13(c: *Connection, hs: *Handshake, m: Message, hello: *const ClientHello) Error!void {
    const cfg = c.config;
    const second = hs.retried;
    if (hello.compression_methods.len != 1 or hello.compression_methods[0] != 0) return error.BadCompressionList;
    if (cfg.quic != null and hello.session_id.len != 0) return error.UnexpectedCompatibilityMode;
    // The engine never asks for a cookie.
    if (hello.cookie != null) return error.IllegalParameter;
    if (hello.psk != null and hello.psk_modes == null) return error.MissingExtension;
    // RFC 8446 section 9.2. Groups and shares are needed even with a PSK,
    // since resumption always runs a key exchange here.
    const groups = hello.supported_groups orelse return error.MissingExtension;
    const shares = hello.key_shares orelse return error.MissingKeyShare;
    if (hello.signature_algorithms == null and hello.psk == null) return error.MissingExtension;
    var listed: codec.Set16 = .{};
    for (0..groups.count()) |i| _ = listed.insert(groups.at(i));
    var it = shares.iterator();
    while (!it.empty()) {
        if (!listed.contains(@backingInt((try messages.keyShare(&it)).group))) return error.IllegalParameter;
    }

    const suite = chooseSuite(c, hello, cfg.tls13_suites, null) orelse return error.HandshakeFailure;
    const group = if (second) hs.retry_group.? else chooseGroup(c, .tls1_3, groups) orelse return error.HandshakeFailure;
    if (!second) {
        if (cfg.quic != null) {
            try c.setPeerParameters(hello.transport_parameters orelse return error.MissingExtension);
        } else if (hello.transport_parameters != null) {
            // RFC 9001 section 8.2.
            return error.UnsupportedExtension;
        }
        try chooseAlpn(c, hello);
        hs.dropLog(c.gpa);
        hs.suite = suite;
        c.suite = suite;
        hs.skip_early_data = if (hello.early_data and cfg.quic == null) skipped_early_data_max else 0;
        if (hello.psk_modes) |modes| hs.peer_dhe_psk = std.mem.findScalar(u8, modes, 1) != null;
    } else {
        if (suite != hs.suite) return error.IllegalParameter;
        // The client has seen the retry, so no more early data may follow.
        hs.skip_early_data = 0;
    }
    const chosen = if (hello.psk) |*offer| try choosePsk(c, hs, m, offer) else null;
    if (shares.find(group) == null) {
        hs.first_hello_resumed = chosen != null;
        hs.dropSession(c.gpa);
        return sendRetry(c, hs, m, group);
    }
    if (chosen != null) try handshake.restorePeer(c, hs, &hs.session.?);
    if (chosen == null and hello.signature_algorithms == null) return error.MissingExtension;

    // Everything that can fail for lack of a common choice comes before the
    // first byte of the answer.
    const credential: ?*const config.Credential = if (chosen != null) null else hs.selection.credential orelse return error.HandshakeFailure;
    var scheme: SignatureScheme = undefined;
    if (credential) |own| {
        if (own.chain.len == 0) return error.HandshakeFailure;
        scheme = handshake.chooseScheme(c, own, .tls1_3, hs.peer_schemes[0..hs.peer_schemes_count]) orelse return error.NoCommonSignatureScheme;
    }

    var public: [kx.public_length_max]u8 = undefined;
    var response = try kx.respond(group, shares.find(group) orelse return error.InternalError, handshake.random(c), &public);
    defer response.secret.wipe();
    c.group = group;
    hs.transcript.select(hs.hash());
    try hs.absorb(c.gpa, m.raw);
    hs.schedule = .init(hs.hash(), if (hs.session) |*s| s.secretSlice() else null);

    handshake.fillRandom(c, &hs.server_random);
    try sendServerHello13(c, hs, &hs.server_random, .{ .group = group, .public = public[0..response.public_length] }, chosen);
    handshake.deriveHandshakeSecrets(c, hs, response.secret.slice());
    try handshake.sendCompatChangeCipherSpec(c, hs);
    try c.installWrite(.handshake, hs.suite, &hs.server_secret);
    try sendEncryptedExtensions(c, hs);
    if (credential) |own| {
        if (hs.selection.client_auth != .none) {
            try sendCertificateRequest13(c, hs);
            hs.certificate_requested = true;
        }
        try handshake.sendCertificate(c, hs, own.chain);
        try handshake.sendCertificateVerify13(c, hs, own, scheme);
    }
    try handshake.sendFinished13(c, hs);
    hs.application = handshake.deriveApplicationSecrets(c, hs);
    // An alert about the client's flight already goes out under this key. No
    // application data does: that waits until the client is known.
    try c.installWrite(.application, hs.suite, &hs.application.server);
    try c.installRead(.handshake, hs.suite, &hs.client_secret);
    hs.state = if (hs.certificate_requested) .server_wait_certificate else .server_wait_finished;
}

const ServerShare = struct { group: NamedGroup, public: ?[]const u8 };

/// Also a HelloRetryRequest, which names a group without a share.
fn sendServerHello13(c: *Connection, hs: *Handshake, server_random: *const [32]u8, share: ServerShare, psk: ?u16) Error!void {
    const w = &c.handshake_out;
    const d = try Draft.begin(c, .server_hello);
    try w.int(u16, types.ProtocolVersion.tls1_2.wire());
    try w.bytes(server_random);
    try w.vector(u8, hs.sessionId());
    try w.int(u16, @backingInt(hs.suite));
    try w.int(u8, 0);
    const extensions = try w.open(u16);
    try w.int(u16, @backingInt(types.ExtensionType.supported_versions));
    try w.int(u16, 2);
    try w.int(u16, types.ProtocolVersion.tls1_3.wire());
    try w.int(u16, @backingInt(types.ExtensionType.key_share));
    const body = try w.open(u16);
    try w.int(u16, @backingInt(share.group));
    if (share.public) |public| try w.vector(u16, public);
    try body.close(w);
    if (psk) |index| {
        try w.int(u16, @backingInt(types.ExtensionType.pre_shared_key));
        try w.int(u16, 2);
        try w.int(u16, index);
    }
    try extensions.close(w);
    try d.end(c, hs);
}

fn sendRetry(c: *Connection, hs: *Handshake, m: Message, group: NamedGroup) Error!void {
    hs.first_hello = try c.gpa.dupe(u8, m.body());
    hs.retried = true;
    hs.retry_group = group;
    c.retried = true;
    hs.transcript.select(hs.hash());
    try hs.absorb(c.gpa, m.raw);
    hs.transcript.replaceWithMessageHash();
    try sendServerHello13(c, hs, &messages.hello_retry_random, .{ .group = group, .public = null }, null);
    try handshake.sendCompatChangeCipherSpec(c, hs);
    // Refused early data may be longer than any cleartext record.
    if (hs.skip_early_data != 0) c.reader_limit = .tls13;
    hs.state = .server_wait_second_client_hello;
}

/// Picks the first identity that opens, fits, and proves knowledge of the key.
/// Leaves its session in `hs.session` and returns its index.
fn choosePsk(c: *Connection, hs: *Handshake, m: Message, offer: *const messages.PskOffer) Error!?u16 {
    if (!hs.peer_dhe_psk) return null;
    var it = offer.iterator();
    for (0..identities_max) |index| {
        const identity = it.next() orelse break;
        if (!try openTicket(c, hs, identity.ticket)) continue;
        const s = &hs.session.?;
        // A suite with the same hash would do (RFC 8446 section 4.2.11), but
        // ours has not changed unless the client's list or the config has.
        if (!fits(c, hs, s) or s.suite != hs.suite or !agesMatch(c, s, identity.obfuscated_age)) continue;
        try checkBinder(hs, m, offer, s, identity.binder);
        return @intCast(index);
    }
    hs.dropSession(c.gpa);
    return null;
}

fn agesMatch(c: *Connection, s: *const Session, obfuscated: u32) bool {
    const claimed: i64 = obfuscated -% s.ticket_age_add;
    // `fits` has bounded the real age to seven days.
    const age = handshake.nowMs(c) - s.issued_ms;
    return @abs(age - claimed) <= age_tolerance_ms;
}

/// RFC 8446 section 4.2.11.2: checked before the key is used for anything.
fn checkBinder(hs: *const Handshake, m: Message, offer: *const messages.PskOffer, s: *const Session, binder: []const u8) Error!void {
    var schedule: key_schedule.Schedule = .init(hs.hash(), s.secretSlice());
    defer schedule.wipe();
    var key = schedule.binderKey(.resumption);
    defer key.wipe();
    var partial = hs.transcript;
    partial.update(m.raw[0 .. m.raw.len - offer.binders_length]);
    partial.select(hs.hash());
    const th = partial.current();
    const mac = key_schedule.finishedMac(hs.hash(), key.slice(), th.slice());
    if (!handshake.equalSecret(mac.slice(), binder)) return error.WrongDigest;
}

fn sendAlpn(c: *Connection) Error!void {
    const name = c.alpnName() orelse return;
    const w = &c.handshake_out;
    try w.int(u16, @backingInt(types.ExtensionType.application_layer_protocol_negotiation));
    const e = try w.open(u16);
    const list = try w.open(u16);
    try w.vector(u8, name);
    try list.close(w);
    try e.close(w);
}

fn sendServerNameAck(c: *Connection, hs: *const Handshake) Error!void {
    // Not after resumption (RFC 6066 section 3).
    if (!hs.selection.acknowledge_server_name or c.server_name.len == 0 or hs.resumed) return;
    try c.handshake_out.int(u16, @backingInt(types.ExtensionType.server_name));
    try c.handshake_out.int(u16, 0);
}

fn sendEncryptedExtensions(c: *Connection, hs: *Handshake) Error!void {
    const w = &c.handshake_out;
    const d = try Draft.begin(c, .encrypted_extensions);
    const extensions = try w.open(u16);
    try sendServerNameAck(c, hs);
    try sendAlpn(c);
    if (c.config.quic) |quic| {
        try w.int(u16, @backingInt(types.ExtensionType.quic_transport_parameters));
        try w.vector(u16, quic.transport_parameters);
    }
    try extensions.close(w);
    try d.end(c, hs);
}

fn writeSchemes(c: *Connection) Error!void {
    const w = &c.handshake_out;
    const list = try w.open(u16);
    for (c.config.verify_schemes) |scheme| try w.int(u16, @backingInt(scheme));
    try list.close(w);
}

fn writeNames(c: *Connection, names: []const []const u8) Error!void {
    const w = &c.handshake_out;
    const list = try w.open(u16);
    for (names) |name| try w.vector(u16, name);
    try list.close(w);
}

fn sendCertificateRequest13(c: *Connection, hs: *Handshake) Error!void {
    const w = &c.handshake_out;
    const d = try Draft.begin(c, .certificate_request);
    try w.vector(u8, &.{});
    const extensions = try w.open(u16);
    try w.int(u16, @backingInt(types.ExtensionType.signature_algorithms));
    const schemes = try w.open(u16);
    try writeSchemes(c);
    try schemes.close(w);
    if (hs.selection.client_ca_names.len != 0) {
        try w.int(u16, @backingInt(types.ExtensionType.certificate_authorities));
        const e = try w.open(u16);
        try writeNames(c, hs.selection.client_ca_names);
        try e.close(w);
    }
    try extensions.close(w);
    try d.end(c, hs);
}

fn receiveCertificate(c: *Connection, hs: *Handshake, m: Message) Error!void {
    try m.expect(.certificate);
    const modern = c.version == .tls1_3;
    var buffer: messages.ChainBuffer = undefined;
    const chain = if (modern)
        try messages.certificate13(m.body(), &buffer)
    else
        try messages.certificate12(m.body(), &buffer);
    try hs.absorb(c.gpa, m.raw);
    if (chain.len == 0) {
        try admitWithoutCertificate(c, hs);
        hs.state = if (modern) .server_wait_finished else .server12_wait_client_key_exchange;
        return;
    }
    try handshake.keepChain(c, hs, chain);
    hs.state = if (modern) .server_wait_certificate_verify else .server12_wait_client_key_exchange;
}

fn finish13(c: *Connection, hs: *Handshake, m: Message) Error!void {
    try handshake.receiveFinished13(c, hs, m);
    try admitWithoutCertificate(c, hs);
    try c.installRead(.application, hs.suite, &hs.application.client);
    const th = hs.transcript.current();
    c.resumption_master = hs.schedule.?.resumptionMaster(th.slice());
    // Without a certificate the session is as old as this connection.
    if (!hs.peer_authenticated) c.authenticated_ms = handshake.nowMs(c);
    if (hs.peer_dhe_psk and c.config.enable_tickets) {
        for (0..c.config.tls13_ticket_count) |i| {
            if (!try sendTicket13(c, hs, @intCast(i))) break;
        }
    }
    try c.complete(hs);
}

fn sendTicket13(c: *Connection, hs: *Handshake, number: u8) Error!bool {
    const lifetime = ticketLifetime(c);
    if (lifetime == 0) return false;
    const hash = hs.hash();
    var psk = key_schedule.resumptionPsk(hash, c.resumption_master.slice(), &.{number});
    defer psk.wipe();
    var add: [4]u8 = undefined;
    handshake.fillRandom(c, &add);
    var s = handshake.sessionTemplate(c, hs.selection.session_context);
    defer s.wipe();
    s.secret = psk.bytes;
    s.secret_length = psk.len;
    s.ticket_age_add = std.mem.readInt(u32, &add, .big);
    s.lifetime_seconds = lifetime;
    const ticket = (try sealTicket(c, &s)) orelse return false;
    defer c.gpa.free(ticket);
    const w = &c.handshake_out;
    // Not part of the transcript, so it is written without a draft.
    try w.int(u8, @backingInt(types.HandshakeType.new_session_ticket));
    const length = try w.open(u24);
    try w.int(u32, lifetime);
    try w.int(u32, s.ticket_age_add);
    try w.vector(u8, &.{number});
    try w.vector(u16, ticket);
    try w.int(u16, 0);
    try length.close(w);
    return true;
}

// TLS 1.2.

fn serve12(c: *Connection, hs: *Handshake, m: Message, hello: *const ClientHello) Error!void {
    const cfg = c.config;
    if (hello.transport_parameters != null) return error.UnsupportedExtension;
    if (std.mem.findScalar(u8, hello.compression_methods, 0) == null) return error.BadCompressionList;
    if (hello.point_formats) |formats| {
        if (std.mem.findScalar(u8, formats, 0) == null) return error.NoUncompressedPoints;
    }
    // RFC 5746 section 3.6: there is nothing to renegotiate yet.
    if (hello.renegotiation_info) |info| if (info.len != 0) return error.HandshakeFailure;
    try chooseAlpn(c, hello);
    hs.extended_master_secret = hello.extended_master_secret;
    c.extended_master_secret = hello.extended_master_secret;

    handshake.fillRandom(c, &hs.server_random);
    // RFC 8446 section 4.1.3.
    if (cfg.max_version == .tls1_3) hs.server_random[24..].* = messages.downgrade_tls12;

    if (hello.session_ticket) |ticket| if (try openTicket(c, hs, ticket)) {
        const s = &hs.session.?;
        const suite_offered = hello.offersSuite(@backingInt(s.suite)) and std.mem.findScalar(CipherSuite, cfg.tls12_suites, s.suite) != null;
        if (suite_offered and fits(c, hs, s)) {
            // RFC 7627 section 5.3: dropping the extension is an attack.
            // Stricter than libssl: a session made without it is not resumed
            // even if the client still does not offer it, which gives up the
            // protection of that RFC (section 5.4) for clients that can do a
            // full handshake as well. No tickets are issued for such sessions
            // either. BoGo's ExtendedMasterSecret-NoToNo-Server wants both.
            if (s.extended_master_secret and !hello.extended_master_secret) return error.ExtendedMasterSecretLost;
            if (s.extended_master_secret) return resume12(c, hs, m, hello, s);
        }
        hs.dropSession(c.gpa);
    };

    const groups = hello.supported_groups orelse return error.HandshakeFailure;
    const group = chooseGroup(c, .tls1_2, groups) orelse return error.HandshakeFailure;
    const credential = hs.selection.credential orelse return error.HandshakeFailure;
    if (credential.chain.len == 0) return error.HandshakeFailure;
    // The suite first, like libssl: it decides which reason a failure gets.
    const authentication: types.Tls12Authentication = switch (credential.key_type) {
        .rsa, .rsa_pss => .rsa,
        .ecdsa_p256, .ecdsa_p384, .ecdsa_p521, .ed25519 => .ecdsa,
    };
    const suite = chooseSuite(c, hello, cfg.tls12_suites, authentication) orelse return error.HandshakeFailure;
    const scheme = handshake.chooseScheme(c, credential, .tls1_2, hs.peer_schemes[0..hs.peer_schemes_count]) orelse return error.NoCommonSignatureScheme;
    hs.suite = suite;
    c.suite = suite;
    c.group = group;
    hs.keep_log = hs.selection.client_auth != .none;
    hs.transcript.select(hs.hash());
    try hs.absorb(c.gpa, m.raw);

    hs.ticket_promised = cfg.enable_tickets and cfg.hooks.sealTicketFn != null and
        hello.session_ticket != null and hello.extended_master_secret;
    // No session id: these sessions live in tickets only.
    try sendServerHello12(c, hs, hello, &.{});
    try handshake.sendCertificate(c, hs, credential.chain);
    hs.key_pair = try .generate(group, handshake.random(c));
    try sendServerKeyExchange(c, hs, credential, scheme);
    if (hs.selection.client_auth != .none) {
        try sendCertificateRequest12(c, hs);
        hs.certificate_requested = true;
    }
    try (try Draft.begin(c, .server_hello_done)).end(c, hs);
    hs.state = if (hs.certificate_requested) .server12_wait_certificate else .server12_wait_client_key_exchange;
}

fn sendServerHello12(c: *Connection, hs: *Handshake, hello: *const ClientHello, session_id: []const u8) Error!void {
    const w = &c.handshake_out;
    const d = try Draft.begin(c, .server_hello);
    try w.int(u16, types.ProtocolVersion.tls1_2.wire());
    try w.bytes(&hs.server_random);
    try w.vector(u8, session_id);
    try w.int(u16, @backingInt(hs.suite));
    try w.int(u8, 0);
    const start = w.written().len;
    const extensions = try w.open(u16);
    if (hs.extended_master_secret) {
        try w.int(u16, @backingInt(types.ExtensionType.extended_master_secret));
        try w.int(u16, 0);
    }
    if (hello.renegotiation_info != null or hello.offersSuite(types.empty_renegotiation_info_scsv)) {
        try w.int(u16, @backingInt(types.ExtensionType.renegotiation_info));
        try w.vector(u16, &.{0});
    }
    if (hello.point_formats != null and !hs.resumed) {
        try w.int(u16, @backingInt(types.ExtensionType.ec_point_formats));
        try w.vector(u16, &.{ 1, 0 });
    }
    if (hs.ticket_promised) {
        try w.int(u16, @backingInt(types.ExtensionType.session_ticket));
        try w.int(u16, 0);
    }
    try sendServerNameAck(c, hs);
    try sendAlpn(c);
    try extensions.close(w);
    // A client without extensions may not know the field at all.
    if (w.written().len == start + 2) w.list.shrinkRetainingCapacity(start);
    try d.end(c, hs);
}

fn resume12(c: *Connection, hs: *Handshake, m: Message, hello: *const ClientHello, s: *const Session) Error!void {
    hs.suite = s.suite;
    c.suite = s.suite;
    hs.master = s.secret;
    try handshake.restorePeer(c, hs, s);
    hs.transcript.select(hs.hash());
    try hs.absorb(c.gpa, m.raw);
    // The echo is how the client learns that the ticket was taken.
    try sendServerHello12(c, hs, hello, hs.sessionId());
    handshake.keyLog(c, hs, "CLIENT_RANDOM", &hs.master);
    try handshake.prepareKeys12(c, hs);
    hs.dropSession(c.gpa);
    try handshake.sendChangeCipherSpecAndFinished12(c, hs);
    hs.state = .server12_wait_change_cipher_spec;
}

fn sendServerKeyExchange(c: *Connection, hs: *Handshake, credential: *const config.Credential, scheme: SignatureScheme) Error!void {
    const w = &c.handshake_out;
    const pair = &hs.key_pair.?;
    const d = try Draft.begin(c, .server_key_exchange);
    const start = w.written().len;
    try w.int(u8, 3); // named_curve
    try w.int(u16, @backingInt(pair.group));
    try w.vector(u8, pair.publicKey());

    var message = codec.Writer.init(c.gpa);
    defer message.deinit();
    try message.bytes(&hs.client_random);
    try message.bytes(&hs.server_random);
    try message.bytes(w.written()[start..]);
    var out: [config.signature_length_max]u8 = undefined;
    const sig = try handshake.sign(credential, scheme, message.written(), &out);
    try w.int(u16, @backingInt(scheme));
    try w.vector(u16, sig);
    try d.end(c, hs);
}

fn sendCertificateRequest12(c: *Connection, hs: *Handshake) Error!void {
    const w = &c.handshake_out;
    const d = try Draft.begin(c, .certificate_request);
    try w.vector(u8, &.{ 64, 1 }); // ecdsa_sign, rsa_sign
    try writeSchemes(c);
    try writeNames(c, hs.selection.client_ca_names);
    try d.end(c, hs);
}

fn receiveClientKeyExchange(c: *Connection, hs: *Handshake, m: Message) Error!void {
    try m.expect(.client_key_exchange);
    const public = try messages.clientKeyExchange(m.body());
    try hs.absorb(c.gpa, m.raw);
    const pair = &hs.key_pair.?;
    var shared = try pair.clientFinish(public);
    defer shared.wipe();
    pair.wipe();
    hs.key_pair = null;
    handshake.deriveMaster12(c, hs, shared.slice());
    try handshake.prepareKeys12(c, hs);
    if (hs.chain.len != 0) {
        hs.state = .server12_wait_certificate_verify;
        return;
    }
    hs.dropLog(c.gpa);
    hs.state = .server12_wait_change_cipher_spec;
}

fn receiveCertificateVerify12(c: *Connection, hs: *Handshake, m: Message) Error!void {
    try m.expect(.certificate_verify);
    const sig = try messages.certificateVerify(m.body());
    try handshake.authenticatePeer(c, hs, sig, hs.log.items);
    hs.dropLog(c.gpa);
    try hs.absorb(c.gpa, m.raw);
    hs.state = .server12_wait_change_cipher_spec;
}

fn finish12(c: *Connection, hs: *Handshake, m: Message) Error!void {
    try handshake.receiveFinished12(c, hs, m);
    try admitWithoutCertificate(c, hs);
    if (!hs.resumed) {
        if (!hs.peer_authenticated) c.authenticated_ms = handshake.nowMs(c);
        if (hs.ticket_promised) try sendTicket12(c, hs);
        try handshake.sendChangeCipherSpecAndFinished12(c, hs);
    }
    try c.complete(hs);
}

/// The ServerHello promised this message, so without a ticket it goes out
/// empty (RFC 5077 section 3.3).
fn sendTicket12(c: *Connection, hs: *Handshake) Error!void {
    var s = handshake.sessionTemplate(c, hs.selection.session_context);
    defer s.wipe();
    s.secret = hs.master;
    s.secret_length = hs.master.len;
    s.lifetime_seconds = ticketLifetime(c);
    const ticket = if (s.lifetime_seconds == 0) null else try sealTicket(c, &s);
    defer if (ticket) |bytes| c.gpa.free(bytes);
    const w = &c.handshake_out;
    const d = try Draft.begin(c, .new_session_ticket);
    try w.int(u32, s.lifetime_seconds);
    try w.vector(u16, ticket orelse &.{});
    try d.end(c, hs);
}
