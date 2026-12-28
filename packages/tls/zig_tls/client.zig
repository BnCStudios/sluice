//! The client side of the TLS 1.3 and TLS 1.2 handshakes.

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

const Connection = connection.Connection;
const Draft = handshake.Draft;
const Error = types.Error;
const ExtensionType = types.ExtensionType;
const Handshake = handshake.Handshake;
const Message = handshake.Message;
const NamedGroup = types.NamedGroup;
const Session = session_file.Session;
const SignatureScheme = types.SignatureScheme;

/// Kept free in the first ClientHello for the cookie of a HelloRetryRequest.
const cookie_reserve = 512;
const session_id_max = 32;

fn offers13(c: *const Connection) bool {
    return c.config.max_version == .tls1_3;
}

fn offers12(c: *const Connection) bool {
    return c.config.min_version == .tls1_2 and c.config.quic == null;
}

pub fn start(c: *Connection, hs: *Handshake) Error!void {
    const cfg = c.config;
    // The TLS 1.2 CertificateVerify covers every message from the start.
    hs.keep_log = offers12(c) and cfg.credential != null;
    handshake.fillRandom(c, &hs.client_random);
    hs.offer = usableSession(c);
    const resumes12 = if (hs.offer) |s| s.version == .tls1_2 else false;
    const by_id = resumes12 and hs.offer.?.by_id;
    if (resumes12 and !by_id) hs.ticket12 = hs.offer.?.ticket;
    // Compatibility mode for TLS 1.3, and the way a server says that it took
    // the ticket for TLS 1.2 (RFC 5077 section 3.4). QUIC forbids it.
    if (cfg.quic == null and (offers13(c) or resumes12)) {
        const id = if (by_id) hs.offer.?.ticket else &.{};
        hs.session_id_length = if (by_id) @intCast(id.len) else hs.session_id_bytes.len;
        if (by_id) @memcpy(hs.session_id_bytes[0..id.len], id) else handshake.fillRandom(c, &hs.session_id_bytes);
    }
    if (offers13(c)) try makeShares(c, hs);
    try sendClientHello(c, hs, null);
    hs.state = .client_wait_server_hello;
}

/// The configured session, unless policy or age rules it out.
fn usableSession(c: *Connection) ?*const Session {
    const cfg = c.config;
    const s = cfg.session orelse return null;
    if (!cfg.enable_tickets) return null;
    if (s.ticket.len == 0 or s.ticket.len > @as(usize, if (s.by_id) session_id_max else types.limits.handshake_message_max)) return null;
    if (s.version != .tls1_2 and (s.version != .tls1_3 or s.by_id)) return null;
    if (s.suite.version() != s.version) return null;
    if (!s.isFresh(handshake.nowMs(c))) return null;
    if (!std.mem.eql(u8, s.server_name, cfg.server_name orelse &.{})) return null;
    if (!std.mem.eql(u8, s.session_context, cfg.session_context)) return null;
    if (s.alpn.len != 0 and !messages.offersProtocol(cfg.alpn, s.alpn)) return null;
    // Resumption skips the certificate, so the check that is left out must
    // have happened, and for the same identity.
    if (cfg.verify_peer and !cfg.accept_unverified) {
        if (!s.peer_verified or s.peer_chain.len == 0) return null;
        const identity = cfg.identity();
        if (identity.len == 0 or !std.mem.eql(u8, s.verified_identity, identity)) return null;
    }
    switch (s.version) {
        .tls1_3 => {
            if (!offers13(c) or s.secret_length != s.suite.hash().digestLength()) return null;
            for (cfg.tls13_suites) |suite| {
                if (suite.hash() == s.suite.hash()) return s;
            }
            return null;
        },
        else => {
            // Stricter than libssl: without the extended master secret a
            // session can be spliced into another connection (RFC 7627
            // section 1), and a client SHOULD NOT offer it (section 5.3).
            // BoGo's ExtendedMasterSecret-NoToNo-Client wants it resumed.
            if (!offers12(c) or !s.extended_master_secret or s.secret_length != 48) return null;
            if (std.mem.findScalar(types.CipherSuite, cfg.tls12_suites, s.suite) == null) return null;
            return s;
        },
    }
}

fn makeShares(c: *Connection, hs: *Handshake) Error!void {
    if (c.config.key_share_groups) |groups| {
        for (groups, 0..) |group, i| hs.shares[i] = try .generate(group, handshake.random(c));
        return;
    }
    const first = c.config.groups[0];
    hs.shares[0] = try .generate(first, handshake.random(c));
    if (first.isAllowedIn(.tls1_2)) return;
    for (c.config.groups[1..]) |group| {
        if (!group.isAllowedIn(.tls1_2)) continue;
        hs.shares[1] = try .generate(group, handshake.random(c));
        return;
    }
}

/// Starts an extension and remembers it, since the server may only answer
/// what was sent.
fn extension(c: *Connection, hs: *Handshake, kind: ExtensionType) Error!codec.Writer.Block(u16) {
    if (hs.sent_extensions_count == hs.sent_extensions.len) return error.InternalError;
    hs.sent_extensions[hs.sent_extensions_count] = kind;
    hs.sent_extensions_count += 1;
    try c.handshake_out.int(u16, @backingInt(kind));
    return c.handshake_out.open(u16);
}

fn sentExtension(hs: *const Handshake, kind: ExtensionType) bool {
    return std.mem.findScalar(ExtensionType, hs.sent_extensions[0..hs.sent_extensions_count], kind) != null;
}

/// The alert for an extension that `allowed` does not name: RFC 8446 section
/// 4.2 tells apart the ones nobody asked for and the ones in the wrong message.
fn refuseExtension(hs: *const Handshake, kind: ExtensionType) Error {
    return if (sentExtension(hs, kind)) error.MisplacedExtension else error.UnsupportedExtension;
}

/// The longest ClientHello, header included, that a server is sure to take:
/// this engine and libssl refuse more. Over TCP they limit the body. Over QUIC
/// they limit what may wait at the Initial level, which has the header too.
fn helloMax(c: *const Connection) usize {
    const most = types.limits.handshake_message_max;
    return if (c.config.quic != null) most else 4 + most;
}

/// Leaves out a session that does not fit the first ClientHello, which costs a
/// full handshake. The second one must repeat what the first one offered
/// (RFC 8446 section 4.1.2): the TLS 1.2 ticket as it was, and every key that
/// suits the server's cipher suite. `retry` has dropped the others. So one that
/// is still too long after `retryReserve` ends the connection here.
fn sendClientHello(c: *Connection, hs: *Handshake, cookie: ?[]const u8) Error!void {
    const w = &c.handshake_out;
    var d = try encodeClientHello(c, hs, cookie);
    const holds_ticket = hs.ticket12.len != 0 or (hs.offer != null and hs.offer.?.version == .tls1_3);
    if (!hs.retried and holds_ticket and w.written().len - d.start > helloMax(c) - retryReserve(c, hs)) {
        w.list.shrinkRetainingCapacity(d.start);
        dropOffer(c, hs);
        d = try encodeClientHello(c, hs, cookie);
    }
    if (w.written().len - d.start > helloMax(c)) return error.ClientHelloTooLong;
    if (hs.offer) |s| if (s.version == .tls1_3) signBinder(hs, s, w.written()[d.start..]);
    try d.end(c, hs);
}

/// How much longer the second ClientHello may get than the first: by a cookie
/// and by one share of the largest group. Without this a retry could fail over
/// a session that the first hello should not have offered.
fn retryReserve(c: *const Connection, hs: *const Handshake) usize {
    if (!offers13(c)) return 0;
    var sent: usize = 0;
    for (&hs.shares) |*share| if (share.*) |*pair| {
        sent += 4 + pair.publicKey().len;
    };
    var largest: usize = 0;
    for (c.config.groups) |group| largest = @max(largest, 4 + kx.clientPublicLength(group));
    // The extension around the cookie takes six bytes.
    return 6 + cookie_reserve + (largest -| sent);
}

/// Goes on with a full handshake. Only for the first ClientHello.
fn dropOffer(c: *const Connection, hs: *Handshake) void {
    hs.offer = null;
    hs.ticket12 = &.{};
    // It only served to recognise the resumption.
    if (!offers13(c)) hs.session_id_length = 0;
}

/// Fills in the binder at the end of `raw` (RFC 8446 section 4.2.11.2).
pub fn signBinder(hs: *const Handshake, s: *const Session, raw: []u8) void {
    const hash = s.suite.hash();
    const size = hash.digestLength();
    var schedule: key_schedule.Schedule = .init(hash, s.secretSlice());
    defer schedule.wipe();
    var key = schedule.binderKey(.resumption);
    defer key.wipe();
    var partial = hs.transcript;
    partial.update(raw[0 .. raw.len - size - 3]);
    partial.select(hash);
    const th = partial.current();
    const mac = key_schedule.finishedMac(hash, key.slice(), th.slice());
    @memcpy(raw[raw.len - size ..], mac.slice());
}

/// Writes the whole message, except that the binder is still zero.
fn encodeClientHello(c: *Connection, hs: *Handshake, cookie: ?[]const u8) Error!Draft {
    const cfg = c.config;
    const w = &c.handshake_out;
    hs.sent_extensions_count = 0;
    const d = try Draft.begin(c, .client_hello);
    try w.int(u16, types.ProtocolVersion.tls1_2.wire());
    try w.bytes(&hs.client_random);
    try w.vector(u8, hs.sessionId());
    const suites = try w.open(u16);
    const before = w.written().len;
    if (offers13(c)) for (cfg.tls13_suites) |suite| try w.int(u16, @backingInt(suite));
    if (offers12(c)) for (cfg.tls12_suites) |suite| try w.int(u16, @backingInt(suite));
    if (w.written().len == before) return error.InternalError;
    try suites.close(w);
    try w.vector(u8, &.{0});

    const extensions = try w.open(u16);
    if (cfg.server_name) |name| {
        const e = try extension(c, hs, .server_name);
        const list = try w.open(u16);
        try w.int(u8, 0);
        try w.vector(u16, name);
        try list.close(w);
        try e.close(w);
    }
    if (offers12(c)) {
        try (try extension(c, hs, .extended_master_secret)).close(w);
        const e = try extension(c, hs, .renegotiation_info);
        try w.vector(u8, &.{});
        try e.close(w);
        const formats = try extension(c, hs, .ec_point_formats);
        try w.vector(u8, &.{0});
        try formats.close(w);
        if (cfg.enable_tickets) {
            const ticket = try extension(c, hs, .session_ticket);
            try w.bytes(hs.ticket12);
            try ticket.close(w);
        }
    }
    {
        const e = try extension(c, hs, .supported_groups);
        const list = try w.open(u16);
        const first = w.written().len;
        for (cfg.groups) |group| {
            if (offers13(c) or group.isAllowedIn(.tls1_2)) try w.int(u16, @backingInt(group));
        }
        if (w.written().len == first) return error.InternalError;
        try list.close(w);
        try e.close(w);
    }
    if (cfg.alpn.len != 0) {
        const e = try extension(c, hs, .application_layer_protocol_negotiation);
        try w.vector(u16, cfg.alpn);
        try e.close(w);
    }
    {
        const e = try extension(c, hs, .signature_algorithms);
        const list = try w.open(u16);
        for (cfg.verify_schemes) |scheme| try w.int(u16, @backingInt(scheme));
        try list.close(w);
        try e.close(w);
    }
    if (offers13(c)) {
        const versions = try extension(c, hs, .supported_versions);
        const list = try w.open(u8);
        try w.int(u16, types.ProtocolVersion.tls1_3.wire());
        if (offers12(c)) try w.int(u16, types.ProtocolVersion.tls1_2.wire());
        try list.close(w);
        try versions.close(w);

        const e = try extension(c, hs, .key_share);
        const shares = try w.open(u16);
        for (&hs.shares) |*share| if (share.*) |*pair| {
            try w.int(u16, @backingInt(pair.group));
            try w.vector(u16, pair.publicKey());
        };
        try shares.close(w);
        try e.close(w);

        const modes = try extension(c, hs, .psk_key_exchange_modes);
        try w.vector(u8, &.{1}); // psk_dhe_ke
        try modes.close(w);
    }
    if (cookie) |value| {
        const e = try extension(c, hs, .cookie);
        try w.vector(u16, value);
        try e.close(w);
    }
    if (cfg.quic) |quic| {
        const e = try extension(c, hs, .quic_transport_parameters);
        try w.bytes(quic.transport_parameters);
        try e.close(w);
    }
    if (cfg.quic == null) try padHello(c, hs, w.written().len - d.start);
    if (hs.offer) |s| if (s.version == .tls1_3) {
        const e = try extension(c, hs, .pre_shared_key);
        const identities = try w.open(u16);
        try w.vector(u16, s.ticket);
        // `isFresh` bounded the age; the sum wraps (RFC 8446 section 4.2.11.1).
        const age: u32 = @truncate(@as(u64, @bitCast(handshake.nowMs(c) -% s.issued_ms)));
        try w.int(u32, age +% s.ticket_age_add);
        try identities.close(w);
        const binders = try w.open(u16);
        const zero: [types.digest_length_max]u8 = @splat(0);
        try w.vector(u8, zero[0..s.suite.hash().digestLength()]);
        try binders.close(w);
        try e.close(w);
    };
    try extensions.close(w);
    try d.length.close(w);
    return d;
}

/// Some old middleboxes hang on hellos of 256 to 511 bytes (RFC 7685).
fn padHello(c: *Connection, hs: *Handshake, written: usize) Error!void {
    var length = written;
    if (hs.offer) |s| if (s.version == .tls1_3) {
        // The pre_shared_key extension still to come: headers, age, binder.
        length += 4 + 2 + 2 + s.ticket.len + 4 + 2 + 1 + s.suite.hash().digestLength();
    };
    if (length < 256 or length >= 512) return;
    const missing = 512 - length;
    const zero: [256]u8 = @splat(0);
    const e = try extension(c, hs, .padding);
    // At least one byte, since an empty last extension upset others.
    try c.handshake_out.bytes(zero[0..if (missing > 4) missing - 4 else 1]);
    try e.close(&c.handshake_out);
}

pub fn onMessage(c: *Connection, hs: *Handshake, m: Message) Error!void {
    switch (hs.state) {
        .client_wait_server_hello => try receiveServerHello(c, hs, m),
        .client_wait_encrypted_extensions => try receiveEncryptedExtensions(c, hs, m),
        .client_wait_certificate_or_request => {
            if (m.kind == .certificate_request) return receiveCertificateRequest13(c, hs, m);
            try receiveCertificate(c, hs, m);
        },
        .client_wait_certificate => try receiveCertificate(c, hs, m),
        .client_wait_certificate_verify => {
            try handshake.receiveCertificateVerify13(c, hs, m);
            hs.state = .client_wait_finished;
        },
        .client_wait_finished => try finish13(c, hs, m),

        .client12_wait_certificate => try receiveCertificate(c, hs, m),
        .client12_wait_server_key_exchange => try receiveServerKeyExchange(c, hs, m),
        .client12_wait_request_or_done => {
            if (m.kind == .certificate_request) return receiveCertificateRequest12(c, hs, m);
            try receiveServerHelloDone(c, hs, m);
        },
        .client12_wait_done => try receiveServerHelloDone(c, hs, m),
        .client12_wait_ticket => try receiveTicket12(c, hs, m),
        .client12_wait_finished => try finish12(c, hs, m),
        else => return error.UnexpectedMessage,
    }
}

fn receiveServerHello(c: *Connection, hs: *Handshake, m: Message) Error!void {
    try m.expect(.server_hello);
    const hello = try messages.ServerHello.parse(m.body());
    var version: types.ProtocolVersion = @fromBackingInt(hello.legacy_version);
    if (hello.extensions.find(.supported_versions)) |body| {
        const selected = try messages.wholeInt(u16, body);
        if (!sentExtension(hs, .supported_versions)) return error.UnsupportedExtension;
        // Only TLS 1.3 and later may be chosen this way.
        if (selected != types.ProtocolVersion.tls1_3.wire()) return if (hs.retried) error.SecondHelloVersion else error.MisplacedExtension;
        if (hello.legacy_version != types.ProtocolVersion.tls1_2.wire()) return error.IllegalParameter;
        version = .tls1_3;
    } else {
        if (hs.retried) return error.SecondHelloVersion;
        if (hello.isHelloRetryRequest()) return error.IllegalParameter;
        if (version != .tls1_2 or !offers12(c)) return error.ProtocolVersion;
        if (offers13(c)) try checkDowngrade(hello.random);
        // Tolerated only as long as TLS 1.3 was still possible.
        if (hs.early_change_cipher_spec) return error.UnexpectedMessage;
    }
    // libssl reads this field as a constant part of the TLS 1.3 message.
    if (hello.compression_method != 0) return if (version == .tls1_3) error.DecodeError else error.UnsupportedCompression;
    c.version = version;
    if (version == .tls1_2) return receiveServerHello12(c, hs, m, &hello);

    if (!std.mem.eql(u8, hello.session_id, hs.sessionId())) return error.IllegalParameter;
    const suite = hello.cipher_suite;
    if (std.mem.findScalar(types.CipherSuite, c.config.tls13_suites, suite) == null) return error.WrongCipher;
    if (hs.retried and suite != hs.suite) return error.WrongCipher;
    hs.suite = suite;
    if (hello.isHelloRetryRequest()) return retry(c, hs, m, &hello);
    try receiveServerHello13(c, hs, m, &hello);
}

/// RFC 8446 section 4.1.3: a server that knows TLS 1.3 marks its random when
/// it was talked down to less.
fn checkDowngrade(server_random: *const [32]u8) Error!void {
    const tail = server_random[24..];
    for ([_]*const [8]u8{ &messages.downgrade_tls12, &messages.downgrade_tls11, &messages.downgrade_jdk11 }) |marker| {
        if (std.mem.eql(u8, tail, marker)) return error.Downgrade;
    }
}

fn retry(c: *Connection, hs: *Handshake, m: Message, hello: *const messages.ServerHello) Error!void {
    if (hs.retried) return error.UnexpectedMessage;
    var group: ?NamedGroup = null;
    var cookie: ?[]const u8 = null;
    var it = hello.extensions.iterator();
    while (it.next()) |entry| switch (entry.kind) {
        .supported_versions => {},
        .key_share => group = @fromBackingInt(try messages.wholeInt(u16, entry.body)),
        .cookie => cookie = try messages.cookieValue(entry.body),
        else => return refuseExtension(hs, entry.kind),
    };
    // A retry that changes nothing would only repeat.
    if (group == null and cookie == null) return error.EmptyRetry;
    if (group) |wanted| {
        if (std.mem.findScalar(NamedGroup, c.config.groups, wanted) == null) return error.WrongCurve;
        for (&hs.shares) |*share| {
            if (share.*) |*pair| if (pair.group == wanted) return error.WrongCurve;
        }
        hs.wipeShares();
        hs.shares[0] = try .generate(wanted, handshake.random(c));
    }
    try c.requireMessageBoundary();
    hs.retried = true;
    hs.retry_group = group;
    c.retried = true;
    // TLS 1.2 is out of the question now.
    hs.dropLog(c.gpa);
    if (hs.offer) |s| {
        if (s.version != .tls1_3 or s.suite.hash() != hs.hash()) hs.offer = null;
    }
    hs.transcript.select(hs.hash());
    hs.transcript.replaceWithMessageHash();
    try hs.absorb(c.gpa, m.raw);
    try handshake.sendCompatChangeCipherSpec(c, hs);
    try sendClientHello(c, hs, cookie);
}

fn receiveServerHello13(c: *Connection, hs: *Handshake, m: Message, hello: *const messages.ServerHello) Error!void {
    var share: ?messages.KeyShare = null;
    var accepted = false;
    var it = hello.extensions.iterator();
    while (it.next()) |entry| switch (entry.kind) {
        .supported_versions => {},
        .key_share => share = try messages.serverKeyShare(entry.body),
        .pre_shared_key => {
            if (!sentExtension(hs, .pre_shared_key)) return error.UnsupportedExtension;
            if (try messages.wholeInt(u16, entry.body) != 0) return error.PskIdentityNotFound;
            accepted = true;
        },
        else => return refuseExtension(hs, entry.kind),
    };
    // Checked while an alert can still go out in the clear.
    try c.requireMessageBoundary();
    // Only psk_dhe_ke is offered, so a share is always needed.
    const theirs = share orelse return error.MissingKeyShare;
    if (hs.retry_group) |group| if (theirs.group != group) return error.WrongCurve;
    const pair = for (&hs.shares) |*own| {
        if (own.*) |*pair| if (pair.group == theirs.group) break pair;
    } else return error.WrongCurve;
    var psk: ?[]const u8 = null;
    if (accepted) {
        const s = hs.offer orelse return error.InternalError;
        if (s.suite.hash() != hs.hash()) return error.SessionHashMismatch;
        psk = s.secretSlice();
    }

    hs.server_random = hello.random.*;
    c.suite = hs.suite;
    c.group = theirs.group;
    hs.dropLog(c.gpa);
    hs.transcript.select(hs.hash());
    try hs.absorb(c.gpa, m.raw);
    var shared = try pair.clientFinish(theirs.public);
    defer shared.wipe();
    hs.wipeShares();
    hs.schedule = .init(hs.hash(), psk);
    handshake.deriveHandshakeSecrets(c, hs, shared.slice());
    // Our keys change now as well, so that any alert from here on is sealed.
    try handshake.sendCompatChangeCipherSpec(c, hs);
    try c.installWrite(.handshake, hs.suite, &hs.client_secret);
    try c.installRead(.handshake, hs.suite, &hs.server_secret);
    if (accepted) try handshake.restorePeer(c, hs, hs.offer.?);
    hs.state = .client_wait_encrypted_extensions;
}

fn receiveAlpn(c: *Connection, hs: *const Handshake, body: []const u8) Error!void {
    if (!sentExtension(hs, .application_layer_protocol_negotiation)) return error.UnsupportedExtension;
    const name = try messages.selectedProtocol(body);
    if (!messages.offersProtocol(c.config.alpn, name)) return error.UnofferedProtocol;
    try c.setAlpn(name);
}

fn receiveEncryptedExtensions(c: *Connection, hs: *Handshake, m: Message) Error!void {
    try m.expect(.encrypted_extensions);
    const extensions = try messages.encryptedExtensions(m.body());
    var it = extensions.iterator();
    while (it.next()) |entry| {
        if (!sentExtension(hs, entry.kind)) return error.UnsupportedExtension;
        switch (entry.kind) {
            .server_name => try messages.emptyBody(entry.body),
            .supported_groups => _ = try messages.signatureSchemes(entry.body), // same shape
            .application_layer_protocol_negotiation => try receiveAlpn(c, hs, entry.body),
            .quic_transport_parameters => try c.setPeerParameters(entry.body),
            // Offered, but with no place here. RFC 8446 section 4.3.1 has
            // illegal_parameter for it; libssl does not tell it apart.
            else => return error.ForbiddenExtension,
        }
    }
    if (c.config.quic != null) {
        if (c.peer_parameters == null) return error.MissingExtension;
        // RFC 9001 section 8.1.
        if (c.config.alpn.len != 0 and c.alpnName() == null) return error.NoApplicationProtocol;
    }
    try hs.absorb(c.gpa, m.raw);
    hs.state = if (hs.resumed) .client_wait_finished else .client_wait_certificate_or_request;
}

/// Remembers how to answer a CertificateRequest. A client without a
/// certificate says so, but like libssl one whose certificate does not suit
/// the server stops instead of going on as nobody.
fn chooseClientScheme(c: *Connection, hs: *Handshake, peer: codec.List16) Error!void {
    hs.certificate_requested = true;
    const credential = c.config.credential orelse return;
    if (credential.chain.len == 0) return;
    storePeerSchemes(hs, peer);
    hs.certificate_scheme = handshake.chooseScheme(c, credential, c.version.?, hs.peer_schemes[0..hs.peer_schemes_count]) orelse return error.NoCommonSignatureScheme;
}

/// Keeps each known scheme once, wherever it stands in the list.
pub fn storePeerSchemes(hs: *Handshake, list: codec.List16) void {
    hs.peer_schemes_count = 0;
    for (0..list.count()) |i| {
        const scheme: SignatureScheme = @fromBackingInt(list.at(i));
        if (handshake.authenticationOf(scheme) == null) continue;
        if (std.mem.findScalar(SignatureScheme, hs.peer_schemes[0..hs.peer_schemes_count], scheme) != null) continue;
        hs.peer_schemes[hs.peer_schemes_count] = scheme;
        hs.peer_schemes_count += 1;
    }
}

fn receiveCertificateRequest13(c: *Connection, hs: *Handshake, m: Message) Error!void {
    try chooseClientScheme(c, hs, try messages.certificateRequest13(m.body()));
    try hs.absorb(c.gpa, m.raw);
    hs.state = .client_wait_certificate;
}

fn receiveCertificate(c: *Connection, hs: *Handshake, m: Message) Error!void {
    try m.expect(.certificate);
    var buffer: messages.ChainBuffer = undefined;
    const chain = if (c.version == .tls1_3)
        try messages.certificate13(m.body(), &buffer)
    else
        try messages.certificate12(m.body(), &buffer);
    // RFC 8446 section 4.4.2.4: a server never goes without.
    if (chain.len == 0) return if (c.version == .tls1_3) error.EmptyCertificateList else error.DecodeError;
    try handshake.keepChain(c, hs, chain);
    try hs.absorb(c.gpa, m.raw);
    hs.state = if (c.version == .tls1_3) .client_wait_certificate_verify else .client12_wait_server_key_exchange;
}

fn finish13(c: *Connection, hs: *Handshake, m: Message) Error!void {
    try handshake.receiveFinished13(c, hs, m);
    var secrets = handshake.deriveApplicationSecrets(c, hs);
    defer secrets.wipe();
    try c.requireMessageBoundary();

    if (hs.certificate_requested) {
        if (hs.certificate_scheme) |scheme| {
            const credential = c.config.credential.?;
            try handshake.sendCertificate(c, hs, credential.chain);
            try handshake.sendCertificateVerify13(c, hs, credential, scheme);
        } else {
            // RFC 8446 section 4.4.2: an empty list, and the server decides.
            try handshake.sendCertificate(c, hs, &.{});
        }
    }
    try handshake.sendFinished13(c, hs);
    const th = hs.transcript.current();
    c.resumption_master = hs.schedule.?.resumptionMaster(th.slice());
    // In this order, like libssl: QUIC hands both keys to the application.
    try c.installWrite(.application, hs.suite, &secrets.client);
    try c.installRead(.application, hs.suite, &secrets.server);
    try c.complete(hs);
}

pub fn receiveTicket13(c: *Connection, m: Message) Error!void {
    const ticket = try messages.NewSessionTicket13.parse(m.body());
    const store = c.config.hooks.onNewSessionFn orelse return;
    if (!c.config.enable_tickets or ticket.lifetime_seconds == 0) return;
    const hash = c.suite.?.hash();
    var psk = key_schedule.resumptionPsk(hash, c.resumption_master.slice(), ticket.nonce);
    defer psk.wipe();
    var s = handshake.sessionTemplate(c, c.config.session_context);
    defer s.wipe();
    s.secret = psk.bytes;
    s.secret_length = psk.len;
    s.ticket = ticket.ticket;
    s.ticket_age_add = ticket.age_add;
    s.lifetime_seconds = @min(ticket.lifetime_seconds, Session.lifetime_seconds_max);
    store(c.config.hooks.ptr, &s);
}

// TLS 1.2.

fn receiveServerHello12(c: *Connection, hs: *Handshake, m: Message, hello: *const messages.ServerHello) Error!void {
    const suite = hello.cipher_suite;
    if (std.mem.findScalar(types.CipherSuite, c.config.tls12_suites, suite) == null) return error.WrongCipher;
    hs.suite = suite;
    hs.server_random = hello.random.*;
    hs.wipeShares();
    c.suite = suite;

    var it = hello.extensions.iterator();
    while (it.next()) |entry| {
        if (!sentExtension(hs, entry.kind)) return error.UnsupportedExtension;
        switch (entry.kind) {
            .server_name => try messages.emptyBody(entry.body),
            .extended_master_secret => {
                try messages.emptyBody(entry.body);
                hs.extended_master_secret = true;
            },
            // RFC 5746 section 3.4: not empty means an attack.
            .renegotiation_info => if ((try messages.renegotiatedConnection(entry.body)).len != 0) return error.HandshakeFailure,
            .ec_point_formats => {
                const formats = try messages.pointFormats(entry.body);
                if (std.mem.findScalar(u8, formats, 0) == null) return error.NoUncompressedPoints;
            },
            .session_ticket => {
                try messages.emptyBody(entry.body);
                hs.ticket_promised = true;
            },
            .application_layer_protocol_negotiation => try receiveAlpn(c, hs, entry.body),
            // Not meant to be here, but some servers send it. It changes
            // nothing: the group comes with ServerKeyExchange.
            .supported_groups => _ = try messages.signatureSchemes(entry.body),
            else => return error.IllegalParameter,
        }
    }
    hs.transcript.select(hs.hash());
    try hs.absorb(c.gpa, m.raw);

    const echoed = hello.session_id.len != 0 and std.mem.eql(u8, hello.session_id, hs.sessionId());
    if (!echoed) {
        hs.offer = null;
        hs.server_session_id_length = @intCast(hello.session_id.len);
        @memcpy(hs.server_session_id[0..hello.session_id.len], hello.session_id);
        c.extended_master_secret = hs.extended_master_secret;
        hs.state = .client12_wait_certificate;
        return;
    }
    // Nothing but a TLS 1.2 session justifies the echo.
    const s = hs.offer orelse return error.UnknownSessionId;
    if (s.version != .tls1_2) return error.SessionVersionMismatch;
    if (s.suite != suite) return error.SessionCipherMismatch;
    // RFC 7627 section 5.3.
    if (s.extended_master_secret != hs.extended_master_secret) return if (s.extended_master_secret) error.ExtendedMasterSecretLost else error.ExtendedMasterSecretGained;
    c.extended_master_secret = hs.extended_master_secret;
    hs.master = s.secret;
    try handshake.restorePeer(c, hs, s);
    handshake.keyLog(c, hs, "CLIENT_RANDOM", &hs.master);
    try handshake.prepareKeys12(c, hs);
    hs.dropLog(c.gpa);
    hs.state = if (hs.ticket_promised) .client12_wait_ticket else .client12_wait_change_cipher_spec;
}

fn receiveServerKeyExchange(c: *Connection, hs: *Handshake, m: Message) Error!void {
    try m.expect(.server_key_exchange);
    const exchange = try messages.ServerKeyExchange.parse(m.body());
    if (!exchange.group.isAllowedIn(.tls1_2)) return error.WrongCurve;
    if (std.mem.findScalar(NamedGroup, c.config.groups, exchange.group) == null) return error.WrongCurve;
    // The suite names the kind of key that signs.
    if (handshake.authenticationOf(exchange.signature.scheme) != hs.suite.tls12Authentication()) return error.WrongSignatureScheme;

    var w = codec.Writer.init(c.gpa);
    defer w.deinit();
    try w.bytes(&hs.client_random);
    try w.bytes(&hs.server_random);
    try w.bytes(exchange.params);
    try handshake.authenticatePeer(c, hs, exchange.signature, w.written());

    c.group = exchange.group;
    hs.key_pair = try .generate(exchange.group, handshake.random(c));
    var shared = try hs.key_pair.?.clientFinish(exchange.public);
    defer shared.wipe();
    // Parked in the master secret until ClientKeyExchange can be hashed.
    @memset(&hs.master, 0);
    if (shared.slice().len > hs.master.len) return error.InternalError;
    @memcpy(hs.master[0..shared.slice().len], shared.slice());
    hs.premaster_length = @intCast(shared.slice().len);
    try hs.absorb(c.gpa, m.raw);
    hs.state = .client12_wait_request_or_done;
}

fn receiveCertificateRequest12(c: *Connection, hs: *Handshake, m: Message) Error!void {
    const request = try messages.CertificateRequest12.parse(m.body());
    if (c.config.credential) |credential| if (credential.chain.len != 0) {
        const wanted: u8 = switch (credential.key_type) {
            .rsa, .rsa_pss => 1, // rsa_sign
            .ecdsa_p256, .ecdsa_p384, .ecdsa_p521, .ed25519 => 64, // ecdsa_sign
        };
        if (std.mem.findScalar(u8, request.certificate_types, wanted) == null) return error.UnknownCertificateType;
    };
    try chooseClientScheme(c, hs, request.schemes);
    try hs.absorb(c.gpa, m.raw);
    hs.state = .client12_wait_done;
}

fn receiveServerHelloDone(c: *Connection, hs: *Handshake, m: Message) Error!void {
    try m.expect(.server_hello_done);
    try messages.emptyBody(m.body());
    try c.requireMessageBoundary();
    try hs.absorb(c.gpa, m.raw);
    if (hs.certificate_requested) {
        const chain: []const []const u8 = if (hs.certificate_scheme != null) c.config.credential.?.chain else &.{};
        try handshake.sendCertificate(c, hs, chain);
    }
    {
        const d = try Draft.begin(c, .client_key_exchange);
        try c.handshake_out.vector(u8, hs.key_pair.?.publicKey());
        try d.end(c, hs);
        hs.key_pair.?.wipe();
        hs.key_pair = null;
    }
    var premaster = hs.master;
    defer std.crypto.secureZero(u8, &premaster);
    handshake.deriveMaster12(c, hs, premaster[0..hs.premaster_length]);
    try handshake.prepareKeys12(c, hs);
    if (hs.certificate_scheme) |scheme| {
        try handshake.sendCertificateVerify(c, hs, c.config.credential.?, scheme, hs.log.items);
    }
    hs.dropLog(c.gpa);
    try handshake.sendChangeCipherSpecAndFinished12(c, hs);
    hs.state = if (hs.ticket_promised) .client12_wait_ticket else .client12_wait_change_cipher_spec;
}

fn receiveTicket12(c: *Connection, hs: *Handshake, m: Message) Error!void {
    try m.expect(.new_session_ticket);
    const ticket = try messages.NewSessionTicket12.parse(m.body());
    // Kept until the server's Finished proves that nobody changed it.
    hs.ticket = try c.gpa.dupe(u8, ticket.ticket);
    hs.ticket_lifetime_hint = ticket.lifetime_hint;
    try hs.absorb(c.gpa, m.raw);
    hs.state = .client12_wait_change_cipher_spec;
}

fn finish12(c: *Connection, hs: *Handshake, m: Message) Error!void {
    try handshake.receiveFinished12(c, hs, m);
    try c.requireMessageBoundary();
    if (hs.resumed) try handshake.sendChangeCipherSpecAndFinished12(c, hs);
    // Reported even without the extended master secret, which the session
    // remembers; `usableSession` then never offers it.
    // A server that keeps sessions itself names them in its hello. BoGo's
    // OmitExtensions-ServerHello-TLS12 and EmptyExtensions-ServerHello-TLS12
    // expect such a session to be reported.
    const by_id = hs.ticket.len == 0;
    const ticket = if (by_id) hs.server_session_id[0..hs.server_session_id_length] else hs.ticket;
    if (ticket.len != 0) if (c.config.hooks.onNewSessionFn) |store| {
        var s = handshake.sessionTemplate(c, c.config.session_context);
        defer s.wipe();
        s.secret = hs.master;
        s.secret_length = hs.master.len;
        s.ticket = ticket;
        s.by_id = by_id;
        // Zero means that the server gives no hint (RFC 5077 section 3.3).
        const hint = if (hs.ticket_lifetime_hint == 0) c.config.ticket_lifetime_seconds else hs.ticket_lifetime_hint;
        s.lifetime_seconds = @min(hint, Session.lifetime_seconds_max);
        store(c.config.hooks.ptr, &s);
    };
    try c.complete(hs);
}
