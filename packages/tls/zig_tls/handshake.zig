//! State and steps shared by the client and server handshakes. Everything
//! here lives only until the handshake completes or fails, then it is wiped.

const std = @import("std");
const builtin = @import("builtin");
const types = @import("types.zig");
const config = @import("config.zig");
const codec = @import("codec.zig");
const messages = @import("messages.zig");
const session_file = @import("session.zig");
const connection = @import("connection.zig");
const key_schedule = @import("key_schedule.zig");
const prf12 = @import("prf12.zig");
const kx = @import("kx.zig");
const record = @import("record.zig");
const signature = @import("signature.zig");
const transcript = @import("transcript.zig");

const Connection = connection.Connection;
const Error = types.Error;
const Secret = key_schedule.Secret;
const Session = session_file.Session;
const SignatureScheme = types.SignatureScheme;

pub const State = enum(u8) {
    client_start,
    client_wait_server_hello,
    client_wait_encrypted_extensions,
    client_wait_certificate_or_request,
    client_wait_certificate,
    client_wait_certificate_verify,
    client_wait_finished,

    client12_wait_certificate,
    client12_wait_server_key_exchange,
    client12_wait_request_or_done,
    client12_wait_done,
    client12_wait_ticket,
    client12_wait_change_cipher_spec,
    client12_wait_finished,

    server_wait_client_hello,
    server_wait_second_client_hello,
    server_wait_certificate,
    server_wait_certificate_verify,
    server_wait_finished,

    server12_wait_certificate,
    server12_wait_client_key_exchange,
    server12_wait_certificate_verify,
    server12_wait_change_cipher_spec,
    server12_wait_finished,
};

/// One handshake message. `raw` includes the header.
pub const Message = struct {
    kind: types.HandshakeType,
    raw: []const u8,

    pub fn body(m: Message) []const u8 {
        return m.raw[4..];
    }

    pub fn expect(m: Message, kind: types.HandshakeType) Error!void {
        if (m.kind != kind) return error.UnexpectedMessage;
    }
};

/// How many schemes `authenticationOf` knows.
const known_schemes = std.enums.values(SignatureScheme).len;
pub const shares_max = 4;
const sent_extensions_max = 24;

pub const Handshake = struct {
    state: State,
    transcript: transcript.Transcript,
    /// All messages so far, kept only while a TLS 1.2 CertificateVerify may
    /// still have to be made or checked over them.
    log: std.ArrayList(u8) = .empty,
    keep_log: bool,

    client_random: [32]u8 = @splat(0),
    server_random: [32]u8 = @splat(0),
    session_id_bytes: [32]u8 = @splat(0),
    session_id_length: u8 = 0,

    suite: types.CipherSuite = @fromBackingInt(0),
    retried: bool = false,
    retry_group: ?types.NamedGroup = null,
    sent_change_cipher_spec: bool = false,

    schedule: ?key_schedule.Schedule = null,
    client_secret: Secret = .{},
    server_secret: Secret = .{},

    /// TLS 1.2.
    master: [prf12.master_length]u8 = @splat(0),
    extended_master_secret: bool = false,
    /// While `master` still holds the ECDHE result.
    premaster_length: u8 = 0,
    ticket_promised: bool = false,
    next_reader: record.Protection = .none,
    next_writer: record.Protection = .none,
    key_pair: ?kx.KeyPair = null,

    resumed: bool = false,
    peer_authenticated: bool = false,
    /// The peer's chain until its signature and the policy have accepted it.
    chain: []const []const u8 = &.{},

    // Client only.
    shares: [shares_max]?kx.KeyPair = @splat(null),
    sent_extensions: [sent_extensions_max]types.ExtensionType = undefined,
    sent_extensions_count: usize = 0,
    /// The configured session, once it is actually offered.
    offer: ?*const Session = null,
    /// Its ticket if it is from TLS 1.2. The second ClientHello repeats it
    /// even though nothing can come of it (RFC 8446 section 4.1.2).
    ticket12: []const u8 = &.{},
    certificate_requested: bool = false,
    certificate_scheme: ?SignatureScheme = null,
    early_change_cipher_spec: bool = false,
    ticket: []const u8 = &.{},
    ticket_lifetime_hint: u32 = 0,
    /// The TLS 1.2 server's name for this new session, if it gave one.
    server_session_id: [32]u8 = undefined,
    server_session_id_length: u8 = 0,

    // Server only.
    selection: config.ServerSelection = undefined,
    /// Body of the first ClientHello, to compare the second one with.
    first_hello: []const u8 = &.{},
    application: ApplicationSecrets = .{},
    peer_dhe_psk: bool = false,
    /// The first ClientHello had a key we would have taken, so the second one
    /// has no reason to leave it out.
    first_hello_resumed: bool = false,
    peer_schemes: [known_schemes]SignatureScheme = undefined,
    peer_schemes_count: usize = 0,
    skip_early_data: usize = 0,
    ticket_plaintext: []u8 = &.{},
    ticket_chain: messages.ChainBuffer = undefined,
    session: ?Session = null,

    pub fn create(gpa: std.mem.Allocator, cfg: *const config.Config) Error!*Handshake {
        const hs = try gpa.create(Handshake);
        hs.* = .{
            .state = if (cfg.role == .client) .client_start else .server_wait_client_hello,
            .transcript = .init(),
            .keep_log = false,
        };
        return hs;
    }

    pub fn destroy(hs: *Handshake, gpa: std.mem.Allocator) void {
        hs.log.deinit(gpa);
        session_file.freeChain(gpa, hs.chain);
        gpa.free(hs.first_hello);
        gpa.free(hs.ticket);
        hs.dropSession(gpa);
        hs.next_reader.wipe();
        hs.next_writer.wipe();
        // The whole struct is key material or public, so wipe all of it.
        std.crypto.secureZero(u8, std.mem.asBytes(hs));
        gpa.destroy(hs);
    }

    pub fn dropSession(hs: *Handshake, gpa: std.mem.Allocator) void {
        if (hs.session) |*s| s.wipe();
        hs.session = null;
        std.crypto.secureZero(u8, hs.ticket_plaintext);
        gpa.free(hs.ticket_plaintext);
        hs.ticket_plaintext = &.{};
    }

    pub fn sessionId(hs: *const Handshake) []const u8 {
        return hs.session_id_bytes[0..hs.session_id_length];
    }

    pub fn hash(hs: *const Handshake) types.HashAlgorithm {
        return hs.suite.hash();
    }

    /// Adds a message to the transcript.
    pub fn absorb(hs: *Handshake, gpa: std.mem.Allocator, raw: []const u8) Error!void {
        hs.transcript.update(raw);
        if (hs.keep_log) try hs.log.appendSlice(gpa, raw);
    }

    pub fn dropLog(hs: *Handshake, gpa: std.mem.Allocator) void {
        hs.keep_log = false;
        hs.log.clearAndFree(gpa);
    }

    pub fn wipeShares(hs: *Handshake) void {
        for (&hs.shares) |*share| {
            if (share.*) |*pair| pair.wipe();
            share.* = null;
        }
    }
};

/// Lets a test play a peer that breaks the rules but keeps correct keys.
pub const Tamper = struct {
    ptr: *anyopaque,
    /// Writes to `out` what is sent instead of `original`: nothing, one
    /// altered message, or several.
    rewriteFn: *const fn (ptr: *anyopaque, original: []const u8, out: *codec.Writer) Error!void,
    /// Hash the original, like an attacker on the path would leave it.
    hash_original: bool = false,
};

/// An unfinished outgoing message.
pub const Draft = struct {
    start: usize,
    length: codec.Writer.Block(u24),

    pub fn begin(c: *Connection, kind: types.HandshakeType) Error!Draft {
        const w = &c.handshake_out;
        const start = w.written().len;
        try w.int(u8, @backingInt(kind));
        return .{ .start = start, .length = try w.open(u24) };
    }

    pub fn end(d: Draft, c: *Connection, hs: *Handshake) Error!void {
        const w = &c.handshake_out;
        try d.length.close(w);
        if (builtin.is_test) if (c.tamper) |t| {
            const original = try c.gpa.dupe(u8, w.written()[d.start..]);
            defer c.gpa.free(original);
            w.list.shrinkRetainingCapacity(d.start);
            try t.rewriteFn(t.ptr, original, w);
            return hs.absorb(c.gpa, if (t.hash_original) original else w.written()[d.start..]);
        };
        try hs.absorb(c.gpa, w.written()[d.start..]);
    }
};

pub fn random(c: *Connection) kx.Source {
    return .{ .ptr = c.config.hooks.ptr, .fill = c.config.hooks.randomFn, .provider = c.config.key_exchange };
}

pub fn fillRandom(c: *Connection, out: []u8) void {
    c.config.hooks.randomFn(c.config.hooks.ptr, out);
}

pub fn nowMs(c: *Connection) i64 {
    return c.config.hooks.nowMsFn(c.config.hooks.ptr);
}

pub fn keyLog(c: *Connection, hs: *const Handshake, label: []const u8, secret: []const u8) void {
    if (c.config.hooks.keyLogFn) |log| log(c.config.hooks.ptr, label, &hs.client_random, secret);
}

/// Middlebox compatibility mode, RFC 8446 appendix D.4: at most one per side.
/// Like libssl, also for a client that did not ask for it with a session id:
/// every peer must drop it.
pub fn sendCompatChangeCipherSpec(c: *Connection, hs: *Handshake) Error!void {
    if (hs.sent_change_cipher_spec or c.config.quic != null) return;
    hs.sent_change_cipher_spec = true;
    try c.flushHandshake();
    try c.queueRecord(.change_cipher_spec, &.{1});
}

// Certificates and signatures.

/// Every scheme the key can use, in order of preference. In TLS 1.2 an ECDSA
/// scheme names only the hash (RFC 5246 section 7.4.1.4.1), in TLS 1.3 the
/// curve too.
fn defaultSchemes(credential: *const config.Credential, version: types.ProtocolVersion) []const SignatureScheme {
    if (version == .tls1_2) switch (credential.key_type) {
        .ecdsa_p256, .ecdsa_p384, .ecdsa_p521 => return &.{ .ecdsa_secp256r1_sha256, .ecdsa_secp384r1_sha384, .ecdsa_secp521r1_sha512 },
        else => {},
    };
    return switch (credential.key_type) {
        .ecdsa_p256 => &.{.ecdsa_secp256r1_sha256},
        .ecdsa_p384 => &.{.ecdsa_secp384r1_sha384},
        .ecdsa_p521 => &.{.ecdsa_secp521r1_sha512},
        .ed25519 => &.{.ed25519},
        .rsa_pss => &.{ .rsa_pss_pss_sha256, .rsa_pss_pss_sha384, .rsa_pss_pss_sha512 },
        .rsa => &.{
            .rsa_pss_rsae_sha256, .rsa_pss_rsae_sha384, .rsa_pss_rsae_sha512,
            .rsa_pkcs1_sha256,    .rsa_pkcs1_sha384,    .rsa_pkcs1_sha512,
        },
    };
}

fn keyFits(credential: *const config.Credential, scheme: SignatureScheme, version: types.ProtocolVersion) bool {
    if (std.mem.findScalar(SignatureScheme, defaultSchemes(credential, version), scheme) == null) return false;
    if (version == .tls1_3 and !scheme.isAllowedInTls13()) return false;
    // PSS with a salt as long as the hash needs two hashes and two bytes.
    const needed: usize = switch (scheme) {
        .rsa_pss_rsae_sha256, .rsa_pss_pss_sha256 => 2 * 32 + 2,
        .rsa_pss_rsae_sha384, .rsa_pss_pss_sha384 => 2 * 48 + 2,
        .rsa_pss_rsae_sha512, .rsa_pss_pss_sha512 => 2 * 64 + 2,
        else => 0,
    };
    return needed == 0 or credential.rsa_modulus_length >= needed;
}

/// Our first choice among the schemes the peer accepts, or null.
pub fn chooseScheme(c: *const Connection, credential: *const config.Credential, version: types.ProtocolVersion, peer: []const SignatureScheme) ?SignatureScheme {
    for (c.config.signing_schemes orelse defaultSchemes(credential, version)) |scheme| {
        if (!keyFits(credential, scheme, version)) continue;
        if (std.mem.findScalar(SignatureScheme, peer, scheme) != null) return scheme;
    }
    return null;
}

pub fn authenticationOf(scheme: SignatureScheme) ?types.Tls12Authentication {
    return switch (scheme) {
        .ecdsa_secp256r1_sha256, .ecdsa_secp384r1_sha384, .ecdsa_secp521r1_sha512, .ed25519 => .ecdsa,
        .rsa_pkcs1_sha256,
        .rsa_pkcs1_sha384,
        .rsa_pkcs1_sha512,
        .rsa_pss_rsae_sha256,
        .rsa_pss_rsae_sha384,
        .rsa_pss_rsae_sha512,
        .rsa_pss_pss_sha256,
        .rsa_pss_pss_sha384,
        .rsa_pss_pss_sha512,
        => .rsa,
        _ => null,
    };
}

pub fn sign(credential: *const config.Credential, scheme: SignatureScheme, message: []const u8, out: *[config.signature_length_max]u8) Error![]const u8 {
    const length = try credential.signFn(credential.ptr, scheme, message, out);
    if (length == 0 or length > out.len) return error.InternalError;
    return out[0..length];
}

/// Checks a signature by the peer whose chain is in `hs.chain`, then lets the
/// caller's policy judge the chain. Both must pass before anything else counts.
pub fn authenticatePeer(c: *Connection, hs: *Handshake, sig: messages.Signature, message: []const u8) Error!void {
    if (hs.chain.len == 0) return error.InternalError;
    if (std.mem.findScalar(SignatureScheme, c.config.verify_schemes, sig.scheme) == null) return error.WrongSignatureScheme;
    if (c.version == .tls1_3 and !sig.scheme.isAllowedInTls13()) return error.WrongSignatureScheme;
    const hooks = &c.config.hooks;
    if (hooks.verifySignatureFn) |verify| {
        try verify(hooks.ptr, c.version.?, sig.scheme, hs.chain[0], message, sig.bytes);
    } else if (c.version == .tls1_3) {
        try signature.verify(sig.scheme, hs.chain[0], message, sig.bytes);
    } else {
        try signature.verifyTls12(sig.scheme, hs.chain[0], message, sig.bytes);
    }
    if (c.config.verify_peer) {
        const verify = hooks.verifyChainFn orelse return error.UnknownCa;
        c.peer_verified = switch (try verify(hooks.ptr, hs.chain)) {
            .verified => true,
            .unverified => false,
        };
        if (c.peer_verified and c.config.role == .client) try c.setVerifiedIdentity(c.config.identity());
    }
    hs.peer_authenticated = true;
    c.authenticated_ms = nowMs(c);
    c.peer_signature_scheme = sig.scheme;
    session_file.freeChain(c.gpa, c.peer_chain);
    c.peer_chain = hs.chain;
    hs.chain = &.{};
}

/// Takes the peer's identity from a session instead of a certificate.
pub fn restorePeer(c: *Connection, hs: *Handshake, session: *const Session) Error!void {
    const chain = try session_file.dupeChain(c.gpa, session.peer_chain);
    session_file.freeChain(c.gpa, c.peer_chain);
    c.peer_chain = chain;
    hs.resumed = true;
    // Known from here on: a server seals its new tickets before `complete`.
    c.resumed = true;
    hs.peer_authenticated = true;
    // Not ours from the config: tickets from this connection inherit it.
    try c.setVerifiedIdentity(session.verified_identity);
    c.peer_verified = session.peer_verified;
    c.authenticated_ms = session.authenticated_ms;
}

pub fn keepChain(c: *Connection, hs: *Handshake, chain: []const []const u8) Error!void {
    const copy = try session_file.dupeChain(c.gpa, chain);
    session_file.freeChain(c.gpa, hs.chain);
    hs.chain = copy;
}

pub fn sendCertificate(c: *Connection, hs: *Handshake, chain: []const []const u8) Error!void {
    const d = try Draft.begin(c, .certificate);
    const w = &c.handshake_out;
    if (c.version == .tls1_3) try w.vector(u8, &.{});
    const list = try w.open(u24);
    for (chain) |cert| {
        try w.vector(u24, cert);
        if (c.version == .tls1_3) try w.int(u16, 0);
    }
    try list.close(w);
    try d.end(c, hs);
}

pub fn sendCertificateVerify13(c: *Connection, hs: *Handshake, credential: *const config.Credential, scheme: SignatureScheme) Error!void {
    var buffer: [64 + 34 + 48]u8 = undefined;
    const th = hs.transcript.current();
    const message = signature.certificateVerifyMessage(c.config.role, th.slice(), &buffer);
    try sendCertificateVerify(c, hs, credential, scheme, message);
}

pub fn sendCertificateVerify(c: *Connection, hs: *Handshake, credential: *const config.Credential, scheme: SignatureScheme, message: []const u8) Error!void {
    var out: [config.signature_length_max]u8 = undefined;
    const sig = try sign(credential, scheme, message, &out);
    const d = try Draft.begin(c, .certificate_verify);
    try c.handshake_out.int(u16, @backingInt(scheme));
    try c.handshake_out.vector(u16, sig);
    try d.end(c, hs);
}

pub fn receiveCertificateVerify13(c: *Connection, hs: *Handshake, m: Message) Error!void {
    try m.expect(.certificate_verify);
    const sig = try messages.certificateVerify(m.body());
    var buffer: [64 + 34 + 48]u8 = undefined;
    const th = hs.transcript.current();
    const peer: types.Role = if (c.config.role == .client) .server else .client;
    try authenticatePeer(c, hs, sig, signature.certificateVerifyMessage(peer, th.slice(), &buffer));
    try hs.absorb(c.gpa, m.raw);
}

// Finished.

pub fn sendFinished13(c: *Connection, hs: *Handshake) Error!void {
    const own = if (c.config.role == .client) &hs.client_secret else &hs.server_secret;
    const th = hs.transcript.current();
    const mac = key_schedule.finishedMac(hs.hash(), own.slice(), th.slice());
    const d = try Draft.begin(c, .finished);
    try c.handshake_out.bytes(mac.slice());
    try d.end(c, hs);
}

pub fn receiveFinished13(c: *Connection, hs: *Handshake, m: Message) Error!void {
    try m.expect(.finished);
    const theirs = if (c.config.role == .client) &hs.server_secret else &hs.client_secret;
    const th = hs.transcript.current();
    const mac = key_schedule.finishedMac(hs.hash(), theirs.slice(), th.slice());
    // Also for a wrong length, like libssl.
    if (!equalSecret(m.body(), mac.slice())) return error.WrongDigest;
    try hs.absorb(c.gpa, m.raw);
}

/// Constant-time comparison; the length is public.
pub fn equalSecret(a: []const u8, b: []const u8) bool {
    return a.len == b.len and std.crypto.timing_safe.compare(u8, a, b, .big) == .eq;
}

/// Derives both handshake traffic secrets from the hellos.
pub fn deriveHandshakeSecrets(c: *Connection, hs: *Handshake, shared: []const u8) void {
    const schedule = &hs.schedule.?;
    schedule.enterHandshake(shared);
    const th = hs.transcript.current();
    hs.client_secret = schedule.handshakeTraffic(.client, th.slice());
    hs.server_secret = schedule.handshakeTraffic(.server, th.slice());
    keyLog(c, hs, "CLIENT_HANDSHAKE_TRAFFIC_SECRET", hs.client_secret.slice());
    keyLog(c, hs, "SERVER_HANDSHAKE_TRAFFIC_SECRET", hs.server_secret.slice());
}

pub const ApplicationSecrets = struct {
    client: Secret = .{},
    server: Secret = .{},

    pub fn wipe(s: *ApplicationSecrets) void {
        s.client.wipe();
        s.server.wipe();
    }
};

/// Call with the transcript ending in the server's Finished.
pub fn deriveApplicationSecrets(c: *Connection, hs: *Handshake) ApplicationSecrets {
    const schedule = &hs.schedule.?;
    schedule.enterMaster();
    const th = hs.transcript.current();
    const out: ApplicationSecrets = .{
        .client = schedule.applicationTraffic(.client, th.slice()),
        .server = schedule.applicationTraffic(.server, th.slice()),
    };
    c.exporter = schedule.exporterMaster(th.slice());
    keyLog(c, hs, "CLIENT_TRAFFIC_SECRET_0", out.client.slice());
    keyLog(c, hs, "SERVER_TRAFFIC_SECRET_0", out.server.slice());
    keyLog(c, hs, "EXPORTER_SECRET", c.exporter.slice());
    return out;
}

// TLS 1.2 key steps.

/// `hs.transcript` must end in ClientKeyExchange for the extended secret.
pub fn deriveMaster12(c: *Connection, hs: *Handshake, premaster: []const u8) void {
    if (hs.extended_master_secret) {
        const th = hs.transcript.current();
        hs.master = prf12.extendedMasterSecret(hs.hash(), premaster, th.slice());
    } else {
        hs.master = prf12.masterSecret(hs.hash(), premaster, &hs.client_random, &hs.server_random);
    }
    keyLog(c, hs, "CLIENT_RANDOM", &hs.master);
}

pub fn prepareKeys12(c: *Connection, hs: *Handshake) Error!void {
    var block = prf12.keyBlock(hs.suite, &hs.master, &hs.client_random, &hs.server_random);
    defer block.wipe();
    const provider = c.config.aead;
    var client: record.Protection = try .createTls12(provider, hs.suite, block.clientKey(), block.clientIv());
    errdefer client.wipe();
    const server: record.Protection = try .createTls12(provider, hs.suite, block.serverKey(), block.serverIv());
    hs.next_reader = if (c.config.role == .client) server else client;
    hs.next_writer = if (c.config.role == .client) client else server;
}

pub fn sendChangeCipherSpecAndFinished12(c: *Connection, hs: *Handshake) Error!void {
    try c.flushHandshake();
    try c.queueRecord(.change_cipher_spec, &.{1});
    c.writer.wipe();
    c.writer = hs.next_writer;
    hs.next_writer = .none;
    const th = hs.transcript.current();
    const data = prf12.verifyData(hs.hash(), &hs.master, c.config.role, th.slice());
    const d = try Draft.begin(c, .finished);
    try c.handshake_out.bytes(&data);
    try d.end(c, hs);
    try c.flushHandshake();
}

pub fn receiveFinished12(c: *Connection, hs: *Handshake, m: Message) Error!void {
    try m.expect(.finished);
    const peer: types.Role = if (c.config.role == .client) .server else .client;
    const th = hs.transcript.current();
    const data = prf12.verifyData(hs.hash(), &hs.master, peer, th.slice());
    if (!equalSecret(m.body(), &data)) return error.WrongDigest;
    try hs.absorb(c.gpa, m.raw);
}

/// What both versions store for resumption. The caller adds the secret, and a
/// server leaves the ticket empty.
pub fn sessionTemplate(c: *Connection, session_context: []const u8) Session {
    return .{
        .version = c.version.?,
        .suite = c.suite.?,
        .secret = @splat(0),
        .secret_length = 0,
        .extended_master_secret = c.extended_master_secret,
        .issued_ms = nowMs(c),
        .server_name = c.serverName() orelse &.{},
        .alpn = c.alpnName() orelse &.{},
        .session_context = session_context,
        .peer_chain = c.peer_chain,
        .peer_verified = c.peer_verified,
        .verified_identity = c.verified_identity,
        .authenticated_ms = c.authenticated_ms,
    };
}
