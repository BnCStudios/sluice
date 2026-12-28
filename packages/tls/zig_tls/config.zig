//! What a caller configures: policy, credentials, and the callbacks through
//! which the engine reaches certificates, private keys, tickets and QUIC.
//! The engine does no I/O, reads no clock and draws no randomness of its own.

const std = @import("std");
const types = @import("types.zig");
const aead = @import("aead.zig");

const CipherSuite = types.CipherSuite;
const Error = types.Error;
const NamedGroup = types.NamedGroup;
const ProtocolVersion = types.ProtocolVersion;
const SignatureScheme = types.SignatureScheme;

pub const KeyType = enum(u8) { ecdsa_p256, ecdsa_p384, ecdsa_p521, rsa, rsa_pss, ed25519 };

/// A certificate chain and the key that signs for it. The engine never sees
/// the private key.
pub const Credential = struct {
    /// DER certificates, leaf first. Borrowed for the connection's lifetime.
    chain: []const []const u8,
    key_type: KeyType,
    /// RSA modulus length in bytes, which rules out PSS schemes that do not
    /// fit; ignored for other keys.
    rsa_modulus_length: usize = 0,
    ptr: *anyopaque,
    /// Signs `message` (not a digest) and returns the signature length.
    /// ECDSA signatures are DER. `error.InternalError` fails the connection.
    signFn: *const fn (ptr: *anyopaque, scheme: SignatureScheme, message: []const u8, out: []u8) Error!usize,
};

pub const signature_length_max = 1024;

pub const ClientAuth = enum(u8) {
    none,
    /// Ask for a certificate and accept a client that sends none.
    request,
    /// Ask for a certificate and refuse a client that sends none.
    require,
};

/// Fields of a ClientHello that server callbacks may read. All slices point
/// into the message and are valid only during the callback.
pub const ClientHelloView = struct {
    legacy_version: u16,
    random: *const [32]u8,
    session_id: []const u8,
    /// Big-endian u16 list without its length prefix.
    cipher_suites: []const u8,
    compression_methods: []const u8,
    /// The extension list without its length prefix. Already checked: well
    /// formed, no duplicates, and pre_shared_key last if present.
    extensions: []const u8,

    /// The body of one extension, or null if the client did not send it.
    pub fn extension(hello: *const ClientHelloView, wanted: u16) ?[]const u8 {
        var rest = hello.extensions;
        while (rest.len >= 4) {
            const kind = std.mem.readInt(u16, rest[0..2], .big);
            const length = std.mem.readInt(u16, rest[2..4], .big);
            if (rest.len - 4 < length) return null;
            if (kind == wanted) return rest[4..][0..length];
            rest = rest[4 + length ..];
        }
        return null;
    }
};

/// What the server decides per connection once it has read the ClientHello.
/// Starts out as the `Config` values; `onClientHello` may change any field.
pub const ServerSelection = struct {
    credential: ?*const Credential,
    client_auth: ClientAuth,
    /// DER distinguished names sent in CertificateRequest.
    client_ca_names: []const []const u8,
    /// Tickets sealed under one context are refused under another.
    session_context: []const u8,
    /// Acknowledge server_name with an empty extension.
    acknowledge_server_name: bool = false,
};

pub const Session = @import("session.zig").Session;

/// What `verifyChainFn` found out about a chain it does not refuse.
pub const Verdict = enum {
    /// Checked and trusted, for the identity in `Config.identity`.
    verified,
    /// Not checked, or not trusted, but the caller goes on anyway.
    unverified,
};

pub const Hooks = struct {
    ptr: *anyopaque,

    /// Fills `out` with secure random bytes.
    randomFn: *const fn (ptr: *anyopaque, out: []u8) void,
    /// Wall clock in milliseconds since the epoch.
    nowMsFn: *const fn (ptr: *anyopaque) i64,

    /// Decides whether to trust the peer's chain (DER, leaf first, never
    /// empty). Returning an error fails the handshake with its alert. Null
    /// refuses every peer certificate, unless `Config.verify_peer` is false.
    /// Only `verified` lets a session stand in for this check later.
    verifyChainFn: ?*const fn (ptr: *anyopaque, chain: []const []const u8) Error!Verdict = null,
    /// Checks a CertificateVerify or ServerKeyExchange signature with the
    /// leaf's key. Must return `error.DecryptError` for a bad signature and
    /// `error.IllegalParameter` for a scheme the key cannot use. In TLS 1.3 an
    /// ECDSA scheme also names the curve; in TLS 1.2 only the hash. Null uses
    /// `signature.verify` or `signature.verifyTls12`.
    verifySignatureFn: ?*const fn (ptr: *anyopaque, version: ProtocolVersion, scheme: SignatureScheme, leaf: []const u8, message: []const u8, sig: []const u8) Error!void = null,

    /// Server only: runs once per connection, for the first ClientHello,
    /// after it is parsed and before anything is negotiated.
    onClientHelloFn: ?*const fn (ptr: *anyopaque, hello: *const ClientHelloView, server_name: ?[]const u8, selection: *ServerSelection) Error!void = null,
    /// Server only: brings the selection up to date with settings that may
    /// have changed while the client was silent. Runs before a second
    /// ClientHello is answered, with the first one to choose by; and with null
    /// before the client is let in without a certificate, when only
    /// `client_auth` still counts.
    updateSelectionFn: ?*const fn (ptr: *anyopaque, hello: ?*const ClientHelloView, selection: *ServerSelection) Error!void = null,
    /// Server only: `offered` is the ProtocolNameList without its outer
    /// length. Returns the chosen name, which must be one of the offered
    /// names, or null to go on without ALPN.
    selectAlpnFn: ?*const fn (ptr: *anyopaque, offered: []const u8) Error!?[]const u8 = null,

    /// Server only: encrypts `plaintext` into a ticket and returns its length,
    /// or null to send no ticket.
    sealTicketFn: ?*const fn (ptr: *anyopaque, plaintext: []const u8, out: []u8) ?usize = null,
    /// Server only: returns the plaintext length, or null for a ticket that is
    /// unknown, expired or forged. Null never fails the handshake.
    openTicketFn: ?*const fn (ptr: *anyopaque, ticket: []const u8, out: []u8) ?usize = null,
    /// Client only: a session the caller may offer later. Borrowed; clone it.
    onNewSessionFn: ?*const fn (ptr: *anyopaque, session: *const Session) void = null,

    /// NSS key log line parts, for tests. Never set in production.
    keyLogFn: ?*const fn (ptr: *anyopaque, label: []const u8, client_random: *const [32]u8, secret: []const u8) void = null,
};

/// QUIC replaces the record layer (RFC 9001). With `Config.quic` set, the
/// engine never frames records: handshake bytes go out through `writeCryptoFn`
/// and come in through `Connection.provideCrypto`.
pub const QuicHooks = struct {
    ptr: *anyopaque,
    /// Hands over a traffic secret. Within one step, a level's write secret is
    /// installed before any crypto data is written at that level.
    installSecretFn: *const fn (ptr: *anyopaque, level: types.EncryptionLevel, direction: types.Direction, suite: CipherSuite, secret: []const u8) Error!void,
    writeCryptoFn: *const fn (ptr: *anyopaque, level: types.EncryptionLevel, data: []const u8) Error!void,
    /// The engine sends no alert records under QUIC; it reports them here.
    sendAlertFn: *const fn (ptr: *anyopaque, level: types.EncryptionLevel, alert: types.AlertDescription) void,
    /// Body of our quic_transport_parameters extension.
    transport_parameters: []const u8,
};

pub const AeadProvider = aead.Provider;
pub const KeyExchangeProvider = @import("kx.zig").Provider;

pub const default_tls13_suites = [_]CipherSuite{ .aes_128_gcm_sha256, .aes_256_gcm_sha384, .chacha20_poly1305_sha256 };
pub const default_tls12_suites = [_]CipherSuite{
    .ecdhe_ecdsa_aes_128_gcm_sha256,       .ecdhe_rsa_aes_128_gcm_sha256,
    .ecdhe_ecdsa_aes_256_gcm_sha384,       .ecdhe_rsa_aes_256_gcm_sha384,
    .ecdhe_ecdsa_chacha20_poly1305_sha256, .ecdhe_rsa_chacha20_poly1305_sha256,
};
pub const default_groups = [_]NamedGroup{ .x25519_mlkem768, .x25519, .secp256r1 };
/// Schemes accepted from a peer, in the order they are advertised.
pub const default_verify_schemes = [_]SignatureScheme{
    .ecdsa_secp256r1_sha256, .rsa_pss_rsae_sha256, .rsa_pkcs1_sha256,
    .ecdsa_secp384r1_sha384, .rsa_pss_rsae_sha384, .rsa_pkcs1_sha384,
    .rsa_pss_rsae_sha512,    .rsa_pkcs1_sha512,
};

/// Borrowed by the connection, which must not outlive it.
pub const Config = struct {
    role: types.Role,
    hooks: Hooks,
    min_version: ProtocolVersion = .tls1_3,
    max_version: ProtocolVersion = .tls1_3,
    tls13_suites: []const CipherSuite = &default_tls13_suites,
    tls12_suites: []const CipherSuite = &default_tls12_suites,
    groups: []const NamedGroup = &default_groups,
    /// Client: groups that get a key share in the first ClientHello, a subset
    /// of `groups` in the same order. Null sends the first group, and the
    /// first classical group too when the first is a hybrid.
    key_share_groups: ?[]const NamedGroup = null,
    /// Server: choose by our order of suites and groups, not the client's.
    prefer_server_order: bool = true,
    verify_schemes: []const SignatureScheme = &default_verify_schemes,
    /// Largest Certificate, CertificateRequest or NewSessionTicket accepted,
    /// without its header; the default is libssl's.
    certificate_message_max: usize = 100 * 1024,
    /// Schemes our credential may sign with, in preference order. Null allows
    /// every scheme the key can use.
    signing_schemes: ?[]const SignatureScheme = null,
    credential: ?*const Credential = null,

    /// Client: false accepts any chain, but still requires a valid
    /// CertificateVerify. Server: see `client_auth`.
    verify_peer: bool = true,
    /// Client: `verifyChainFn` lets unverified servers through, so a session
    /// from one may be resumed.
    accept_unverified: bool = false,
    /// Client: sent as SNI. The caller leaves it null for IP addresses.
    server_name: ?[]const u8 = null,
    /// Client: the identity that `verifyChainFn` looks for in the certificate,
    /// in any form that tells two of them apart. Needed when it is not
    /// `server_name`, as for an IP address: without either, a verifying client
    /// resumes nothing.
    verify_identity: []const u8 = &.{},
    /// Client: ProtocolNameList without its outer length; empty sends no ALPN.
    alpn: []const u8 = &.{},
    /// Client: offered for resumption when still usable.
    session: ?*const Session = null,
    enable_tickets: bool = true,

    /// Server.
    client_auth: ClientAuth = .none,
    client_ca_names: []const []const u8 = &.{},
    session_context: []const u8 = &.{},
    tls13_ticket_count: u8 = 2,
    ticket_lifetime_seconds: u32 = 7200,

    quic: ?QuicHooks = null,

    /// Record encryption. Null uses std, whose AES is only fast, and only
    /// constant-time, when the build targets a CPU with AES instructions.
    aead: ?*const AeadProvider = null,
    /// X25519 and ML-KEM. Null uses std.
    key_exchange: ?*const KeyExchangeProvider = null,

    /// Whom a verified server was verified to be.
    pub fn identity(cfg: *const Config) []const u8 {
        return if (cfg.verify_identity.len != 0) cfg.verify_identity else cfg.server_name orelse &.{};
    }
};
