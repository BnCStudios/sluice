//! Registry values, limits and errors shared by every file of the TLS engine.
//! Nothing here allocates or does I/O.

const std = @import("std");

pub const Role = enum(u8) { client, server };

pub const ProtocolVersion = enum(u16) {
    tls1_2 = 0x0303,
    tls1_3 = 0x0304,
    _,

    pub fn wire(v: ProtocolVersion) u16 {
        return @backingInt(v);
    }
};

pub const ContentType = enum(u8) {
    change_cipher_spec = 20,
    alert = 21,
    handshake = 22,
    application_data = 23,
    _,
};

pub const HandshakeType = enum(u8) {
    hello_request = 0,
    client_hello = 1,
    server_hello = 2,
    new_session_ticket = 4,
    end_of_early_data = 5,
    encrypted_extensions = 8,
    certificate = 11,
    server_key_exchange = 12,
    certificate_request = 13,
    server_hello_done = 14,
    certificate_verify = 15,
    client_key_exchange = 16,
    finished = 20,
    key_update = 24,
    /// Synthetic message that replaces ClientHello1 after HelloRetryRequest.
    message_hash = 254,
    _,
};

pub const ExtensionType = enum(u16) {
    server_name = 0,
    status_request = 5,
    supported_groups = 10,
    ec_point_formats = 11,
    signature_algorithms = 13,
    application_layer_protocol_negotiation = 16,
    signed_certificate_timestamp = 18,
    padding = 21,
    extended_master_secret = 23,
    session_ticket = 35,
    pre_shared_key = 41,
    early_data = 42,
    supported_versions = 43,
    cookie = 44,
    psk_key_exchange_modes = 45,
    certificate_authorities = 47,
    signature_algorithms_cert = 50,
    key_share = 51,
    quic_transport_parameters = 57,
    status_request_v2 = 17,
    encrypted_client_hello = 0xfe0d,
    renegotiation_info = 0xff01,
    _,
};

pub const AlertLevel = enum(u8) { warning = 1, fatal = 2, _ };

pub const AlertDescription = enum(u8) {
    close_notify = 0,
    unexpected_message = 10,
    bad_record_mac = 20,
    record_overflow = 22,
    handshake_failure = 40,
    bad_certificate = 42,
    unsupported_certificate = 43,
    certificate_revoked = 44,
    certificate_expired = 45,
    certificate_unknown = 46,
    illegal_parameter = 47,
    unknown_ca = 48,
    access_denied = 49,
    decode_error = 50,
    decrypt_error = 51,
    protocol_version = 70,
    insufficient_security = 71,
    internal_error = 80,
    inappropriate_fallback = 86,
    user_canceled = 90,
    no_renegotiation = 100,
    missing_extension = 109,
    unsupported_extension = 110,
    unrecognized_name = 112,
    bad_certificate_status_response = 113,
    unknown_psk_identity = 115,
    certificate_required = 116,
    no_application_protocol = 120,
    _,
};

pub const HashAlgorithm = enum(u8) {
    sha256,
    sha384,

    pub fn digestLength(h: HashAlgorithm) usize {
        return switch (h) {
            .sha256 => 32,
            .sha384 => 48,
        };
    }
};

pub const digest_length_max = 48;

pub const AeadAlgorithm = enum(u8) {
    aes_128_gcm,
    aes_256_gcm,
    chacha20_poly1305,

    pub fn keyLength(a: AeadAlgorithm) usize {
        return switch (a) {
            .aes_128_gcm => 16,
            .aes_256_gcm, .chacha20_poly1305 => 32,
        };
    }

    /// Length of the implicit nonce part that the TLS 1.2 key block supplies
    /// (RFC 5288 section 3, RFC 7905 section 2).
    pub fn tls12FixedIvLength(a: AeadAlgorithm) usize {
        return switch (a) {
            .aes_128_gcm, .aes_256_gcm => 4,
            .chacha20_poly1305 => 12,
        };
    }

    /// Length of the nonce part that TLS 1.2 sends in front of each ciphertext.
    pub fn tls12ExplicitNonceLength(a: AeadAlgorithm) usize {
        return switch (a) {
            .aes_128_gcm, .aes_256_gcm => 8,
            .chacha20_poly1305 => 0,
        };
    }
};

pub const Tls12Authentication = enum(u8) { ecdsa, rsa };

pub const CipherSuite = enum(u16) {
    aes_128_gcm_sha256 = 0x1301,
    aes_256_gcm_sha384 = 0x1302,
    chacha20_poly1305_sha256 = 0x1303,
    ecdhe_ecdsa_aes_128_gcm_sha256 = 0xc02b,
    ecdhe_ecdsa_aes_256_gcm_sha384 = 0xc02c,
    ecdhe_rsa_aes_128_gcm_sha256 = 0xc02f,
    ecdhe_rsa_aes_256_gcm_sha384 = 0xc030,
    ecdhe_rsa_chacha20_poly1305_sha256 = 0xcca8,
    ecdhe_ecdsa_chacha20_poly1305_sha256 = 0xcca9,
    _,

    pub fn isSupported(s: CipherSuite) bool {
        return s.version() != null;
    }

    /// The one protocol version the suite belongs to, or null if unsupported.
    pub fn version(s: CipherSuite) ?ProtocolVersion {
        return switch (s) {
            .aes_128_gcm_sha256, .aes_256_gcm_sha384, .chacha20_poly1305_sha256 => .tls1_3,
            .ecdhe_ecdsa_aes_128_gcm_sha256,
            .ecdhe_ecdsa_aes_256_gcm_sha384,
            .ecdhe_rsa_aes_128_gcm_sha256,
            .ecdhe_rsa_aes_256_gcm_sha384,
            .ecdhe_rsa_chacha20_poly1305_sha256,
            .ecdhe_ecdsa_chacha20_poly1305_sha256,
            => .tls1_2,
            _ => null,
        };
    }

    /// Asserts that the suite is supported.
    pub fn hash(s: CipherSuite) HashAlgorithm {
        return switch (s) {
            .aes_256_gcm_sha384, .ecdhe_ecdsa_aes_256_gcm_sha384, .ecdhe_rsa_aes_256_gcm_sha384 => .sha384,
            else => blk: {
                std.debug.assert(s.isSupported());
                break :blk .sha256;
            },
        };
    }

    /// Asserts that the suite is supported.
    pub fn aead(s: CipherSuite) AeadAlgorithm {
        return switch (s) {
            .aes_128_gcm_sha256, .ecdhe_ecdsa_aes_128_gcm_sha256, .ecdhe_rsa_aes_128_gcm_sha256 => .aes_128_gcm,
            .aes_256_gcm_sha384, .ecdhe_ecdsa_aes_256_gcm_sha384, .ecdhe_rsa_aes_256_gcm_sha384 => .aes_256_gcm,
            .chacha20_poly1305_sha256,
            .ecdhe_rsa_chacha20_poly1305_sha256,
            .ecdhe_ecdsa_chacha20_poly1305_sha256,
            => .chacha20_poly1305,
            _ => unreachable,
        };
    }

    /// Certificate key type of a TLS 1.2 suite; null for TLS 1.3 suites.
    pub fn tls12Authentication(s: CipherSuite) ?Tls12Authentication {
        return switch (s) {
            .ecdhe_ecdsa_aes_128_gcm_sha256,
            .ecdhe_ecdsa_aes_256_gcm_sha384,
            .ecdhe_ecdsa_chacha20_poly1305_sha256,
            => .ecdsa,
            .ecdhe_rsa_aes_128_gcm_sha256,
            .ecdhe_rsa_aes_256_gcm_sha384,
            .ecdhe_rsa_chacha20_poly1305_sha256,
            => .rsa,
            else => null,
        };
    }
};

/// Signalling value for RFC 5746; never negotiated.
pub const empty_renegotiation_info_scsv: u16 = 0x00ff;
/// Signalling value for RFC 7507; never negotiated.
pub const fallback_scsv: u16 = 0x5600;

pub const NamedGroup = enum(u16) {
    secp256r1 = 23,
    secp384r1 = 24,
    x25519 = 29,
    x25519_mlkem768 = 0x11ec,
    _,

    pub fn isSupported(g: NamedGroup) bool {
        return switch (g) {
            .secp256r1, .secp384r1, .x25519, .x25519_mlkem768 => true,
            _ => false,
        };
    }

    /// The hybrid group exists only in TLS 1.3.
    pub fn isAllowedIn(g: NamedGroup, version: ProtocolVersion) bool {
        return switch (g) {
            .secp256r1, .secp384r1, .x25519 => true,
            .x25519_mlkem768 => version == .tls1_3,
            _ => false,
        };
    }
};

pub const SignatureScheme = enum(u16) {
    rsa_pkcs1_sha256 = 0x0401,
    rsa_pkcs1_sha384 = 0x0501,
    rsa_pkcs1_sha512 = 0x0601,
    ecdsa_secp256r1_sha256 = 0x0403,
    ecdsa_secp384r1_sha384 = 0x0503,
    ecdsa_secp521r1_sha512 = 0x0603,
    rsa_pss_rsae_sha256 = 0x0804,
    rsa_pss_rsae_sha384 = 0x0805,
    rsa_pss_rsae_sha512 = 0x0806,
    ed25519 = 0x0807,
    rsa_pss_pss_sha256 = 0x0809,
    rsa_pss_pss_sha384 = 0x080a,
    rsa_pss_pss_sha512 = 0x080b,
    _,

    /// RFC 8446 section 4.4.3: no PKCS#1 v1.5 in a TLS 1.3 CertificateVerify.
    pub fn isAllowedInTls13(s: SignatureScheme) bool {
        return switch (s) {
            .rsa_pkcs1_sha256, .rsa_pkcs1_sha384, .rsa_pkcs1_sha512, _ => false,
            .ecdsa_secp256r1_sha256,
            .ecdsa_secp384r1_sha384,
            .ecdsa_secp521r1_sha512,
            .rsa_pss_rsae_sha256,
            .rsa_pss_rsae_sha384,
            .rsa_pss_rsae_sha512,
            .ed25519,
            .rsa_pss_pss_sha256,
            .rsa_pss_pss_sha384,
            .rsa_pss_pss_sha512,
            => true,
        };
    }
};

/// QUIC and exporter code name keys by the level they protect.
pub const EncryptionLevel = enum(u8) { initial, early_data, handshake, application };

pub const Direction = enum(u8) { read, write };

pub const limits = struct {
    pub const record_header: usize = 5;
    pub const plaintext: usize = 1 << 14;
    /// RFC 8446 section 5.2: content type, padding and tag together.
    pub const tls13_expansion: usize = 256;
    /// RFC 5246 section 6.2.3.
    pub const tls12_expansion: usize = 2048;
    pub const aead_tag: usize = 16;
    pub const nonce: usize = 12;
    /// Largest record accepted from the network, header included.
    pub const record_max: usize = record_header + plaintext + tls12_expansion;
    /// Largest record the engine sends, header included.
    pub const sealed_record_max: usize = record_header + plaintext + 1 + 8 + aead_tag;
    /// Largest handshake message accepted from a peer, without its header, and
    /// what may wait at QUIC's Initial level, headers included.
    /// `Config.certificate_message_max` counts instead where certificates,
    /// lists of authorities and tickets arrive.
    pub const handshake_message_max: usize = 16 * 1024;
    /// Empty records, KeyUpdates without data between them, and warning
    /// alerts in a row before the connection fails. libssl does not count
    /// KeyUpdates, and BoGo sends a hundred.
    pub const empty_records_max: u8 = 32;
    pub const key_updates_max: u16 = 1000;
    pub const warning_alerts_max: u8 = 4;
    /// The message size bounds a chain long before this for real
    /// certificates; the count bounds the bookkeeping.
    pub const peer_chain_max: usize = 64;
};

/// Every way the engine can fail a connection. `alertFor` gives the alert that
/// goes with each.
pub const Error = error{
    /// The peer sent a message or record that is not allowed in this state.
    UnexpectedMessage,
    /// Bytes behind the message that ends a flight or a level.
    ExcessHandshakeData,
    /// An alert of the wrong size, or a warning that TLS 1.3 does not have.
    BadAlert,
    BadRecordMac,
    RecordOverflow,
    HandshakeFailure,
    /// Our certificate fits none of the peer's signature schemes.
    NoCommonSignatureScheme,
    /// A Finished message or binder that does not match the handshake.
    WrongDigest,
    /// The application left out something this connection cannot do without.
    Misconfigured,
    /// TLS 1.2: the server asks for another kind of certificate than ours.
    UnknownCertificateType,
    /// TLS 1.2, where `CertificateRequired` has no alert of its own.
    ClientCertificateMissing,
    BadCertificate,
    UnsupportedCertificate,
    CertificateRevoked,
    CertificateExpired,
    CertificateUnknown,
    IllegalParameter,
    /// A handshake message longer than its kind may be.
    MessageTooLong,
    /// Our own ClientHello would be longer than servers have to accept: too
    /// much is configured, or a retry asks for more than there is room for.
    ClientHelloTooLong,
    UnknownCa,
    AccessDenied,
    DecodeError,
    DecryptError,
    ProtocolVersion,
    InsufficientSecurity,
    InternalError,
    InappropriateFallback,
    NoRenegotiation,
    MissingExtension,
    UnsupportedExtension,
    UnrecognizedName,
    CertificateRequired,
    NoApplicationProtocol,
    /// The record sequence number or a key's usage limit is used up.
    KeyLimitReached,
    /// The first bytes from the client are plain HTTP.
    HttpRequest,
    HttpsProxyRequest,
    /// A record header without a version of TLS: not TLS at all.
    WrongVersionNumber,
    /// The caller has ended the connection with an alert of its own.
    Closed,
    /// The peer sent a fatal alert; the description is kept on the connection.
    PeerAlert,
    /// The transport ended without close_notify.
    TruncatedStream,
    OutOfMemory,

    // The rest only names a fault more closely than the ones above, for the
    // reason code that callers see. The alerts are the same.

    // illegal_parameter
    WrongCipher,
    WrongSignatureScheme,
    BadKeyShare,
    WrongCurve,
    DuplicateKeyShare,
    DuplicateExtension,
    MisplacedExtension,
    NoUncompressedPoints,
    UnofferedProtocol,
    BadCompressionList,
    UnsupportedCompression,
    BinderCountMismatch,
    PskNotLast,
    PskIdentityNotFound,
    SessionHashMismatch,
    SessionVersionMismatch,
    SessionCipherMismatch,
    UnknownSessionId,
    UnexpectedCompatibilityMode,
    InconsistentClientHello,
    SecondHelloVersion,
    EmptyRetry,
    Downgrade,
    BadChangeCipherSpec,
    UnknownAlertLevel,

    // unexpected_message
    UnexpectedRecord,
    WrongOuterRecord,
    DataInsteadOfHandshake,
    TooManyEmptyRecords,
    TooManyWarningAlerts,
    TooManyKeyUpdates,

    // missing_extension
    MissingKeyShare,

    // unsupported_extension
    ForbiddenExtension,

    // decode_error
    BadProtocolNames,
    EmptyCertificateList,

    // record_overflow
    PlaintextTooLong,

    // handshake_failure
    ExtendedMasterSecretLost,
    ExtendedMasterSecretGained,
};

/// The fatal alert to send for `err`, or null when none may be sent.
pub fn alertFor(err: Error) ?AlertDescription {
    return switch (err) {
        error.UnexpectedMessage, error.ExcessHandshakeData => .unexpected_message,
        error.BadRecordMac => .bad_record_mac,
        error.RecordOverflow => .record_overflow,
        error.HandshakeFailure,
        error.NoCommonSignatureScheme,
        error.UnknownCertificateType,
        error.ClientCertificateMissing,
        => .handshake_failure,
        error.BadCertificate => .bad_certificate,
        error.UnsupportedCertificate => .unsupported_certificate,
        error.CertificateRevoked => .certificate_revoked,
        error.CertificateExpired => .certificate_expired,
        error.CertificateUnknown => .certificate_unknown,
        error.IllegalParameter, error.MessageTooLong => .illegal_parameter,
        error.UnknownCa => .unknown_ca,
        error.AccessDenied => .access_denied,
        error.DecodeError, error.BadAlert => .decode_error,
        error.DecryptError, error.WrongDigest => .decrypt_error,
        error.ProtocolVersion, error.WrongVersionNumber => .protocol_version,
        error.InsufficientSecurity => .insufficient_security,
        error.InternalError, error.OutOfMemory, error.ClientHelloTooLong => .internal_error,
        error.InappropriateFallback => .inappropriate_fallback,
        error.NoRenegotiation => .no_renegotiation,
        error.MissingExtension => .missing_extension,
        error.UnsupportedExtension => .unsupported_extension,
        error.UnrecognizedName => .unrecognized_name,
        error.CertificateRequired => .certificate_required,
        error.NoApplicationProtocol => .no_application_protocol,
        // Nothing may be sealed once the sequence number is used up.
        error.KeyLimitReached => null,
        // Whoever speaks HTTP would only print it.
        error.HttpRequest, error.HttpsProxyRequest => null,
        error.Closed, error.Misconfigured => null,
        error.PeerAlert, error.TruncatedStream => null,
        error.WrongCipher,
        error.WrongSignatureScheme,
        error.BadKeyShare,
        error.WrongCurve,
        error.DuplicateKeyShare,
        error.DuplicateExtension,
        error.MisplacedExtension,
        error.NoUncompressedPoints,
        error.UnofferedProtocol,
        error.BadCompressionList,
        error.UnsupportedCompression,
        error.BinderCountMismatch,
        error.PskNotLast,
        error.PskIdentityNotFound,
        error.SessionHashMismatch,
        error.SessionVersionMismatch,
        error.SessionCipherMismatch,
        error.UnknownSessionId,
        error.UnexpectedCompatibilityMode,
        error.InconsistentClientHello,
        error.SecondHelloVersion,
        error.EmptyRetry,
        error.Downgrade,
        error.BadChangeCipherSpec,
        error.UnknownAlertLevel,
        => .illegal_parameter,
        error.UnexpectedRecord,
        error.WrongOuterRecord,
        error.DataInsteadOfHandshake,
        error.TooManyEmptyRecords,
        error.TooManyWarningAlerts,
        error.TooManyKeyUpdates,
        => .unexpected_message,
        error.MissingKeyShare => .missing_extension,
        error.ForbiddenExtension => .unsupported_extension,
        error.BadProtocolNames,
        error.EmptyCertificateList,
        => .decode_error,
        error.PlaintextTooLong => .record_overflow,
        error.ExtendedMasterSecretLost,
        error.ExtendedMasterSecretGained,
        => .handshake_failure,
    };
}

test "every suite names one version, and TLS 1.2 suites name their key type" {
    const suites = [_]CipherSuite{
        .aes_128_gcm_sha256,             .aes_256_gcm_sha384,                 .chacha20_poly1305_sha256,
        .ecdhe_ecdsa_aes_128_gcm_sha256, .ecdhe_ecdsa_aes_256_gcm_sha384,     .ecdhe_rsa_aes_128_gcm_sha256,
        .ecdhe_rsa_aes_256_gcm_sha384,   .ecdhe_rsa_chacha20_poly1305_sha256, .ecdhe_ecdsa_chacha20_poly1305_sha256,
    };
    for (suites) |suite| {
        try std.testing.expect(suite.isSupported());
        try std.testing.expectEqual(suite.version().? == .tls1_2, suite.tls12Authentication() != null);
        _ = suite.hash();
        _ = suite.aead();
    }
    const cbc: CipherSuite = @fromBackingInt(0xc013);
    try std.testing.expect(!cbc.isSupported());
}

test "PKCS#1 v1.5 and unknown schemes are refused in TLS 1.3" {
    try std.testing.expect(!SignatureScheme.rsa_pkcs1_sha256.isAllowedInTls13());
    try std.testing.expect(!@as(SignatureScheme, @fromBackingInt(0x0201)).isAllowedInTls13());
    try std.testing.expect(SignatureScheme.rsa_pss_rsae_sha256.isAllowedInTls13());
}
