//! Puts engine failures on libcrypto's error queue, where `SSL_get_error` and
//! callers look for them.

const std = @import("std");
const c = @import("openssl_c");
const types = @import("zig_tls").types;

const Error = types.Error;
const Alert = types.AlertDescription;

pub fn put(reason: anytype) void {
    c.ERR_put_error(@intCast(c.ERR_LIB_SSL), 0, @intCast(reason), "zig_tls", 0);
}

/// A copy of the error queue, so that a failed connection reports the same
/// errors again on every later call.
pub const Saved = struct {
    codes: [8]u32 = undefined,
    len: usize = 0,

    /// Leaves the queue as it was. Never empty afterwards.
    pub fn take() Saved {
        var saved: Saved = .{};
        while (true) {
            const code = c.ERR_get_error();
            if (code == 0) break;
            if (saved.len == saved.codes.len) continue;
            saved.codes[saved.len] = code;
            saved.len += 1;
        }
        if (saved.len == 0) {
            put(c.ERR_R_INTERNAL_ERROR);
            return take();
        }
        saved.restore();
        return saved;
    }

    pub fn restore(saved: *const Saved) void {
        c.ERR_clear_error();
        for (saved.codes[0..saved.len]) |code| {
            c.ERR_put_error(@intCast(c.ERR_GET_LIB(code)), 0, @intCast(c.ERR_GET_REASON(code)), "zig_tls", 0);
        }
    }
};

/// Reason codes for alerts from the peer are the alert number plus this.
const alert_reason_offset = 1000;

pub fn reasonFor(err: Error, received: ?Alert) c_int {
    return switch (err) {
        error.UnexpectedMessage => c.SSL_R_UNEXPECTED_MESSAGE,
        error.ExcessHandshakeData => c.SSL_R_EXCESS_HANDSHAKE_DATA,
        error.BadAlert => c.SSL_R_BAD_ALERT,
        error.WrongDigest => c.SSL_R_DIGEST_CHECK_FAILED,
        error.Misconfigured => c.ERR_R_INTERNAL_ERROR,
        error.BadRecordMac => c.SSL_R_DECRYPTION_FAILED_OR_BAD_RECORD_MAC,
        error.RecordOverflow => c.SSL_R_ENCRYPTED_LENGTH_TOO_LONG,
        error.HandshakeFailure => c.SSL_R_NO_SHARED_CIPHER,
        error.NoCommonSignatureScheme => c.SSL_R_NO_COMMON_SIGNATURE_ALGORITHMS,
        error.UnknownCertificateType => c.SSL_R_UNKNOWN_CERTIFICATE_TYPE,
        error.ClientCertificateMissing => c.SSL_R_PEER_DID_NOT_RETURN_A_CERTIFICATE,
        error.BadCertificate,
        error.UnsupportedCertificate,
        error.CertificateRevoked,
        error.CertificateExpired,
        error.CertificateUnknown,
        error.UnknownCa,
        error.AccessDenied,
        => c.SSL_R_CERTIFICATE_VERIFY_FAILED,
        error.IllegalParameter => c.SSL_R_DECODE_ERROR,
        error.MessageTooLong => c.SSL_R_EXCESSIVE_MESSAGE_SIZE,
        // Not the reason for a message of the peer's that is too long.
        error.ClientHelloTooLong => c.ERR_R_OVERFLOW,
        error.DecodeError => c.SSL_R_DECODE_ERROR,
        error.DecryptError => c.SSL_R_BAD_SIGNATURE,
        error.ProtocolVersion => c.SSL_R_UNSUPPORTED_PROTOCOL,
        error.InsufficientSecurity => c.SSL_R_NO_SHARED_CIPHER,
        error.InternalError => c.ERR_R_INTERNAL_ERROR,
        error.InappropriateFallback => c.SSL_R_INAPPROPRIATE_FALLBACK,
        error.NoRenegotiation => c.SSL_R_NO_RENEGOTIATION,
        error.MissingExtension => c.SSL_R_MISSING_EXTENSION,
        error.UnsupportedExtension => c.SSL_R_UNEXPECTED_EXTENSION,
        error.UnrecognizedName => c.SSL_R_CLIENTHELLO_TLSEXT,
        error.CertificateRequired => c.SSL_R_PEER_DID_NOT_RETURN_A_CERTIFICATE,
        error.NoApplicationProtocol => c.SSL_R_NO_APPLICATION_PROTOCOL,
        error.KeyLimitReached => c.SSL_R_TOO_MANY_KEY_UPDATES,
        error.HttpRequest => c.SSL_R_HTTP_REQUEST,
        error.HttpsProxyRequest => c.SSL_R_HTTPS_PROXY_REQUEST,
        error.WrongVersionNumber => c.SSL_R_WRONG_VERSION_NUMBER,
        error.Closed => c.SSL_R_PROTOCOL_IS_SHUTDOWN,
        error.PeerAlert => if (received) |alert| alert_reason_offset + @as(c_int, @backingInt(alert)) else c.ERR_R_INTERNAL_ERROR,
        error.TruncatedStream => c.SSL_R_UNEXPECTED_EOF_WHILE_READING,
        error.OutOfMemory => c.ERR_R_MALLOC_FAILURE,
        error.WrongCipher => c.SSL_R_WRONG_CIPHER_RETURNED,
        error.WrongSignatureScheme => c.SSL_R_WRONG_SIGNATURE_TYPE,
        error.BadKeyShare => c.SSL_R_BAD_ECPOINT,
        error.WrongCurve => c.SSL_R_WRONG_CURVE,
        error.DuplicateKeyShare => c.SSL_R_DUPLICATE_KEY_SHARE,
        error.DuplicateExtension => c.SSL_R_DUPLICATE_EXTENSION,
        error.MisplacedExtension => c.SSL_R_UNEXPECTED_EXTENSION,
        error.NoUncompressedPoints => c.SSL_R_ERROR_PARSING_EXTENSION,
        error.UnofferedProtocol => c.SSL_R_INVALID_ALPN_PROTOCOL,
        error.BadCompressionList => c.SSL_R_INVALID_COMPRESSION_LIST,
        error.UnsupportedCompression => c.SSL_R_UNSUPPORTED_COMPRESSION_ALGORITHM,
        error.BinderCountMismatch => c.SSL_R_PSK_IDENTITY_BINDER_COUNT_MISMATCH,
        error.PskNotLast => c.SSL_R_PRE_SHARED_KEY_MUST_BE_LAST,
        error.PskIdentityNotFound => c.SSL_R_PSK_IDENTITY_NOT_FOUND,
        error.SessionHashMismatch => c.SSL_R_OLD_SESSION_PRF_HASH_MISMATCH,
        error.SessionVersionMismatch => c.SSL_R_OLD_SESSION_VERSION_NOT_RETURNED,
        error.SessionCipherMismatch => c.SSL_R_OLD_SESSION_CIPHER_NOT_RETURNED,
        error.UnknownSessionId => c.SSL_R_SERVER_ECHOED_INVALID_SESSION_ID,
        error.UnexpectedCompatibilityMode => c.SSL_R_UNEXPECTED_COMPATIBILITY_MODE,
        error.InconsistentClientHello => c.SSL_R_INCONSISTENT_CLIENT_HELLO,
        error.SecondHelloVersion => c.SSL_R_SECOND_SERVERHELLO_VERSION_MISMATCH,
        error.EmptyRetry => c.SSL_R_EMPTY_HELLO_RETRY_REQUEST,
        error.Downgrade => c.SSL_R_TLS13_DOWNGRADE,
        error.BadChangeCipherSpec => c.SSL_R_BAD_CHANGE_CIPHER_SPEC,
        error.UnknownAlertLevel => c.SSL_R_UNKNOWN_ALERT_TYPE,
        error.UnexpectedRecord => c.SSL_R_UNEXPECTED_RECORD,
        error.WrongOuterRecord => c.SSL_R_INVALID_OUTER_RECORD_TYPE,
        error.DataInsteadOfHandshake => c.SSL_R_APPLICATION_DATA_INSTEAD_OF_HANDSHAKE,
        error.TooManyEmptyRecords => c.SSL_R_TOO_MANY_EMPTY_FRAGMENTS,
        error.TooManyWarningAlerts => c.SSL_R_TOO_MANY_WARNING_ALERTS,
        error.TooManyKeyUpdates => c.SSL_R_TOO_MANY_KEY_UPDATES,
        error.MissingKeyShare => c.SSL_R_MISSING_KEY_SHARE,
        error.ForbiddenExtension => c.SSL_R_ERROR_PARSING_EXTENSION,
        error.BadProtocolNames => c.SSL_R_PARSE_TLSEXT,
        error.EmptyCertificateList => c.SSL_R_PEER_DID_NOT_RETURN_A_CERTIFICATE,
        error.PlaintextTooLong => c.SSL_R_DATA_LENGTH_TOO_LONG,
        error.ExtendedMasterSecretLost => c.SSL_R_RESUMED_EMS_SESSION_WITHOUT_EMS_EXTENSION,
        error.ExtendedMasterSecretGained => c.SSL_R_RESUMED_NON_EMS_SESSION_WITH_EMS_EXTENSION,
    };
}

/// The engine error whose alert is `alert`, for callbacks that name an alert.
/// An alert the engine cannot send becomes handshake_failure, never success.
pub fn fromAlert(alert: c_int) Error {
    const number = std.math.cast(u8, alert) orelse return error.InternalError;
    const candidates = [_]Error{
        error.UnexpectedMessage,    error.BadRecordMac,        error.RecordOverflow,
        error.HandshakeFailure,     error.BadCertificate,      error.UnsupportedCertificate,
        error.CertificateRevoked,   error.CertificateExpired,  error.CertificateUnknown,
        error.IllegalParameter,     error.UnknownCa,           error.AccessDenied,
        error.DecodeError,          error.DecryptError,        error.ProtocolVersion,
        error.InsufficientSecurity, error.InternalError,       error.InappropriateFallback,
        error.NoRenegotiation,      error.MissingExtension,    error.UnsupportedExtension,
        error.UnrecognizedName,     error.CertificateRequired, error.NoApplicationProtocol,
    };
    for (candidates) |candidate| {
        const sent = types.alertFor(candidate) orelse continue;
        if (@backingInt(sent) == number) return candidate;
    }
    return error.HandshakeFailure;
}

test "callback alerts keep their number, and unknown ones still fail" {
    try std.testing.expectEqual(error.UnrecognizedName, fromAlert(112));
    try std.testing.expectEqual(error.NoApplicationProtocol, fromAlert(120));
    try std.testing.expectEqual(error.HandshakeFailure, fromAlert(0));
    try std.testing.expectEqual(error.InternalError, fromAlert(-1));
}
