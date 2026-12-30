//! Transport error codes (RFC 9000 Section 20.1) and the errors that end a
//! connection with them.

const std = @import("std");

/// Codes for CONNECTION_CLOSE of type 0x1c. A TLS alert is `crypto_error_base`
/// plus its AlertDescription (RFC 9001 Section 4.8).
pub const Code = enum(u64) {
    no_error = 0x00,
    internal_error = 0x01,
    connection_refused = 0x02,
    flow_control_error = 0x03,
    stream_limit_error = 0x04,
    stream_state_error = 0x05,
    final_size_error = 0x06,
    frame_encoding_error = 0x07,
    transport_parameter_error = 0x08,
    connection_id_limit_error = 0x09,
    protocol_violation = 0x0a,
    invalid_token = 0x0b,
    application_error = 0x0c,
    crypto_buffer_exceeded = 0x0d,
    key_update_error = 0x0e,
    aead_limit_reached = 0x0f,
    no_viable_path = 0x10,
    _,
};

pub const crypto_error_base: u64 = 0x0100;

/// Every error of this set ends the connection. `code` gives the reason that
/// the peer is told.
pub const TransportError = error{
    InternalError,
    FlowControlError,
    StreamLimitError,
    StreamStateError,
    FinalSizeError,
    FrameEncodingError,
    TransportParameterError,
    ConnectionIdLimitError,
    ProtocolViolation,
    CryptoBufferExceeded,
    KeyUpdateError,
    AeadLimitReached,
};

pub fn code(err: TransportError) Code {
    return switch (err) {
        error.InternalError => .internal_error,
        error.FlowControlError => .flow_control_error,
        error.StreamLimitError => .stream_limit_error,
        error.StreamStateError => .stream_state_error,
        error.FinalSizeError => .final_size_error,
        error.FrameEncodingError => .frame_encoding_error,
        error.TransportParameterError => .transport_parameter_error,
        error.ConnectionIdLimitError => .connection_id_limit_error,
        error.ProtocolViolation => .protocol_violation,
        error.CryptoBufferExceeded => .crypto_buffer_exceeded,
        error.KeyUpdateError => .key_update_error,
        error.AeadLimitReached => .aead_limit_reached,
    };
}

test "transport error codes have their registered values" {
    try std.testing.expectEqual(0x03, @backingInt(code(error.FlowControlError)));
    try std.testing.expectEqual(0x07, @backingInt(code(error.FrameEncodingError)));
    try std.testing.expectEqual(0x0d, @backingInt(code(error.CryptoBufferExceeded)));
    try std.testing.expectEqual(0x0f, @backingInt(code(error.AeadLimitReached)));
}
