//! The part of ngtcp2's C interface that `http-wire` calls, on the Zig QUIC
//! engine. `include/ngtcp2` declares it. libcrypto protects the packets, and
//! any libssl with SSL_set_quic_method does the handshake.

const std = @import("std");
const c = @import("ngtcp2_c");
const conn = @import("conn.zig");
const packets = @import("packets.zig");

pub const engine = @import("quic_zig");
pub const Conn = conn.Conn;

const functions = .{
    .{ "ngtcp2_version", version },
    .{ "ngtcp2_settings_default", conn.settingsDefault },
    .{ "ngtcp2_transport_params_default", conn.paramsDefault },

    .{ "ngtcp2_accept", packets.accept },
    .{ "ngtcp2_pkt_decode_version_cid", packets.decodeVersionCid },
    .{ "ngtcp2_pkt_decode_hd_long", packets.decodeLongHeader },
    .{ "ngtcp2_crypto_generate_retry_token2", packets.generateRetryToken },
    .{ "ngtcp2_crypto_verify_retry_token2", packets.verifyRetryToken },
    .{ "ngtcp2_crypto_write_retry", packets.writeRetry },
    .{ "ngtcp2_crypto_write_connection_close", packets.writeStatelessClose },

    .{ "ngtcp2_conn_client_new", conn.clientNew },
    .{ "ngtcp2_conn_server_new", conn.serverNew },
    .{ "ngtcp2_conn_del", conn.del },
    .{ "ngtcp2_conn_set_tls_native_handle", conn.setTlsHandle },
    .{ "ngtcp2_conn_read_pkt", conn.readPacket },
    .{ "ngtcp2_conn_write_pkt", conn.writePacket },
    .{ "ngtcp2_conn_writev_stream", conn.writeStream },
    .{ "ngtcp2_conn_write_connection_close", conn.writeClose },
    .{ "ngtcp2_conn_get_expiry2", conn.getExpiry },
    .{ "ngtcp2_conn_handle_expiry", conn.handleExpiry },
    .{ "ngtcp2_conn_get_timestamp", conn.getTimestamp },
    .{ "ngtcp2_conn_open_bidi_stream", conn.openBidi },
    .{ "ngtcp2_conn_open_uni_stream", conn.openUni },
    .{ "ngtcp2_conn_shutdown_stream", conn.shutdownStream },
    .{ "ngtcp2_conn_shutdown_stream_read", conn.shutdownStreamRead },
    .{ "ngtcp2_conn_extend_max_stream_offset", conn.extendStream },
    .{ "ngtcp2_conn_extend_max_offset", conn.extendConnection },
    .{ "ngtcp2_conn_extend_max_streams_bidi", conn.extendStreams },
    .{ "ngtcp2_conn_get_max_data_left2", conn.maxDataLeft },
    .{ "ngtcp2_conn_initiate_key_update", conn.initiateKeyUpdate },
    .{ "ngtcp2_conn_get_handshake_completed", conn.handshakeCompleted },
    .{ "ngtcp2_conn_get_remote_transport_params", conn.remoteParams },
    .{ "ngtcp2_conn_get_scid", conn.sourceIds },
    .{ "ngtcp2_conn_get_tls_alert", conn.tlsAlert },
    .{ "ngtcp2_conn_get_ccerr", conn.peerReason },
    .{ "ngtcp2_ccerr_default", conn.ccerrDefault },
    .{ "ngtcp2_ccerr_set_transport_error", conn.ccerrTransport },
    .{ "ngtcp2_ccerr_set_tls_alert", conn.ccerrTlsAlert },
    .{ "ngtcp2_ccerr_set_application_error", conn.ccerrApplication },
    .{ "ngtcp2_crypto_boringssl_configure_server_context", conn.configureContext },
    .{ "ngtcp2_crypto_boringssl_configure_client_context", conn.configureContext },

    .{ "ngtcp2_crypto_client_initial_cb", notCalled },
    .{ "ngtcp2_crypto_recv_client_initial_cb", notCalled },
    .{ "ngtcp2_crypto_recv_crypto_data_cb", notCalled },
    .{ "ngtcp2_crypto_encrypt_cb", notCalled },
    .{ "ngtcp2_crypto_decrypt_cb", notCalled },
    .{ "ngtcp2_crypto_hp_mask_cb", notCalled },
    .{ "ngtcp2_crypto_recv_retry_cb", notCalled },
    .{ "ngtcp2_crypto_update_key_cb", notCalled },
    .{ "ngtcp2_crypto_delete_crypto_aead_ctx_cb", notCalled },
    .{ "ngtcp2_crypto_delete_crypto_cipher_ctx_cb", notCalled },
    .{ "ngtcp2_crypto_get_path_challenge_data_cb", notCalled },
};

comptime {
    for (functions) |entry| {
        const name: []const u8 = entry[0];
        const function = entry[1];
        const declared = @TypeOf(@field(c, name));
        if (@TypeOf(function) != declared) @compileError(name ++ ": the header says " ++ @typeName(declared) ++ ", not " ++ @typeName(@TypeOf(function)));
        @export(&function, .{ .name = name });
    }
}

fn version(_: c_int) callconv(.c) [*c]const c.ngtcp2_info {
    const info = struct {
        const value: c.ngtcp2_info = .{ .version_num = 1, .version_str = "zig (experimental)" };
    };
    return &info.value;
}

/// The engine does by itself what this callback is for.
fn notCalled(_: ?*c.ngtcp2_conn, _: ?*anyopaque) callconv(.c) c_int {
    return c.NGTCP2_ERR_CALLBACK_FAILURE;
}

test {
    _ = @import("provider.zig");
    _ = @import("sim_test.zig");
}
