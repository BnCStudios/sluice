#ifndef NGTCP2_H
#define NGTCP2_H

/*
 * The part of ngtcp2's interface that this repository calls, for the Zig QUIC
 * engine. Structures have only the fields in use and are laid out differently
 * from ngtcp2's, so code compiled against one header must link to its own
 * library. A call that is not declared here does not compile.
 */

#include <stddef.h>
#include <stdint.h>
#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef ptrdiff_t ngtcp2_ssize;
typedef uint64_t ngtcp2_tstamp;
typedef uint64_t ngtcp2_duration;

#define NGTCP2_SECONDS ((ngtcp2_duration)1000000000ULL)

#define NGTCP2_PROTO_VER_V1 ((uint32_t)0x00000001u)
#define NGTCP2_MAX_CIDLEN 20
#define NGTCP2_MIN_INITIAL_DCIDLEN 8
#define NGTCP2_STATELESS_RESET_TOKENLEN 16

/* Transport error codes of RFC 9000, section 20.1. */
#define NGTCP2_CONNECTION_REFUSED 0x02u
#define NGTCP2_INVALID_TOKEN 0x0bu

#define NGTCP2_ERR_INVALID_ARGUMENT -201
#define NGTCP2_ERR_NOBUF -202
#define NGTCP2_ERR_PROTO -203
#define NGTCP2_ERR_INVALID_STATE -204
#define NGTCP2_ERR_STREAM_ID_BLOCKED -205
#define NGTCP2_ERR_STREAM_DATA_BLOCKED -206
#define NGTCP2_ERR_STREAM_SHUT_WR -207
#define NGTCP2_ERR_STREAM_NOT_FOUND -208
#define NGTCP2_ERR_CRYPTO -209
#define NGTCP2_ERR_CLOSING -210
#define NGTCP2_ERR_DRAINING -211
#define NGTCP2_ERR_DROP_CONN -212
#define NGTCP2_ERR_WRITE_MORE -213
#define NGTCP2_ERR_IDLE_CLOSE -214
#define NGTCP2_ERR_HANDSHAKE_TIMEOUT -215
#define NGTCP2_ERR_NOMEM -216
#define NGTCP2_ERR_CALLBACK_FAILURE -217

typedef struct ngtcp2_conn ngtcp2_conn;

typedef struct ngtcp2_cid {
  size_t datalen;
  uint8_t data[NGTCP2_MAX_CIDLEN];
} ngtcp2_cid;

typedef struct ngtcp2_vec {
  uint8_t *base;
  size_t len;
} ngtcp2_vec;

typedef struct ngtcp2_addr {
  struct sockaddr *addr;
  socklen_t addrlen;
} ngtcp2_addr;

typedef struct ngtcp2_path {
  ngtcp2_addr local;
  ngtcp2_addr remote;
  void *user_data;
} ngtcp2_path;

/* `ecn` holds the two ECN bits of the IP header. */
typedef struct ngtcp2_pkt_info {
  uint8_t ecn;
} ngtcp2_pkt_info;

typedef struct ngtcp2_rand_ctx {
  void *native_handle;
} ngtcp2_rand_ctx;

typedef struct ngtcp2_version_cid {
  uint32_t version;
  const uint8_t *dcid;
  size_t dcidlen;
  const uint8_t *scid;
  size_t scidlen;
} ngtcp2_version_cid;

typedef enum ngtcp2_pkt_type {
  NGTCP2_PKT_INITIAL = 0x10,
  NGTCP2_PKT_0RTT = 0x11,
  NGTCP2_PKT_HANDSHAKE = 0x12,
  NGTCP2_PKT_RETRY = 0x13
} ngtcp2_pkt_type;

typedef struct ngtcp2_pkt_hd {
  ngtcp2_cid dcid;
  ngtcp2_cid scid;
  /* Points into the packet. */
  const uint8_t *token;
  size_t tokenlen;
  uint32_t version;
  uint8_t type;
} ngtcp2_pkt_hd;

typedef enum ngtcp2_token_type {
  NGTCP2_TOKEN_TYPE_UNKNOWN,
  NGTCP2_TOKEN_TYPE_RETRY,
  NGTCP2_TOKEN_TYPE_NEW_TOKEN
} ngtcp2_token_type;

typedef struct ngtcp2_settings {
  ngtcp2_tstamp initial_ts;
  /* Zero for the default. */
  ngtcp2_duration initial_rtt;
  /* From the start of the connection. UINT64_MAX for none. */
  ngtcp2_duration handshake_timeout;
  /* The largest UDP payload to send. */
  size_t max_tx_udp_payload_size;
  /* For a client, a token to send. For a server, the one that was verified. */
  const uint8_t *token;
  size_t tokenlen;
  ngtcp2_token_type token_type;
} ngtcp2_settings;

typedef struct ngtcp2_transport_params {
  ngtcp2_cid original_dcid;
  ngtcp2_cid retry_scid;
  uint64_t initial_max_stream_data_bidi_local;
  uint64_t initial_max_stream_data_bidi_remote;
  uint64_t initial_max_stream_data_uni;
  uint64_t initial_max_data;
  uint64_t initial_max_streams_bidi;
  uint64_t initial_max_streams_uni;
  ngtcp2_duration max_idle_timeout;
  uint64_t max_udp_payload_size;
  uint64_t active_connection_id_limit;
  uint8_t original_dcid_present;
  uint8_t retry_scid_present;
} ngtcp2_transport_params;

typedef enum ngtcp2_ccerr_type {
  NGTCP2_CCERR_TYPE_TRANSPORT,
  NGTCP2_CCERR_TYPE_APPLICATION
} ngtcp2_ccerr_type;

typedef struct ngtcp2_ccerr {
  ngtcp2_ccerr_type type;
  uint64_t error_code;
  const uint8_t *reason;
  size_t reasonlen;
} ngtcp2_ccerr;

#define NGTCP2_STREAM_DATA_FLAG_NONE 0x00u
#define NGTCP2_STREAM_DATA_FLAG_FIN 0x01u
#define NGTCP2_WRITE_STREAM_FLAG_NONE 0x00u
#define NGTCP2_WRITE_STREAM_FLAG_FIN 0x02u

/*
 * The engine protects packets, updates keys and answers path challenges by
 * itself. Callbacks for that are accepted so that the same code can set up
 * either library, and are not called.
 */
typedef int (*ngtcp2_engine_cb)(ngtcp2_conn *conn, void *user_data);

typedef void (*ngtcp2_rand)(uint8_t *dest, size_t destlen,
                            const ngtcp2_rand_ctx *rand_ctx);
typedef int (*ngtcp2_get_new_connection_id)(ngtcp2_conn *conn, ngtcp2_cid *cid,
                                            uint8_t *token, size_t cidlen,
                                            void *user_data);
/* `data` is gone after the call. */
typedef int (*ngtcp2_recv_stream_data)(ngtcp2_conn *conn, uint32_t flags,
                                       int64_t stream_id, uint64_t offset,
                                       const uint8_t *data, size_t datalen,
                                       void *user_data, void *stream_user_data);
typedef int (*ngtcp2_acked_stream_data_offset)(
    ngtcp2_conn *conn, int64_t stream_id, uint64_t offset, uint64_t datalen,
    void *user_data, void *stream_user_data);
#define NGTCP2_STREAM_CLOSE_FLAG_NONE 0x00u
#define NGTCP2_STREAM_CLOSE_FLAG_APP_ERROR_CODE_SET 0x01u
typedef int (*ngtcp2_stream_close)(ngtcp2_conn *conn, uint32_t flags,
                                   int64_t stream_id, uint64_t app_error_code,
                                   void *user_data, void *stream_user_data);
typedef int (*ngtcp2_stream_reset)(ngtcp2_conn *conn, int64_t stream_id,
                                   uint64_t final_size, uint64_t app_error_code,
                                   void *user_data, void *stream_user_data);
typedef int (*ngtcp2_recv_stop_sending)(ngtcp2_conn *conn, int64_t stream_id,
                                        uint64_t app_error_code,
                                        void *user_data,
                                        void *stream_user_data);
typedef int (*ngtcp2_extend_max_stream_data)(ngtcp2_conn *conn,
                                             int64_t stream_id,
                                             uint64_t max_data, void *user_data,
                                             void *stream_user_data);

typedef struct ngtcp2_callbacks {
  ngtcp2_engine_cb client_initial;
  ngtcp2_engine_cb recv_client_initial;
  ngtcp2_engine_cb recv_crypto_data;
  ngtcp2_engine_cb encrypt;
  ngtcp2_engine_cb decrypt;
  ngtcp2_engine_cb hp_mask;
  ngtcp2_engine_cb recv_retry;
  ngtcp2_engine_cb update_key;
  ngtcp2_engine_cb delete_crypto_aead_ctx;
  ngtcp2_engine_cb delete_crypto_cipher_ctx;
  ngtcp2_engine_cb get_path_challenge_data;
  ngtcp2_rand rand;
  ngtcp2_get_new_connection_id get_new_connection_id;
  ngtcp2_recv_stream_data recv_stream_data;
  ngtcp2_acked_stream_data_offset acked_stream_data_offset;
  ngtcp2_stream_close stream_close;
  ngtcp2_stream_reset stream_reset;
  ngtcp2_recv_stop_sending recv_stop_sending;
  ngtcp2_extend_max_stream_data extend_max_stream_data;
} ngtcp2_callbacks;

typedef struct ngtcp2_mem ngtcp2_mem;

typedef struct ngtcp2_info {
  int version_num;
  const char *version_str;
} ngtcp2_info;

const ngtcp2_info *ngtcp2_version(int least_version);

void ngtcp2_settings_default(ngtcp2_settings *settings);
void ngtcp2_transport_params_default(ngtcp2_transport_params *params);

/* Packets that belong to no connection yet. */
int ngtcp2_accept(ngtcp2_pkt_hd *dest, const uint8_t *pkt, size_t pktlen);
int ngtcp2_pkt_decode_version_cid(ngtcp2_version_cid *dest, const uint8_t *data,
                                  size_t datalen, size_t short_dcidlen);
ngtcp2_ssize ngtcp2_pkt_decode_hd_long(ngtcp2_pkt_hd *dest, const uint8_t *pkt,
                                       size_t pktlen);

/*
 * The paths are read for the remote address only. `mem` must be NULL. Tokens
 * and transport parameters are copied.
 */
int ngtcp2_conn_client_new(ngtcp2_conn **pconn, const ngtcp2_cid *dcid,
                           const ngtcp2_cid *scid, const ngtcp2_path *path,
                           uint32_t client_chosen_version,
                           const ngtcp2_callbacks *callbacks,
                           const ngtcp2_settings *settings,
                           const ngtcp2_transport_params *params,
                           const ngtcp2_mem *mem, void *user_data);
int ngtcp2_conn_server_new(ngtcp2_conn **pconn, const ngtcp2_cid *dcid,
                           const ngtcp2_cid *scid, const ngtcp2_path *path,
                           uint32_t client_chosen_version,
                           const ngtcp2_callbacks *callbacks,
                           const ngtcp2_settings *settings,
                           const ngtcp2_transport_params *params,
                           const ngtcp2_mem *mem, void *user_data);
void ngtcp2_conn_del(ngtcp2_conn *conn);
void ngtcp2_conn_set_tls_native_handle(ngtcp2_conn *conn,
                                       void *tls_native_handle);

int ngtcp2_conn_read_pkt(ngtcp2_conn *conn, const ngtcp2_path *path,
                         const ngtcp2_pkt_info *pi, const uint8_t *pkt,
                         size_t pktlen, ngtcp2_tstamp ts);
ngtcp2_ssize ngtcp2_conn_write_pkt(ngtcp2_conn *conn, ngtcp2_path *path,
                                   ngtcp2_pkt_info *pi, uint8_t *dest,
                                   size_t destlen, ngtcp2_tstamp ts);
ngtcp2_ssize ngtcp2_conn_writev_stream(ngtcp2_conn *conn, ngtcp2_path *path,
                                       ngtcp2_pkt_info *pi, uint8_t *dest,
                                       size_t destlen, ngtcp2_ssize *pdatalen,
                                       uint32_t flags, int64_t stream_id,
                                       const ngtcp2_vec *datav, size_t datavcnt,
                                       ngtcp2_tstamp ts);
ngtcp2_ssize ngtcp2_conn_write_connection_close(
    ngtcp2_conn *conn, ngtcp2_path *path, ngtcp2_pkt_info *pi, uint8_t *dest,
    size_t destlen, const ngtcp2_ccerr *ccerr, ngtcp2_tstamp ts);

ngtcp2_tstamp ngtcp2_conn_get_expiry2(const ngtcp2_conn *conn);
int ngtcp2_conn_handle_expiry(ngtcp2_conn *conn, ngtcp2_tstamp ts);
ngtcp2_tstamp ngtcp2_conn_get_timestamp(const ngtcp2_conn *conn);

int ngtcp2_conn_open_bidi_stream(ngtcp2_conn *conn, int64_t *pstream_id,
                                 void *stream_user_data);
int ngtcp2_conn_open_uni_stream(ngtcp2_conn *conn, int64_t *pstream_id,
                                void *stream_user_data);
int ngtcp2_conn_shutdown_stream(ngtcp2_conn *conn, uint32_t flags,
                                int64_t stream_id, uint64_t app_error_code);
int ngtcp2_conn_shutdown_stream_read(ngtcp2_conn *conn, uint32_t flags,
                                     int64_t stream_id,
                                     uint64_t app_error_code);
int ngtcp2_conn_extend_max_stream_offset(ngtcp2_conn *conn, int64_t stream_id,
                                         uint64_t datalen);
void ngtcp2_conn_extend_max_offset(ngtcp2_conn *conn, uint64_t datalen);
/* Lets the peer open `n` more bidirectional streams. */
void ngtcp2_conn_extend_max_streams_bidi(ngtcp2_conn *conn, size_t n);
uint64_t ngtcp2_conn_get_max_data_left2(const ngtcp2_conn *conn);

/*
 * NGTCP2_ERR_INVALID_STATE before the handshake is confirmed and while the
 * last update is not over.
 */
int ngtcp2_conn_initiate_key_update(ngtcp2_conn *conn, ngtcp2_tstamp ts);

int ngtcp2_conn_get_handshake_completed(ngtcp2_conn *conn);
/* NULL until the peer's parameters are known. */
const ngtcp2_transport_params *
ngtcp2_conn_get_remote_transport_params(ngtcp2_conn *conn);
/* The number of connection IDs, which it also stores if `dest` is not NULL. */
size_t ngtcp2_conn_get_scid(ngtcp2_conn *conn, ngtcp2_cid *dest);
uint8_t ngtcp2_conn_get_tls_alert(ngtcp2_conn *conn);
/* Why the peer closed the connection. */
const ngtcp2_ccerr *ngtcp2_conn_get_ccerr(ngtcp2_conn *conn);

void ngtcp2_ccerr_default(ngtcp2_ccerr *ccerr);
void ngtcp2_ccerr_set_transport_error(ngtcp2_ccerr *ccerr, uint64_t error_code,
                                      const uint8_t *reason, size_t reasonlen);
void ngtcp2_ccerr_set_tls_alert(ngtcp2_ccerr *ccerr, uint8_t tls_alert,
                                const uint8_t *reason, size_t reasonlen);
void ngtcp2_ccerr_set_application_error(ngtcp2_ccerr *ccerr,
                                        uint64_t error_code,
                                        const uint8_t *reason,
                                        size_t reasonlen);

#ifdef __cplusplus
}
#endif

#endif
