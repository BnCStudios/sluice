#ifndef NGTCP2_CRYPTO_H
#define NGTCP2_CRYPTO_H

#include <ngtcp2/ngtcp2.h>

#ifdef __cplusplus
extern "C" {
#endif

/* What SSL_get_app_data must return for the SSL of a connection. */
typedef struct ngtcp2_crypto_conn_ref ngtcp2_crypto_conn_ref;
typedef ngtcp2_conn *(*ngtcp2_crypto_get_conn)(ngtcp2_crypto_conn_ref *conn_ref);
struct ngtcp2_crypto_conn_ref {
  ngtcp2_crypto_get_conn get_conn;
  void *user_data;
};

#define NGTCP2_CRYPTO_MAX_RETRY_TOKENLEN2 70

/* The length of the token, or a negative number. */
ngtcp2_ssize ngtcp2_crypto_generate_retry_token2(
    uint8_t *token, const uint8_t *secret, size_t secretlen, uint32_t version,
    const struct sockaddr *remote_addr, socklen_t remote_addrlen,
    const ngtcp2_cid *retry_scid, const ngtcp2_cid *odcid, ngtcp2_tstamp ts);
int ngtcp2_crypto_verify_retry_token2(
    ngtcp2_cid *odcid, const uint8_t *token, size_t tokenlen,
    const uint8_t *secret, size_t secretlen, uint32_t version,
    const struct sockaddr *remote_addr, socklen_t remote_addrlen,
    const ngtcp2_cid *dcid, ngtcp2_duration timeout, ngtcp2_tstamp ts);

ngtcp2_ssize ngtcp2_crypto_write_retry(uint8_t *dest, size_t destlen,
                                       uint32_t version, const ngtcp2_cid *dcid,
                                       const ngtcp2_cid *scid,
                                       const ngtcp2_cid *odcid,
                                       const uint8_t *token, size_t tokenlen);
/* An Initial packet from a server that keeps no state for the client. */
ngtcp2_ssize ngtcp2_crypto_write_connection_close(
    uint8_t *dest, size_t destlen, uint32_t version, const ngtcp2_cid *dcid,
    const ngtcp2_cid *scid, uint64_t error_code, const uint8_t *reason,
    size_t reasonlen);

/* See ngtcp2_engine_cb. */
int ngtcp2_crypto_client_initial_cb(ngtcp2_conn *conn, void *user_data);
int ngtcp2_crypto_recv_client_initial_cb(ngtcp2_conn *conn, void *user_data);
int ngtcp2_crypto_recv_crypto_data_cb(ngtcp2_conn *conn, void *user_data);
int ngtcp2_crypto_encrypt_cb(ngtcp2_conn *conn, void *user_data);
int ngtcp2_crypto_decrypt_cb(ngtcp2_conn *conn, void *user_data);
int ngtcp2_crypto_hp_mask_cb(ngtcp2_conn *conn, void *user_data);
int ngtcp2_crypto_recv_retry_cb(ngtcp2_conn *conn, void *user_data);
int ngtcp2_crypto_update_key_cb(ngtcp2_conn *conn, void *user_data);
int ngtcp2_crypto_delete_crypto_aead_ctx_cb(ngtcp2_conn *conn, void *user_data);
int ngtcp2_crypto_delete_crypto_cipher_ctx_cb(ngtcp2_conn *conn,
                                              void *user_data);
int ngtcp2_crypto_get_path_challenge_data_cb(ngtcp2_conn *conn,
                                             void *user_data);

#ifdef __cplusplus
}
#endif

#endif
