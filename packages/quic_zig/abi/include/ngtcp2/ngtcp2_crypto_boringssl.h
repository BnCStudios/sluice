#ifndef NGTCP2_CRYPTO_BORINGSSL_H
#define NGTCP2_CRYPTO_BORINGSSL_H

#include <ngtcp2/ngtcp2_crypto.h>
#include <openssl/ssl.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Restrict a context to TLS 1.3 and connect it to the QUIC engine. */
int ngtcp2_crypto_boringssl_configure_server_context(SSL_CTX *ssl_ctx);
int ngtcp2_crypto_boringssl_configure_client_context(SSL_CTX *ssl_ctx);

#ifdef __cplusplus
}
#endif

#endif
