/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef CENTRAL_TLS_H
#define CENTRAL_TLS_H
#include "central_authz.h"
#include <openssl/ssl.h>

#define CENTRAL_PIN_LEN 32u

typedef enum { CENTRAL_TCP_TLS, CENTRAL_UDP_DTLS } central_secure_transport;
typedef struct {
    X509 *cert;
    EVP_PKEY *key;
} central_identity;

typedef struct {
    SSL_CTX *ctx;
    const central_authz *snapshot; /* Identity only; must outlive new admissions. */
    unsigned char pins[CENTRAL_MAX_EDGES][CENTRAL_PIN_LEN];
    unsigned char enabled[CENTRAL_MAX_EDGES];
    unsigned char server_pin[CENTRAL_PIN_LEN];
    size_t count;
    int server;
    central_secure_transport transport;
} central_tls_policy;

/* Identity and credential envelope functions. Output buffers are caller-owned;
 * cleanse private tokens after use, never log them. Authz key is PUBLIC grant.
 * Initial profile: self-signed P-384 leaf, exact certificate pinning. */
int central_identity_generate(central_identity *out, int server, unsigned days);
void central_identity_clear(central_identity *id);
int central_server_token(const central_identity *id, char *out, size_t cap);
int central_server_decode(const char *token, central_identity *out);
int central_edge_tokens(const central_identity *edge, X509 *server,
                        char *grant, size_t grant_cap, char *token, size_t token_cap);
int central_edge_decode(const char *token, central_identity *out, X509 **server);
X509 *central_grant_decode(const char *grant);

int central_tls_server(central_tls_policy *out, central_secure_transport transport,
                       const central_identity *server, const central_authz *snapshot);
int central_tls_client(central_tls_policy *out, central_secure_transport transport,
                       const central_identity *edge, X509 *expected_server);
void central_tls_clear(central_tls_policy *policy);
/* Call after SSL_do_handshake succeeds and BEFORE handling application data.
 * Returns authenticated server-side edge index, or 0 for valid client-side
 * server; SIZE_MAX on failure. No application-level session is implied. */
size_t central_tls_authenticated_peer(const central_tls_policy *policy, SSL *ssl);

#endif
