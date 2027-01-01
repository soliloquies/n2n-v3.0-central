/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef CENTRAL_STARTUP_H
#define CENTRAL_STARTUP_H
#include "central_config.h"
#include "central_tls.h"

typedef struct {
    central_server_config config;
    central_identity identity;
    central_authz *authz;
    central_tls_policy tcp,udp;
    uint8_t authz_digest[32];
} central_server_candidate;
typedef struct {
    central_edge_config config; /* key is erased after decoding */
    central_identity identity;
    X509 *server;
    central_tls_policy tcp,udp;
} central_edge_candidate;

/* Complete validated startup candidates. NULL on any error; caller owns
 * returned object and must keep policies alive while admitting sessions.
 * No sockets opened, no active state mutated; not a runtime reload API.
 * Errors are static strings with optional config parser line. */
central_server_candidate *central_server_load_edges(const char *path,const char *override_edges,size_t *line,const char **reason);
central_server_candidate *central_server_load(const char *path,size_t *line,const char **reason);
central_edge_candidate *central_edge_load(const char *path,size_t *line,const char **reason);
void central_server_candidate_free(central_server_candidate *c);
void central_edge_candidate_free(central_edge_candidate *c);
#endif
