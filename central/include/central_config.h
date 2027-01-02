/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef CENTRAL_CONFIG_H
#define CENTRAL_CONFIG_H
#include "central_authz.h"

#define CENTRAL_PATH_MAX 4096u
#define CENTRAL_RUNTIME_CONFIG_MAX (32u * 1024u)
#define CENTRAL_HOST_MAX 253u
#define CENTRAL_INTERFACE_MAX 15u /* Linux IFNAMSIZ minus NUL */

typedef enum { CENTRAL_AUTO, CENTRAL_TCP, CENTRAL_UDP } central_transport_mode;
typedef enum { CENTRAL_LOG_ERROR, CENTRAL_LOG_WARN, CENTRAL_LOG_INFO, CENTRAL_LOG_DEBUG } central_log_level;
typedef struct {
    char listen[16];
    unsigned port, session_timeout, history_days;
    char edge_config[CENTRAL_PATH_MAX+1u], server_key_file[CENTRAL_PATH_MAX+1u];
    int allow_tcp, allow_udp, allow_edge_to_edge, allow_p2p;
    unsigned p2p_port;
    central_log_level log_level;
} central_server_config;
typedef struct {
    char host[CENTRAL_HOST_MAX+1u];
    unsigned port;
    char key[CENTRAL_KEY_MAX+1u];
    central_transport_mode transport;
    char interface[CENTRAL_INTERFACE_MAX+1u];
    char p2p_bind[16];
    /* IPv4 host-order base/mask; zero mask disables routed private hints. */
    uint32_t p2p_private_base, p2p_private_mask;
} central_edge_config;

/* Parse complete candidate; output is unchanged on failure. Error reason
 * is static and never includes input. Caller must erase old/new private keys. */
int central_server_config_parse(const char *data,size_t len,central_server_config *out,
                                size_t *line,const char **reason);
int central_edge_config_parse(const char *data,size_t len,central_edge_config *out,
                              size_t *line,const char **reason);
void central_secret_clear(void *p,size_t len);
/* Read a nonempty private regular file into caller's buffer; cap includes NUL.
 * Returns bytes excluding terminator, or zero and wipes entire buffer.
 * POSIX: exact effective UID, no group/other bits, no final symlink/hardlink.
 * Directory ancestry must be trusted. Windows deliberately fails closed. */
size_t central_private_read(const char *path,char *out,size_t cap);
#endif
