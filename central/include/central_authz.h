/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef CENTRAL_AUTHZ_H
#define CENTRAL_AUTHZ_H
#include "central_guard.h"

#define CENTRAL_MAX_COMMUNITIES 128u
#define CENTRAL_MAX_EDGES 1024u
#define CENTRAL_NAME_MAX 63u
#define CENTRAL_KEY_MAX 4096u
#define CENTRAL_CONFIG_MAX (8u * 1024u * 1024u)

typedef struct {
    char name[CENTRAL_NAME_MAX + 1u];
    uint8_t network[4];
    unsigned prefix;
    int allow_p2p;
} central_community;

typedef struct {
    char id[CENTRAL_NAME_MAX + 1u];
    char community_name[CENTRAL_NAME_MAX + 1u];
    char enrollment_key[CENTRAL_KEY_MAX + 1u];
    int allow_p2p;
    int health_optional, planned_utc;
    uint64_t maintenance_until; /* UTC Unix seconds; zero means disabled */
    int planned; /* daily HH:MM window, server-local unless UTC specified */
    unsigned planned_start,planned_end;
} central_edge_auth;

typedef struct {
    size_t community_count, edge_count;
    central_community communities[CENTRAL_MAX_COMMUNITIES];
    central_edge_auth edges[CENTRAL_MAX_EDGES];
    central_binding bindings[CENTRAL_MAX_EDGES];
    central_routing routing;
} central_authz;

/* Strict edges.conf parser. Caller holds input and must erase it after use.
 * Returns a new validated offline snapshot or NULL (never alters active one).
 * Error reports only a static reason and line number; never key material.
 * This validates configuration syntax/uniqueness, NOT credential authenticity:
 * enrollment-key cryptographic format validation belongs to the crypto layer.
 */
central_authz *central_authz_parse(const char *data, size_t length,
    size_t *error_line, const char **error_reason);
void central_authz_destroy(central_authz *a);

/* Compare authorizations by stable ID across complete snapshots. True only
 * when an existing live session can retain the same authorization. */
int central_authz_unchanged(const central_authz *old, size_t old_index,
    const central_authz *next, size_t new_index);

#endif
