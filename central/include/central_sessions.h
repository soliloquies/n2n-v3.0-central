/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef CENTRAL_SESSIONS_H
#define CENTRAL_SESSIONS_H
#include "central_tls.h"
#include "central_wire.h"

typedef struct {
    uint64_t generation; /* Server-local, never accepted from network. */
    SSL *channel;        /* Borrowed. Owner must close only after disconnect. */
    central_frame_kind kind;
} central_live_session;

typedef struct {
    central_authz *snapshot; /* Borrowed; exclusively managed by event loop. */
    central_live_session live[CENTRAL_MAX_EDGES];
    uint64_t next_generation;
} central_sessions;

typedef struct {
    uint64_t source_generation, destination_generation;
    central_guard_decision packet;
    int proxy_arp;
} central_dispatch;

/* Single-thread event loop only. No data dispatch before admission.
 * TLS contexts are created against the snapshot before admissions.
 * SSL handles and generation values never originate from network input. */
int central_sessions_init(central_sessions *s,central_authz *snapshot);
uint64_t central_sessions_admit(central_sessions *s,const central_tls_policy *policy,
                                SSL *ssl,central_frame_kind kind);
/* Only the runtime may authorize replacement of a verified stale generation.
 * Admission still checks the current certificate and atomically invalidates old routes. */
uint64_t central_sessions_admit_replacing(central_sessions *s,const central_tls_policy *policy,
                                SSL *ssl,central_frame_kind kind,uint64_t expected);
int central_sessions_disconnect(central_sessions *s,uint64_t generation);
/* Assignment is derived solely from an admitted authenticated channel. */
size_t central_sessions_assignment(const central_sessions *s,SSL *source,uint8_t *out,size_t cap);
/* Candidate must have passed full parser AND credential validation before
 * this call. New policy/contexts must be switched in the same loop iteration.
 * Returns revoked SSL handles to caller for closure, up to supplied capacity.
 * Failure makes no change. Caller may free old snapshot after success. */
int central_sessions_reload(central_sessions *s,central_authz *candidate,
                           const central_tls_policy *validated_policy,SSL **revoked,size_t capacity,size_t *revoked_count);
central_guard_result central_sessions_dispatch(central_sessions *s,SSL *source,
    int allow_edge_to_edge,const uint8_t *data,size_t length,central_dispatch *out);
/* Generate a canonical wire DATA frame exclusively from guarded input, using
 * the destination session adapter; proxy ARP targets the source, but binds
 * both source and ARP peer generations to the pending response. */
typedef struct {
    central_dispatch route;
    size_t length;
    uint8_t wire[CENTRAL_WIRE_MAX];
} central_forward;
central_guard_result central_sessions_forward(central_sessions *s,SSL *source,
    int allow_edge_to_edge,const uint8_t *data,size_t length,central_forward *out);
/* Validate both generations just before writing queued data. Output target
 * channel is borrowed, valid only until next event loop mutation. */
SSL *central_sessions_target(const central_sessions *s,const central_dispatch *d);
#endif
