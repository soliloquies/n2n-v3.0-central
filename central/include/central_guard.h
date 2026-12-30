/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef CENTRAL_GUARD_H
#define CENTRAL_GUARD_H

#include <stddef.h>
#include <stdint.h>

/* Addresses are four bytes in network order; no unaligned integer reads. */
typedef struct {
    uint8_t ip[4];
    uint8_t mac[6];
    uint32_t community;
    uint8_t enabled;
    uint8_t online;
} central_binding;

typedef enum {
    CENTRAL_DROP_SESSION = 0,
    CENTRAL_DROP_POLICY,
    CENTRAL_DROP_STRUCTURE,
    CENTRAL_DROP_SOURCE_IP,
    CENTRAL_DROP_SOURCE_MAC,
    CENTRAL_DROP_ARP,
    CENTRAL_DROP_COMMUNITY,
    CENTRAL_DROP_DESTINATION,
    CENTRAL_DROP_PROTOCOL,
    CENTRAL_FORWARD_IPV4,
    CENTRAL_PROXY_ARP
} central_guard_result;

#define CENTRAL_MAX_ROUTES 4096u
#define CENTRAL_MAX_POLICIES 256u
typedef struct { uint8_t network[4]; unsigned prefix; } central_cidr;
typedef struct { central_cidr cidr; size_t owner; } central_route;
typedef struct {
    char id[64], community_name[64], src_edge[64], dst_edge[64];
    central_cidr src, dst;
    uint32_t community;
    unsigned priority;
    size_t source, destination; /* SIZE_MAX means any edge */
    int allow;
    uint64_t hits;
} central_acl;
typedef struct {
    size_t route_count, policy_count;
    central_route routes[CENTRAL_MAX_ROUTES];
    central_acl policies[CENTRAL_MAX_POLICIES];
} central_routing;
int central_cidr_contains(const central_cidr *cidr,const uint8_t ip[4]);
int central_acl_permits(const central_routing *r,uint32_t community,size_t src,size_t dst,const uint8_t sip[4],const uint8_t dip[4]);
int central_cidr_overlap(const central_cidr *a,const central_cidr *b);
/* Includes disabled/offline ownership: caller MUST check session state. */
size_t central_route_lookup(const central_binding *table,size_t count,
    const central_routing *routing,uint32_t community,const uint8_t ip[4],unsigned *prefix);
typedef enum { CENTRAL_ETHERNET, CENTRAL_IPV4 } central_frame_kind;

typedef struct {
    size_t target;       /* Delivery index in the trusted binding table. */
    size_t arp_peer;     /* Authorized ARP lookup peer; must remain online. */
    size_t ip_offset;    /* For forwarding canonical IPv4 only. */
    size_t ip_length;
    uint8_t arp_reply[42];
} central_guard_decision;

central_guard_result central_guard_routed(const central_binding *table,size_t count,
    size_t source,int allowed,central_frame_kind kind,const uint8_t *packet,size_t length,
    central_routing *routing,central_guard_decision *out);


/*
 * Call only after authenticated decryption and replay checks. The source index
 * MUST come from the active server session, never from the received frame.
 * Table is immutable for a dispatch (including the subsequent send); reload
 * and session replacement must invalidate queued decisions.
 * For a TUN/utun session only raw IP is accepted; for TAP only Ethernet.
 * No ARP is forwarded. A successful proxy result is returned to the sender.
 */
central_guard_result central_guard_packet(const central_binding *table,
    size_t count, size_t source, int allow_edge_to_edge,
    central_frame_kind kind, const uint8_t *packet, size_t length,
    central_guard_decision *out);

/* A usable IPv4 host in a canonical, contiguous /1 through /30 network. */
int central_valid_host(const uint8_t network[4], unsigned prefix,
                       const uint8_t ip[4]);
int central_valid_mac(const uint8_t mac[6]);

#endif
