/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "central_guard.h"
#include <string.h>

#define ETH_HEADER 14u
#define ARP_SIZE 42u
#define IPV4_MAX 65535u

static uint16_t be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}
static uint32_t be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | p[3];
}
static int is_unicast_ip(const uint8_t *ip) {
    /* No unspecified, loopback, link-local, multicast or reserved class E. */
    return ip[0] != 0 && ip[0] != 127 && ip[0] < 224 &&
           !(ip[0] == 169 && ip[1] == 254);
}
int central_valid_host(const uint8_t network[4], unsigned prefix,
                       const uint8_t ip[4]) {
    uint32_t mask, net, host;
    if (!network || !ip || prefix < 1 || prefix > 30 || !is_unicast_ip(ip))
        return 0;
    mask = UINT32_MAX << (32u - prefix);
    net = be32(network);
    host = be32(ip);
    return !(net & ~mask) && (host & mask) == net &&
           (host & ~mask) != 0 && (host & ~mask) != ~mask;
}
int central_valid_mac(const uint8_t mac[6]) {
    static const uint8_t zero[6] = {0};
    return mac && !(mac[0] & 1u) && memcmp(mac, zero, 6) != 0;
}

static central_guard_result lookup(const central_binding *t, size_t n,
    size_t src, const uint8_t ip[4], size_t *target) {
    size_t i;
    int other_community = 0;
    if (!is_unicast_ip(ip)) return CENTRAL_DROP_DESTINATION;
    for (i = 0; i < n; ++i) {
        if (!t[i].enabled || memcmp(ip, t[i].ip, 4)) continue;
        if (t[i].community != t[src].community) {
            other_community = 1;
            continue;
        }
        if (i == src || !t[i].online) return CENTRAL_DROP_DESTINATION;
        *target = i;
        return CENTRAL_FORWARD_IPV4;
    }
    return other_community ? CENTRAL_DROP_COMMUNITY : CENTRAL_DROP_DESTINATION;
}

int central_cidr_contains(const central_cidr *c,const uint8_t ip[4]) {
    uint32_t mask;
    if(!c||!ip||c->prefix>32)return 0;
    mask=c->prefix?UINT32_MAX<<(32u-c->prefix):0;
    return (be32(ip)&mask)==be32(c->network);
}
int central_cidr_overlap(const central_cidr *a,const central_cidr *b) {
    return a->prefix<=b->prefix?central_cidr_contains(a,b->network):central_cidr_contains(b,a->network);
}
static int route_host(const central_cidr *c,const uint8_t ip[4]) {
    return is_unicast_ip(ip)&&central_cidr_contains(c,ip)&&
        (c->prefix>=31||central_valid_host(c->network,c->prefix,ip));
}
size_t central_route_lookup(const central_binding *t,size_t n,const central_routing *r,
    uint32_t community,const uint8_t ip[4],unsigned *prefix) {
    size_t i,best=SIZE_MAX;unsigned bits=0;
    if(prefix)*prefix=0;
    if(!is_unicast_ip(ip))return SIZE_MAX;
    for(i=0;i<n;i++)if(t[i].community==community&&!memcmp(ip,t[i].ip,4)) {
        if(prefix)*prefix=32;
        return i;
    }
    if(r)for(i=0;i<r->route_count;i++) {
        const central_route *p=&r->routes[i];
        if(p->owner<n&&t[p->owner].community==community&&p->cidr.prefix>bits&&
           central_cidr_contains(&p->cidr,ip)) {
            best=p->owner;bits=p->cidr.prefix;
        }
    }
    if(prefix)*prefix=bits;
    /* Reject network/broadcast of the longest matched routed prefix. */
    if(best!=SIZE_MAX&&r)for(i=0;i<r->route_count;i++) {
        const central_route *p=&r->routes[i];
        if(p->owner==best&&p->cidr.prefix==bits&&central_cidr_contains(&p->cidr,ip))
            return route_host(&p->cidr,ip)?best:SIZE_MAX;
    }
    return best;
}
static size_t acl_match(const central_routing *r,uint32_t community,size_t src,size_t dst,
                       const uint8_t sip[4],const uint8_t dip[4],int *configured) {
    size_t i,best=SIZE_MAX;*configured=0;
    if(!r)return SIZE_MAX;
    for(i=0;i<r->policy_count;i++) {
        const central_acl *p=&r->policies[i];
        if(p->community!=community)continue;
        *configured=1;
        if((p->source!=SIZE_MAX&&p->source!=src)||(p->destination!=SIZE_MAX&&p->destination!=dst)||
           !central_cidr_contains(&p->src,sip)||!central_cidr_contains(&p->dst,dip))continue;
        if(best==SIZE_MAX||p->priority<r->policies[best].priority)best=i;
    }
    return best;
}
int central_acl_permits(const central_routing *r,uint32_t community,size_t src,size_t dst,
                        const uint8_t sip[4],const uint8_t dip[4]) {
    int configured;size_t i=acl_match(r,community,src,dst,sip,dip,&configured);
    return i==SIZE_MAX?!configured:r->policies[i].allow;
}
static int acl_allowed(central_routing *r,uint32_t community,size_t src,size_t dst,
                       const uint8_t sip[4],const uint8_t dip[4]) {
    int configured;size_t i=acl_match(r,community,src,dst,sip,dip,&configured);
    if(i==SIZE_MAX)return !configured;
    if(r->policies[i].hits<UINT64_MAX)r->policies[i].hits++;
    return r->policies[i].allow;
}

static int valid_length(const uint8_t *p, size_t len, size_t used,
                        int ethernet) {
    size_t i;
    if (len == used) return 1;
    /* Ethernet minimum frame padding, without FCS. No hidden trailing data. */
    if (!ethernet || used > 60u || len > 60u || len < used) return 0;
    for (i = used; i < len; ++i) if (p[i]) return 0;
    return 1;
}

central_guard_result central_guard_routed(const central_binding *table,
    size_t count, size_t source, int allow_edge_to_edge,
    central_frame_kind kind, const uint8_t *packet, size_t length,
    central_routing *routing,central_guard_decision *out) {
    const central_binding *s, *d;
    const uint8_t *ip;
    size_t off = 0, total, target;
    central_guard_result r;
    static const uint8_t broadcast[6] = {255,255,255,255,255,255};
    static const uint8_t zero_mac[6] = {0};
    if (!out) return CENTRAL_DROP_STRUCTURE;
    memset(out, 0, sizeof(*out));
    out->target = SIZE_MAX;
    out->arp_peer = SIZE_MAX;
    if (!table || source >= count || !table[source].enabled ||
        !table[source].online) return CENTRAL_DROP_SESSION;
    if (!allow_edge_to_edge) return CENTRAL_DROP_POLICY;
    if (!packet || length > IPV4_MAX + ETH_HEADER)
        return CENTRAL_DROP_STRUCTURE;
    s = &table[source];
    if (kind == CENTRAL_ETHERNET) {
        if (length < ETH_HEADER) return CENTRAL_DROP_STRUCTURE;
        if (memcmp(packet + 6, s->mac, 6)) return CENTRAL_DROP_SOURCE_MAC;
        if (be16(packet + 12) == 0x0806) {
            /* Only conventional Ethernet/IPv4 ARP requests. Never learn
             * bindings from payloads or relay gratuitous ARP/replies. */
            if (length < ARP_SIZE || !valid_length(packet, length, ARP_SIZE, 1) ||
                be16(packet + 14) != 1 || be16(packet + 16) != 0x0800 ||
                packet[18] != 6 || packet[19] != 4 || be16(packet + 20) != 1 ||
                memcmp(packet + 22, s->mac, 6) ||
                (memcmp(packet + 28, s->ip, 4)&&central_route_lookup(table,count,routing,s->community,packet+28,NULL)!=source))
                return CENTRAL_DROP_ARP;
            r = lookup(table, count, source, packet + 38, &target);
            if (r != CENTRAL_FORWARD_IPV4) return r;
            d = &table[target];
            if ((memcmp(packet, broadcast, 6) && memcmp(packet, d->mac, 6)) ||
                (memcmp(packet + 32, zero_mac, 6) &&
                 memcmp(packet + 32, d->mac, 6))) return CENTRAL_DROP_ARP;
            /* Construct from the trusted table, not from asserted addresses. */
            memcpy(out->arp_reply, s->mac, 6);
            memcpy(out->arp_reply + 6, d->mac, 6);
            out->arp_reply[12] = 8; out->arp_reply[13] = 6;
            out->arp_reply[15] = 1; out->arp_reply[16] = 8;
            out->arp_reply[18] = 6; out->arp_reply[19] = 4;
            out->arp_reply[21] = 2;
            memcpy(out->arp_reply + 22, d->mac, 6);
            memcpy(out->arp_reply + 28, d->ip, 4);
            memcpy(out->arp_reply + 32, s->mac, 6);
            memcpy(out->arp_reply + 38, packet+28, 4); /* validated source ownership */
            out->target = source;
            out->arp_peer = target;
            return CENTRAL_PROXY_ARP;
        }
        if (be16(packet + 12) != 0x0800) return CENTRAL_DROP_PROTOCOL;
        off = ETH_HEADER;
    } else if (kind != CENTRAL_IPV4) return CENTRAL_DROP_PROTOCOL;

    if (length < off + 20u) return CENTRAL_DROP_STRUCTURE;
    ip = packet + off;
    /* No IPv4 options (including source routing) in the initial profile. */
    if ((ip[0] >> 4) != 4) return CENTRAL_DROP_PROTOCOL;
    if ((ip[0] & 15u) != 5u) return CENTRAL_DROP_STRUCTURE;
    total = be16(ip + 2);
    if (total < 20u || total > length - off ||
        !valid_length(packet, length, off + total, off != 0) ||
        ip[8] == 0 || (ip[6] & 0x80u)) return CENTRAL_DROP_STRUCTURE;
    if (memcmp(ip + 12, s->ip, 4) &&
        central_route_lookup(table,count,routing,s->community,ip+12,NULL)!=source)
        return CENTRAL_DROP_SOURCE_IP;
    target=central_route_lookup(table,count,routing,s->community,ip+16,NULL);
    if(target==SIZE_MAX) {
        r=lookup(table,count,source,ip+16,&target);
        if(r!=CENTRAL_FORWARD_IPV4)return r;
    }
    if(target==source||!table[target].enabled||!table[target].online)return CENTRAL_DROP_DESTINATION;
    if (off && memcmp(packet, table[target].mac, 6))
        return CENTRAL_DROP_DESTINATION;
    if(!acl_allowed(routing,s->community,source,target,ip+12,ip+16))return CENTRAL_DROP_POLICY;
    out->target = target;
    out->ip_offset = off;
    out->ip_length = total;
    return CENTRAL_FORWARD_IPV4;
}

central_guard_result central_guard_packet(const central_binding *table,size_t count,size_t source,
    int allowed,central_frame_kind kind,const uint8_t *packet,size_t length,central_guard_decision *out) {
    return central_guard_routed(table,count,source,allowed,kind,packet,length,NULL,out);
}
