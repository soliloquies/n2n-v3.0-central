/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "central_sessions.h"
#include <string.h>
#include <stdlib.h>

int central_sessions_init(central_sessions *s,central_authz *a) {
    size_t i;
    if (!s || !a || a->edge_count>CENTRAL_MAX_EDGES) return 0;
    memset(s,0,sizeof(*s)); s->snapshot=a; s->next_generation=1;
    for(i=0;i<a->edge_count;++i) a->bindings[i].online=0;
    return 1;
}
uint64_t central_sessions_admit_replacing(central_sessions *s,const central_tls_policy *p,
                                SSL *ssl,central_frame_kind kind,uint64_t expected) {
    size_t i,j;
    X509 *grant,*peer;
    int valid;
    if (!s || !s->snapshot || !p || !p->server || p->snapshot!=s->snapshot ||
        !s->next_generation || (kind!=CENTRAL_ETHERNET&&kind!=CENTRAL_IPV4))
        return 0;
    i=central_tls_authenticated_peer(p,ssl);
    if (i>=s->snapshot->edge_count || !s->snapshot->bindings[i].enabled ||
        (s->live[i].channel ? !expected||s->live[i].generation!=expected : expected!=0)) return 0;
    /* Independently compare the current grant, not just an old policy index. */
    grant=central_grant_decode(s->snapshot->edges[i].enrollment_key);
    peer=SSL_get1_peer_certificate(ssl);
    valid=grant&&peer&&X509_cmp(grant,peer)==0;
    X509_free(grant);X509_free(peer);
    if(!valid) return 0;
    for(j=0;j<s->snapshot->edge_count;++j) if(s->live[j].channel==ssl) return 0;
    s->live[i].channel=ssl; s->live[i].kind=kind;
    s->live[i].generation=s->next_generation++;
    s->snapshot->bindings[i].online=1;
    return s->live[i].generation;
}
uint64_t central_sessions_admit(central_sessions *s,const central_tls_policy *p,
                                SSL *ssl,central_frame_kind kind) {
    return central_sessions_admit_replacing(s,p,ssl,kind,0);
}
size_t central_sessions_assignment(const central_sessions *s,SSL *source,uint8_t *out,size_t cap) {
    size_t i;
    if(!s||!s->snapshot||!source)return 0;
    for(i=0;i<s->snapshot->edge_count;++i)
        if(s->live[i].channel==source)return central_wire_assignment(s->snapshot,i,out,cap);
    return 0;
}
int central_sessions_disconnect(central_sessions *s,uint64_t generation) {
    size_t i;
    if(!s||!s->snapshot||!generation) return 0;
    for(i=0;i<s->snapshot->edge_count;++i) if(s->live[i].generation==generation) {
        memset(&s->live[i],0,sizeof(s->live[i]));
        s->snapshot->bindings[i].online=0;
        return 1;
    }
    return 0;
}
int central_sessions_reload(central_sessions *s,central_authz *candidate,
                            const central_tls_policy *validated_policy,SSL **revoked,size_t capacity,size_t *revoked_count) {
    central_live_session *next;
    size_t i,j,n=0;
    if(revoked_count) *revoked_count=0;
    if(!s||!s->snapshot||!candidate||candidate==s->snapshot||
       candidate->edge_count>CENTRAL_MAX_EDGES||!revoked_count||!validated_policy||
       !validated_policy->ctx||!validated_policy->server||validated_policy->snapshot!=candidate||
       validated_policy->count!=candidate->edge_count) return 0;
    next=calloc(CENTRAL_MAX_EDGES,sizeof(*next));
    if(!next) return 0;
    /* Stage all retained sessions, count invalidations before mutating. */
    for(i=0;i<s->snapshot->edge_count;++i) {
        if(!s->live[i].channel) continue;
        for(j=0;j<candidate->edge_count;++j)
            if(central_authz_unchanged(s->snapshot,i,candidate,j)) break;
        if(j<candidate->edge_count) next[j]=s->live[i];
        else ++n;
    }
    if(n>capacity||(n&&!revoked)) { free(next);return 0; }
    n=0;
    for(i=0;i<s->snapshot->edge_count;++i) {
        if(!s->live[i].channel) continue;
        for(j=0;j<candidate->edge_count;++j)
            if(next[j].generation==s->live[i].generation) break;
        if(j==candidate->edge_count) revoked[n++]=s->live[i].channel;
        s->snapshot->bindings[i].online=0;
    }
    for(i=0;i<candidate->edge_count;++i) candidate->bindings[i].online=next[i].channel!=NULL;
    /* Counters survive reload for exactly unchanged policies. */
    for(i=0;i<candidate->routing.policy_count;i++)for(j=0;j<s->snapshot->routing.policy_count;j++)
        if(!memcmp(&candidate->routing.policies[i],&s->snapshot->routing.policies[j],offsetof(central_acl,hits)))
            candidate->routing.policies[i].hits=s->snapshot->routing.policies[j].hits;
    memcpy(s->live,next,sizeof(s->live));free(next);
    s->snapshot=candidate;*revoked_count=n;
    return 1;
}
central_guard_result central_sessions_dispatch(central_sessions *s,SSL *source,
    int allowed,const uint8_t *data,size_t length,central_dispatch *out) {
    size_t i;
    central_guard_result r;
    if(!out) return CENTRAL_DROP_STRUCTURE;
    memset(out,0,sizeof(*out));
    if(!s||!s->snapshot||!source) return CENTRAL_DROP_SESSION;
    for(i=0;i<s->snapshot->edge_count;++i) if(s->live[i].channel==source) break;
    if(i==s->snapshot->edge_count) return CENTRAL_DROP_SESSION;
    r=central_guard_routed(s->snapshot->bindings,s->snapshot->edge_count,i,allowed,
        s->live[i].kind,data,length,&s->snapshot->routing,&out->packet);
    if(r==CENTRAL_FORWARD_IPV4||r==CENTRAL_PROXY_ARP) {
        size_t dest=r==CENTRAL_PROXY_ARP?out->packet.arp_peer:out->packet.target;
        if(dest>=s->snapshot->edge_count||!s->live[dest].channel) {
            memset(out,0,sizeof(*out));return CENTRAL_DROP_SESSION;
        }
        out->proxy_arp=r==CENTRAL_PROXY_ARP;
        out->source_generation=s->live[i].generation;
        out->destination_generation=s->live[dest].generation;
    }
    return r;
}
SSL *central_sessions_target(const central_sessions *s,const central_dispatch *d) {
    size_t i;
    SSL *source=NULL;
    SSL *target=NULL;
    if(!s||!s->snapshot||!d||!d->source_generation||!d->destination_generation) return NULL;
    for(i=0;i<s->snapshot->edge_count;++i) {
        if(s->live[i].generation==d->source_generation) source=s->live[i].channel;
        if(s->live[i].generation==d->destination_generation) target=s->live[i].channel;
    }
    return source&&target?(d->proxy_arp?source:target):NULL;
}

central_guard_result central_sessions_forward(central_sessions *s,SSL *source,
    int allowed,const uint8_t *data,size_t length,central_forward *out) {
    central_guard_result r;
    uint8_t frame[CENTRAL_WIRE_PAYLOAD];
    const uint8_t *payload;
    size_t n,i,d;
    if(!out) return CENTRAL_DROP_STRUCTURE;
    memset(out,0,sizeof(*out));
    if(length>CENTRAL_WIRE_PAYLOAD) return CENTRAL_DROP_STRUCTURE;
    r=central_sessions_dispatch(s,source,allowed,data,length,&out->route);
    if(r==CENTRAL_PROXY_ARP) {
        payload=out->route.packet.arp_reply;n=sizeof(out->route.packet.arp_reply);
    } else if(r==CENTRAL_FORWARD_IPV4) {
        n=out->route.packet.ip_length;
        if(n>CENTRAL_INITIAL_MTU) goto fail;
        d=out->route.packet.target;
        payload=data+out->route.packet.ip_offset;
        if(s->live[d].kind==CENTRAL_ETHERNET) {
            for(i=0;i<s->snapshot->edge_count;++i)
                if(s->live[i].channel==source) break;
            if(i==s->snapshot->edge_count) goto fail;
            memcpy(frame,s->snapshot->bindings[d].mac,6);
            memcpy(frame+6,s->snapshot->bindings[i].mac,6);
            frame[12]=8;frame[13]=0;
            memcpy(frame+14,payload,n);n+=14;payload=frame;
        }
    } else return r;
    out->length=central_wire_encode(CENTRAL_MSG_DATA,payload,n,out->wire,sizeof(out->wire));
    if(out->length) return r;
fail:
    memset(out,0,sizeof(*out));return CENTRAL_DROP_STRUCTURE;
}
