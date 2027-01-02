/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef CENTRAL_LINUX_P2P_H
#define CENTRAL_LINUX_P2P_H
#include "linux_runtime.h"
/* Extension is negotiated through a reserved first PING value; legacy
 * servers echo it, legacy clients never intentionally advertise it. */
static const uint8_t p2p_cap[8]={'N','2','P','C','A','P',1,0};
static const uint8_t p2p_cap2[8]={'N','2','P','C','A','P',2,0};
static const uint8_t p2p_cap3[8]={'N','2','P','C','A','P',3,0};
#define P2P_HOSTS 4u
#define P2P_PATHS 8u
#define P2P_GRANT3 152u
#define P2P_LEASE 15u
#define P2P_REFRESH 5u
#define P2P_READY 4u
#define P2P_CANDIDATES 4u
#define P2P_SWITCH_STALE 5u
#define P2P_MAX_PAIRS 256u
#define P2P_EDGE_PAIRS 64u
#define P2P_REG_SIZE 52u
#define P2P_HEADER 21u
#define P2P_TAG 16u
#define P2P_MAX_PACKET (P2P_HEADER+CENTRAL_WIRE_PAYLOAD+P2P_TAG)
#define P2P_PING 1
#define P2P_PONG 2
#define P2P_DATA 3
static inline void p2p_put64(uint8_t *p,uint64_t v) {
    unsigned i;for(i=0;i<8;i++)p[7-i]=(uint8_t)(v>>(8*i));
}
static inline uint64_t p2p_get64(const uint8_t *p) {
    uint64_t v=0;unsigned i;for(i=0;i<8;i++)v=(v<<8)|p[i];return v;
}
static inline int p2p_endpoint_equal(const struct sockaddr_in *a,const struct sockaddr_in *b) {
    return a->sin_family==AF_INET&&b->sin_family==AF_INET&&a->sin_port==b->sin_port&&
        a->sin_addr.s_addr==b->sin_addr.s_addr;
}
static inline int p2p_endpoint_valid(const struct sockaddr_in *a) {
    uint32_t ip=ntohl(a->sin_addr.s_addr);
    return a->sin_family==AF_INET&&a->sin_port&&ip&&ip!=UINT32_MAX&&(ip>>24)<224&&(ip>>24)!=0;
}
static inline int p2p_private(const struct sockaddr_in *a) {
    uint32_t ip=ntohl(a->sin_addr.s_addr);
    return p2p_endpoint_valid(a)&&((ip>>24)==10||(ip>>20)==0xac1||(ip>>16)==0xc0a8);
}
static inline void p2p_get_endpoint(struct sockaddr_in *a,const uint8_t *p) {
    memset(a,0,sizeof(*a));a->sin_family=AF_INET;
    memcpy(&a->sin_addr,p,4);memcpy(&a->sin_port,p+4,2);
}
static inline void p2p_put_endpoint(uint8_t *p,const struct sockaddr_in *a) {
    memcpy(p,&a->sin_addr,4);memcpy(p+4,&a->sin_port,2);
}
typedef struct {struct sockaddr_in endpoint;uint64_t verified;} p2p_candidate;
static inline void p2p_remember(p2p_candidate slots[P2P_CANDIDATES],const struct sockaddr_in *addr,uint64_t now){
    size_t slot=0;
    for(size_t i=0;i<P2P_CANDIDATES;i++){
        if(slots[i].verified&&p2p_endpoint_equal(&slots[i].endpoint,addr)){slot=i;break;}
        if(slots[i].verified<slots[slot].verified)slot=i;
    }
    slots[slot].endpoint=*addr;slots[slot].verified=now;
}
static inline int p2p_select_verified(struct sockaddr_in *active,uint64_t *seen,const struct sockaddr_in *verified,uint64_t now){
    /* Keep a freshly proven active path rather than bouncing between WANs.
     * Only a newly verified candidate can migrate; cached endpoints never
     * become active solely because they were seen in the past. */
    if(*seen&&now>=*seen&&now-*seen<P2P_SWITCH_STALE&&!p2p_endpoint_equal(active,verified))return 0;
    *active=*verified;*seen=now;return 1;
}
/* Loopback is reachable only when both observations are local to the
 * same rendezvous host. Never grant a remote Edge its own loopback. */
static inline int p2p_endpoint_scope_compatible(const struct sockaddr_in *a,const struct sockaddr_in *b) {
    return ((ntohl(a->sin_addr.s_addr)>>24)==127)==((ntohl(b->sin_addr.s_addr)>>24)==127);
}
static inline int p2p_socket(const char *address,unsigned port) {
    int fd=socket(AF_INET,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0);
    struct sockaddr_in a={0};a.sin_family=AF_INET;a.sin_port=htons((uint16_t)port);
    if(fd<0)return -1;
    if(inet_pton(AF_INET,address,&a.sin_addr)!=1||bind(fd,(struct sockaddr*)&a,sizeof(a))) {close(fd);return -1;}
    return fd;
}
static inline int p2p_register_packet(uint8_t out[P2P_REG_SIZE],uint64_t id,uint64_t seq,const uint8_t key[32]) {
    unsigned n=0;memcpy(out,"N2PR",4);p2p_put64(out+4,id);p2p_put64(out+12,seq);
    return HMAC(EVP_sha256(),key,32,out,20,out+20,&n)!=NULL&&n==32;
}
static inline int p2p_register_valid(const uint8_t *in,size_t n,uint64_t id,uint64_t last,const uint8_t key[32]) {
    uint8_t expected[P2P_REG_SIZE];uint64_t seq;
    if(n!=P2P_REG_SIZE||memcmp(in,"N2PR",4)||p2p_get64(in+4)!=id)return 0;
    seq=p2p_get64(in+12);
    return seq>last&&p2p_register_packet(expected,id,seq,key)&&!CRYPTO_memcmp(in,expected,n);
}
/* Registration v2: same-sized authenticated challenge and reply. No
 * amplification and no candidate activation without return reachability.
 * Domain-separated MACs prevent converting one packet kind into another. */
static inline int p2p_proof(uint8_t out[P2P_REG_SIZE],const char magic[4],uint64_t id,uint64_t value,const uint8_t key[32]) {
    unsigned n=0;memcpy(out,magic,4);p2p_put64(out+4,id);p2p_put64(out+12,value);
    return HMAC(EVP_sha256(),key,32,out,20,out+20,&n)!=NULL&&n==32;
}
static inline int p2p_proof_valid(const uint8_t *in,size_t n,const char magic[4],uint64_t id,const uint8_t key[32]) {
    uint8_t expect[P2P_REG_SIZE];
    return n==P2P_REG_SIZE&&p2p_proof(expect,magic,id,p2p_get64(in+12),key)&&!CRYPTO_memcmp(expect,in,n);
}
/* AES-256-GCM, independent random directional keys per pair generation.
 * Nonce = zero prefix + unique uint64 sequence; header is authenticated. */
static inline size_t p2p_seal(uint8_t *out,size_t cap,uint64_t id,uint64_t seq,uint8_t type,
                               const uint8_t key[32],const uint8_t *in,size_t n) {
    EVP_CIPHER_CTX *c;int len=0,last=0;uint8_t nonce[12]={0};size_t result=0;
    if(!seq||n>CENTRAL_WIRE_PAYLOAD||cap<P2P_HEADER+n+P2P_TAG)return 0;
    memcpy(out,"N2PD",4);p2p_put64(out+4,id);p2p_put64(out+12,seq);out[20]=type;
    p2p_put64(nonce+4,seq);c=EVP_CIPHER_CTX_new();if(!c)return 0;
    if(EVP_EncryptInit_ex(c,EVP_aes_256_gcm(),NULL,key,nonce)==1 &&
       EVP_EncryptUpdate(c,NULL,&len,out,P2P_HEADER)==1 &&
       EVP_EncryptUpdate(c,out+P2P_HEADER,&len,in,(int)n)==1 && len==(int)n &&
       EVP_EncryptFinal_ex(c,out+P2P_HEADER+n,&last)==1 && !last &&
       EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_GCM_GET_TAG,P2P_TAG,out+P2P_HEADER+n)==1)
        result=P2P_HEADER+n+P2P_TAG;
    EVP_CIPHER_CTX_free(c);return result;
}
typedef struct {uint64_t highest,bits;} p2p_replay;
static inline int p2p_replay_allowed(const p2p_replay *r,uint64_t seq) {
    return seq&&(seq>r->highest||(r->highest-seq<64&&!(r->bits&(UINT64_C(1)<<(r->highest-seq)))));
}
static inline void p2p_replay_commit(p2p_replay *r,uint64_t seq) {
    if(seq>r->highest){uint64_t d=seq-r->highest;r->bits=d>=64?1:(r->bits<<d)|1;r->highest=seq;}
    else r->bits|=UINT64_C(1)<<(r->highest-seq);
}
static inline int p2p_open(const uint8_t *in,size_t n,uint64_t id,const uint8_t key[32],
                            p2p_replay *replay,uint8_t *type,uint8_t out[CENTRAL_WIRE_PAYLOAD],size_t *length) {
    EVP_CIPHER_CTX *c;int len=0,last=0,ok=0;uint8_t nonce[12]={0};size_t payload;uint64_t seq;
    if(n<P2P_HEADER+P2P_TAG||n>P2P_MAX_PACKET||memcmp(in,"N2PD",4)||p2p_get64(in+4)!=id)return 0;
    seq=p2p_get64(in+12);if(!p2p_replay_allowed(replay,seq))return 0;
    payload=n-P2P_HEADER-P2P_TAG;p2p_put64(nonce+4,seq);
    c=EVP_CIPHER_CTX_new();if(!c)return 0;
    if(EVP_DecryptInit_ex(c,EVP_aes_256_gcm(),NULL,key,nonce)==1 &&
       EVP_DecryptUpdate(c,NULL,&len,in,P2P_HEADER)==1 &&
       EVP_DecryptUpdate(c,out,&len,in+P2P_HEADER,(int)payload)==1 && len==(int)payload &&
       EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_GCM_SET_TAG,P2P_TAG,(void*)(in+P2P_HEADER+payload))==1 &&
       EVP_DecryptFinal_ex(c,out+payload,&last)==1 && !last) {
        p2p_replay_commit(replay,seq);*type=in[20];*length=payload;ok=1;
    }
    EVP_CIPHER_CTX_free(c);
    if(!ok)OPENSSL_cleanse(out,CENTRAL_WIRE_PAYLOAD);
    return ok;
}
static inline int p2p_frame(const central_binding *src,const central_binding *dst,const uint8_t *frame,size_t n) {
    central_binding b[2];central_guard_decision d;
    if(n<34||frame[12]!=8||frame[13]!=0||memcmp(frame+26,src->ip,4)||memcmp(frame+30,dst->ip,4))return 0;
    b[0]=*src;b[1]=*dst;b[0].enabled=b[0].online=b[1].enabled=b[1].online=1;b[0].community=b[1].community=1;
    return central_guard_packet(b,2,0,1,CENTRAL_ETHERNET,frame,n,&d)==CENTRAL_FORWARD_IPV4&&d.target==1;
}
static inline int p2p_pair_allowed(const central_authz *a,size_t x,size_t y,int global,int relay) {
    const central_binding *b,*c;
    if(!global||!relay||x==y||x>=a->edge_count||y>=a->edge_count)return 0;
    b=&a->bindings[x];c=&a->bindings[y];
    if(!b->enabled||!b->online||!c->enabled||!c->online||!b->community||b->community!=c->community||
       !a->communities[b->community-1].allow_p2p||!a->edges[x].allow_p2p||!a->edges[y].allow_p2p)return 0;
    return central_acl_permits(&a->routing,b->community,x,y,b->ip,c->ip)&&
           central_acl_permits(&a->routing,b->community,y,x,c->ip,b->ip);
}
#endif
