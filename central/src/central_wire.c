/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "central_wire.h"
#include "central_host.h"
#include "central_update.h"
#include <string.h>

static const uint8_t magic[]={0x4e,0x32,0x43,1};

static int valid_size(central_msg_type type,size_t n) {
    switch(type) {
    case CENTRAL_MSG_REGISTER:return n==1;
    case CENTRAL_MSG_ASSIGN:return n>=13&&n<=12u+CENTRAL_NAME_MAX;
    case CENTRAL_MSG_DATA:return n>=20&&n<=CENTRAL_WIRE_PAYLOAD;
    case CENTRAL_MSG_PING:case CENTRAL_MSG_PONG:return n==8;
    case CENTRAL_MSG_ERROR:return n==1;
    case CENTRAL_MSG_P2P_HELLO:return n==42||n==43;
    case CENTRAL_MSG_P2P_GRANT:return n==96||n==152;
    case CENTRAL_MSG_P2P_STATUS:return n==9||n==41||n==42;
    case CENTRAL_MSG_P2P_HOSTS:return n==24;
    case CENTRAL_MSG_HOST_INFO:return n==CENTRAL_HOST_SIZE;
    case CENTRAL_MSG_UPDATE_JOB:return n==CENTRAL_UPDATE_JOB_SIZE;
    case CENTRAL_MSG_UPDATE_REPORT:return n==CENTRAL_UPDATE_REPORT_SIZE;
    case CENTRAL_MSG_UPDATE_REQUEST:return n==UPDATE_REQ_SIZE;
    case CENTRAL_MSG_UPDATE_CHUNK:return n>UPDATE_CHUNK_HEADER&&n<=UPDATE_CHUNK_HEADER+UPDATE_CHUNK;
    default:return 0;
    }
}
static int valid_message(const central_message *m) {
    if(!valid_size(m->type,m->length)||!m->payload) return 0;
    if(m->type==CENTRAL_MSG_HOST_INFO){central_host_info h;memcpy(&h,m->payload,sizeof(h));return central_host_valid(&h);}
    if(m->type==CENTRAL_MSG_UPDATE_REQUEST)return update_request_valid(m->payload);
    if(m->type==CENTRAL_MSG_UPDATE_CHUNK)return update_chunk_valid(m->payload,m->length);
    if(m->type==CENTRAL_MSG_UPDATE_JOB){central_update_job j;memcpy(&j,m->payload,sizeof(j));return central_update_job_valid(&j);}
    if(m->type==CENTRAL_MSG_UPDATE_REPORT){central_update_report r;memcpy(&r,m->payload,sizeof(r));return central_update_report_valid(&r);}
    if(m->type==CENTRAL_MSG_REGISTER)
        return m->payload[0]==0||m->payload[0]==1; /* Ethernet or IPv4 */
    if(m->type==CENTRAL_MSG_ASSIGN) {
        central_assignment a;
        return central_wire_decode_assignment(m,&a);
    }
    return 1;
}
static int parse_header(const uint8_t *p,central_msg_type *type,size_t *len) {
    if(memcmp(p,magic,sizeof(magic))||p[5]) return 0;
    *type=(central_msg_type)p[4];*len=((size_t)p[6]<<8)|p[7];
    return valid_size(*type,*len);
}
size_t central_wire_encode(central_msg_type type,const uint8_t *p,size_t len,
                           uint8_t *out,size_t cap) {
    central_message m={type,p,len};
    if(!out||!valid_message(&m)||cap<CENTRAL_WIRE_HEADER+len) return 0;
    /* memmove supports encode with payload already in output buffer. */
    memmove(out+CENTRAL_WIRE_HEADER,p,len);
    memcpy(out,magic,sizeof(magic));out[4]=(uint8_t)type;out[5]=0;
    out[6]=(uint8_t)(len>>8);out[7]=(uint8_t)len;
    return CENTRAL_WIRE_HEADER+len;
}
int central_wire_datagram(const uint8_t *data,size_t len,central_message *out) {
    if(!out) return 0;
    memset(out,0,sizeof(*out));
    if(!data||len<CENTRAL_WIRE_HEADER||
       !parse_header(data,&out->type,&out->length)||len!=CENTRAL_WIRE_HEADER+out->length)
        return 0;
    out->payload=data+CENTRAL_WIRE_HEADER;
    return valid_message(out);
}
int central_wire_feed(central_wire_stream *s,const uint8_t *data,size_t len,
                      central_wire_receive receive,void *context) {
    if(!s||s->failed) return 0;
    if((!data&&len)||!receive||s->used>sizeof(s->data)) goto fail;
    while(len) {
        size_t need,n,payload;
        central_msg_type type;
        central_message msg;
        if(s->used<CENTRAL_WIRE_HEADER) {
            n=CENTRAL_WIRE_HEADER-s->used;if(n>len)n=len;
            memcpy(s->data+s->used,data,n);s->used+=n;data+=n;len-=n;
            if(s->used<CENTRAL_WIRE_HEADER)break;
        }
        if(!parse_header(s->data,&type,&payload)) goto fail;
        need=CENTRAL_WIRE_HEADER+payload;
        if(s->used>need) goto fail;
        n=need-s->used;if(n>len)n=len;
        memcpy(s->data+s->used,data,n);s->used+=n;data+=n;len-=n;
        if(s->used==need) {
            if(!central_wire_datagram(s->data,need,&msg)||!receive(context,&msg))goto fail;
            s->used=0;
        }
    }
    return 1;
fail:
    s->failed=1;s->used=0;return 0;
}
size_t central_wire_assignment(const central_authz *s,size_t i,uint8_t *out,size_t cap) {
    uint8_t payload[12u+CENTRAL_NAME_MAX];
    const central_binding *b;
    const central_community *c;
    size_t n;
    if(!s||i>=s->edge_count||!out)return 0;
    b=&s->bindings[i];
    if(!b->enabled||!b->online||!b->community||b->community>s->community_count)return 0;
    c=&s->communities[b->community-1u];
    n=strlen(c->name);
    if(!n||n>CENTRAL_NAME_MAX)return 0;
    memcpy(payload,b->ip,4);payload[4]=(uint8_t)c->prefix;
    memcpy(payload+5,b->mac,6);payload[11]=(uint8_t)n;memcpy(payload+12,c->name,n);
    return central_wire_encode(CENTRAL_MSG_ASSIGN,payload,12+n,out,cap);
}
int central_wire_decode_assignment(const central_message *m,central_assignment *out) {
    uint8_t net[4];
    unsigned i,prefix;
    size_t n;
    const uint8_t *p;
    if(!out)return 0;
    memset(out,0,sizeof(*out));
    if(!m||m->type!=CENTRAL_MSG_ASSIGN||!m->payload||!valid_size(m->type,m->length))return 0;
    p=m->payload;prefix=p[4];n=p[11];
    if(!n||n>CENTRAL_NAME_MAX||m->length!=12+n||prefix<1||prefix>30||!central_valid_mac(p+5))return 0;
    for(i=0;i<4;++i) {
        unsigned bits=prefix>i*8u?prefix-i*8u:0;
        unsigned mask=bits>=8?255u:bits?255u<<(8u-bits):0;
        net[i]=(uint8_t)(p[i]&mask);
    }
    if(!central_valid_host(net,prefix,p))return 0;
    for(i=0;i<n;++i) {
        uint8_t c=p[12+i];
        if(!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='.'||c=='_'||c=='-'))return 0;
    }
    memcpy(out->ip,p,4);memcpy(out->mac,p+5,6);out->prefix=prefix;
    memcpy(out->community,p+12,n);return 1;
}
