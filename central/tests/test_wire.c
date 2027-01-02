/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "central_wire.h"
#include "central_host.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(c) do { if(!(c)){fprintf(stderr,"line %d: %s\n",__LINE__,#c);exit(1);} }while(0)
static int receive(void *ctx,const central_message *m) {
    unsigned *n=ctx;
    CHECK(m->type==CENTRAL_MSG_REGISTER&&m->length==1&&m->payload[0]==1);
    ++*n;return 1;
}
static int reject(void *ctx,const central_message *m) { (void)ctx;(void)m;return 0; }
int main(void) {
    uint8_t reg=1,buf[2*CENTRAL_WIRE_MAX],bad[2*CENTRAL_WIRE_MAX];
    size_t n,i;
    unsigned count;
    central_message m;
    central_assignment a;
    central_wire_stream s;
    central_authz *auth=calloc(1,sizeof(*auth));
    CHECK(auth);
    n=central_wire_encode(CENTRAL_MSG_REGISTER,&reg,1,buf,sizeof(buf));
    CHECK(n==9&&central_wire_datagram(buf,n,&m)&&m.payload[0]==1);
    memcpy(buf+n,buf,n);
    for(i=0;i<=2*n;++i) {
        memset(&s,0,sizeof(s));count=0;
        CHECK(central_wire_feed(&s,buf,i,receive,&count));
        CHECK(central_wire_feed(&s,buf+i,2*n-i,receive,&count));
        CHECK(count==2&&!s.used);
    }
    CHECK(!central_wire_datagram(buf,2*n,&m));
    for(i=0;i<n;++i)CHECK(!central_wire_datagram(buf,i,&m));
    memcpy(bad,buf,n);bad[3]=2;CHECK(!central_wire_datagram(bad,n,&m));
    memcpy(bad,buf,n);bad[5]=1;CHECK(!central_wire_datagram(bad,n,&m));
    memcpy(bad,buf,n);bad[7]=255;CHECK(!central_wire_datagram(bad,n,&m));
    memcpy(bad,buf,n);bad[8]=2;CHECK(!central_wire_datagram(bad,n,&m));
    memset(&s,0,sizeof(s));CHECK(!central_wire_feed(&s,bad,n,receive,&count));
    CHECK(!central_wire_feed(&s,buf,n,receive,&count));
    memset(&s,0,sizeof(s));CHECK(!central_wire_feed(&s,buf,n,reject,NULL));
    auth->community_count=1;auth->edge_count=1;
    memcpy(auth->communities[0].name,"test",5);auth->communities[0].prefix=24;
    auth->bindings[0].community=1;auth->bindings[0].enabled=1;
    auth->bindings[0].ip[0]=10;auth->bindings[0].ip[3]=2;
    auth->bindings[0].mac[0]=2;
    CHECK(!central_wire_assignment(auth,0,buf,sizeof(buf)));
    auth->bindings[0].online=1;
    n=central_wire_assignment(auth,0,buf,sizeof(buf));
    CHECK(n&&central_wire_datagram(buf,n,&m)&&central_wire_decode_assignment(&m,&a));
    CHECK(a.ip[0]==10&&a.ip[3]==2&&a.mac[0]==2&&a.prefix==24&&!strcmp(a.community,"test"));
    buf[CENTRAL_WIRE_HEADER+4]=0;CHECK(!central_wire_datagram(buf,n,&m));
    central_host_info hi={0};
    strcpy(hi.host,"1234567890abcdef1234567890abcdef");
    strcpy(hi.installation,"abcdef1234567890abcdef1234567890");
    strcpy(hi.distribution,"debian");strcpy(hi.release,"12");strcpy(hi.kind,"deb");
    n=central_wire_encode(CENTRAL_MSG_HOST_INFO,(const uint8_t *)&hi,sizeof(hi),buf,sizeof(buf));
    CHECK(n==CENTRAL_WIRE_HEADER+CENTRAL_HOST_SIZE&&central_wire_datagram(buf,n,&m));
    hi.release[0]='"';
    CHECK(!central_wire_encode(CENTRAL_MSG_HOST_INFO,(const uint8_t *)&hi,sizeof(hi),buf,sizeof(buf)));
    hi.release[0]='1';memset(hi.kind,'x',sizeof(hi.kind));
    CHECK(!central_wire_encode(CENTRAL_MSG_HOST_INFO,(const uint8_t *)&hi,sizeof(hi),buf,sizeof(buf)));
    free(auth);
    puts("Central wire framing and server assignment checks: PASS");
    return 0;
}
