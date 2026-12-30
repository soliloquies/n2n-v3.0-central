/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "central_authz.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(x) do{if(!(x)){fprintf(stderr,"line %d: %s\n",__LINE__,#x);exit(1);}}while(0)
#define C "[community:site]\nsubnet=10.10.11.0/24\n"
#define A "[edge:a]\ncommunity=site\nip=10.10.11.1\nkey=synthetic-A-000000000000000000000000000000000000000000\nenabled=true\n"
#define B "[edge:b]\ncommunity=site\nip=10.10.11.2\nkey=synthetic-B-000000000000000000000000000000000000000000\nenabled=true\n"
#define RA "allowed-subnets=192.168.20.0/24,192.168.20.0/25\n"
#define RB "allowed-subnets=10.0.0.0/28\n"
static central_authz *parse(const char *s){return central_authz_parse(s,strlen(s),NULL,NULL);}
static central_guard_result send_packet(central_authz *a,size_t from,size_t to,const uint8_t *src,const uint8_t *dst,int tap){
    uint8_t p[34]={0};central_guard_decision decision;size_t off=tap?14:0;
    if(tap){memcpy(p,a->bindings[to].mac,6);memcpy(p+6,a->bindings[from].mac,6);p[12]=8;}
    p[off]=0x45;p[off+3]=20;p[off+8]=64;p[off+9]=17;
    memcpy(p+off+12,src,4);memcpy(p+off+16,dst,4);
    central_guard_result r=central_guard_routed(a->bindings,a->edge_count,from,1,tap?CENTRAL_ETHERNET:CENTRAL_IPV4,p,off+20,&a->routing,&decision);
    if(r==CENTRAL_FORWARD_IPV4)CHECK(decision.target==to);
    return r;
}
int main(void){
    uint8_t x[]={192,168,20,7},y[]={10,0,0,3},bad[]={10,0,0,16},broadcast[]={10,0,0,15};
    unsigned prefix=0;
    central_authz *a=parse(C A RA B RB),*b;
    CHECK(a&&a->routing.route_count==3);
    a->bindings[0].online=a->bindings[1].online=1;
    CHECK(central_route_lookup(a->bindings,2,&a->routing,1,x,&prefix)==0&&prefix==25);
    CHECK(send_packet(a,0,1,x,y,1)==CENTRAL_FORWARD_IPV4);
    CHECK(send_packet(a,1,0,y,x,1)==CENTRAL_FORWARD_IPV4);
    CHECK(send_packet(a,0,1,a->bindings[0].ip,y,0)==CENTRAL_FORWARD_IPV4);
    CHECK(send_packet(a,1,0,y,a->bindings[0].ip,0)==CENTRAL_FORWARD_IPV4);
    CHECK(send_packet(a,0,1,y,x,0)==CENTRAL_DROP_SOURCE_IP);
    CHECK(send_packet(a,0,1,x,bad,0)==CENTRAL_DROP_DESTINATION);
    CHECK(send_packet(a,0,1,x,broadcast,0)==CENTRAL_DROP_DESTINATION);
    CHECK(send_packet(a,0,0,x,y,1)==CENTRAL_DROP_DESTINATION);
    a->bindings[1].online=0;CHECK(send_packet(a,0,1,x,y,0)==CENTRAL_DROP_DESTINATION);
    a->bindings[1].online=1;
    CHECK(!parse(C A RA B "allowed-subnets=192.168.20.64/26\n"));
    CHECK(!parse(C A "allowed-subnets=0.0.0.0/0\n" B));
    CHECK(!parse(C A "allowed-subnets=10.10.11.0/24\n" B));
    CHECK(!parse(C A "allowed-subnets=192.168.2.1/24\n" B));
    CHECK(!parse(C A "allowed-subnets=127.0.0.0/8\n" B));
    CHECK(!parse(C A "allowed-subnets=192.168.2.0/24,\n" B));
    CHECK(!parse(C A "planned-offline=25:00-05:00\n" B));
    b=parse(C A RA B RB
      "[policy:deny]\ncommunity=site\nsrc=192.168.20.7/32\ndst=10.0.0.0/28\naction=deny\npriority=10\n"
      "[policy:allow]\ncommunity=site\nsrc=192.168.20.0/24\ndst=10.0.0.0/28\naction=allow\npriority=20\nsrc-edge=a\ndst-edge=b\n");
    CHECK(b&&!central_authz_unchanged(a,0,b,0));
    b->bindings[0].online=b->bindings[1].online=1;
    CHECK(send_packet(b,0,1,x,y,0)==CENTRAL_DROP_POLICY&&b->routing.policies[0].hits==1);
    x[3]=8;CHECK(send_packet(b,0,1,x,y,0)==CENTRAL_FORWARD_IPV4&&b->routing.policies[1].hits==1);
    CHECK(send_packet(b,1,0,y,x,0)==CENTRAL_DROP_POLICY);
    CHECK(send_packet(b,0,1,y,x,0)==CENTRAL_DROP_SOURCE_IP);
    central_authz_destroy(b);
    b=parse(C A RA B RB "planned-offline=23:30-05:30\n");
    CHECK(b&&b->edges[1].planned&&b->edges[1].planned_start==1410&&b->edges[1].planned_end==330);
    central_authz_destroy(a);central_authz_destroy(b);
    puts("route ownership, MAC, longest prefix, offline, cross-owner conflicts, ACL priority/deny/default and schedule: PASS");
    return 0;
}
