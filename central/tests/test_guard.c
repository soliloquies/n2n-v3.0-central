/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "central_guard.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(c) do { if (!(c)) { fprintf(stderr,"line %d: %s\n",__LINE__,#c); exit(1); } } while (0)
static central_binding t[] = {
    {{10,10,11,11},{2,0,0,0,0,11},1,1,1},
    {{10,10,11,12},{2,0,0,0,0,12},1,1,1},
    {{10,10,12,13},{2,0,0,0,0,13},2,1,1},
    {{10,10,11,14},{2,0,0,0,0,14},1,1,0}
};
static central_guard_decision d;
static uint8_t frame[80];
static void ipv4(void) {
    memset(frame,0,sizeof(frame));
    memcpy(frame,t[1].mac,6); memcpy(frame+6,t[0].mac,6);
    frame[12]=8; frame[14]=0x45; frame[17]=20; frame[22]=64;
    frame[23]=1; memcpy(frame+26,t[0].ip,4); memcpy(frame+30,t[1].ip,4);
}
static central_guard_result run(size_t n) {
    return central_guard_packet(t,4,0,1,CENTRAL_ETHERNET,frame,n,&d);
}
static void arp(void) {
    memset(frame,0,sizeof(frame)); memset(frame,255,6);
    memcpy(frame+6,t[0].mac,6); frame[12]=8;frame[13]=6;
    frame[15]=1;frame[16]=8;frame[18]=6;frame[19]=4;frame[21]=1;
    memcpy(frame+22,t[0].mac,6);memcpy(frame+28,t[0].ip,4);
    memcpy(frame+38,t[1].ip,4);
}
int main(void) {
    uint8_t net[]={10,10,11,0}, bcast[]={10,10,11,255};
    size_t i;
    CHECK(central_valid_host(net,24,t[0].ip));
    CHECK(!central_valid_host(net,24,net));
    CHECK(!central_valid_host(net,24,bcast));
    CHECK(!central_valid_host(net,24,t[2].ip));
    CHECK(!central_valid_host(net,0,t[0].ip));
    CHECK(!central_valid_host(net,32,t[0].ip));
    CHECK(central_valid_mac(t[0].mac));
    ipv4(); CHECK(run(34)==CENTRAL_FORWARD_IPV4);
    CHECK(d.target==1 && d.ip_offset==14 && d.ip_length==20);
    CHECK(run(60)==CENTRAL_FORWARD_IPV4);
    CHECK(run(61)==CENTRAL_DROP_STRUCTURE);
    CHECK(central_guard_packet(t,4,0,1,CENTRAL_IPV4,frame+14,20,&d)==CENTRAL_FORWARD_IPV4);
    CHECK(d.ip_offset==0 && d.target==1);
    CHECK(central_guard_packet(t,4,4,1,CENTRAL_ETHERNET,frame,34,&d)==CENTRAL_DROP_SESSION);
    CHECK(central_guard_packet(t,4,0,0,CENTRAL_ETHERNET,frame,34,&d)==CENTRAL_DROP_POLICY);
    t[0].online=0; CHECK(run(34)==CENTRAL_DROP_SESSION); t[0].online=1;
    t[0].enabled=0; CHECK(run(34)==CENTRAL_DROP_SESSION); t[0].enabled=1;
    for(i=0;i<34;i++) CHECK(run(i)!=CENTRAL_FORWARD_IPV4);
    ipv4(); frame[11]^=1; CHECK(run(34)==CENTRAL_DROP_SOURCE_MAC);
    ipv4(); frame[29]^=1; CHECK(run(34)==CENTRAL_DROP_SOURCE_IP);
    ipv4(); frame[5]^=1; CHECK(run(34)==CENTRAL_DROP_DESTINATION);
    ipv4(); memcpy(frame+30,t[2].ip,4); CHECK(run(34)==CENTRAL_DROP_COMMUNITY);
    ipv4(); memcpy(frame+30,t[3].ip,4); CHECK(run(34)==CENTRAL_DROP_DESTINATION);
    ipv4(); memset(frame+30,255,4); CHECK(run(34)==CENTRAL_DROP_DESTINATION);
    ipv4(); frame[30]=224; CHECK(run(34)==CENTRAL_DROP_DESTINATION);
    ipv4(); frame[12]=0x81; CHECK(run(34)==CENTRAL_DROP_PROTOCOL);
    ipv4(); frame[12]=0x86;frame[13]=0xdd; CHECK(run(34)==CENTRAL_DROP_PROTOCOL);
    ipv4(); frame[14]=0x46; CHECK(run(34)==CENTRAL_DROP_STRUCTURE);
    ipv4(); frame[17]=21; CHECK(run(34)==CENTRAL_DROP_STRUCTURE);
    ipv4(); frame[34]=1; CHECK(run(60)==CENTRAL_DROP_STRUCTURE);
    arp(); CHECK(run(42)==CENTRAL_PROXY_ARP && d.target==0);
    CHECK(!memcmp(d.arp_reply,t[0].mac,6));
    CHECK(!memcmp(d.arp_reply+6,t[1].mac,6));
    CHECK(d.arp_reply[21]==2 && !memcmp(d.arp_reply+28,t[1].ip,4));
    CHECK(!memcmp(d.arp_reply+38,t[0].ip,4));
    for(i=0;i<42;i++) CHECK(run(i)!=CENTRAL_PROXY_ARP);
    arp(); frame[31]^=1; CHECK(run(42)==CENTRAL_DROP_ARP);
    arp(); frame[27]^=1; CHECK(run(42)==CENTRAL_DROP_ARP);
    arp(); frame[21]=2; CHECK(run(42)==CENTRAL_DROP_ARP);
    arp(); memcpy(frame+38,t[2].ip,4); CHECK(run(42)==CENTRAL_DROP_COMMUNITY);
    arp(); memcpy(frame+38,t[3].ip,4); CHECK(run(42)==CENTRAL_DROP_DESTINATION);
    arp(); memcpy(frame+38,t[0].ip,4); CHECK(run(42)==CENTRAL_DROP_DESTINATION);
    puts("central guard unit tests: PASS");
    return 0;
}
