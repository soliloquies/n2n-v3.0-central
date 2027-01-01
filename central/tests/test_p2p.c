/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "../src/linux_p2p.h"
#define CHECK(x) do {if(!(x)){fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#x);return 1;}}while(0)
int main(void) {
    uint8_t key[32]={1},wrong[32]={2},packet[P2P_MAX_PACKET],out[CENTRAL_WIRE_PAYLOAD],type;
    uint8_t payload[8]={9},reg[P2P_REG_SIZE];size_t n,l;p2p_replay r={0};
    n=p2p_seal(packet,sizeof(packet),7,2,P2P_PING,key,payload,8);CHECK(n);
    CHECK(!p2p_open(packet,n,7,wrong,&r,&type,out,&l)&&r.highest==0);
    CHECK(p2p_open(packet,n,7,key,&r,&type,out,&l)&&type==P2P_PING&&l==8&&!memcmp(out,payload,8));
    CHECK(!p2p_open(packet,n,7,key,&r,&type,out,&l));
    n=p2p_seal(packet,sizeof(packet),7,1,P2P_PONG,key,payload,8);
    CHECK(p2p_open(packet,n,7,key,&r,&type,out,&l));
    n=p2p_seal(packet,sizeof(packet),7,70,P2P_DATA,key,payload,8);
    packet[n-1]^=1;CHECK(!p2p_open(packet,n,7,key,&r,&type,out,&l)&&r.highest==2);
    packet[n-1]^=1;CHECK(p2p_open(packet,n,7,key,&r,&type,out,&l)&&r.highest==70);
    n=p2p_seal(packet,sizeof(packet),7,2,P2P_DATA,key,payload,8);CHECK(!p2p_open(packet,n,7,key,&r,&type,out,&l));
    CHECK(p2p_register_packet(reg,8,1,key));CHECK(p2p_register_valid(reg,sizeof(reg),8,0,key));
    CHECK(!p2p_register_valid(reg,sizeof(reg),8,1,key));CHECK(!p2p_register_valid(reg,sizeof(reg),8,0,wrong));
    CHECK(p2p_proof(reg,"N2P2",8,1,key));
    CHECK(p2p_proof_valid(reg,sizeof(reg),"N2P2",8,key));
    CHECK(!p2p_proof_valid(reg,sizeof(reg),"N2PA",8,key));
    CHECK(!p2p_proof_valid(reg,sizeof(reg),"N2P2",9,key));
    CHECK(!p2p_proof_valid(reg,sizeof(reg),"N2P2",8,wrong));
    struct sockaddr_in local={0},remote={0};
    local.sin_addr.s_addr=htonl(INADDR_LOOPBACK);remote.sin_addr.s_addr=htonl(0xc0000201);
    CHECK(!p2p_endpoint_scope_compatible(&local,&remote));
    CHECK(p2p_endpoint_scope_compatible(&local,&local));
    local.sin_family=remote.sin_family=AF_INET;local.sin_port=remote.sin_port=htons(1234);
    p2p_candidate candidates[P2P_CANDIDATES]={0};
    struct sockaddr_in active={0};uint64_t seen=0;
    p2p_remember(candidates,&local,10);p2p_remember(candidates,&remote,11);
    CHECK(candidates[0].verified==10&&candidates[1].verified==11);
    CHECK(p2p_select_verified(&active,&seen,&local,10));
    CHECK(!p2p_select_verified(&active,&seen,&remote,11)&&p2p_endpoint_equal(&active,&local)&&seen==10);
    CHECK(p2p_select_verified(&active,&seen,&remote,10+P2P_SWITCH_STALE)&&p2p_endpoint_equal(&active,&remote));
    p2p_remember(candidates,&remote,20);CHECK(candidates[1].verified==20);
    central_authz *a=calloc(1,sizeof(*a));CHECK(a);
    a->edge_count=2;a->community_count=1;
    for(size_t i=0;i<2;i++){
        a->bindings[i].community=1;a->bindings[i].enabled=a->bindings[i].online=1;
        a->bindings[i].ip[0]=10;a->bindings[i].ip[3]=(uint8_t)(i+1);
        a->bindings[i].mac[0]=2;a->bindings[i].mac[5]=(uint8_t)(i+1);
        a->edges[i].allow_p2p=1;
    }
    CHECK(!p2p_pair_allowed(a,0,1,1,1));a->communities[0].allow_p2p=1;
    CHECK(p2p_pair_allowed(a,0,1,1,1));CHECK(!p2p_pair_allowed(a,0,1,0,1));
    CHECK(!p2p_pair_allowed(a,0,1,1,0));a->edges[1].allow_p2p=0;
    CHECK(!p2p_pair_allowed(a,0,1,1,1));a->edges[1].allow_p2p=1;
    a->routing.policy_count=1;a->routing.policies[0].community=1;
    a->routing.policies[0].source=0;a->routing.policies[0].destination=1;
    a->routing.policies[0].allow=1;CHECK(!p2p_pair_allowed(a,0,1,1,1));
    a->routing.policies[0].source=a->routing.policies[0].destination=SIZE_MAX;
    CHECK(p2p_pair_allowed(a,0,1,1,1));
    uint8_t frame[34]={0};memcpy(frame,a->bindings[1].mac,6);memcpy(frame+6,a->bindings[0].mac,6);
    frame[12]=8;frame[14]=0x45;frame[17]=20;frame[22]=64;frame[23]=1;
    memcpy(frame+26,a->bindings[0].ip,4);memcpy(frame+30,a->bindings[1].ip,4);
    CHECK(p2p_frame(&a->bindings[0],&a->bindings[1],frame,sizeof(frame)));
    frame[33]^=4;CHECK(!p2p_frame(&a->bindings[0],&a->bindings[1],frame,sizeof(frame)));
    free(a);puts("P2P authorization, replay, authenticated encryption and frame guard PASS");return 0;
}
