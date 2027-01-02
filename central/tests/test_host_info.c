/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Direct control dispatch regression; does not require sockets/TAP. */
#define main central_supernode_main
#include "../src/linux_supernode.c"
#undef main
#define CHECK(x) do{if(!(x)){fprintf(stderr,"FAIL %d: %s\n",__LINE__,#x);exit(1);}}while(0)
int main(void){
    server *s=calloc(1,sizeof(*s));CHECK(s);
    client *c=&s->clients[0];context x={s,c};
    central_message m={CENTRAL_MSG_PING,host_cap,8},reply;
    c->udp=1;
    CHECK(receive(&x,&m)&&!c->host_capable&&c->probe);
    central_tx_item *item=tx_front(&c->queue);
    CHECK(item&&central_wire_datagram(item->wire,item->length,&reply)&&!memcmp(reply.payload,host_cap,8));
    tx_pop(&c->queue);c->probe=0;c->generation=1;strcpy(c->edge_id,"fixture");
    CHECK(receive(&x,&m)&&c->host_capable);
    item=tx_front(&c->queue);
    CHECK(item&&central_wire_datagram(item->wire,item->length,&reply)&&reply.type==CENTRAL_MSG_PONG&&!memcmp(reply.payload,host_ack,8));
    tx_pop(&c->queue);
    central_host_info hi={0};
    strcpy(hi.host,"0123456789abcdef0123456789abcdef");
    strcpy(hi.installation,"fedcba9876543210fedcba9876543210");
    strcpy(hi.boot,"0123456789abcdef0123456789abcdef");
    strcpy(hi.distribution,"centos");strcpy(hi.release,"7");strcpy(hi.kind,"rpm");
    uint8_t wire[CENTRAL_WIRE_MAX];size_t len=central_wire_encode(CENTRAL_MSG_HOST_INFO,(const uint8_t *)&hi,sizeof(hi),wire,sizeof(wire));
    CHECK(len&&central_wire_datagram(wire,len,&m)&&receive(&x,&m));
    CHECK(!strcmp(c->host.release,"7")&&!strcmp(observe(s,"fixture")->host.installation,hi.installation));
    c->host_capable=0;
    CHECK(!receive(&x,&m));
    free(s);puts("Host capability negotiation, unauthenticated echo and inventory dispatch PASS");
    return 0;
}
