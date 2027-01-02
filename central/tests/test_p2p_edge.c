/* SPDX-License-Identifier: GPL-3.0-or-later */
#define main edge_application_main
#include "../src/linux_edge.c"
#undef main
#define CHECK(x) do {if(!(x)){fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#x);return 1;}}while(0)
static int init(edge_state *e,unsigned host) {
    memset(e,0,sizeof(*e));e->p2p.fd=p2p_socket("127.0.0.1",0);
    e->p2p.hello=1;e->assignment.ip[0]=10;e->assignment.ip[3]=(uint8_t)host;
    e->assignment.mac[0]=2;e->assignment.mac[5]=(uint8_t)host;
    return e->p2p.fd>=0;
}
static int grant(edge_state *to,edge_state *from,unsigned direction,uint64_t expiry) {
    uint8_t p[96]={0};struct sockaddr_in a={0};socklen_t l=sizeof(a);
    if(getsockname(from->p2p.fd,(struct sockaddr*)&a,&l))return 0;
    p2p_put64(p,1);p2p_put64(p+8,expiry);
    memcpy(p+16,from->assignment.ip,4);memcpy(p+20,from->assignment.mac,6);
    memcpy(p+26,&a.sin_addr,4);memcpy(p+30,&a.sin_port,2);
    p[32]=(uint8_t)(direction+1);p[64]=(uint8_t)(2-direction);
    return p2p_edge_grant(to,p);
}
int main(void) {
    edge_state a,b;central_tx_queue qa={0},qb={0};int fds[2];uint8_t frame[34]={0},out[34];
    CHECK(init(&a,1)&&init(&b,2)&&pipe(fds)==0);b.tap=fds[1];
    uint64_t exp=(uint64_t)time(NULL)+P2P_LEASE;
    CHECK(grant(&a,&b,0,exp)&&grant(&b,&a,1,exp));
    for(int i=0;i<30;i++){
        p2p_edge_tick(&a,&qa);p2p_edge_tick(&b,&qb);
        p2p_edge_receive(&a);p2p_edge_receive(&b);
        if(p2p_ready(&a.p2p.pairs[0])&&p2p_ready(&b.p2p.pairs[0]))break;
        usleep(50000);
    }
    CHECK(p2p_ready(&a.p2p.pairs[0])&&p2p_ready(&b.p2p.pairs[0]));
    memcpy(frame,b.assignment.mac,6);memcpy(frame+6,a.assignment.mac,6);frame[12]=8;
    frame[14]=0x45;frame[17]=20;frame[22]=64;frame[23]=1;
    memcpy(frame+26,a.assignment.ip,4);memcpy(frame+30,b.assignment.ip,4);
    CHECK(p2p_edge_forward(&a,frame,sizeof(frame)));
    for(int i=0;i<10;i++){
        p2p_edge_receive(&b);struct pollfd p={fds[0],POLLIN,0};if(poll(&p,1,100)>0)break;
    }
    struct pollfd p={fds[0],POLLIN,0};CHECK(poll(&p,1,500)>0);
    CHECK(read(fds[0],out,sizeof(out))==sizeof(out)&&!memcmp(frame,out,sizeof(out)));
    /* Valid delayed PONG for the prior probe (not the latest) restores
     * readiness, while a stale/unknown echo must not do so. */
    edge_pair *ap=&a.p2p.pairs[0], *bp=&b.p2p.pairs[0];
    uint8_t echo[8];ap->last_pong=0;
    ap->previous_ping_seq=100;ap->previous_ping_at=now_sec();
    ap->ping_seq=101;ap->last_ping=now_sec();
    p2p_put64(echo,99);CHECK(p2p_send(&b.p2p,bp,P2P_PONG,echo,8));
    p2p_edge_receive(&a);CHECK(!p2p_ready(ap));
    p2p_put64(echo,100);CHECK(p2p_send(&b.p2p,bp,P2P_PONG,echo,8));
    p2p_edge_receive(&a);CHECK(p2p_ready(ap));
    /* Invalid socket causes a local send failure; the caller can relay
     * and the path cannot continue claiming readiness. */
    int saved_fd=a.p2p.fd;a.p2p.fd=-1;
    CHECK(!p2p_edge_forward(&a,frame,sizeof(frame))&&!p2p_ready(ap));
    a.p2p.fd=saved_fd;
    uint64_t old_seq=a.p2p.pairs[0].seq;
    CHECK(grant(&a,&b,0,exp));CHECK(a.p2p.pairs[0].seq==old_seq);
    a.p2p.pairs[0].deadline=now_sec();CHECK(!p2p_edge_forward(&a,frame,sizeof(frame)));
    close(fds[0]);close(fds[1]);close(a.p2p.fd);close(b.p2p.fd);
    puts("P2P Edge direct UDP + TAP surrogate, nonce continuity, expiry fallback PASS");return 0;
}
