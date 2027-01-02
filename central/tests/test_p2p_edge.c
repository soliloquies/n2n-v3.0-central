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
static int multi_test(void) {
    edge_state a,b;central_tx_queue qa={0},qb={0};int fds[2];
    uint8_t pa[P2P_GRANT3]={0},pb[P2P_GRANT3]={0},frame[34]={0},out[34];
    CHECK(init(&a,1)&&init(&b,2)&&pipe(fds)==0);b.tap=fds[1];
    struct sockaddr_in aa={0},bb={0};socklen_t l=sizeof(aa);
    CHECK(!getsockname(a.p2p.fd,(struct sockaddr*)&aa,&l));
    CHECK(!getsockname(b.p2p.fd,(struct sockaddr*)&bb,&l));
    uint64_t expiry=(uint64_t)time(NULL)+P2P_LEASE;
    uint8_t *v[2]={pa,pb};edge_state *remote[2]={&b,&a};struct sockaddr_in ads[2]={bb,aa};
    for(int i=0;i<2;i++){
        p2p_put64(v[i],2);p2p_put64(v[i]+8,expiry);
        memcpy(v[i]+16,remote[i]->assignment.ip,4);memcpy(v[i]+20,remote[i]->assignment.mac,6);
        p2p_put_endpoint(v[i]+26,&ads[i]);v[i][32]=(uint8_t)(i+1);v[i][64]=(uint8_t)(2-i);
        struct sockaddr_in bad=ads[i];bad.sin_addr.s_addr=htonl(0x7f000002);
        v[i][96]=2;p2p_put_endpoint(v[i]+97,&bad);
        v[i][103]=2;p2p_put_endpoint(v[i]+104,&ads[i]);
    }
    CHECK(p2p_edge_grant_ex(&a,pa,1)&&p2p_edge_grant_ex(&b,pb,1));
    for(int i=0;i<60;i++){
        p2p_edge_tick(&a,&qa);p2p_edge_tick(&b,&qb);
        p2p_edge_receive(&a);p2p_edge_receive(&b);
        if(p2p_ready(&a.p2p.pairs[0])&&p2p_ready(&b.p2p.pairs[0]))break;
        usleep(50000);
    }
    edge_pair *ap=&a.p2p.pairs[0],*bp=&b.p2p.pairs[0];
    CHECK(p2p_ready(ap)&&p2p_ready(bp)&&ap->selected==1&&bp->selected==1);
    memcpy(frame,b.assignment.mac,6);memcpy(frame+6,a.assignment.mac,6);frame[12]=8;
    frame[14]=0x45;frame[17]=20;frame[22]=64;frame[23]=1;
    memcpy(frame+26,a.assignment.ip,4);memcpy(frame+30,b.assignment.ip,4);
    CHECK(p2p_edge_forward(&a,frame,sizeof(frame)));
    struct pollfd p={fds[0],POLLIN,0};
    for(int i=0;i<20;i++){p2p_edge_receive(&b);if(poll(&p,1,50)>0)break;}
    CHECK(poll(&p,1,100)>0&&read(fds[0],out,sizeof(out))==sizeof(out)&&!memcmp(frame,out,sizeof(out)));
    /* Reordered/removed candidate set must preserve successful path and nonce. */
    uint64_t seq=ap->seq;
    sleep(1);p2p_put64(pa+8,(uint64_t)time(NULL)+P2P_LEASE);
    memset(pa+96,0,P2P_GRANT3-96);pa[110]=2;p2p_put_endpoint(pa+111,&bb);
    CHECK(p2p_edge_grant_ex(&a,pa,1)&&ap->selected==2&&ap->seq==seq&&p2p_ready(ap));
    ap->paths[2].last_pong=0;select_path(ap);CHECK(!p2p_edge_forward(&a,frame,sizeof(frame)));
    close(fds[0]);close(fds[1]);close(a.p2p.fd);close(b.p2p.fd);
    puts("P2P multi-candidate UDP: unreachable first path, direct data, renewal, fallback PASS");return 0;
}
static void test_chunk(uint8_t *v,const char *job,unsigned idx,uint32_t off,uint32_t total,uint8_t value){
    memset(v,0,UPDATE_CHUNK_HEADER+UPDATE_CHUNK);memcpy(v,job,33);v[33]=(uint8_t)idx;
    update_put32(v+34,off);update_put32(v+38,total);
    memset(v+UPDATE_CHUNK_HEADER,value,UPDATE_CHUNK);
}
static int tunnel_test(void){
    char tmp[]="/tmp/n2n-tunnel-window.XXXXXX";
    up_transfer t={0};t.fd=mkstemp(tmp);CHECK(t.fd>=0);t.lock=dup(t.fd);CHECK(t.lock>=0);
    strcpy(t.progress.job.id,"1234567890abcdef1234567890abcdef");
    uint8_t packet[UPDATE_CHUNK_HEADER+UPDATE_CHUNK],wire[CENTRAL_WIRE_MAX];
    central_message m;
    uint32_t total=2*UPDATE_CHUNK+17;
    t.requested[0]=1;test_chunk(packet,t.progress.job.id,0,0,total,0x41);
    size_t n=central_wire_encode(CENTRAL_MSG_UPDATE_CHUNK,packet,sizeof(packet),wire,sizeof(wire));
    CHECK(n&&central_wire_datagram(wire,n,&m)&&up_transfer_chunk(&t,m.payload,m.length));
    CHECK(!up_transfer_write_window(&t)); /* Partial window never commits. */
    t.requested[1]=t.requested[2]=1;
    test_chunk(packet,t.progress.job.id,0,2*UPDATE_CHUNK,total,0x43);
    CHECK(up_transfer_chunk(&t,packet,UPDATE_CHUNK_HEADER+17));
    CHECK(!up_transfer_chunk(&t,packet,UPDATE_CHUNK_HEADER+17)); /* duplicate */
    CHECK(!up_transfer_write_window(&t)); /* middle datagram lost */
    test_chunk(packet,t.progress.job.id,0,UPDATE_CHUNK,total,0x42);
    CHECK(up_transfer_chunk(&t,packet,sizeof(packet))&&up_transfer_write_window(&t)==1);
    CHECK(t.progress.offset==total);
    uint8_t result[2*UPDATE_CHUNK+17];CHECK(pread(t.fd,result,sizeof(result),0)==sizeof(result));
    for(unsigned i=0;i<sizeof(result);i++)CHECK(result[i]==(i<UPDATE_CHUNK?0x41:i<2*UPDATE_CHUNK?0x42:0x43));
    up_transfer_close(&t);CHECK(!unlink(tmp));
    puts("Tunnel staging: out-of-order/lost chunks, duplicate rejection and complete-window fsync PASS");
    return 0;
}
int main(void) {
    CHECK(!multi_test());CHECK(!tunnel_test());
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
    uint8_t echo[8];
    /* Drain queued probes before injecting deliberately delayed responses. */
    struct pollfd apoll={a.p2p.fd,POLLIN,0};while(poll(&apoll,1,0)>0)p2p_edge_receive(&a);
    ap->last_pong=0;
    ap->previous_ping_seq=100;ap->previous_ping_at=now_sec();
    ap->ping_seq=101;ap->last_ping=now_sec();
    p2p_put64(echo,99);CHECK(p2p_send(&b.p2p,bp,P2P_PONG,echo,8));
    CHECK(poll(&apoll,1,500)>0);p2p_edge_receive(&a);CHECK(!p2p_ready(ap));
    p2p_put64(echo,100);CHECK(p2p_send(&b.p2p,bp,P2P_PONG,echo,8));
    CHECK(poll(&apoll,1,500)>0);p2p_edge_receive(&a);CHECK(p2p_ready(ap));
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
