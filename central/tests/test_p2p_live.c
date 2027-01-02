/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Production Edge P2P routines, real control and peer sockets, unprivileged
 * pipe substituting for TAP. Native TAP remains a separate CI gate. */
#define main legacy_live_main
#include "test_linux_live.c"
#undef main
#define main edge_application_main
#include "../src/linux_edge.c"
#undef main
static void grant_init(peer *p,edge_state *e,int v2) {
    uint8_t b[CENTRAL_WIRE_MAX];central_message m;
    memset(e,0,sizeof(*e));e->tap=-1;e->p2p.fd=-1;e->assignment=p->a;e->assigned=1;
    e->p2p.server.sin_family=AF_INET;e->p2p.server.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    e->p2p.v2=v2!=0;e->p2p.v3=v2==2;send_frame(p,CENTRAL_MSG_PING,v2==2?p2p_cap3:v2?p2p_cap2:p2p_cap,8);
    CHECK(read_frame(p,b,&m)&&m.type==CENTRAL_MSG_PONG);
    CHECK(read_frame(p,b,&m)&&m.type==CENTRAL_MSG_P2P_HELLO&&p2p_edge_hello(e,m.payload)&&e->p2p.hello);
    /* V2 UDP source differs from authenticated control source. Both
     * loopback addresses are scoped to the same test host. */
    if(v2){close(e->p2p.fd);e->p2p.fd=p2p_socket("127.0.0.2",0);CHECK(e->p2p.fd>=0);}
    central_tx_queue q={0};p2p_edge_tick(e,&q);
    if(v2){struct pollfd fd={e->p2p.fd,POLLIN,0};CHECK(poll(&fd,1,2000)>0);p2p_edge_receive(e);}

}
static void flush_status(peer *p,central_tx_queue *q) {
    central_tx_item *item;
    while((item=tx_front(q))){CHECK(SSL_write(p->ssl,item->wire,(int)item->length)==(int)item->length);tx_pop(q);}
}
static void grant_and_data(peer *p,edge_state *e,int data) {
    uint8_t buf[CENTRAL_WIRE_MAX];central_message m;int got=0;
    for(int i=0;i<(data?2:1);i++){
        CHECK(read_frame(p,buf,&m));
        if(m.type==CENTRAL_MSG_P2P_GRANT){CHECK(receive(e,&m));got++;}
        else CHECK(data&&m.type==CENTRAL_MSG_DATA);
    }
    CHECK(got==1&&e->p2p.pairs[0].id);
}
int main(int argc,char **argv) {
    peer a,b,c;edge_state x,y;uint8_t buf[CENTRAL_WIRE_MAX],frame[34]={0},readback[34];central_message m;
    central_tx_queue qx={0},qy={0};int pipes[2];
    CHECK(argc==5);signal(SIGPIPE,SIG_IGN);
    open_peer(&a,argv[1],0,1);open_peer(&b,argv[2],0,1);open_peer(&c,argv[3],0,1);
    int multi=getenv("N2N_TEST_MULTI")!=NULL;
    grant_init(&a,&x,multi?2:1);grant_init(&b,&y,multi?2:0);
    send_frame(&c,CENTRAL_MSG_PING,p2p_cap,8);
    CHECK(read_frame(&c,buf,&m)&&m.type==CENTRAL_MSG_PONG);no_data(&c);
    sleep(1);
    memcpy(frame,b.a.mac,6);memcpy(frame+6,a.a.mac,6);frame[12]=8;
    frame[14]=0x45;frame[17]=20;frame[22]=64;frame[23]=1;
    memcpy(frame+26,a.a.ip,4);memcpy(frame+30,b.a.ip,4);
    send_frame(&a,CENTRAL_MSG_DATA,frame,sizeof(frame));
    grant_and_data(&a,&x,0);grant_and_data(&b,&y,1);
    CHECK(pipe(pipes)==0);y.tap=pipes[1];
    for(int i=0;i<30;i++){
        p2p_edge_tick(&x,&qx);p2p_edge_tick(&y,&qy);
        p2p_edge_receive(&x);p2p_edge_receive(&y);
        if(p2p_ready(&x.p2p.pairs[0])&&p2p_ready(&y.p2p.pairs[0]))break;
        usleep(100000);
    }
    CHECK(p2p_ready(&x.p2p.pairs[0])&&p2p_ready(&y.p2p.pairs[0]));
    /* The real receive routine consumes one datagram per call. A socket
     * readiness notification may be a probe, not DATA. Deliberately put
     * an authenticated probe ahead of the data and run the same receive
     * loop as the Edge until its TAP surrogate becomes readable. */
    uint8_t probe[8];
    p2p_put64(probe,x.p2p.pairs[0].seq+1);
    CHECK(p2p_send(&x.p2p,&x.p2p.pairs[0],P2P_PING,probe,sizeof(probe)));
    uint64_t tx_before=x.p2p.pairs[0].direct_tx,rx_before=y.p2p.pairs[0].direct_rx;
    CHECK(p2p_edge_forward(&x,frame,sizeof(frame)));
    CHECK(x.p2p.pairs[0].direct_tx==tx_before+1);
    struct pollfd fd[2]={{pipes[0],POLLIN,0},{y.p2p.fd,POLLIN,0}};
    uint64_t deadline=now_sec()+3;
    int received=0;
    for(unsigned i=0;i<128&&now_sec()<deadline;i++){
        int ready=poll(fd,2,100);
        if(ready<0&&errno==EINTR)continue;
        CHECK(ready>=0);
        if(fd[0].revents&POLLIN){received=1;break;}
        if(fd[1].revents&POLLIN)p2p_edge_receive(&y);
    }
    CHECK(received&&y.p2p.pairs[0].direct_rx==rx_before+1);
    CHECK(read(pipes[0],readback,sizeof(readback))==sizeof(readback)&&!memcmp(frame,readback,sizeof(frame)));
    no_data(&b);
    x.p2p.pairs[0].last_status=y.p2p.pairs[0].last_status=0;
    p2p_edge_tick(&x,&qx);p2p_edge_tick(&y,&qy);flush_status(&a,&qx);flush_status(&b,&qy);
    usleep(250000);control(argv[4],"paths","DIRECT_READY");
    frame[33]^=1;CHECK(!p2p_edge_forward(&x,frame,sizeof(frame)));frame[33]^=1;
    if(multi)x.p2p.pairs[0].paths[x.p2p.pairs[0].selected].last_pong=0;
    x.p2p.pairs[0].last_pong=0;CHECK(!p2p_edge_forward(&x,frame,sizeof(frame)));
    send_frame(&a,CENTRAL_MSG_DATA,frame,sizeof(frame));CHECK(read_frame(&b,buf,&m)&&m.type==CENTRAL_MSG_DATA);
    control(argv[4],"disconnect two","OK");
    x.p2p.pairs[0].deadline=now_sec();CHECK(!p2p_edge_forward(&x,frame,sizeof(frame)));
    close(pipes[0]);close(pipes[1]);close(x.p2p.fd);close(y.p2p.fd);
    close_peer(&a);close_peer(&b);close_peer(&c);
    puts("P2P live: authenticated mixed transport grants, direct data, exclusion, path report, relay fallback PASS");return 0;
}
