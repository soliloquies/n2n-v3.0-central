/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "../src/linux_runtime.h"
#include "central_host.h"
#include "central_update.h"
#include <assert.h>
#undef NDEBUG
#define CHECK(x) do {if(!(x)){fprintf(stderr,"FAIL %s:%d: %s\n",__FILE__,__LINE__,#x);exit(1);}}while(0)
typedef struct {
    central_edge_candidate *cfg;
    SSL *ssl;
    int fd,udp;
    central_assignment a;
} peer;
static void send_frame(peer *p,central_msg_type type,const uint8_t *data,size_t len) {
    uint8_t b[CENTRAL_WIRE_MAX];size_t n=central_wire_encode(type,data,len,b,sizeof(b));
    CHECK(n&&SSL_write(p->ssl,b,(int)n)==(int)n);
}
static int read_exact(peer *p,uint8_t *b,size_t n) {
    while(n){int r=SSL_read(p->ssl,b,(int)n);if(r<=0)return 0;b+=r;n-=(size_t)r;}return 1;
}
static int read_frame(peer *p,uint8_t *b,central_message *m) {
    if(p->udp) {
        int n=SSL_read(p->ssl,b,CENTRAL_WIRE_MAX);
        return n>0&&central_wire_datagram(b,(size_t)n,m);
    }
    if(!read_exact(p,b,CENTRAL_WIRE_HEADER))return 0;
    size_t len=((size_t)b[6]<<8)|b[7];
    return len<=CENTRAL_WIRE_PAYLOAD&&read_exact(p,b+CENTRAL_WIRE_HEADER,len)&&
           central_wire_datagram(b,len+CENTRAL_WIRE_HEADER,m);
}
static void open_peer(peer *p,const char *cfg,int kind,int accepted) {
    struct sockaddr_in a={0};
    a.sin_family=AF_INET;struct timeval timeout={3,0};
    uint8_t k=(uint8_t)kind,b[CENTRAL_WIRE_MAX];central_message m;size_t line;const char *reason;
    memset(p,0,sizeof(*p));
    p->cfg=central_edge_load(cfg,&line,&reason);CHECK(p->cfg);
    a.sin_port=htons((uint16_t)p->cfg->config.port);a.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    p->udp=p->cfg->config.transport==CENTRAL_UDP;
    p->fd=socket(AF_INET,(p->udp?SOCK_DGRAM:SOCK_STREAM)|SOCK_CLOEXEC,0);CHECK(p->fd>=0);
    CHECK(!setsockopt(p->fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout)));
    CHECK(!setsockopt(p->fd,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout)));
    CHECK(!connect(p->fd,(struct sockaddr *)&a,sizeof(a)));
    const central_tls_policy *policy=p->udp?&p->cfg->udp:&p->cfg->tcp;
    p->ssl=SSL_new(policy->ctx);CHECK(p->ssl&&(p->udp?setup_dtls(p->ssl,p->fd,&a):SSL_set_fd(p->ssl,p->fd)));
    if(SSL_connect(p->ssl)!=1){CHECK(!accepted);return;}
    if(central_tls_authenticated_peer(policy,p->ssl)==SIZE_MAX){CHECK(!accepted);return;}
    if(!accepted) {
        size_t n=central_wire_encode(CENTRAL_MSG_REGISTER,&k,1,b,sizeof(b));
        if(SSL_write(p->ssl,b,(int)n)==(int)n)CHECK(!read_frame(p,b,&m));
        return;
    }
    if(accepted==2)return;
    send_frame(p,CENTRAL_MSG_REGISTER,&k,1);
    CHECK(read_frame(p,b,&m)&&central_wire_decode_assignment(&m,&p->a));
}
static void close_peer(peer *p) {
    SSL_free(p->ssl);close(p->fd);central_edge_candidate_free(p->cfg);
}
static void no_data(peer *p) {
    struct pollfd pollfd={p->fd,POLLIN,0};
    CHECK(!SSL_pending(p->ssl)&&poll(&pollfd,1,250)==0);
}
static void control(const char *path,const char *cmd,const char *expect) {
    struct sockaddr_un a;char out[4096];int fd=socket(AF_UNIX,SOCK_SEQPACKET,0);ssize_t n;
    struct timeval timeout={3,0};
    CHECK(fd>=0&&unix_address(path,&a)&&!setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout))&&
          !connect(fd,(struct sockaddr *)&a,sizeof(a)));
    CHECK(send(fd,cmd,strlen(cmd),0)==(ssize_t)strlen(cmd));
    n=recv(fd,out,sizeof(out)-1,0);CHECK(n>0);out[n]=0;CHECK(strstr(out,expect));close(fd);
}
int main(int argc,char **argv) {
    peer a,b,c,bad,dup,probe;uint8_t packet[20]={0x45,0,0,20,0,0,0,0,64,1};
    uint8_t buf[CENTRAL_WIRE_MAX],eth[42]={0};central_message m;
    CHECK(argc==10);signal(SIGPIPE,SIG_IGN);
    open_peer(&a,argv[1],1,1);open_peer(&b,argv[2],0,1);open_peer(&c,argv[3],1,1);
    CHECK(a.a.ip[3]==11&&b.a.ip[3]==12&&c.a.ip[3]==13);
    open_peer(&bad,argv[4],1,0);close_peer(&bad);
    open_peer(&dup,argv[1],1,0);close_peer(&dup);
    open_peer(&dup,argv[9],1,0);close_peer(&dup);
    open_peer(&probe,argv[9],1,2);
    uint8_t challenge[8]={1,3,5,7,9,11,13,15};
    send_frame(&probe,CENTRAL_MSG_PING,challenge,8);
    CHECK(read_frame(&probe,buf,&m)&&m.type==CENTRAL_MSG_PONG&&!memcmp(m.payload,challenge,8));
    /* Probe socket must not create an admitted data channel. */
    send_frame(&probe,CENTRAL_MSG_DATA,packet,sizeof(packet));
    close_peer(&probe);
    memcpy(packet+12,a.a.ip,4);memcpy(packet+16,b.a.ip,4);
    send_frame(&a,CENTRAL_MSG_DATA,packet,sizeof(packet));
    CHECK(read_frame(&b,buf,&m)&&m.type==CENTRAL_MSG_DATA&&m.length==34&&
          !memcmp(m.payload,b.a.mac,6)&&!memcmp(m.payload+6,a.a.mac,6)&&!memcmp(m.payload+14,packet,20));
    /* Reverse, mixed adapter. */
    memcpy(eth,a.a.mac,6);memcpy(eth+6,b.a.mac,6);eth[12]=8;
    memcpy(packet+12,b.a.ip,4);memcpy(packet+16,a.a.ip,4);memcpy(eth+14,packet,20);
    send_frame(&b,CENTRAL_MSG_DATA,eth,34);
    CHECK(read_frame(&a,buf,&m)&&m.type==CENTRAL_MSG_DATA&&m.length==20&&!memcmp(m.payload,packet,20));
    /* Routed subnet-to-subnet across authenticated TCP/TAP and UDP/TAP
     * adapter conversion without any wire-format change. */
    const uint8_t subnet_a[]={192,168,20,7},subnet_b[]={10,0,0,3};
    memcpy(packet+12,subnet_a,4);memcpy(packet+16,subnet_b,4);
    send_frame(&a,CENTRAL_MSG_DATA,packet,20);
    CHECK(read_frame(&b,buf,&m)&&m.length==34&&!memcmp(m.payload,b.a.mac,6)&&!memcmp(m.payload+14,packet,20));
    memcpy(packet+12,subnet_b,4);memcpy(packet+16,subnet_a,4);memcpy(eth+14,packet,20);
    send_frame(&b,CENTRAL_MSG_DATA,eth,34);
    CHECK(read_frame(&a,buf,&m)&&m.length==20&&!memcmp(m.payload,packet,20));
    control(argv[5],"route-get VPN 10.0.0.3","owner=two");
    control(argv[5],"routes json","10.0.0.0/28");
    for(unsigned i=0;i<2;i++){
        peer *p=i?&b:&a;
        send_frame(p,CENTRAL_MSG_PING,host_cap,8);
        CHECK(read_frame(p,buf,&m)&&m.type==CENTRAL_MSG_PONG&&!memcmp(m.payload,host_ack,8));
        central_host_info hi={0};
        strcpy(hi.host,"1234567890abcdef1234567890abcdef");
        strcpy(hi.installation,"abcdef1234567890abcdef1234567890");
        strcpy(hi.boot,"1234567890abcdef1234567890abcdef");
        strcpy(hi.distribution,"debian");strcpy(hi.release,"12");strcpy(hi.kind,"deb");
        send_frame(p,CENTRAL_MSG_HOST_INFO,(const uint8_t *)&hi,sizeof(hi));
        send_frame(p,CENTRAL_MSG_PING,challenge,8);
        CHECK(read_frame(p,buf,&m)&&m.type==CENTRAL_MSG_PONG&&!memcmp(m.payload,challenge,8));
    }
    control(argv[5],"list-json","remote_ip");
    control(argv[5],"list-json","abcdef1234567890abcdef1234567890");
    control(argv[5],"list-json","\"distribution_version\":\"12\"");
    control(argv[5],"health-json","HEALTHY");
    /* Actual TLS and DTLS file frames over existing registered channels.
     * No file from this test is executable or accepted by the worker. */
    const uint8_t version[8]={'N','2','V',3,0,3,8,1};
    for(unsigned i=0;i<2;i++){
        peer *p=i?&b:&a;
        send_frame(p,CENTRAL_MSG_PING,version,8);
        CHECK(read_frame(p,buf,&m)&&m.type==CENTRAL_MSG_PONG&&!memcmp(m.payload,version,8));
        send_frame(p,CENTRAL_MSG_PING,update_tunnel_cap,8);
        CHECK(read_frame(p,buf,&m)&&m.type==CENTRAL_MSG_PONG&&!memcmp(m.payload,update_tunnel_ack,8));
    }
    control(argv[5],"native-upgrade 1234567890abcdef1234567890abcdef abcdef1234567890abcdef1234567890 v3.0-central.3-dev.9","OK job=");
    CHECK(read_frame(&a,buf,&m)&&m.type==CENTRAL_MSG_UPDATE_JOB);
    central_update_job job;memcpy(&job,m.payload,sizeof(job));
    uint8_t req[UPDATE_REQ_SIZE]={0};memcpy(req,job.id,33);
    send_frame(&a,CENTRAL_MSG_UPDATE_REQUEST,req,sizeof(req));
    CHECK(read_frame(&a,buf,&m)&&m.type==CENTRAL_MSG_UPDATE_CHUNK&&!memcmp(m.payload+UPDATE_CHUNK_HEADER,"tunnel-fixture-v8",17));
    req[33]=3;
    send_frame(&b,CENTRAL_MSG_UPDATE_REQUEST,req,sizeof(req));
    CHECK(read_frame(&b,buf,&m)&&m.type==CENTRAL_MSG_UPDATE_CHUNK&&!memcmp(m.payload+UPDATE_CHUNK_HEADER,"tunnel-fixture-v9",17));
    send_frame(&c,CENTRAL_MSG_UPDATE_REQUEST,req,sizeof(req));no_data(&c);
    central_update_report report={0};strcpy(report.id,job.id);strcpy(report.state,"failed");strcpy(report.version,job.from);
    send_frame(&a,CENTRAL_MSG_UPDATE_REPORT,(uint8_t*)&report,sizeof(report));
    send_frame(&a,CENTRAL_MSG_PING,challenge,8);
    CHECK(read_frame(&a,buf,&m)&&m.type==CENTRAL_MSG_PONG);
    control(argv[5],"native-upgrades-json","failed");
    /* Spoof both IPv4 and MAC; cross-community. */
    memcpy(packet+12,b.a.ip,4);memcpy(packet+16,c.a.ip,4);
    send_frame(&a,CENTRAL_MSG_DATA,packet,20);no_data(&c);
    memcpy(packet+12,a.a.ip,4);send_frame(&a,CENTRAL_MSG_DATA,packet,20);no_data(&c);
    eth[6]^=1;send_frame(&b,CENTRAL_MSG_DATA,eth,34);no_data(&a);
    /* Proxy ARP for same-community online A. */
    memset(eth,0,sizeof(eth));memset(eth,255,6);memcpy(eth+6,b.a.mac,6);eth[12]=8;eth[13]=6;
    eth[15]=1;eth[16]=8;eth[18]=6;eth[19]=4;eth[21]=1;
    memcpy(eth+22,b.a.mac,6);memcpy(eth+28,b.a.ip,4);memcpy(eth+38,a.a.ip,4);
    send_frame(&b,CENTRAL_MSG_DATA,eth,42);
    CHECK(read_frame(&b,buf,&m)&&m.length==42&&m.payload[21]==2&&!memcmp(m.payload+22,a.a.mac,6));
    control(argv[5],"status","online=3");
    control(argv[5],"statistics","source_ip=1");
    control(argv[5],"statistics","source_mac=1");
    control(argv[5],"statistics","community=1");
    /* Healthy duplicate still rejected; after 30s inactivity, a newly
     * authenticated transport can replace the old generation without waiting
     * for the default 120s timeout. The prior channel is closed. */
    sleep(31);
    open_peer(&dup,argv[9],1,1);
    CHECK(dup.a.ip[3]==a.a.ip[3]&&!memcmp(dup.a.mac,a.a.mac,6));
    CHECK(!read_frame(&a,buf,&m));close_peer(&a);a=dup;
    control(argv[5],"statistics","duplicate_rejections=2");
    control(argv[5],"statistics","stale_replacements=1");
    control(argv[5],"statistics","transport_switches=1");
    control(argv[5],"status","online=3");
    CHECK(!rename(argv[6],argv[7]));control(argv[5],"reload-check","ERROR");control(argv[5],"reload","ERROR");
    control(argv[5],"status","online=3");
    CHECK(!rename(argv[8],argv[7]));control(argv[5],"reload-diff","OK");control(argv[5],"reload","OK");
    control(argv[5],"status","online=2");
    CHECK(!read_frame(&b,buf,&m));close_peer(&b);
    /* Retained A is still able to ping. */
    uint8_t ping[8]={1,2,3,4,5,6,7,8};
    send_frame(&a,CENTRAL_MSG_PING,ping,8);
    CHECK(read_frame(&a,buf,&m)&&m.type==CENTRAL_MSG_PONG&&!memcmp(m.payload,ping,8));
    control(argv[5],"disconnect one","OK");
    CHECK(!read_frame(&a,buf,&m));close_peer(&a);close_peer(&c);
    puts("Linux live TCP/DTLS: registration, mixed adapters, spoofing, isolation, ARP, reload, duplicate and unknown credential PASS");
    return 0;
}
