/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "linux_runtime.h"
#include "linux_queue.h"
#include <linux/if_tun.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <sys/ioctl.h>

static volatile sig_atomic_t stopping;
static void sig(int n){(void)n;stopping=1;}
static int connect_peer(const central_edge_config *cfg,int udp,struct sockaddr_in *peer) {
    struct addrinfo hints={0},*list=NULL,*p;
    char port[6];int fd=-1;
    hints.ai_family=AF_INET;hints.ai_socktype=udp?SOCK_DGRAM:SOCK_STREAM;
    snprintf(port,sizeof(port),"%u",cfg->port);
    if(getaddrinfo(cfg->host,port,&hints,&list))return -1;
    for(p=list;p&&!stopping;p=p->ai_next) {
        int err=0;socklen_t len=sizeof(err);
        fd=socket(p->ai_family,(udp?SOCK_DGRAM:SOCK_STREAM)|SOCK_NONBLOCK|SOCK_CLOEXEC,0);if(fd<0)continue;
        if(udp||tcp_options(fd)) {
            if(!connect(fd,p->ai_addr,p->ai_addrlen)){memcpy(peer,p->ai_addr,sizeof(*peer));break;}
            if(errno==EINPROGRESS) {
                struct pollfd f={fd,POLLOUT,0};
                if(poll(&f,1,5000)>0&&!getsockopt(fd,SOL_SOCKET,SO_ERROR,&err,&len)&&!err)break;
            }
        }
        close(fd);fd=-1;
    }
    freeaddrinfo(list);return fd;
}
static int await(int fd,int events,uint64_t deadline) {
    while(!stopping&&now_sec()<deadline) {
        struct pollfd p={fd,(short)events,0};int r=poll(&p,1,250);
        if(r>0)return (p.revents&(POLLERR|POLLHUP|POLLNVAL))==0;
        if(r<0&&errno!=EINTR)return 0;
    }
    return 0;
}
static int handshake(SSL *ssl,int fd,int udp) {
    uint64_t deadline=now_sec()+(udp?5u:10u);
    while(!stopping&&now_sec()<deadline) {
        int r,w;ERR_clear_error();r=SSL_connect(ssl);if(r==1)return 1;
        w=want(ssl,r);if(!w)break;
        if(udp) {
            struct pollfd p={fd,(short)w,0};
            if(poll(&p,1,200)<0&&errno!=EINTR)break;
            if(DTLSv1_handle_timeout(ssl)<0)break;
        }else if(!await(fd,w,deadline))break;
    }
    return 0;
}
static int set_addr(int ctl,struct ifreq *ifr,unsigned long req,const uint8_t ip[4]) {
    struct sockaddr_in a={0};
    a.sin_family=AF_INET;
    memcpy(&a.sin_addr,ip,4);memcpy(&ifr->ifr_addr,&a,sizeof(a));
    return ioctl(ctl,req,ifr)==0;
}
static int open_tap(const central_assignment *a,const char *requested,char actual[IFNAMSIZ]) {
    struct ifreq ifr={0};uint8_t mask[4];
    char v6path[sizeof("/proc/sys/net/ipv6/conf//disable_ipv6")+IFNAMSIZ];
    int saved;
    int fd=open("/dev/net/tun",O_RDWR|O_NONBLOCK|O_CLOEXEC),ctl=-1,v6=-1;
    if(fd<0)return -1;
    /* Linux allocates a free name atomically for n2nc%d. For explicit names,
     * TUN_EXCL rejects even an existing unattached persistent TAP. */
    strcpy(ifr.ifr_name,!strcmp(requested,"auto")?"n2nc%d":requested);
    ifr.ifr_flags=(short)(IFF_TAP|IFF_NO_PI|IFF_TUN_EXCL);
    if(ioctl(fd,TUNSETIFF,&ifr))goto fail;
    /* Nonpersistent exclusive TAP: close removes only this instance. */
    ctl=socket(AF_INET,SOCK_DGRAM|SOCK_CLOEXEC,0);if(ctl<0)goto fail;
    snprintf(v6path,sizeof(v6path),"/proc/sys/net/ipv6/conf/%s/disable_ipv6",ifr.ifr_name);
    v6=open(v6path,O_WRONLY|O_CLOEXEC);
    if(v6>=0){if(write(v6,"1",1)!=1)goto fail;close(v6);v6=-1;}
    else if(errno!=ENOENT)goto fail;
    ifr.ifr_hwaddr.sa_family=ARPHRD_ETHER;memcpy(ifr.ifr_hwaddr.sa_data,a->mac,6);
    if(ioctl(ctl,SIOCSIFHWADDR,&ifr))goto fail;
    ifr.ifr_mtu=CENTRAL_INITIAL_MTU;if(ioctl(ctl,SIOCSIFMTU,&ifr))goto fail;
    for(unsigned i=0;i<4;i++) {
        unsigned bits=a->prefix>i*8?a->prefix-i*8:0;
        mask[i]=(uint8_t)(bits>=8?255:bits?255u<<(8-bits):0);
    }
    if(!set_addr(ctl,&ifr,SIOCSIFADDR,a->ip)||!set_addr(ctl,&ifr,SIOCSIFNETMASK,mask)||
       ioctl(ctl,SIOCGIFFLAGS,&ifr))goto fail;
    ifr.ifr_flags|=IFF_UP;if(ioctl(ctl,SIOCSIFFLAGS,&ifr))goto fail;
    strcpy(actual,ifr.ifr_name);close(ctl);return fd;
fail:
    saved=errno;
    if(v6>=0)close(v6);
    if(ctl>=0)close(ctl);
    close(fd);errno=saved;return -1;
}
typedef struct {
    int tap,assigned,udp,tap_failed;
    const char *interface;
    central_assignment assignment;
    uint64_t ping,last_pong;
    unsigned samples,losses,consecutive;int pending;
    uint8_t probe[8];
} edge_state;
static int same_assignment(const central_assignment *a,const central_assignment *b) {
    return a->prefix==b->prefix&&!memcmp(a->ip,b->ip,4)&&!memcmp(a->mac,b->mac,6)&&
           !strcmp(a->community,b->community);
}
static int receive(void *arg,const central_message *m) {
    edge_state *e=arg;
    if(!e->assigned) {
        central_assignment a;
        char actual[IFNAMSIZ];
        if(!central_wire_decode_assignment(m,&a))return 0;
        if(e->tap>=0&&same_assignment(&a,&e->assignment)) {
            fprintf(stderr,"reconnected; retaining TAP and assigned address\n");
        }else{
            if(e->tap>=0){close(e->tap);e->tap=-1;}
            e->tap=open_tap(&a,e->interface,actual);
            if(e->tap<0){
                fprintf(stderr,"cannot create/configure exclusive TAP %s: %s\n",e->interface,strerror(errno));
                e->tap_failed=1;return 0;
            }
            fprintf(stderr,"assigned %u.%u.%u.%u/%u community=%s interface=%s\n",
                a.ip[0],a.ip[1],a.ip[2],a.ip[3],a.prefix,a.community,actual);
        }
        e->assignment=a;e->assigned=1;e->last_pong=now_sec();
        return 1;
    }
    if(e->udp&&m->type==CENTRAL_MSG_ASSIGN) {
        central_assignment a;
        return central_wire_decode_assignment(m,&a)&&same_assignment(&a,&e->assignment);
    }
    if(m->type==CENTRAL_MSG_PONG) {
        if(e->pending&&!memcmp(m->payload,e->probe,8)) {e->last_pong=now_sec();e->pending=0;e->consecutive=0;}
        return 1;
    }
    if(m->type==CENTRAL_MSG_DATA) {
        if(m->length<14||memcmp(m->payload,e->assignment.mac,6)||
           m->payload[12]!=8||(m->payload[13]!=0&&m->payload[13]!=6))return 0;
        ssize_t n=write(e->tap,m->payload,m->length);
        return n==(ssize_t)m->length||(n<0&&(errno==EAGAIN||errno==EINTR));
    }
    return 0;
}
/* A recovery probe has its own authenticated but unregistered DTLS channel.
 * It does not create a second data session. Nonblocking steps run alongside
 * the existing TCP channel. Twelve successful 5-second samples are required. */
typedef struct {
    int fd,ready,pending,writing;
    SSL *ssl;
    uint64_t started,sent,next;
    unsigned successes;
    uint8_t token[8],wire[CENTRAL_WIRE_HEADER+8];
} recovery;
static void probe_close(recovery *p) {
    if(p->ssl&&p->ready&&!p->writing)(void)SSL_shutdown(p->ssl);
    SSL_free(p->ssl);if(p->fd>=0)close(p->fd);
    memset(p,0,sizeof(*p));p->fd=-1;
}
static int probe_open(recovery *p,central_edge_candidate *cfg) {
    struct sockaddr_in addr={0};
    p->fd=connect_peer(&cfg->config,1,&addr);
    if(p->fd<0)return 0;
    p->ssl=SSL_new(cfg->udp.ctx);
    if(!p->ssl||!setup_dtls(p->ssl,p->fd,&addr)){probe_close(p);return 0;}
    p->started=now_sec();return 1;
}
/* -1 failed, 0 still collecting, 1 stable recovery. */
static int probe_step(recovery *p,central_edge_candidate *cfg) {
    uint64_t t=now_sec();int r;
    uint8_t rx[CENTRAL_WIRE_MAX+1];central_message m;
    if(!p->ready) {
        if(t-p->started>=5||DTLSv1_handle_timeout(p->ssl)<0)return -1;
        ERR_clear_error();r=SSL_connect(p->ssl);
        if(r!=1)return want(p->ssl,r)?0:-1;
        if(central_tls_authenticated_peer(&cfg->udp,p->ssl)==SIZE_MAX)return -1;
        p->ready=1;p->next=t;
    }
    if(p->successes>=12)return t-p->started>=60?1:0;
    if(p->pending&&t-p->sent>=5)return -1;
    if(!p->pending&&!p->writing&&t>=p->next) {
        if(RAND_bytes(p->token,sizeof(p->token))!=1||
           !central_wire_encode(CENTRAL_MSG_PING,p->token,sizeof(p->token),p->wire,sizeof(p->wire)))return -1;
        p->writing=1;p->sent=t;
    }
    if(p->writing) {
        if(t-p->sent>=5)return -1;
        ERR_clear_error();r=SSL_write(p->ssl,p->wire,sizeof(p->wire));
        if(r!=(int)sizeof(p->wire))return r<=0&&want(p->ssl,r)?0:-1;
        p->writing=0;p->pending=1;
    }
    if(p->pending) {
        ERR_clear_error();r=SSL_read(p->ssl,rx,sizeof(rx));
        if(r<=0)return want(p->ssl,r)?0:-1;
        if(!central_wire_datagram(rx,(size_t)r,&m)||m.type!=CENTRAL_MSG_PONG||memcmp(m.payload,p->token,8))return -1;
        p->pending=0;p->successes++;p->next=p->sent+5;
    }
    return 0;
}
static int run(central_edge_candidate *cfg,int udp,int *recovered,edge_state *persistent) {
    struct sockaddr_in peer={0};
    const central_tls_policy *policy=udp?&cfg->udp:&cfg->tcp;
    int fd=connect_peer(&cfg->config,udp,&peer),r,read_wait=POLLIN,write_wait=0;
    SSL *ssl=NULL;edge_state e={0}; e.tap=persistent->tap; e.assignment=persistent->assignment; e.udp=udp; e.interface=cfg->config.interface;
    uint8_t rx[CENTRAL_WIRE_MAX+1],tx[CENTRAL_WIRE_MAX],frame[CENTRAL_WIRE_PAYLOAD+1],kind=0;
    central_wire_stream stream={0};central_tx_queue queue={0};size_t txlen=0;
    recovery probe={0}; probe.fd=-1;uint64_t next_probe=now_sec()+120;
    uint64_t start=now_sec(),last_register=start;
    if(fd<0)return 0;
    ssl=SSL_new(policy->ctx);
    if(!ssl||!(udp?setup_dtls(ssl,fd,&peer):SSL_set_fd(ssl,fd))||!handshake(ssl,fd,udp)||
       central_tls_authenticated_peer(policy,ssl)==SIZE_MAX)goto done;
    start=last_register=now_sec();
    txlen=central_wire_encode(CENTRAL_MSG_REGISTER,&kind,1,tx,sizeof(tx));
    if(!tx_push(&queue,tx,txlen,NULL))goto done;
    while(!stopping) {
        uint64_t t=now_sec();
        short net=write_wait?(short)write_wait:(short)(read_wait|(tx_pending(&queue)?POLLOUT:0));
        struct pollfd p[2]={{fd,net,0},{e.assigned?e.tap:-1,(!write_wait&&queue.dn<CENTRAL_DATA_SLOTS)?POLLIN:0,0}};
        if((!e.assigned&&t-start>=(udp?5u:20u))||(e.assigned&&t-e.last_pong>=30))break;
        if(udp&&!e.assigned&&!queue.cn&&t-last_register>=1) {
            last_register=t;txlen=central_wire_encode(CENTRAL_MSG_REGISTER,&kind,1,tx,sizeof(tx));
            if(!tx_push(&queue,tx,txlen,NULL))break;
            p[0].events|=POLLOUT;
        }
        if(e.assigned&&!udp&&cfg->config.transport==CENTRAL_AUTO) {
            if(probe.fd<0&&t>=next_probe) {
                next_probe=t+120;
                (void)probe_open(&probe,cfg);
            }
            if(probe.fd>=0) {
                int progress=probe_step(&probe,cfg);
                if(progress) {
                    probe_close(&probe);
                    if(progress>0){*recovered=1;break;}
                }
            }
        }
        if(e.assigned&&!queue.cn&&t-e.ping>=(udp?2u:10u)) {
            if(udp) {
                if(e.ping) {
                    e.samples++;
                    if(e.pending){e.losses++;e.consecutive++;}
                    if(e.consecutive>=5||(e.samples>=15&&e.losses*5>e.samples))break;
                    if(e.samples>=15){e.samples=0;e.losses=0;}
                }
            }
            e.ping=t;e.pending=1;if(RAND_bytes(e.probe,sizeof(e.probe))!=1)break;
            txlen=central_wire_encode(CENTRAL_MSG_PING,e.probe,8,tx,sizeof(tx));
            if(!tx_push(&queue,tx,txlen,NULL))break;
            p[0].events|=POLLOUT;p[1].events=0;
        }
        r=poll(p,2,!write_wait&&SSL_pending(ssl)?0:250);
        if(r<0){if(errno==EINTR)continue;break;}
        if((p[0].revents|p[1].revents)&(POLLERR|POLLHUP|POLLNVAL))break;
        if(tx_pending(&queue)&&read_wait!=POLLOUT&&(!write_wait||(p[0].revents&write_wait))) {
            central_tx_item *item=tx_front(&queue);
            ERR_clear_error();r=SSL_write(ssl,item->wire,(int)item->length);
            if(r==(int)item->length){tx_pop(&queue);write_wait=0;}
            else if(r>0||!(write_wait=want(ssl,r)))break;
        }
        if(write_wait)continue;
        if((p[0].revents&read_wait)||SSL_pending(ssl)) {
            ERR_clear_error();r=SSL_read(ssl,rx,sizeof(rx));
            if(r>0){
                read_wait=POLLIN;
                if(udp) {
                    central_message m;
                    if(!central_wire_datagram(rx,(size_t)r,&m)||!receive(&e,&m))break;
                }else if(!central_wire_feed(&stream,rx,(size_t)r,receive,&e))break;
            }
            else if(!(read_wait=want(ssl,r)))break;
        }
        if(e.assigned&&queue.dn<CENTRAL_DATA_SLOTS&&(p[1].revents&POLLIN)) {
            ssize_t n=read(e.tap,frame,sizeof(frame));
            if(n<0){if(errno!=EAGAIN&&errno!=EINTR)break;}
            else if(n>=20&&(size_t)n<=CENTRAL_WIRE_PAYLOAD&&frame[12]==8&&(frame[13]==0||frame[13]==6)) {
                txlen=central_wire_encode(CENTRAL_MSG_DATA,frame,(size_t)n,tx,sizeof(tx));
                if(!tx_push(&queue,tx,txlen,NULL))break;
            }
        }
    }
done:
    probe_close(&probe);
    persistent->tap=e.tap;persistent->assignment=e.assignment;
    if(ssl&&SSL_is_init_finished(ssl)&&!write_wait)(void)SSL_shutdown(ssl);
    SSL_free(ssl);close(fd);return e.tap_failed?-1:e.assigned;
}
int main(int argc,char **argv) {
    const char *reason;size_t line;unsigned backoff=1;
    if(argc==2&&!strcmp(argv[1],"--version")){version();return 0;}
    if(argc!=3||strcmp(argv[1],"--config")){fprintf(stderr,"usage: n2n-central-edge --config FILE\n");return 1;}
    central_edge_candidate *cfg=central_edge_load(argv[2],&line,&reason);
    if(!cfg){fprintf(stderr,"startup rejected: %s (line %zu)\n",reason,line);return 1;}
    if(strcmp(cfg->config.interface,"auto")&&if_nametoindex(cfg->config.interface)) {
        fprintf(stderr,"TAP interface %s already exists; refusing to start\n",cfg->config.interface);
        central_edge_candidate_free(cfg);return 2;
    }
    int udp=cfg->config.transport!=CENTRAL_TCP,exit_code=0;
    edge_state persistent={0};persistent.tap=-1;
    signal(SIGPIPE,SIG_IGN);signal(SIGTERM,sig);signal(SIGINT,sig);
    while(!stopping) {
        fprintf(stderr,"connecting via %s\n",udp?"udp":"tcp");
        int recovered=0;
        int result=run(cfg,udp,&recovered,&persistent);
        if(result<0){exit_code=2;break;}
        if(result)backoff=1;
        /* Initial automatic fallback. A new authenticated session still must
         * pass the server's duplicate-session rule. No unauthenticated fallback. */
        if(cfg->config.transport==CENTRAL_AUTO) {if(udp)udp=0;else if(recovered||!result)udp=1;}
        if(!stopping){fprintf(stderr,"disconnected; retry in %u seconds\n",backoff);sleep(backoff);}
        if(backoff<30)backoff=backoff>15?30:backoff*2;
    }
    if(persistent.tap>=0)close(persistent.tap);
    central_edge_candidate_free(cfg);return exit_code;
}
