/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "linux_runtime.h"
#include "linux_queue.h"
#include "linux_p2p.h"
#include "linux_host.h"
#include "linux_update_local.h"
#include "linux_update_worker.h"
#include "linux_update_transfer.h"
#include <linux/if_tun.h>
#include <net/if.h>
#include <ifaddrs.h>
#include <net/if_arp.h>
#include <sys/ioctl.h>
#include <linux/rtnetlink.h>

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
    struct sockaddr_in endpoint;
    uint64_t last_ping,ping_seq,previous_ping_seq,previous_ping_at,last_pong;
    uint8_t kind;
} edge_path;
typedef struct {
    edge_path paths[P2P_PATHS];
    int multi,selected;
    uint64_t id,expiry,deadline,seq,last_ping,ping_seq,previous_ping_seq,previous_ping_at,last_pong,last_status;
    uint8_t tx_key[32],rx_key[32];
    p2p_replay replay;
    uint64_t direct_tx,direct_rx,probe_tx,probe_rx;
    central_binding remote;
    struct sockaddr_in endpoint;
} edge_pair;
typedef struct {
    int fd,hello,v2,v3;uint64_t reg_id,reg_seq,last_reg,last_hosts;
    struct sockaddr_in server;
    uint8_t reg_key[32];
    edge_pair pairs[P2P_EDGE_PAIRS];
} edge_p2p;
typedef struct {
    int tap,assigned,udp,tap_failed,host_capable,update_negotiated;
    const char *interface,*p2p_bind;
    uint32_t private_base,private_mask;
    central_assignment assignment;
    uint64_t ping,last_pong;
    unsigned samples,losses,consecutive;int pending;
    uint8_t probe[8];
    edge_p2p p2p;
    up_transfer transfer;
} edge_state;
static central_binding p2p_local(const edge_state *e) {
    central_binding b={0};memcpy(b.ip,e->assignment.ip,4);memcpy(b.mac,e->assignment.mac,6);return b;
}
static int p2p_active(const edge_pair *p) {
    return p->id&&now_sec()<p->deadline&&(uint64_t)time(NULL)<p->expiry;
}
static int path_ready(const edge_path *p) {
    return p->kind&&p->last_pong&&now_sec()-p->last_pong<=P2P_READY;
}
static int p2p_ready(const edge_pair *p) {
    if(p->multi)return p2p_active(p)&&p->selected>=0&&p->selected<(int)P2P_PATHS&&path_ready(&p->paths[p->selected]);
    return p2p_active(p)&&p->last_pong&&now_sec()-p->last_pong<=P2P_READY;
}
static int host_interface(const edge_state *e,const struct ifaddrs *i) {
    if(!i->ifa_addr||!i->ifa_netmask||i->ifa_addr->sa_family!=AF_INET||
       !(i->ifa_flags&IFF_UP)||(i->ifa_flags&(IFF_LOOPBACK|IFF_POINTOPOINT))||
       (e->interface&&strcmp(e->interface,"auto")&&!strcmp(i->ifa_name,e->interface))||
       !strncmp(i->ifa_name,"n2nc",4)||!strncmp(i->ifa_name,"docker",6)||
       !strncmp(i->ifa_name,"veth",4)||!strncmp(i->ifa_name,"tun",3)||
       !strncmp(i->ifa_name,"tap",3)||!strncmp(i->ifa_name,"virbr",5))return 0;
    struct sockaddr_in a=*(struct sockaddr_in*)i->ifa_addr;
    a.sin_port=htons(1);
    return p2p_private(&a)&&memcmp(&a.sin_addr,e->assignment.ip,4);
}
static int local_hosts(const edge_state *e,uint8_t *out,const struct sockaddr_in *target) {
    struct ifaddrs *list=NULL;
    struct sockaddr_in bound={0};socklen_t len=sizeof(bound);unsigned n=0;
    if(getsockname(e->p2p.fd,(struct sockaddr*)&bound,&len)||!bound.sin_port||getifaddrs(&list))return 0;
    for(struct ifaddrs *i=list;i;i=i->ifa_next){
        if(!host_interface(e,i))continue;
        struct sockaddr_in a=*(struct sockaddr_in*)i->ifa_addr;
        uint32_t mask=((struct sockaddr_in*)i->ifa_netmask)->sin_addr.s_addr;
        if(bound.sin_addr.s_addr&&bound.sin_addr.s_addr!=a.sin_addr.s_addr)continue;
        if(target){
            if(mask&&a.sin_addr.s_addr!=target->sin_addr.s_addr&&
               (a.sin_addr.s_addr&mask)==(target->sin_addr.s_addr&mask)){
                freeifaddrs(list);return 1;
            }
        }else if(n<P2P_HOSTS){
            a.sin_port=bound.sin_port;p2p_put_endpoint(out+6*n++,&a);
        }
    }
    freeifaddrs(list);return target?0:(int)n;
}
/* Ask the kernel for the routed underlay egress; no UDP probe is sent here.
 * This is admission only; an authenticated challenge still proves reachability. */
static unsigned route_interface(const struct sockaddr_in *target,const struct sockaddr_in *bound) {
    struct {struct nlmsghdr h;struct rtmsg r;char attrs[64];} req={0};
    req.h.nlmsg_len=NLMSG_LENGTH(sizeof(req.r));req.h.nlmsg_type=RTM_GETROUTE;
    req.h.nlmsg_flags=NLM_F_REQUEST;req.h.nlmsg_seq=1;req.r.rtm_family=AF_INET;req.r.rtm_dst_len=32;
    struct rtattr *a=(struct rtattr*)((char*)&req+NLMSG_ALIGN(req.h.nlmsg_len));
    a->rta_type=RTA_DST;a->rta_len=RTA_LENGTH(4);memcpy(RTA_DATA(a),&target->sin_addr,4);
    req.h.nlmsg_len=NLMSG_ALIGN(req.h.nlmsg_len)+RTA_LENGTH(4);
    if(bound->sin_addr.s_addr){
        req.r.rtm_src_len=32;
        a=(struct rtattr*)((char*)&req+NLMSG_ALIGN(req.h.nlmsg_len));
        a->rta_type=RTA_SRC;a->rta_len=RTA_LENGTH(4);memcpy(RTA_DATA(a),&bound->sin_addr,4);
        req.h.nlmsg_len=NLMSG_ALIGN(req.h.nlmsg_len)+RTA_LENGTH(4);
    }
    int fd=socket(AF_NETLINK,SOCK_RAW|SOCK_CLOEXEC|SOCK_NONBLOCK,NETLINK_ROUTE);
    if(fd<0)return 0;
    struct sockaddr_nl kernel={0};kernel.nl_family=AF_NETLINK;
    unsigned result=0;union {struct nlmsghdr align;char bytes[4096];} response;struct pollfd pollfd={fd,POLLIN,0};
    if(sendto(fd,&req,req.h.nlmsg_len,0,(struct sockaddr*)&kernel,sizeof(kernel))==(ssize_t)req.h.nlmsg_len&&poll(&pollfd,1,10)>0){
        socklen_t len=sizeof(kernel);ssize_t n=recvfrom(fd,response.bytes,sizeof(response.bytes),0,(struct sockaddr*)&kernel,&len);
        if(n>0&&kernel.nl_pid==0){
            int remaining=(int)n;
            for(struct nlmsghdr *h=(struct nlmsghdr*)response.bytes;NLMSG_OK(h,remaining);h=NLMSG_NEXT(h,remaining)){
                if(h->nlmsg_type!=RTM_NEWROUTE||h->nlmsg_seq!=1||h->nlmsg_len<NLMSG_LENGTH(sizeof(struct rtmsg)))continue;
                struct rtmsg *r=NLMSG_DATA(h);if(r->rtm_family!=AF_INET||r->rtm_type!=RTN_UNICAST)continue;
                int bytes=RTM_PAYLOAD(h);
                for(struct rtattr *attr=RTM_RTA(r);RTA_OK(attr,bytes);attr=RTA_NEXT(attr,bytes))
                    if(attr->rta_type==RTA_OIF&&RTA_PAYLOAD(attr)==sizeof(result))memcpy(&result,RTA_DATA(attr),sizeof(result));
            }
        }
    }
    close(fd);return result;
}
static int private_route(const edge_state *e,const struct sockaddr_in *target){
    uint32_t ip=ntohl(target->sin_addr.s_addr),overlay;
    if(!e->private_mask||!p2p_private(target)||(ip&e->private_mask)!=e->private_base)return 0;
    memcpy(&overlay,e->assignment.ip,4);overlay=ntohl(overlay);
    uint32_t mask=e->assignment.prefix?UINT32_MAX<<(32-e->assignment.prefix):0;
    if(mask&&(ip&mask)==(overlay&mask))return 0;
    struct sockaddr_in bound={0};socklen_t len=sizeof(bound);
    if(getsockname(e->p2p.fd,(struct sockaddr*)&bound,&len))return 0;
    unsigned index=route_interface(target,&bound);
    if(!index)return 0;
    struct ifaddrs *list=NULL;if(getifaddrs(&list))return 0;
    int ok=0;
    for(struct ifaddrs *i=list;i;i=i->ifa_next){
        if(!host_interface(e,i)||if_nametoindex(i->ifa_name)!=index)continue;
        struct sockaddr_in *a=(struct sockaddr_in*)i->ifa_addr;
        if(a->sin_addr.s_addr==target->sin_addr.s_addr)continue;
        if(bound.sin_addr.s_addr&&bound.sin_addr.s_addr!=a->sin_addr.s_addr)continue;
        ok=1;break;
    }
    freeifaddrs(list);return ok;
}
static int p2p_edge_hello(edge_state *e,const uint8_t *v) {
    edge_p2p *p=&e->p2p;
    uint64_t id=p2p_get64(v);unsigned port=((unsigned)v[8]<<8)|v[9];
    if(!id||!port)return 0;
    if(p->hello)return id==p->reg_id&&port==ntohs(p->server.sin_port)&&!CRYPTO_memcmp(p->reg_key,v+10,32);
    p->fd=p2p_socket(e->p2p_bind?e->p2p_bind:"0.0.0.0",0);
    if(p->fd<0)return 1; /* Optional acceleration; relay remains available. */
    p->reg_id=id;p->server.sin_port=htons((uint16_t)port);memcpy(p->reg_key,v+10,32);
    p->hello=1;return 1;
}
static int p2p_edge_grant_ex(edge_state *e,const uint8_t *v,int multi) {
    edge_p2p *p=&e->p2p;edge_pair *slot=NULL;
    uint64_t id=p2p_get64(v),expiry=p2p_get64(v+8),wall=(uint64_t)time(NULL),t=now_sec();
    struct sockaddr_in endpoint={0};endpoint.sin_family=AF_INET;
    memcpy(&endpoint.sin_addr,v+26,4);memcpy(&endpoint.sin_port,v+30,2);
    if(!p->hello||!id||expiry<=wall||expiry-wall>P2P_LEASE||!p2p_endpoint_valid(&endpoint)||
       !central_valid_mac(v+20)||!memcmp(e->assignment.ip,v+16,4)||!memcmp(e->assignment.mac,v+20,6))return 1;
    for(size_t i=0;i<P2P_EDGE_PAIRS;i++){
        edge_pair *q=&p->pairs[i];
        if(q->id&&!memcmp(q->remote.ip,v+16,4)){slot=q;break;}
        if(!q->id&&!slot)slot=q;
    }
    if(!slot||slot->id>id)return 1;
    if(slot->id==id){
        if(expiry<=slot->expiry)return 1;
        if(slot->multi!=multi||memcmp(slot->remote.mac,v+20,6)||(!multi&&!p2p_endpoint_equal(&slot->endpoint,&endpoint))||
           CRYPTO_memcmp(slot->tx_key,v+32,32)||CRYPTO_memcmp(slot->rx_key,v+64,32))return 0;
    }else{
        OPENSSL_cleanse(slot,sizeof(*slot));slot->id=id;
        memcpy(slot->remote.ip,v+16,4);memcpy(slot->remote.mac,v+20,6);
        memcpy(slot->tx_key,v+32,32);memcpy(slot->rx_key,v+64,32);slot->endpoint=endpoint;
    }
    if(multi){
        edge_path next[P2P_PATHS]={0};int picked=-1;
        for(size_t i=0;i<P2P_PATHS;i++){
            const uint8_t *r=v+96+i*7;
            struct sockaddr_in a;p2p_get_endpoint(&a,r+1);
            if((r[0]!=1&&r[0]!=2)||!p2p_endpoint_valid(&a))continue;
            uint8_t kind=r[0];
            if(kind==1){
                if(!p2p_private(&a))continue;
                if(!local_hosts(e,NULL,&a)){if(!private_route(e,&a))continue;kind=3;}
            }
            int duplicate=0;
            for(size_t j=0;j<i;j++)if(next[j].kind&&p2p_endpoint_equal(&next[j].endpoint,&a))duplicate=1;
            if(duplicate)continue;
            for(size_t j=0;j<P2P_PATHS;j++)if(slot->paths[j].kind==kind&&p2p_endpoint_equal(&slot->paths[j].endpoint,&a)){
                next[i]=slot->paths[j];if(slot->multi&&slot->selected==(int)j)picked=(int)i;break;
            }
            next[i].endpoint=a;next[i].kind=kind;
        }
        memcpy(slot->paths,next,sizeof(next));slot->multi=1;slot->selected=picked;
    }
    slot->expiry=expiry;slot->deadline=t+(expiry-wall);return 1;
}
static int p2p_edge_grant(edge_state *e,const uint8_t *v){return p2p_edge_grant_ex(e,v,0);}
static int p2p_send_to(edge_p2p *p,edge_pair *q,const struct sockaddr_in *to,uint8_t type,const uint8_t *body,size_t n) {
    uint8_t wire[P2P_MAX_PACKET];
    if(!p2p_active(q)||p->fd<0||q->seq==UINT64_MAX)return 0;
    size_t bytes=p2p_seal(wire,sizeof(wire),q->id,++q->seq,type,q->tx_key,body,n);
    return bytes&&sendto(p->fd,wire,bytes,MSG_DONTWAIT,(const struct sockaddr*)to,sizeof(*to))==(ssize_t)bytes;
}
static int p2p_send(edge_p2p *p,edge_pair *q,uint8_t type,const uint8_t *body,size_t n) {
    return p2p_send_to(p,q,q->multi&&q->selected>=0?&q->paths[q->selected].endpoint:&q->endpoint,type,body,n);
}
static unsigned path_priority(uint8_t kind){return kind==1?1:kind==3?2:kind==2?3:4;}
static void select_path(edge_pair *q) {
    int best=q->selected;
    if(best<0||!path_ready(&q->paths[best]))best=-1;
    for(size_t j=0;j<P2P_PATHS;j++)if(path_ready(&q->paths[j])&&
       (best<0||path_priority(q->paths[j].kind)<path_priority(q->paths[best].kind)))best=(int)j;
    q->selected=best;
}
static void p2p_edge_receive(edge_state *e) {
    uint8_t wire[P2P_MAX_PACKET+1],body[CENTRAL_WIRE_PAYLOAD],type;size_t n;
    struct sockaddr_in from={0};socklen_t len=sizeof(from);
    ssize_t bytes=recvfrom(e->p2p.fd,wire,sizeof(wire),0,(struct sockaddr*)&from,&len);
    if(bytes==P2P_REG_SIZE&&e->p2p.v2&&p2p_endpoint_equal(&from,&e->p2p.server)&&
       p2p_proof_valid(wire,(size_t)bytes,"N2PC",e->p2p.reg_id,e->p2p.reg_key)){
        if(p2p_proof(wire,"N2PA",e->p2p.reg_id,p2p_get64(wire+12),e->p2p.reg_key))
            (void)sendto(e->p2p.fd,wire,P2P_REG_SIZE,MSG_DONTWAIT,(struct sockaddr*)&from,len);
        return;
    }
    if(bytes<(ssize_t)(P2P_HEADER+P2P_TAG)||bytes>(ssize_t)P2P_MAX_PACKET||memcmp(wire,"N2PD",4))return;
    uint64_t id=p2p_get64(wire+4);
    for(size_t i=0;i<P2P_EDGE_PAIRS;i++){
        edge_pair *q=&e->p2p.pairs[i];
        if(q->id!=id||!p2p_active(q))continue;
        edge_path *path=NULL;
        if(q->multi){
            for(size_t j=0;j<P2P_PATHS;j++)if(q->paths[j].kind&&p2p_endpoint_equal(&from,&q->paths[j].endpoint)){path=&q->paths[j];break;}
            if(!path)continue;
        }else if(!p2p_endpoint_equal(&from,&q->endpoint))continue;
        if(!p2p_open(wire,(size_t)bytes,id,q->rx_key,&q->replay,&type,body,&n))return;
        if(type==P2P_PING&&n==8)(void)p2p_send_to(&e->p2p,q,&from,P2P_PONG,body,8);
        else if(type==P2P_PONG&&n==8){
            uint64_t now=now_sec(), echo=p2p_get64(body);
            /* A valid delayed response to the preceding probe is useful
             * within the readiness window. Never accept an unsent or stale
             * echo; the AEAD replay window still applies. */
            if(path){
                if(echo&&((echo==path->ping_seq&&now>=path->last_ping&&now-path->last_ping<=P2P_READY)||
                   (echo==path->previous_ping_seq&&now>=path->previous_ping_at&&now-path->previous_ping_at<=P2P_READY))){
                    path->last_pong=now;q->probe_rx++;select_path(q);
                }
            }else if(echo&&((echo==q->ping_seq&&now>=q->last_ping&&now-q->last_ping<=P2P_READY)||
                (echo==q->previous_ping_seq&&now>=q->previous_ping_at&&now-q->previous_ping_at<=P2P_READY))){
                q->last_pong=now;q->probe_rx++;
            }
        }
        else if(type==P2P_DATA){
            central_binding local=p2p_local(e);
            if((!path||path_ready(path))&&p2p_frame(&q->remote,&local,body,n)&&write(e->tap,body,n)==(ssize_t)n)q->direct_rx++;
        }
        OPENSSL_cleanse(body,sizeof(body));return;
    }
}
static void p2p_edge_tick(edge_state *e,central_tx_queue *queue) {
    edge_p2p *p=&e->p2p;uint64_t t=now_sec();
    if(!p->hello||p->fd<0)return;
    if(!p->last_reg||t-p->last_reg>=2){
        uint8_t wire[P2P_REG_SIZE];p->last_reg=t;
        if(p->reg_seq!=UINT64_MAX&&(p->v2?p2p_proof(wire,"N2P2",p->reg_id,++p->reg_seq,p->reg_key):p2p_register_packet(wire,p->reg_id,++p->reg_seq,p->reg_key)))
            (void)sendto(p->fd,wire,sizeof(wire),MSG_DONTWAIT,(struct sockaddr*)&p->server,sizeof(p->server));
    }
    if(p->v3&&(!p->last_hosts||t-p->last_hosts>=5)&&queue->cn<CENTRAL_CONTROL_SLOTS){
        uint8_t hosts[24]={0},wire[CENTRAL_WIRE_MAX];
        local_hosts(e,hosts,NULL);
        size_t n=central_wire_encode(CENTRAL_MSG_P2P_HOSTS,hosts,sizeof(hosts),wire,sizeof(wire));
        if(tx_push(queue,wire,n,NULL))p->last_hosts=t;
    }
    for(size_t i=0;i<P2P_EDGE_PAIRS;i++){
        edge_pair *q=&p->pairs[i];uint8_t payload[42],wire[CENTRAL_WIRE_MAX];
        if(!p2p_active(q))continue;
        if(q->multi){
            select_path(q);
            for(size_t j=0;j<P2P_PATHS;j++){
                edge_path *a=&q->paths[j];
                if(!a->kind||(a->last_ping&&t-a->last_ping<1))continue;
                a->previous_ping_seq=a->ping_seq;a->previous_ping_at=a->last_ping;
                a->last_ping=t;a->ping_seq=0;p2p_put64(payload,q->seq+1);
                if(p2p_send_to(p,q,&a->endpoint,P2P_PING,payload,8)){a->ping_seq=q->seq;q->probe_tx++;}
            }
        }else if(!q->last_ping||t-q->last_ping>=1){
            uint64_t next=q->seq+1;
            q->previous_ping_seq=q->ping_seq;q->previous_ping_at=q->last_ping;
            q->last_ping=t;q->ping_seq=0;p2p_put64(payload,next);
            if(p2p_send(p,q,P2P_PING,payload,8)){q->ping_seq=next;q->probe_tx++;}
        }
        if((!q->last_status||t-q->last_status>=2)&&queue->cn<CENTRAL_CONTROL_SLOTS){
            p2p_put64(payload,q->id);payload[8]=(uint8_t)p2p_ready(q);
            p2p_put64(payload+9,q->direct_tx);p2p_put64(payload+17,q->direct_rx);
            p2p_put64(payload+25,q->probe_tx);p2p_put64(payload+33,q->probe_rx);
            payload[41]=q->multi&&q->selected>=0&&p2p_ready(q)?q->paths[q->selected].kind:0;
            size_t n=central_wire_encode(CENTRAL_MSG_P2P_STATUS,payload,p->v3?42:p->v2?41:9,wire,sizeof(wire));
            if(tx_push(queue,wire,n,NULL))q->last_status=t;
        }
    }
}
static int p2p_edge_forward(edge_state *e,const uint8_t *frame,size_t n) {
    if(!e->p2p.hello)return 0;
    central_binding local=p2p_local(e);
    for(size_t i=0;i<P2P_EDGE_PAIRS;i++){
        edge_pair *q=&e->p2p.pairs[i];
        if(!p2p_ready(q)||!p2p_frame(&local,&q->remote,frame,n))continue;
        if(p2p_send(&e->p2p,q,P2P_DATA,frame,n)){q->direct_tx++;return 1;}
        /* On a local send error stop selecting this path until the next
         * authenticated probe succeeds. Relay this frame immediately. */
        if(q->multi&&q->selected>=0){q->paths[q->selected].last_pong=0;select_path(q);}
        q->last_pong=0;q->last_status=0;
        return 0;
    }
    return 0;
}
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
        if(!memcmp(m->payload,host_ack,8))e->host_capable=1;
        if(!memcmp(m->payload,update_tunnel_ack,8)&&up_edge_capable())e->update_negotiated=1;
        if(e->pending&&!memcmp(m->payload,e->probe,8)) {e->last_pong=now_sec();e->pending=0;e->consecutive=0;}
        return 1;
    }
    if(m->type==CENTRAL_MSG_UPDATE_JOB&&e->update_negotiated){
        central_update_job j;memcpy(&j,m->payload,sizeof(j));
        if(!strcmp(j.host,local_host.host)&&!strcmp(j.installation,local_host.installation)&&!strcmp(j.boot,local_host.boot)&&!strcmp(j.from,CENTRAL_VERSION)){
            (void)up_transfer_start(&e->transfer,&j);
        }
        return 1;
    }
    if(m->type==CENTRAL_MSG_UPDATE_CHUNK&&e->update_negotiated){
        if(up_transfer_chunk(&e->transfer,m->payload,m->length))(void)up_transfer_commit(&e->transfer);
        return 1;
    }
    if(m->type==CENTRAL_MSG_P2P_HELLO){
        if(m->length==43&&m->payload[42]!=3)return 0;
        if(!e->p2p.hello)e->p2p.v3=m->length==43;
        return p2p_edge_hello(e,m->payload);
    }
    if(m->type==CENTRAL_MSG_P2P_GRANT)return m->length==96?p2p_edge_grant(e,m->payload):
        e->p2p.v3&&p2p_edge_grant_ex(e,m->payload,1);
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
    SSL *ssl=NULL;edge_state e={0}; e.tap=persistent->tap; e.assignment=persistent->assignment; e.udp=udp; e.interface=cfg->config.interface;e.p2p_bind=cfg->config.p2p_bind;e.private_base=cfg->config.p2p_private_base;e.private_mask=cfg->config.p2p_private_mask;
    uint8_t rx[CENTRAL_WIRE_MAX+1],tx[CENTRAL_WIRE_MAX],frame[CENTRAL_WIRE_PAYLOAD+1],kind=0;
    central_wire_stream stream={0};central_tx_queue queue={0};size_t txlen=0;
    recovery probe={0}; probe.fd=-1;uint64_t next_probe=now_sec()+120;
    uint64_t start=now_sec(),last_register=start,last_cap=0,last_version=0,last_host=0,last_host_report=0,last_update=0,last_ready=0;
    e.p2p.fd=-1;e.p2p.server=peer;e.transfer.lock=e.transfer.fd=-1;
    if(fd<0)return 0;
    socklen_t peer_len=sizeof(peer);
    if(getpeername(fd,(struct sockaddr*)&peer,&peer_len)){close(fd);return 0;}
    e.p2p.server=peer;
    ssl=SSL_new(policy->ctx);
    if(!ssl||!(udp?setup_dtls(ssl,fd,&peer):SSL_set_fd(ssl,fd))||!handshake(ssl,fd,udp)||
       central_tls_authenticated_peer(policy,ssl)==SIZE_MAX)goto done;
    start=last_register=now_sec();
    txlen=central_wire_encode(CENTRAL_MSG_REGISTER,&kind,1,tx,sizeof(tx));
    if(!tx_push(&queue,tx,txlen,NULL))goto done;
    while(!stopping) {
        uint64_t t=now_sec();
        short net=write_wait?(short)write_wait:(short)(read_wait|(tx_pending(&queue)?POLLOUT:0));
        struct pollfd p[3]={{fd,net,0},{e.assigned?e.tap:-1,(!write_wait&&queue.dn<CENTRAL_DATA_SLOTS)?POLLIN:0,0},{e.p2p.fd,POLLIN,0}};
        if(e.assigned){p2p_edge_tick(&e,&queue);if(e.update_negotiated)up_transfer_tick(&e.transfer,&queue);}
        if(tx_pending(&queue)&&!write_wait)p[0].events|=POLLOUT;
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
        if(e.assigned&&(!last_version||t-last_version>=30)&&queue.cn<CENTRAL_CONTROL_SLOTS){
            #if defined(__x86_64__)
            const uint8_t platform=1;
#elif defined(__aarch64__)
            const uint8_t platform=2;
#elif defined(__arm__)
            const uint8_t platform=3;
#elif defined(__i386__)
            const uint8_t platform=4;
#else
            const uint8_t platform=0;
#endif
            const uint8_t ver[8]={'N','2','V',CENTRAL_VERSION_MAJOR,CENTRAL_VERSION_MINOR,CENTRAL_VERSION_SERIES,CENTRAL_VERSION_DEV,platform};
            last_version=t;txlen=central_wire_encode(CENTRAL_MSG_PING,ver,8,tx,sizeof(tx));
            if(tx_push(&queue,tx,txlen,NULL))p[0].events|=POLLOUT;
        }
        if(e.assigned&&(e.host_capable?(!last_host_report||t-last_host_report>=30u):(!last_host||t-last_host>=15u))&&queue.cn<CENTRAL_CONTROL_SLOTS){
            if(e.host_capable)txlen=central_wire_encode(CENTRAL_MSG_HOST_INFO,(const uint8_t *)&local_host,sizeof(local_host),tx,sizeof(tx));
            else txlen=central_wire_encode(CENTRAL_MSG_PING,host_cap,8,tx,sizeof(tx));
            if(tx_push(&queue,tx,txlen,NULL)){if(e.host_capable)last_host_report=t;else last_host=t;p[0].events|=POLLOUT;}
        }
        if(e.assigned&&t-e.last_pong<15&&(!last_ready||t-last_ready>=5)){up_mark_ready();last_ready=t;}
        if(e.assigned&&e.host_capable&&(!last_update||t-last_update>=5)&&queue.cn<CENTRAL_CONTROL_SLOTS){
            central_update_report report;unsigned reason=up_local_reason();
            if(reason){
                uint8_t diag[8]=UPDATE_DIAG_PREFIX;diag[7]=(uint8_t)reason;
                txlen=central_wire_encode(CENTRAL_MSG_PING,diag,8,tx,sizeof(tx));e.update_negotiated=0;up_transfer_close(&e.transfer);
            }else if(e.update_negotiated&&up_report(&report))txlen=central_wire_encode(CENTRAL_MSG_UPDATE_REPORT,(const uint8_t *)&report,sizeof(report),tx,sizeof(tx));
            else txlen=central_wire_encode(CENTRAL_MSG_PING,update_tunnel_cap,8,tx,sizeof(tx));
            if(tx_push(&queue,tx,txlen,NULL)){last_update=t;p[0].events|=POLLOUT;}
        }
        /* Separate capability probe from random heartbeat challenge. */
        if(e.assigned&&!e.p2p.hello&&(!last_cap||t-last_cap>=3)&&queue.cn<CENTRAL_CONTROL_SLOTS){
            const uint8_t *cap=last_cap?p2p_cap2:p2p_cap3;
            last_cap=t;e.p2p.v2=1;txlen=central_wire_encode(CENTRAL_MSG_PING,cap,8,tx,sizeof(tx));
            if(tx_push(&queue,tx,txlen,NULL))p[0].events|=POLLOUT;
        }
        r=poll(p,3,!write_wait&&SSL_pending(ssl)?0:250);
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
        if(e.assigned&&(p[2].revents&POLLIN))p2p_edge_receive(&e);
        if(e.assigned&&queue.dn<CENTRAL_DATA_SLOTS&&(p[1].revents&POLLIN)) {
            ssize_t n=read(e.tap,frame,sizeof(frame));
            if(n<0){if(errno!=EAGAIN&&errno!=EINTR)break;}
            else if(n>=20&&(size_t)n<=CENTRAL_WIRE_PAYLOAD&&frame[12]==8&&(frame[13]==0||frame[13]==6)) {
                if(p2p_edge_forward(&e,frame,(size_t)n))continue;
                txlen=central_wire_encode(CENTRAL_MSG_DATA,frame,(size_t)n,tx,sizeof(tx));
                if(!tx_push(&queue,tx,txlen,NULL))break;
            }
        }
    }
done:
    up_transfer_close(&e.transfer);
    up_clear_ready();
    if(e.p2p.fd>=0)close(e.p2p.fd);
    OPENSSL_cleanse(&e.p2p,sizeof(e.p2p));
    probe_close(&probe);
    persistent->tap=e.tap;persistent->assignment=e.assignment;
    if(ssl&&SSL_is_init_finished(ssl)&&!write_wait)(void)SSL_shutdown(ssl);
    SSL_free(ssl);close(fd);return e.tap_failed?-1:e.assigned;
}
int main(int argc,char **argv) {
    const char *reason;size_t line;unsigned backoff=1;
    if(argc==2&&!strcmp(argv[1],"--self-update"))return up_worker();
    if(argc==2&&!strcmp(argv[1],"--native-status")){
        discover_host();central_update_report r={0};
        unsigned reason=up_local_reason();
        const char *args[]={up_systemctl(),"is-active","--quiet","n2n-central-native-update.path",NULL};
        int active=!reason&&up_run(args,NULL,0,3,0);
        printf("native_upgrade=%s reason=%s transport=tunnel repository=unverified host_id=%s installation_id=%s platform=%s-%s kind=%s\n",active?"configured":"unavailable",reason?update_reason(reason):active?"configured":"activation-not-running",local_host.host,local_host.installation,local_host.distribution,local_host.release,local_host.kind);
        if(up_report(&r))printf("job=%s state=%s version=%s\n",r.id,r.state,r.version);
        return 0;
    }
    if(argc==2&&!strcmp(argv[1],"--version")){version();return 0;}
    if(argc==2&&!strcmp(argv[1],"--host-info")){discover_host();printf("host_id=%s installation_id=%s os=%s release=%s arch=%s kind=%s\n",local_host.host,local_host.installation,local_host.distribution,local_host.release,CENTRAL_CPU,local_host.kind);return 0;}
    if(argc!=3||strcmp(argv[1],"--config")){fprintf(stderr,"usage: n2n-central-edge --config FILE\n");return 1;}
    central_edge_candidate *cfg=central_edge_load(argv[2],&line,&reason);
    if(!cfg){fprintf(stderr,"startup rejected: %s (line %zu)\n",reason,line);return 1;}
    if(strcmp(cfg->config.interface,"auto")&&if_nametoindex(cfg->config.interface)) {
        fprintf(stderr,"TAP interface %s already exists; refusing to start\n",cfg->config.interface);
        central_edge_candidate_free(cfg);return 2;
    }
    discover_host();
    int udp=cfg->config.transport!=CENTRAL_TCP,exit_code=0;
    edge_state persistent={0};persistent.tap=-1;
    signal(SIGPIPE,SIG_IGN);signal(SIGTERM,sig);signal(SIGINT,sig);
    while(!stopping) {
        fprintf(stderr,"connecting via %s\n",udp?"udp":"tcp");
        int recovered=0;
        uint64_t started=now_sec();
        int result=run(cfg,udp,&recovered,&persistent);
        if(result<0){exit_code=2;break;}
        if(result&&now_sec()-started>=120)backoff=1;
        /* Initial automatic fallback. A new authenticated session still must
         * pass the server's duplicate-session rule. No unauthenticated fallback. */
        if(cfg->config.transport==CENTRAL_AUTO) {if(udp)udp=0;else if(recovered||!result)udp=1;}
        if(!stopping){fprintf(stderr,"disconnected; retry in %u seconds\n",backoff);sleep(backoff);}
        if(backoff<30)backoff=backoff>15?30:backoff*2;
    }
    if(persistent.tap>=0)close(persistent.tap);
    central_edge_candidate_free(cfg);return exit_code;
}

