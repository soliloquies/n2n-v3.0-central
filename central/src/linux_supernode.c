/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "linux_runtime.h"
#include "linux_queue.h"
#define MAX_CLIENTS (CENTRAL_MAX_EDGES+64u)
#define HANDSHAKE_TIMEOUT 10u
typedef struct {
    int fd,ready,dead,hs_wait,read_wait,write_wait,udp,kind,probe;
    SSL *ssl;
    uint64_t started,last,generation,rx_packets,tx_packets,rxbytes,txbytes,violations;
    central_wire_stream stream;
    uint8_t rx[CENTRAL_WIRE_MAX+1];
    central_tx_queue queue;
} client;
typedef struct {
    central_server_candidate *cfg;
    central_sessions sessions;
    client clients[MAX_CLIENTS];
    uint64_t drops[ CENTRAL_PROXY_ARP+1 ],queue_drops,control_drops,data_drops,stale_drops,duplicate_rejections,replacements,transport_switches,session_timeouts,auth_fail,rx,tx,rxbytes,txbytes,start;
    const char *path;
    int reload_ok;
} server;
typedef struct {server *s;client *c;} context;
static volatile sig_atomic_t stopping,reloading;
static uint8_t cookie_key[32];
static int cookie_generate(SSL *ssl,unsigned char *out,unsigned int *len) {
    struct sockaddr_in a={0};uint8_t address[6];
    if(BIO_dgram_get_peer(SSL_get_rbio(ssl),&a)<=0||a.sin_family!=AF_INET)return 0;
    memcpy(address,&a.sin_addr,4);memcpy(address+4,&a.sin_port,2);
    return HMAC(EVP_sha256(),cookie_key,sizeof(cookie_key),address,sizeof(address),out,len)!=NULL;
}
static int cookie_verify(SSL *ssl,const unsigned char *cookie,unsigned int len) {
    uint8_t expected[EVP_MAX_MD_SIZE];unsigned int n=0;
    return cookie_generate(ssl,expected,&n)&&n==len&&!CRYPTO_memcmp(expected,cookie,n);
}
static void cookie_policy(central_server_candidate *cfg) {
    if(cfg->udp.ctx) {
        SSL_CTX_set_cookie_generate_cb(cfg->udp.ctx,cookie_generate);
        SSL_CTX_set_cookie_verify_cb(cfg->udp.ctx,cookie_verify);
    }
}
static const central_tls_policy *policy(server *s,client *c) {
    return c->udp?&s->cfg->udp:&s->cfg->tcp;
}
static void sig(int n) {if(n==SIGHUP)reloading=1;else stopping=1;}
static void close_client(server *s,client *c) {
    if(c->fd<0)return;
    central_sessions_disconnect(&s->sessions,c->generation);
    SSL_free(c->ssl);close(c->fd);memset(c,0,sizeof(*c));c->fd=-1;
}
static client *find_client(server *s,SSL *ssl) {
    size_t i;
    for(i=0;i<MAX_CLIENTS;i++)if(s->clients[i].fd>=0&&s->clients[i].ssl==ssl&&!s->clients[i].dead)return &s->clients[i];
    return NULL;
}
static int enqueue(server *s,client *c,const uint8_t *data,size_t len,const central_dispatch *route) {
    if(c&&tx_push(&c->queue,data,len,route))return 1;
    s->queue_drops++;
    if(route)s->data_drops++;else s->control_drops++;
    return 0;
}
static int route_valid(server *s,client *c,const central_tx_item *item) {
    return !item->route.source_generation||(s->cfg->config.allow_edge_to_edge&&
        central_sessions_target(&s->sessions,&item->route)==c->ssl);
}
static int receive(void *arg,const central_message *m) {
    context *x=arg;server *s=x->s;client *c=x->c;
    uint8_t buf[CENTRAL_WIRE_MAX];size_t n;
    if(!c->generation) {
        /* Authenticated UDP recovery probe is control-only, never admitted.
         * It cannot register on the same channel or forward any data. */
        if(c->udp&&m->type==CENTRAL_MSG_PING) {
            c->probe=1;
            n=central_wire_encode(CENTRAL_MSG_PONG,m->payload,m->length,buf,sizeof(buf));
            (void)enqueue(s,c,buf,n,NULL);
            return 1;
        }
        if(c->probe||m->type!=CENTRAL_MSG_REGISTER)return 0;
        size_t index=central_tls_authenticated_peer(policy(s,c),c->ssl);
        client *old=NULL;
        uint64_t expected=0;
        if(index<s->cfg->authz->edge_count) {
            old=find_client(s,s->sessions.live[index].channel);
            if(old) {
                /* Keep healthy duplicates rejected, but do not wait the full
                 * configured session lifetime for a vanished edge. */
                if(now_sec()-old->last<30){s->duplicate_rejections++;return 0;}
                expected=old->generation;
            }
        }
        c->generation=central_sessions_admit_replacing(&s->sessions,policy(s,c),c->ssl,
                       m->payload[0]?CENTRAL_IPV4:CENTRAL_ETHERNET,expected);
        if(!c->generation){s->auth_fail++;return 0;}
        if(old){s->replacements++;if(old->udp!=c->udp)s->transport_switches++;old->dead=1;}
        c->kind=m->payload[0];
        n=central_sessions_assignment(&s->sessions,c->ssl,buf,sizeof(buf));
        return enqueue(s,c,buf,n,NULL);
    }
    /* A lost UDP assignment can be requested again without creating a session. */
    if(c->udp&&m->type==CENTRAL_MSG_REGISTER&&m->payload[0]==c->kind) {
        n=central_sessions_assignment(&s->sessions,c->ssl,buf,sizeof(buf));
        (void)enqueue(s,c,buf,n,NULL);
        return 1;
    }
    if(m->type==CENTRAL_MSG_PING) {
        n=central_wire_encode(CENTRAL_MSG_PONG,m->payload,m->length,buf,sizeof(buf));
        (void)enqueue(s,c,buf,n,NULL);
        return 1;
    }
    if(m->type==CENTRAL_MSG_DATA) {
        central_forward f;
        central_guard_result r=central_sessions_forward(&s->sessions,c->ssl,
            s->cfg->config.allow_edge_to_edge,m->payload,m->length,&f);
        s->rx++;s->rxbytes+=m->length;c->rx_packets++;c->rxbytes+=m->length;
        if(r==CENTRAL_FORWARD_IPV4||r==CENTRAL_PROXY_ARP) {
            client *target=find_client(s,central_sessions_target(&s->sessions,&f.route));
            (void)enqueue(s,target,f.wire,f.length,&f.route);
        }else {s->drops[r]++;c->violations++;}
        return 1;
    }
    return 0;
}
static int reload(server *s) {
    size_t line,n,i;SSL *revoked[CENTRAL_MAX_EDGES];
    const char *reason;
    central_server_candidate *next=central_server_load(s->path,&line,&reason),*old=s->cfg;
    if(!next){fprintf(stderr,"reload rejected: %s (line %zu)\n",reason,line);return 0;}
    if(strcmp(next->config.listen,old->config.listen)||next->config.port!=old->config.port||
       next->config.allow_tcp!=old->config.allow_tcp||next->config.allow_udp!=old->config.allow_udp||
       X509_cmp(next->identity.cert,old->identity.cert)) {
        fprintf(stderr,"reload rejected: listener/identity changes require restart\n");goto fail;
    }
    cookie_policy(next);
    if(!central_sessions_reload(&s->sessions,next->authz,next->tcp.ctx?&next->tcp:&next->udp,revoked,CENTRAL_MAX_EDGES,&n))goto fail;
    for(i=0;i<MAX_CLIENTS;i++) {
        client *c=&s->clients[i];size_t j;
        if(c->fd<0)continue;
        if(!c->generation) {close_client(s,c);continue;}
        for(j=0;j<n;j++)if(c->ssl==revoked[j]){close_client(s,c);break;}
        if(c->fd>=0&&c->write_wait) {
            central_tx_item *item=tx_front(&c->queue);
            if(item&&item->route.source_generation&&(!next->config.allow_edge_to_edge||
               central_sessions_target(&s->sessions,&item->route)!=c->ssl))
                close_client(s,c); /* Never resume a partially revoked TLS record. */
        }
    }
    s->cfg=next;central_server_candidate_free(old);return 1;
fail:
    central_server_candidate_free(next);return 0;
}
static void service(server *s,client *c,short events) {
    int r;
    context x={s,c};
    if(events&(POLLERR|POLLHUP|POLLNVAL)){c->dead=1;return;}
    if(!c->ready) {
        if(c->udp) {
            if(DTLSv1_handle_timeout(c->ssl)<0){c->dead=1;return;}
        }
        if(!(events&c->hs_wait))return;
        ERR_clear_error();r=SSL_accept(c->ssl);
        if(r==1) {
            if(central_tls_authenticated_peer(policy(s,c),c->ssl)==SIZE_MAX){s->auth_fail++;c->dead=1;return;}
            c->ready=1;c->last=now_sec();c->read_wait=POLLIN;
        }else if(!(c->hs_wait=want(c->ssl,r))){s->auth_fail++;c->dead=1;}
        return;
    }
    if(tx_pending(&c->queue)&&c->read_wait!=POLLOUT&&(!c->write_wait||(events&c->write_wait))) {
        central_tx_item *item=tx_front(&c->queue);
        if(!route_valid(s,c,item)){
            if(c->write_wait){c->dead=1;return;}
            tx_pop(&c->queue);s->queue_drops++;s->stale_drops++;
        }else{
            ERR_clear_error();r=SSL_write(c->ssl,item->wire,(int)item->length);
            if(r==(int)item->length) {
                if(item->route.source_generation){s->tx++;s->txbytes+=item->length-CENTRAL_WIRE_HEADER;c->tx_packets++;c->txbytes+=item->length-CENTRAL_WIRE_HEADER;}
                tx_pop(&c->queue);c->write_wait=0;
            }else if(r>0||!(c->write_wait=want(c->ssl,r))){c->dead=1;return;}
        }
    }
    if(c->write_wait)return;
    if((events&c->read_wait)||SSL_pending(c->ssl)) {
        ERR_clear_error();r=SSL_read(c->ssl,c->rx,sizeof(c->rx));
        if(r>0) {
            c->last=now_sec();c->read_wait=POLLIN;
            if(c->udp) {
                central_message m;
                if(!central_wire_datagram(c->rx,(size_t)r,&m)||!receive(&x,&m))c->dead=1;
            }else if(!central_wire_feed(&c->stream,c->rx,(size_t)r,receive,&x))c->dead=1;
        }else if(!(c->read_wait=want(c->ssl,r)))c->dead=1;
    }
}
static int listener(const central_server_config *cfg) {
    int fd=socket(AF_INET,SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0),one=1;
    struct sockaddr_in a={0};
    a.sin_family=AF_INET; a.sin_port=htons((uint16_t)cfg->port);
    if(fd<0)return -1;
    if(inet_pton(AF_INET,cfg->listen,&a.sin_addr)!=1||
       setsockopt(fd,SOL_SOCKET,SO_REUSEADDR,&one,sizeof(one))||
       bind(fd,(struct sockaddr *)&a,sizeof(a))||listen(fd,64)){close(fd);return -1;}
    return fd;
}
static void accept_one(server *s,int lfd) {
    size_t i,pending=0;int fd=accept4(lfd,NULL,NULL,SOCK_NONBLOCK|SOCK_CLOEXEC);
    if(fd<0)return;
    for(i=0;i<MAX_CLIENTS;i++)if(s->clients[i].fd>=0&&!s->clients[i].generation)pending++;
    if(pending>=64||!tcp_options(fd)){close(fd);return;}
    for(i=0;i<MAX_CLIENTS;i++)if(s->clients[i].fd<0)break;
    if(i==MAX_CLIENTS){close(fd);return;}
    client *c=&s->clients[i];
    c->ssl=SSL_new(s->cfg->tcp.ctx);
    if(!c->ssl||!SSL_set_fd(c->ssl,fd)){SSL_free(c->ssl);c->ssl=NULL;close(fd);return;}
    c->fd=fd;c->started=c->last=now_sec();c->hs_wait=POLLIN;
}
/* Linux connected UDP sockets sharing the listener port. Exact 4-tuples
 * demultiplex in the kernel; an unauthenticated new tuple must pass a cookie
 * exchange before consuming a per-peer socket. Never migrate an existing SSL. */
static int udp_socket(const central_server_config *cfg,const struct sockaddr_in *peer) {
    int fd=socket(AF_INET,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0),one=1;
    struct sockaddr_in a={0};
    a.sin_family=AF_INET; a.sin_port=htons((uint16_t)cfg->port);
    if(fd<0)return -1;
    if(inet_pton(AF_INET,cfg->listen,&a.sin_addr)!=1||
       setsockopt(fd,SOL_SOCKET,SO_REUSEADDR,&one,sizeof(one))||
       bind(fd,(struct sockaddr *)&a,sizeof(a))||
       (peer&&connect(fd,(const struct sockaddr *)peer,sizeof(*peer)))){close(fd);return -1;}
    return fd;
}
static void accept_udp(server *s,int lfd) {
    size_t i,slot=MAX_CLIENTS,pending=0,n=4;
    SSL *ssl=NULL;BIO_ADDR *addr=NULL;int fd=-1;
    struct sockaddr_in peer={0};
    peer.sin_family=AF_INET;
    for(i=0;i<MAX_CLIENTS;i++) {
        if(s->clients[i].fd<0){if(slot==MAX_CLIENTS)slot=i;}
        else if(!s->clients[i].generation)pending++;
    }
    /* Still process packets with a stateless cookie under capacity pressure;
     * drain the listener without allocating an authenticated session. */
    ssl=SSL_new(s->cfg->udp.ctx);addr=BIO_ADDR_new();
    if(!ssl||!addr||!setup_dtls(ssl,lfd,NULL))goto done;
    SSL_set_accept_state(ssl);
    ERR_clear_error();
    if(DTLSv1_listen(ssl,addr)<=0)goto done;
    if(slot==MAX_CLIENTS||pending>=64||BIO_ADDR_family(addr)!=AF_INET||
       !BIO_ADDR_rawaddress(addr,&peer.sin_addr,&n)||n!=4)goto done;
    peer.sin_port=BIO_ADDR_rawport(addr);
    /* Do not create a second connected socket for an existing tuple. */
    for(i=0;i<MAX_CLIENTS;i++)if(s->clients[i].fd>=0&&s->clients[i].udp) {
        struct sockaddr_in remote;socklen_t len=sizeof(remote);
        if(!getpeername(s->clients[i].fd,(struct sockaddr *)&remote,&len)&&
           remote.sin_port==peer.sin_port&&remote.sin_addr.s_addr==peer.sin_addr.s_addr)goto done;
    }
    fd=udp_socket(&s->cfg->config,&peer);
    if(fd<0||!setup_dtls(ssl,fd,&peer))goto done;
    client *c=&s->clients[slot];c->ssl=ssl;c->fd=fd;c->udp=1;
    c->started=c->last=now_sec();c->hs_wait=POLLOUT;
    ssl=NULL;fd=-1;
done:
    SSL_free(ssl);BIO_ADDR_free(addr);if(fd>=0)close(fd);
}
static int management_listener(const char *path) {
    struct sockaddr_un a;struct stat st;char dir[sizeof(a.sun_path)],*slash;
    int fd;
    if(!unix_address(path,&a)||path[0]!='/')return -1;
    strcpy(dir,path);slash=strrchr(dir,'/');*slash=0;
    if(lstat(dir,&st)||!S_ISDIR(st.st_mode)||st.st_uid!=geteuid()||(st.st_mode&077))return -1;
    fd=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_NONBLOCK|SOCK_CLOEXEC,0);
    if(fd<0)return -1;
    if(bind(fd,(struct sockaddr *)&a,sizeof(a))){close(fd);return -1;}
    if(chmod(path,0600)||listen(fd,8)){close(fd);unlink(path);return -1;}
    return fd;
}
static void management(server *s,int fd) {
    char cmd[128],out[200000];size_t used=0,i,online=0,udp=0;
    ssize_t n=recv(fd,cmd,sizeof(cmd)-1,MSG_TRUNC);
    if(n<=0||n>=(ssize_t)sizeof(cmd))return;
    cmd[n]=0;
    if(strlen(cmd)!=(size_t)n)return;
    for(i=0;i<s->cfg->authz->edge_count;i++) {
        client *c=find_client(s,s->sessions.live[i].channel);
        if(c){online++;if(c->udp)udp++;}
    }
#define APP(...) do { int k=snprintf(out+used,sizeof(out)-used,__VA_ARGS__); \
    if(k<0||(size_t)k>=sizeof(out)-used){goto send_output; } used+=(size_t)k; } while(0)
    if(!strcmp(cmd,"status")) {
        APP("running version=v3.0-central.2-dev uptime=%llu communities=%zu edges=%zu online=%zu tcp=%zu udp=%zu reload=%s\n",
            (unsigned long long)(now_sec()-s->start),s->cfg->authz->community_count,s->cfg->authz->edge_count,online,online-udp,udp,s->reload_ok?"ok":"failed");
    }else if(!strcmp(cmd,"reload")) {
        s->reload_ok=reload(s);APP("%s\n",s->reload_ok?"OK":"ERROR invalid candidate");
    }else if(!strcmp(cmd,"statistics")) {
        APP("rx_packets=%llu tx_packets=%llu rx_bytes=%llu tx_bytes=%llu authentication_failures=%llu queue_drops=%llu\n",
            (unsigned long long)s->rx,(unsigned long long)s->tx,(unsigned long long)s->rxbytes,
            (unsigned long long)s->txbytes,(unsigned long long)s->auth_fail,(unsigned long long)s->queue_drops);
        APP("invalid_sessions=%llu source_ip=%llu source_mac=%llu arp=%llu community=%llu destination=%llu policy=%llu malformed=%llu protocol=%llu replay=N/A transport_switches=%llu\n",
            (unsigned long long)s->drops[CENTRAL_DROP_SESSION],(unsigned long long)s->drops[CENTRAL_DROP_SOURCE_IP],
            (unsigned long long)s->drops[CENTRAL_DROP_SOURCE_MAC],(unsigned long long)s->drops[CENTRAL_DROP_ARP],
            (unsigned long long)s->drops[CENTRAL_DROP_COMMUNITY],(unsigned long long)s->drops[CENTRAL_DROP_DESTINATION],
            (unsigned long long)s->drops[CENTRAL_DROP_POLICY],(unsigned long long)s->drops[CENTRAL_DROP_STRUCTURE],
            (unsigned long long)s->drops[CENTRAL_DROP_PROTOCOL],(unsigned long long)s->transport_switches);
        APP("control_queue_drops=%llu data_queue_drops=%llu stale_queue_drops=%llu duplicate_rejections=%llu stale_replacements=%llu session_timeouts=%llu\n",
            (unsigned long long)s->control_drops,(unsigned long long)s->data_drops,(unsigned long long)s->stale_drops,
            (unsigned long long)s->duplicate_rejections,(unsigned long long)s->replacements,(unsigned long long)s->session_timeouts);
    }else if(!strcmp(cmd,"list")||!strncmp(cmd,"show ",5)||!strncmp(cmd,"disconnect ",11)) {
        int all=!strcmp(cmd,"list"),disc=!strncmp(cmd,"disconnect ",11),found=0;
        const char *id=all?cmd:cmd+(disc?11:5);
        for(i=0;i<s->cfg->authz->edge_count;i++) {
            central_binding *b=&s->cfg->authz->bindings[i];central_edge_auth *e=&s->cfg->authz->edges[i];
            client *c=find_client(s,s->sessions.live[i].channel);
            if(!all&&strcmp(id,e->id))continue;
            found=1;
            if(disc){if(c)close_client(s,c);APP("OK\n");break;}
            APP("%s %s %u.%u.%u.%u %02x:%02x:%02x:%02x:%02x:%02x %s %s\n",
                e->id,e->community_name,b->ip[0],b->ip[1],b->ip[2],b->ip[3],
                b->mac[0],b->mac[1],b->mac[2],b->mac[3],b->mac[4],b->mac[5],
                b->online?"online":"offline",c?(c->udp?"udp":"tcp"):"-");
            if(!all&&c) {
                struct sockaddr_in address;socklen_t len=sizeof(address);char remote[INET_ADDRSTRLEN]="N/A";
                unsigned port=0;
                if(!getpeername(c->fd,(struct sockaddr *)&address,&len)&&address.sin_family==AF_INET) {
                    (void)inet_ntop(AF_INET,&address.sin_addr,remote,sizeof(remote));port=ntohs(address.sin_port);
                }
                APP("remote=%s:%u connected_seconds=%llu last_activity_seconds=%llu rtt=N/A loss=N/A rx_packets=%llu tx_packets=%llu rx_bytes=%llu tx_bytes=%llu violations=%llu control_queue=%u data_queue=%u\n",
                     remote,port,(unsigned long long)(now_sec()-c->started),(unsigned long long)(now_sec()-c->last),
                     (unsigned long long)c->rx_packets,(unsigned long long)c->tx_packets,(unsigned long long)c->rxbytes,
                     (unsigned long long)c->txbytes,(unsigned long long)c->violations,c->queue.cn,c->queue.dn);
            }
        }
        if(!found&&!all)APP("ERROR unknown edge\n");
        if(!found&&all)APP("no configured edges\n");
    }else APP("ERROR unknown command\n");
send_output:
    if(used)(void)send(fd,out,used,MSG_NOSIGNAL);
#undef APP
}
int main(int argc,char **argv) {
    const char *path=NULL,*sock=CENTRAL_SOCKET,*reason;
    int lfd=-1,ufd=-1,mfd=-1,ctl=-1,rc=1;size_t i,line;uint64_t ctl_start=0;
    server *s;
    struct pollfd pf[MAX_CLIENTS+4];
    size_t map[MAX_CLIENTS];
    if(argc==2&&!strcmp(argv[1],"--version")){version();return 0;}
    for(int j=1;j<argc;j++) {
        if(!strcmp(argv[j],"--config")&&j+1<argc)path=argv[++j];
        else if(!strcmp(argv[j],"--socket")&&j+1<argc)sock=argv[++j];
        else {path=NULL;break;}
    }
    if(!path){fprintf(stderr,"usage: n2n-central-supernode --config FILE [--socket PATH]\n");return 1;}
    s=calloc(1,sizeof(*s));if(!s)return 1;
    for(i=0;i<MAX_CLIENTS;i++)s->clients[i].fd=-1;
    s->path=path;s->start=now_sec();s->reload_ok=1;
    s->cfg=central_server_load(path,&line,&reason);
    if(!s->cfg){fprintf(stderr,"startup rejected: %s (line %zu)\n",reason,line);goto done;}
    if(!central_sessions_init(&s->sessions,s->cfg->authz))goto done;
    if(s->cfg->config.allow_tcp){lfd=listener(&s->cfg->config);if(lfd<0){perror("TCP listener");goto done;}}
    if(s->cfg->config.allow_udp) {
        if(RAND_bytes(cookie_key,sizeof(cookie_key))!=1)goto done;
        cookie_policy(s->cfg);
        ufd=udp_socket(&s->cfg->config,NULL);if(ufd<0){perror("UDP listener");goto done;}
    }
    umask(077);mfd=management_listener(sock);if(mfd<0){fprintf(stderr,"management socket: private owned directory required; no existing socket\n");goto done;}
    signal(SIGPIPE,SIG_IGN);signal(SIGINT,sig);signal(SIGTERM,sig);signal(SIGHUP,sig);
    fprintf(stderr,"Central secure listeners ready\n");
    rc=0;
    while(!stopping) {
        int timeout=250;size_t nfds=4;
        if(reloading){reloading=0;s->reload_ok=reload(s);}
        pf[0]=(struct pollfd){lfd,POLLIN,0};pf[1]=(struct pollfd){mfd,ctl<0?POLLIN:0,0};
        pf[2]=(struct pollfd){ctl,POLLIN,0};pf[3]=(struct pollfd){ufd,POLLIN,0};
        for(i=0;i<MAX_CLIENTS;i++) {
            client *c=&s->clients[i];short e=0;
            if(c->fd>=0) {
                if(!c->ready)e=(short)c->hs_wait;
                else if(c->write_wait)e=(short)c->write_wait;
                else {e=(short)c->read_wait;if(tx_pending(&c->queue))e|=POLLOUT;if(SSL_pending(c->ssl))timeout=0;}
            }
            if(c->fd>=0){map[nfds-4]=i;pf[nfds++]=(struct pollfd){c->fd,e,0};}
        }
        if(poll(pf,(nfds_t)nfds,timeout)<0){if(errno==EINTR)continue;perror("runtime poll");rc=1;break;}
        /* Process existing clients before accepting or management mutation. */
        for(i=4;i<nfds;i++) {
            client *c=&s->clients[map[i-4]];uint64_t t=now_sec();
            if(c->fd<0)continue;
            if(c->dead||(!c->generation&&t-c->started>=(c->probe?75u:HANDSHAKE_TIMEOUT))) {close_client(s,c);continue;}
            if(c->generation&&t-c->last>=s->cfg->config.session_timeout) {
                s->session_timeouts++;close_client(s,c);continue;
            }
            service(s,c,pf[i].revents);
            if(c->dead)close_client(s,c);
        }
        if(ctl>=0&&(pf[2].revents||now_sec()-ctl_start>=2)) {
            if(pf[2].revents&POLLIN)management(s,ctl);
            close(ctl);ctl=-1;
        }
        if(ctl<0&&(pf[1].revents&POLLIN)) {
            struct ucred cred;socklen_t n=sizeof(cred);
            ctl=accept4(mfd,NULL,NULL,SOCK_NONBLOCK|SOCK_CLOEXEC);
            if(ctl>=0&&(getsockopt(ctl,SOL_SOCKET,SO_PEERCRED,&cred,&n)||
               (cred.uid!=geteuid()&&cred.uid!=0))){close(ctl);ctl=-1;}
            ctl_start=now_sec();
        }
        if(pf[0].revents&POLLIN)accept_one(s,lfd);
        if(pf[3].revents&POLLIN)accept_udp(s,ufd);
    }
done:
    if(ctl>=0)close(ctl);
    if(mfd>=0){close(mfd);unlink(sock);}
    if(lfd>=0)close(lfd);
    if(ufd>=0)close(ufd);
    OPENSSL_cleanse(cookie_key,sizeof(cookie_key));
    for(i=0;i<MAX_CLIENTS;i++)close_client(s,&s->clients[i]);
    central_server_candidate_free(s->cfg);free(s);return rc;
}
