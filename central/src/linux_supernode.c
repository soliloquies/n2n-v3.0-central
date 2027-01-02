/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "linux_runtime.h"
#include "linux_queue.h"
#include "linux_history.h"
#include "linux_p2p.h"
#include "central_host.h"
#include "central_update.h"
#define MAX_CLIENTS (CENTRAL_MAX_EDGES+64u)
#define HANDSHAKE_TIMEOUT 10u
typedef struct {
    int fd,ready,dead,hs_wait,read_wait,write_wait,udp,kind,probe;
    char edge_id[64],community[64],version[32];
    const char *reason;
    uint64_t last_violation;
    SSL *ssl;
    uint64_t started,last,generation,rx_packets,tx_packets,rxbytes,txbytes,violations;
    central_wire_stream stream;
    uint8_t rx[CENTRAL_WIRE_MAX+1];
    central_tx_queue queue;
    int p2p_capable,p2p_v2,p2p_v3;
    uint64_t hosts_at;
    struct sockaddr_in hosts[P2P_HOSTS];
    uint64_t p2p_challenge,p2p_challenge_at;
    struct sockaddr_in p2p_pending;
    uint8_t p2p_secret[32];
    uint64_t p2p_seq,p2p_seen;
    struct sockaddr_in p2p_endpoint;
    p2p_candidate candidates[P2P_CANDIDATES];
    unsigned platform;
    int host_capable,update_capable,update_tunnel;unsigned update_reason_code;central_host_info host;central_update_report update_report;uint64_t update_seen;
} client;
typedef struct {
    uint64_t id,gen[2],renew,expires,reported[2];
    uint8_t key[2][32];
    uint64_t metrics[2][4];int metrics_known[2];uint8_t path_kind[2];
    struct sockaddr_in endpoint[2];
} p2p_pair;
typedef struct {
    char id[64];int ever,udp,local;
    uint64_t registrations,reconnects,switches,disconnects;
    const char *last_reason;
    central_host_info host;
} observation;
typedef struct {
    central_update_job job;char state[24],report_version[32],members[32][64];unsigned count;uint64_t sent,created;int reviewed;
} native_task;
typedef struct {
    central_server_candidate *cfg;
    central_sessions sessions;
    client clients[MAX_CLIENTS];
    uint64_t drops[ CENTRAL_PROXY_ARP+1 ],queue_drops,control_drops,data_drops,stale_drops,duplicate_rejections,replacements,transport_switches,session_timeouts,auth_fail,rx,tx,rxbytes,txbytes,start;
    const char *path;
    int reload_ok,history_fd,history_enabled;pid_t history_child;
    uint64_t history_drops,last_sample,last_auth_event,last_queue_drop,last_history_drop;
    uint64_t p2p_challenges,p2p_verified,p2p_migrations,p2p_proof_rejected;
    observation obs[CENTRAL_MAX_EDGES];
    int p2p_fd;uint64_t p2p_next,p2p_tick_at;
    p2p_pair pairs[P2P_MAX_PAIRS];
    native_task updates[16];unsigned update_count;
    int update_dir,update_store_ok,update_repo;
    uint64_t update_bulk_second;unsigned update_bulk_count;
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
static observation *observe(server *s,const char *id) {
    size_t i;observation *empty=NULL;
    for(i=0;i<CENTRAL_MAX_EDGES;i++){
        if(!strcmp(s->obs[i].id,id))return &s->obs[i];
        if(!s->obs[i].id[0]&&!empty)empty=&s->obs[i];
    }
    if(empty)snprintf(empty->id,sizeof(empty->id),"%s",id);
    return empty;
}
static int is_planned(server *s,const char *id,time_t t) {
    if(!s->cfg)return 0;
    for(size_t i=0;i<s->cfg->authz->edge_count;i++)
        if(!strcmp(s->cfg->authz->edges[i].id,id))return planned_now(&s->cfg->authz->edges[i],t);
    return 0;
}
static void event(server *s,const char *kind,const client *c,const char *reason) {
    char row[HISTORY_ROW];time_t t=time(NULL);
    int n=snprintf(row,sizeof(row),"%lld E %s %s %s %s %llu %d %s\n",
        (long long)t,kind,c&&c->edge_id[0]?c->edge_id:"-",c&&c->community[0]?c->community:"-",
        c?(c->udp?"udp":"tcp"):"-",(unsigned long long)(c?c->generation:0),
        c&&c->edge_id[0]?is_planned(s,c->edge_id,t):0,reason);
    if(s->history_enabled&&n>0&&(size_t)n<sizeof(row)&&!history_emit(s->history_fd,row)){s->history_drops++;s->last_history_drop=now_sec();}
}
static void authentication_failure(server *s,client *c,const char *reason) {
    s->auth_fail++;
    if(now_sec()-s->last_auth_event>=10){event(s,"auth_failure",c,reason);s->last_auth_event=now_sec();}
}
static void close_client(server *s,client *c) {
    if(c->fd<0)return;
    if(c->generation&&c->edge_id[0]) {
        observation *o=observe(s,c->edge_id);
        if(o){o->disconnects++;o->last_reason=c->reason?c->reason:"unknown";}
        event(s,"disconnect",c,c->reason?c->reason:"unknown");
    }
    for(size_t i=0;i<P2P_MAX_PAIRS;i++)if(s->pairs[i].id&&
        (s->pairs[i].gen[0]==c->generation||s->pairs[i].gen[1]==c->generation))
        OPENSSL_cleanse(&s->pairs[i],sizeof(s->pairs[i]));
    central_sessions_disconnect(&s->sessions,c->generation);
    SSL_free(c->ssl);close(c->fd);OPENSSL_cleanse(c,sizeof(*c));c->fd=-1;
}
static client *find_client(server *s,SSL *ssl) {
    size_t i;
    for(i=0;i<MAX_CLIENTS;i++)if(s->clients[i].fd>=0&&s->clients[i].ssl==ssl&&!s->clients[i].dead)return &s->clients[i];
    return NULL;
}
static unsigned remote_endpoint(const client *c,char address[INET_ADDRSTRLEN]) {
    struct sockaddr_in a;socklen_t len=sizeof(a);
    strcpy(address,"N/A");
    if(c&&!getpeername(c->fd,(struct sockaddr *)&a,&len)&&a.sin_family==AF_INET) {
        (void)inet_ntop(AF_INET,&a.sin_addr,address,INET_ADDRSTRLEN);return ntohs(a.sin_port);
    }
    return 0;
}
static void sample_history(server *s) {
    uint64_t t=now_sec();time_t wall=time(NULL);char row[HISTORY_ROW];
    if(s->last_sample&&t-s->last_sample<60)return;
    s->last_sample=t;
    if(!s->history_enabled)return;
    if(s->history_child>0&&waitpid(s->history_child,NULL,WNOHANG)==s->history_child) {
        s->history_child=0;if(s->history_fd>=0)close(s->history_fd);s->history_fd=-1;
        s->history_drops++;s->last_history_drop=t;fprintf(stderr,"history writer stopped; relay continues\n");
    }
    for(size_t i=0;i<s->cfg->authz->edge_count;i++) {
        central_edge_auth *e=&s->cfg->authz->edges[i];client *c=find_client(s,s->sessions.live[i].channel);
        if(!s->cfg->authz->bindings[i].enabled)continue;
        observation *o=observe(s,e->id);
        int n=snprintf(row,sizeof(row),"%lld S %s %s %d %d %s %llu %llu %llu %llu %llu %llu %llu %d %d\n",
          (long long)wall,e->id,e->community_name,c!=NULL,planned_now(e,wall),c?(c->udp?"udp":"tcp"):"-",
          (unsigned long long)(c?c->generation:0),(unsigned long long)(c?t-c->started:0),
          (unsigned long long)(c?c->rx_packets:0),(unsigned long long)(c?c->tx_packets:0),
          (unsigned long long)(c?c->rxbytes:0),(unsigned long long)(c?c->txbytes:0),
          (unsigned long long)(c?c->violations:0),o?o->local:0,health_exempt(e,wall));
        if(s->history_enabled&&n>0&&(size_t)n<sizeof(row)&&!history_emit(s->history_fd,row)){s->history_drops++;s->last_history_drop=now_sec();}
    }
}
static int enqueue(server *s,client *c,const uint8_t *data,size_t len,const central_dispatch *route) {
    if(c&&tx_push(&c->queue,data,len,route))return 1;
    s->queue_drops++;s->last_queue_drop=now_sec();
    if(route)s->data_drops++;else s->control_drops++;
    return 0;
}
static client *p2p_by_generation(server *s,uint64_t generation,size_t *index) {
    if(!generation)return NULL;
    for(size_t i=0;i<s->cfg->authz->edge_count;i++)if(s->sessions.live[i].generation==generation) {
        *index=i;return find_client(s,s->sessions.live[i].channel);
    }
    return NULL;
}
static int p2p_eligible(server *s,client *c) {
    size_t i=0;
    if(!s->cfg->config.allow_p2p||!s->cfg->config.allow_edge_to_edge||s->p2p_fd<0||
       c->kind!=CENTRAL_ETHERNET||!c->generation||p2p_by_generation(s,c->generation,&i)!=c)return 0;
    central_authz *a=s->cfg->authz;
    return a->edges[i].allow_p2p&&a->communities[a->bindings[i].community-1].allow_p2p;
}
static void p2p_hello(server *s,client *c,int v2) {
    uint8_t payload[43],wire[CENTRAL_WIRE_MAX];
    if(!p2p_eligible(s,c)||c->queue.cn>=CENTRAL_CONTROL_SLOTS)return;
    if(!c->p2p_capable){
        if(RAND_bytes(c->p2p_secret,sizeof(c->p2p_secret))!=1)return;
        c->p2p_capable=1;c->p2p_v2=v2!=0;c->p2p_v3=v2==2;
    }
    p2p_put64(payload,c->generation);payload[8]=(uint8_t)(s->cfg->config.p2p_port>>8);
    payload[9]=(uint8_t)s->cfg->config.p2p_port;memcpy(payload+10,c->p2p_secret,32);
    payload[42]=3;
    size_t n=central_wire_encode(CENTRAL_MSG_P2P_HELLO,payload,c->p2p_v3?43:42,wire,sizeof(wire));
    (void)tx_push(&c->queue,wire,n,NULL);
    OPENSSL_cleanse(payload,sizeof(payload));OPENSSL_cleanse(wire,sizeof(wire));
}
static void p2p_rendezvous(server *s) {
    uint8_t packet[P2P_REG_SIZE+1];struct sockaddr_in from={0};socklen_t len=sizeof(from);size_t i=0;
    ssize_t n=recvfrom(s->p2p_fd,packet,sizeof(packet),0,(struct sockaddr*)&from,&len);
    if(n!=P2P_REG_SIZE||!p2p_endpoint_valid(&from))return;
    client *c=p2p_by_generation(s,p2p_get64(packet+4),&i);
    if(!c||!c->p2p_capable||!p2p_eligible(s,c))return;
    if(c->p2p_v2){
        uint64_t t=now_sec();
        if(p2p_proof_valid(packet,(size_t)n,"N2PA",c->generation,c->p2p_secret)){
            if(!c->p2p_challenge||t-c->p2p_challenge_at>5||
               p2p_get64(packet+12)!=c->p2p_challenge||
               !p2p_endpoint_equal(&from,&c->p2p_pending)){s->p2p_proof_rejected++;return;}
            c->p2p_challenge=0;p2p_remember(c->candidates,&from,t);s->p2p_verified++;
            int initial=!c->p2p_seen,changed=!initial&&!p2p_endpoint_equal(&c->p2p_endpoint,&from);
            if(p2p_select_verified(&c->p2p_endpoint,&c->p2p_seen,&from,t)){
                if(initial)event(s,"p2p",c,"registered");
                if(changed){s->p2p_migrations++;event(s,"p2p",c,"endpoint_revalidated");}
            }
            return;
        }
        if(!p2p_proof_valid(packet,(size_t)n,"N2P2",c->generation,c->p2p_secret)||
           p2p_get64(packet+12)<=c->p2p_seq){s->p2p_proof_rejected++;return;}
        /* At most one challenge per second per authenticated session. */
        if(c->p2p_challenge_at&&t-c->p2p_challenge_at<1)return;
        c->p2p_seq=p2p_get64(packet+12);
        uint64_t challenge=0;
        if(RAND_bytes((uint8_t*)&challenge,sizeof(challenge))!=1||!challenge)return;
        c->p2p_pending=from;c->p2p_challenge=challenge;c->p2p_challenge_at=t;
        if(p2p_proof(packet,"N2PC",c->generation,challenge,c->p2p_secret)&&
           sendto(s->p2p_fd,packet,P2P_REG_SIZE,MSG_DONTWAIT,(struct sockaddr*)&from,len)==P2P_REG_SIZE)s->p2p_challenges++;
        return;
    }
    struct sockaddr_in control={0};socklen_t control_len=sizeof(control);
    /* Legacy clients retain strict source-IP matching. */
    if(getpeername(c->fd,(struct sockaddr*)&control,&control_len)||
       control.sin_family!=AF_INET||control.sin_addr.s_addr!=from.sin_addr.s_addr||
       !p2p_register_valid(packet,(size_t)n,c->generation,c->p2p_seq,c->p2p_secret))return;
    c->p2p_seq=p2p_get64(packet+12);c->p2p_seen=now_sec();c->p2p_endpoint=from;
    p2p_remember(c->candidates,&from,c->p2p_seen);
}
static int p2p_live_pair(server *s,p2p_pair *p,client *c[2],size_t i[2]) {
    uint64_t t=now_sec();
    for(unsigned j=0;j<2;j++){
        c[j]=p2p_by_generation(s,p->gen[j],&i[j]);
        if(!c[j]||!c[j]->p2p_capable||!c[j]->p2p_seen||t-c[j]->p2p_seen> P2P_LEASE||t-c[j]->last>P2P_LEASE)return 0;
    }
    int multi=c[0]->p2p_v3&&c[1]->p2p_v3;
    if(!multi&&(!p2p_endpoint_equal(&c[0]->p2p_endpoint,&p->endpoint[0])||
       !p2p_endpoint_equal(&c[1]->p2p_endpoint,&p->endpoint[1])||
       !p2p_endpoint_scope_compatible(&p->endpoint[0],&p->endpoint[1])))return 0;
    return p2p_pair_allowed(s->cfg->authz,i[0],i[1],s->cfg->config.allow_p2p,s->cfg->config.allow_edge_to_edge);
}
static int p2p_grant(server *s,p2p_pair *p,client *c[2],size_t i[2]) {
    uint8_t payload[P2P_GRANT3],wire[CENTRAL_WIRE_MAX];uint64_t expiry=(uint64_t)time(NULL)+P2P_LEASE;
    if(c[0]->queue.cn>=CENTRAL_CONTROL_SLOTS||c[1]->queue.cn>=CENTRAL_CONTROL_SLOTS)return 0;
    for(unsigned j=0;j<2;j++){
        unsigned k=1-j;central_binding *b=&s->cfg->authz->bindings[i[k]];
        p2p_put64(payload,p->id);p2p_put64(payload+8,expiry);
        memcpy(payload+16,b->ip,4);memcpy(payload+20,b->mac,6);
        int multi=c[0]->p2p_v3&&c[1]->p2p_v3;
        p2p_put_endpoint(payload+26,multi?&c[k]->p2p_endpoint:&p->endpoint[k]);
        memcpy(payload+32,p->key[j],32);memcpy(payload+64,p->key[k],32);
        memset(payload+96,0,P2P_GRANT3-96);
        if(multi){
            uint64_t now=now_sec();
            /* Private interface reports are unverified hints, shared only within
             * an already authorized pair. Edge filters to its connected subnets. */
            for(size_t h=0;h<P2P_HOSTS;h++)if(c[k]->hosts_at&&now-c[k]->hosts_at<=P2P_LEASE&&p2p_private(&c[k]->hosts[h])){
                uint8_t *v=payload+96+h*7;v[0]=1;p2p_put_endpoint(v+1,&c[k]->hosts[h]);
            }
            for(size_t h=0;h<P2P_CANDIDATES;h++){
                p2p_candidate *pc=&c[k]->candidates[h];
                if(pc->verified&&now-pc->verified<=P2P_LEASE&&p2p_endpoint_scope_compatible(&c[j]->p2p_endpoint,&pc->endpoint)){
                    uint8_t *v=payload+96+(P2P_HOSTS+h)*7;v[0]=2;p2p_put_endpoint(v+1,&pc->endpoint);
                }
            }
        }
        size_t n=central_wire_encode(CENTRAL_MSG_P2P_GRANT,payload,multi?P2P_GRANT3:96,wire,sizeof(wire));
        (void)tx_push(&c[j]->queue,wire,n,NULL);
    }
    OPENSSL_cleanse(payload,sizeof(payload));OPENSSL_cleanse(wire,sizeof(wire));
    p->renew=now_sec()+P2P_REFRESH;p->expires=expiry;return 1;
}
static void p2p_offer(server *s,client *a,client *b,const central_guard_decision *d,const uint8_t *frame,size_t n) {
    p2p_pair *p=NULL;client *c[2]={a,b};size_t i[2];
    if(!a||!b||!p2p_eligible(s,a)||!p2p_eligible(s,b)||!a->p2p_seen||!b->p2p_seen)return;
    if(!p2p_by_generation(s,a->generation,&i[0])||!p2p_by_generation(s,b->generation,&i[1])||
       d->target!=i[1]||!p2p_pair_allowed(s->cfg->authz,i[0],i[1],s->cfg->config.allow_p2p,s->cfg->config.allow_edge_to_edge)||
       !p2p_frame(&s->cfg->authz->bindings[i[0]],&s->cfg->authz->bindings[i[1]],frame,n))return;
    for(size_t j=0;j<P2P_MAX_PAIRS;j++){
        p2p_pair *q=&s->pairs[j];
        if(q->id&&((q->gen[0]==a->generation&&q->gen[1]==b->generation)||
           (q->gen[1]==a->generation&&q->gen[0]==b->generation)))return;
        if(!q->id&&!p)p=q;
    }
    if(!p||s->p2p_next==UINT64_MAX)return;
    if(RAND_bytes((unsigned char*)p->key,sizeof(p->key))!=1){OPENSSL_cleanse(p,sizeof(*p));return;}
    p->id=++s->p2p_next;p->gen[0]=a->generation;p->gen[1]=b->generation;
    p->endpoint[0]=a->p2p_endpoint;p->endpoint[1]=b->p2p_endpoint;
    if(!p2p_live_pair(s,p,c,i)||!p2p_grant(s,p,c,i))OPENSSL_cleanse(p,sizeof(*p));
}
static void p2p_tick(server *s) {
    uint64_t t=now_sec();
    if(t==s->p2p_tick_at)return;
    s->p2p_tick_at=t;
    for(size_t j=0;j<P2P_MAX_PAIRS;j++){
        p2p_pair *p=&s->pairs[j];client *c[2];size_t i[2];
        if(!p->id)continue;
        if(!p2p_live_pair(s,p,c,i)||(uint64_t)time(NULL)>=p->expires){OPENSSL_cleanse(p,sizeof(*p));continue;}
        if(t>=p->renew)(void)p2p_grant(s,p,c,i);
    }
}
static int route_valid(server *s,client *c,const central_tx_item *item) {
    return !item->route.source_generation||(s->cfg->config.allow_edge_to_edge&&
        central_sessions_target(&s->sessions,&item->route)==c->ssl);
}
/* A single active host transaction. IDs are self-reported correlation
 * hints; the job is delivered only to authenticated member identities captured
 * at scheduling time. No remote commands, paths or URLs are accepted. */
static int native_member(const native_task *t,const client *c){
    if(!c||strcmp(t->job.host,c->host.host)||strcmp(t->job.installation,c->host.installation))return 0;
    for(unsigned i=0;i<t->count;i++)if(!strcmp(t->members[i],c->edge_id))return 1;
    return 0;
}
static int native_blocked(const native_task *t){
    return t->job.id[0]&&strcmp(t->state,"succeeded")&&!t->reviewed;
}
static native_task *native_latest(server *s){return s->update_count?&s->updates[(s->update_count-1)%16]:NULL;}
/* This private, local-only snapshot is versioned and atomically replaced.
 * No task can be sent before its membership and authorization are durable. */
typedef struct {char magic[8];unsigned count;native_task tasks[16];} native_snapshot;
static int native_saved_task(const native_task *t){
    if(!central_update_job_valid(&t->job)||!t->count||t->count>32||
       t->count!=(unsigned)atoi(t->job.members)||
       !memchr(t->state,0,sizeof(t->state))||!memchr(t->report_version,0,sizeof(t->report_version))||
       (t->report_version[0]&&!update_version(t->report_version))||
       (t->reviewed!=0&&t->reviewed!=1))return 0;
    if(strcmp(t->state,"unknown")&&strcmp(t->state,"queued")&&strcmp(t->state,"downloading")&&
       strcmp(t->state,"installing")&&strcmp(t->state,"confirming")&&!central_update_terminal(t->state))return 0;
    for(unsigned i=0;i<t->count;i++){
        if(!host_field(t->members[i],sizeof(t->members[i]),0)||!t->members[i][0])return 0;
        for(unsigned j=0;j<i;j++)if(!strcmp(t->members[i],t->members[j]))return 0;
    }
    return 1;
}
static int native_persist(server *s){
    if(!s->update_store_ok||s->update_dir<0)return 0;
    native_snapshot snap={0};memcpy(snap.magic,"N2TASK01",8);snap.count=s->update_count;
    memcpy(snap.tasks,s->updates,sizeof(snap.tasks));
    char tmp[96];uint8_t rnd[8];
    if(RAND_bytes(rnd,sizeof(rnd))!=1)goto fail;
    snprintf(tmp,sizeof(tmp),".native-tasks-%ld-%016llx",(long)getpid(),(unsigned long long)p2p_get64(rnd));
    int fd=openat(s->update_dir,tmp,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    if(fd<0)goto fail;
    size_t used=0;while(used<sizeof(snap)){
        ssize_t n=write(fd,(char*)&snap+used,sizeof(snap)-used);
        if(n<0&&errno==EINTR)continue;
        if(n<=0)break;
        used+=(size_t)n;
    }
    int ok=used==sizeof(snap)&&!fsync(fd);if(close(fd))ok=0;
    if(ok)ok=!renameat(s->update_dir,tmp,s->update_dir,"native-tasks.v1");
    if(ok)ok=!fsync(s->update_dir);
    if(!ok){(void)unlinkat(s->update_dir,tmp,0);goto fail;}
    return 1;
fail:
    s->update_store_ok=0;fprintf(stderr,"native upgrade store unavailable; dispatch disabled; relay continues\n");return 0;
}
static int native_load(server *s,const char *path){
    s->update_dir=history_dir(path,0);
    if(s->update_dir<0)return 0;
    int fd=openat(s->update_dir,"native-tasks.v1",O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
    if(fd<0){if(errno==ENOENT){s->update_store_ok=1;return native_persist(s);}return 0;}
    struct stat st;native_snapshot snap={0};size_t used=0;
    int ok=!fstat(fd,&st)&&S_ISREG(st.st_mode)&&st.st_uid==geteuid()&&st.st_nlink==1&&!(st.st_mode&077)&&st.st_size==(off_t)sizeof(snap);
    while(ok&&used<sizeof(snap)){
        ssize_t n=read(fd,(char*)&snap+used,sizeof(snap)-used);
        if(n<0&&errno==EINTR)continue;
        if(n<=0){ok=0;break;}
        used+=(size_t)n;
    }
    close(fd);
    if(!ok||memcmp(snap.magic,"N2TASK01",8)||snap.count>UINT_MAX-16)return 0;
    unsigned count=snap.count<16?snap.count:16;
    for(unsigned i=0;i<count;i++)if(!native_saved_task(&snap.tasks[(snap.count-count+i)%16]))return 0;
    s->update_count=snap.count;memcpy(s->updates,snap.tasks,sizeof(s->updates));s->update_store_ok=1;
    native_task *t=native_latest(s);
    /* Never replay an ambiguous queued/active task after restart. Accept
     * authenticated matching reports for reconciliation, or operator review. */
    if(t&&!central_update_terminal(t->state)&&!t->reviewed){
        strcpy(t->state,"unknown");t->created=now_sec();t->sent=0;
        return native_persist(s);
    }
    return 1;
}
#define NATIVE_REPO_DEFAULT "/var/lib/n2n-central/native-releases"
/* Repository and each child are service-owned, immutable by group/world.
 * All names are derived from a scheduled job, never supplied by the peer. */
static int native_repo_dir(int parent,const char *name){
    int fd=openat(parent,name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    struct stat st;if(fd<0)return -1;
    if(fstat(fd,&st)||st.st_uid!=geteuid()||(st.st_mode&022)){close(fd);return -1;}return fd;
}
static const char *native_platform(const central_host_info *h){
    if(!strcmp(h->distribution,"debian")&&!strcmp(h->kind,"deb")){
        if(!strcmp(h->release,"11"))return "debian-11-amd64-deb";
        if(!strcmp(h->release,"12"))return "debian-12-amd64-deb";
    }
    if(!strcmp(h->distribution,"centos")&&!strcmp(h->release,"7")&&!strcmp(h->kind,"rpm"))return "centos-7-amd64-rpm";
    return NULL;
}
static int native_open_file(server *s,const central_update_job *j,const central_host_info *h,unsigned index,uint32_t *size){
    const char *names[]={"package.pkg","package.manifest","package.sig"},*platform=native_platform(h);
    if(s->update_repo<0||!platform||!central_update_job_valid(j)||index>=UPDATE_FILE_COUNT)return -1;
    int p=native_repo_dir(s->update_repo,platform);if(p<0)return -1;
    int v=native_repo_dir(p,index<3?j->from:j->target);close(p);if(v<0)return -1;
    int fd=openat(v,names[index%3],O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);close(v);
    if(fd<0)return -1;
    struct stat st;
    if(fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_uid!=geteuid()||st.st_nlink!=1||(st.st_mode&022)||st.st_size<=0||st.st_size>update_file_limit(index)){close(fd);return -1;}
    *size=(uint32_t)st.st_size;return fd;
}
static int native_available(server *s,const central_update_job *j,const central_host_info *h){
    for(unsigned i=0;i<UPDATE_FILE_COUNT;i++){uint32_t size;int fd=native_open_file(s,j,h,i,&size);if(fd<0)return 0;close(fd);}return 1;
}
static int native_tunnel_job(const central_update_job *j){
    return atoi(j->from+strlen("v3.0-central.3-dev."))>=8;
}
static void native_chunk(server *s,client *c,const uint8_t *req){
    native_task *t=native_latest(s);
    if(!s->update_store_ok||!t||!c->update_tunnel||!native_tunnel_job(&t->job)||
       strcmp(t->job.id,(const char*)req)||!native_member(t,c)||strcmp(c->host.boot,t->job.boot)||
       strcmp(c->version,t->job.from)||t->reviewed||(!strcmp(t->state,"unknown"))||
       (strcmp(t->state,"queued")&&strcmp(t->state,"downloading"))||
       (long long)time(NULL)>atoll(t->job.expires)||c->queue.bn>=CENTRAL_BULK_SLOTS||
       c->queue.dn||!update_request_valid(req))return;
    uint64_t now=now_sec();
    if(s->update_bulk_second!=now){s->update_bulk_second=now;s->update_bulk_count=0;}
    if(s->update_bulk_count>=256)return; /* 256 KiB/s global, relay priority. */
    uint32_t total,offset=update_u32(req+34);
    int fd=native_open_file(s,&t->job,&c->host,req[33],&total);
    if(fd<0)return;
    if(offset>=total){close(fd);return;}
    uint8_t payload[UPDATE_CHUNK_HEADER+UPDATE_CHUNK],wire[CENTRAL_WIRE_MAX];
    size_t len=total-offset<UPDATE_CHUNK?total-offset:UPDATE_CHUNK;
    ssize_t got=pread(fd,payload+UPDATE_CHUNK_HEADER,len,offset);close(fd);
    if(got!=(ssize_t)len)return;
    memcpy(payload,req,UPDATE_REQ_SIZE);update_put32(payload+38,total);
    size_t n=central_wire_encode(CENTRAL_MSG_UPDATE_CHUNK,payload,len+UPDATE_CHUNK_HEADER,wire,sizeof(wire));
    if(n&&tx_push(&c->queue,wire,n,NULL))s->update_bulk_count++;
}
static int native_schedule(server *s,const char *host,const char *installation,const char *target,char result[128]){
    native_task *prior=native_latest(s),t={0};central_host_info first={0};
    if(!s->update_store_ok||s->update_count>=UINT_MAX-16||(prior&&native_blocked(prior)))return 0;
    if(!update_id(host)||!update_id(installation)||!update_version(target)||atoi(target+strlen("v3.0-central.3-dev."))<7)return 0;
    for(size_t i=0;i<s->cfg->authz->edge_count;i++){
        central_edge_auth *edge=&s->cfg->authz->edges[i];
        client *c=find_client(s,s->sessions.live[i].channel);
        observation *o=observe(s,edge->id);
        const central_host_info *h=c?&c->host:o?&o->host:NULL;
        if(!h||strcmp(h->host,host))continue;
        /* Reject known duplicate boot IDs and other installations on the same
           host: the official package owns all four binaries. */
        if(strcmp(h->installation,installation)||!c||!c->update_capable||!c->update_seen||now_sec()-c->update_seen>20||
           !update_id(h->boot)||!update_version(c->version)||c->platform!=1||
           (c->update_report.id[0]&&!central_update_terminal(c->update_report.state))||t.count>=32)return 0;
        if(!((!strcmp(h->distribution,"debian")&&(!strcmp(h->release,"11")||!strcmp(h->release,"12"))&&!strcmp(h->kind,"deb"))||
             (!strcmp(h->distribution,"centos")&&!strcmp(h->release,"7")&&!strcmp(h->kind,"rpm"))))return 0;
        if(!t.count){first=*h;strcpy(t.job.boot,h->boot);strcpy(t.job.from,c->version);}
        if(strcmp(first.distribution,h->distribution)||strcmp(first.release,h->release)||strcmp(first.kind,h->kind))return 0;
        if((atoi(c->version+strlen("v3.0-central.3-dev."))>=8&&!c->update_tunnel)||strcmp(t.job.boot,h->boot)||strcmp(t.job.from,c->version)||atoi(target+strlen("v3.0-central.3-dev."))<=atoi(c->version+strlen("v3.0-central.3-dev.")))return 0;
        strcpy(t.members[t.count++],edge->id);
    }
    if(!t.count)return 0;
    uint8_t random[16];if(RAND_bytes(random,sizeof(random))!=1)return 0;
    for(unsigned i=0;i<16;i++)snprintf(t.job.id+2*i,3,"%02x",random[i]);
    strcpy(t.job.host,host);strcpy(t.job.installation,installation);strcpy(t.job.target,target);
    snprintf(t.job.expires,sizeof(t.job.expires),"%llu",(unsigned long long)time(NULL)+(native_tunnel_job(&t.job)?UPDATE_TUNNEL_EXPIRY:900));
    snprintf(t.job.members,sizeof(t.job.members),"%u",t.count);
    if(!central_update_job_valid(&t.job)||(native_tunnel_job(&t.job)&&!native_available(s,&t.job,&first)))return 0;
    strcpy(t.state,"queued");t.created=now_sec();s->updates[s->update_count++%16]=t;
    if(!native_persist(s))return 0;
    snprintf(result,128,"OK job=%s members=%u",t.job.id,t.count);return 1;
}
static void native_tick(server *s){
    native_task *t=native_latest(s);if(!s->update_store_ok||!t||central_update_terminal(t->state)||!strcmp(t->state,"unknown"))return;
    if(now_sec()-t->created>(native_tunnel_job(&t->job)?UPDATE_TUNNEL_EXPIRY+2400:2400)){strcpy(t->state,"unknown");(void)native_persist(s);return;}
    if(strcmp(t->state,"queued")&&(!native_tunnel_job(&t->job)||strcmp(t->state,"downloading")))return;
    if((long long)time(NULL)>atoll(t->job.expires)){strcpy(t->state,"unknown");(void)native_persist(s);return;}
    if(t->sent&&now_sec()-t->sent<5)return;
    for(size_t i=0;i<MAX_CLIENTS;i++){
        client *c=&s->clients[i];
        if(c->fd<0||!c->generation||c->dead||!c->update_capable||!c->update_seen||now_sec()-c->update_seen>20||!native_member(t,c)||strcmp(c->host.boot,t->job.boot)||strcmp(c->version,t->job.from)||
           (native_tunnel_job(&t->job)&&!c->update_tunnel))continue;
        uint8_t wire[CENTRAL_WIRE_MAX];size_t n=central_wire_encode(CENTRAL_MSG_UPDATE_JOB,(const uint8_t *)&t->job,sizeof(t->job),wire,sizeof(wire));
        if(n&&c->queue.cn<CENTRAL_CONTROL_SLOTS&&enqueue(s,c,wire,n,NULL))t->sent=now_sec();
        break;
    }
}
static void native_report(server *s,client *c,const central_update_report *r){
    c->update_report=*r;c->update_seen=now_sec();
    native_task *t=native_latest(s);
    if(!t||strcmp(t->job.id,r->id)||!native_member(t,c)||central_update_terminal(t->state)||t->reviewed)return;
    if(!strcmp(t->state,"unknown")&&!central_update_terminal(r->state))return;
    if((!strcmp(t->state,"installing")||!strcmp(t->state,"confirming"))&&
       (!strcmp(r->state,"queued")||!strcmp(r->state,"downloading")))return;
    if(!strcmp(r->state,"succeeded")){
        if(strcmp(r->version,t->job.target))return;
        for(unsigned i=0;i<t->count;i++){
            int found=0;for(size_t k=0;k<MAX_CLIENTS;k++){
                client *p=&s->clients[k];
                if(p->fd>=0&&p->generation&&!p->dead&&!strcmp(p->edge_id,t->members[i])&&native_member(t,p)&&!strcmp(p->version,t->job.target)){found=1;break;}
            }
            if(!found){if(strcmp(t->state,"confirming")){strcpy(t->state,"confirming");(void)native_persist(s);}return;}
        }
    }
    if(!strcmp(r->state,"rolled-back")&&strcmp(r->version,t->job.from))return;
    if(!strcmp(r->state,"queued")&&strcmp(t->state,"queued"))return;
    if(strcmp(t->state,r->state)||strcmp(t->report_version,r->version)){
        strcpy(t->state,r->state);memset(t->report_version,0,sizeof(t->report_version));strcpy(t->report_version,r->version);
        (void)native_persist(s);
    }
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
                if(now_sec()-old->last<30){s->duplicate_rejections++;
                    if(now_sec()-s->last_auth_event>=10){event(s,"duplicate",old,"healthy_session");s->last_auth_event=now_sec();}
                    return 0;}
                expected=old->generation;
            }
        }
        c->generation=central_sessions_admit_replacing(&s->sessions,policy(s,c),c->ssl,
                       m->payload[0]?CENTRAL_IPV4:CENTRAL_ETHERNET,expected);
        if(!c->generation){authentication_failure(s,c,"registration_denied");return 0;}
        snprintf(c->edge_id,sizeof(c->edge_id),"%s",s->cfg->authz->edges[index].id);
        snprintf(c->community,sizeof(c->community),"%s",s->cfg->authz->edges[index].community_name);
        observation *o=observe(s,c->edge_id);
        if(o){
            if(o->ever){o->reconnects++;event(s,"reconnect",c,"authenticated_registration");
                if(o->udp!=c->udp){s->transport_switches++;o->switches++;event(s,"switch",c,"transport_changed");}}
            char address[INET_ADDRSTRLEN];(void)remote_endpoint(c,address);
            memset(&o->host,0,sizeof(o->host));
            o->local=!strncmp(address,"127.",4);o->ever=1;o->udp=c->udp;o->registrations++;
        }else if(old&&old->udp!=c->udp)s->transport_switches++;
        event(s,"registration",c,"authenticated");
        if(old){s->replacements++;old->reason="stale_replaced";event(s,"replacement",c,"stale_session");old->dead=1;}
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
        if(!memcmp(m->payload,host_cap,8))c->host_capable=1;
        if(c->host_capable&&!memcmp(m->payload,update_tunnel_cap,8)){c->update_capable=1;c->update_tunnel=1;c->update_seen=now_sec();c->update_reason_code=0;}
        if(c->host_capable&&!memcmp(m->payload,update_cap,8)){c->update_capable=1;c->update_seen=now_sec();c->update_reason_code=0;}
        if(c->host_capable&&!memcmp(m->payload,UPDATE_DIAG_PREFIX,7)&&m->payload[7]>0&&m->payload[7]<=8){
            c->update_capable=0;c->update_tunnel=0;c->update_seen=now_sec();c->update_reason_code=m->payload[7];
        }
        n=central_wire_encode(CENTRAL_MSG_PONG,!memcmp(m->payload,host_cap,8)?host_ack:c->update_tunnel&&!memcmp(m->payload,update_tunnel_cap,8)?update_tunnel_ack:c->update_capable&&!memcmp(m->payload,update_cap,8)?update_ack:m->payload,m->length,buf,sizeof(buf));
        (void)enqueue(s,c,buf,n,NULL);
        if(!memcmp(m->payload,p2p_cap3,8))p2p_hello(s,c,2);
        else if(!memcmp(m->payload,p2p_cap2,8))p2p_hello(s,c,1);
        else if(!memcmp(m->payload,p2p_cap,8))p2p_hello(s,c,0);
        if(!memcmp(m->payload,"N2V",3)&&m->payload[3]<=99&&m->payload[4]<=99&&m->payload[5]<=99&&m->payload[6]<=99&&m->payload[7]<=99){
            snprintf(c->version,sizeof(c->version),"v%u.%u-central.%u-dev.%u",m->payload[3],m->payload[4],m->payload[5],m->payload[6]);
            c->platform=m->payload[7];
        }
        return 1;
    }
    if(m->type==CENTRAL_MSG_HOST_INFO&&c->host_capable){memcpy(&c->host,m->payload,sizeof(c->host));observation *o=observe(s,c->edge_id);if(o)o->host=c->host;return 1;}
    if(m->type==CENTRAL_MSG_UPDATE_REQUEST){native_chunk(s,c,m->payload);return 1;}
    if(m->type==CENTRAL_MSG_UPDATE_REPORT&&c->update_capable){central_update_report r;memcpy(&r,m->payload,sizeof(r));native_report(s,c,&r);return 1;}
    if(m->type==CENTRAL_MSG_P2P_HOSTS&&c->p2p_v3&&p2p_eligible(s,c)){
        uint64_t now=now_sec();
        if(c->hosts_at&&now-c->hosts_at<1)return 1;
        c->hosts_at=now;
        for(size_t h=0;h<P2P_HOSTS;h++){
            p2p_get_endpoint(&c->hosts[h],m->payload+6*h);
            if(!p2p_private(&c->hosts[h]))memset(&c->hosts[h],0,sizeof(c->hosts[h]));
        }
        return 1;
    }
    if(m->type==CENTRAL_MSG_P2P_STATUS&&c->p2p_capable) {
        uint64_t id=p2p_get64(m->payload);
        for(size_t j=0;j<P2P_MAX_PAIRS;j++)if(s->pairs[j].id==id)
            for(unsigned k=0;k<2;k++)if(s->pairs[j].gen[k]==c->generation){
                s->pairs[j].reported[k]=m->payload[8]==1?now_sec():0;
                if(c->p2p_v2&&m->length>=41){
                    s->pairs[j].path_kind[k]=m->length==42&&c->p2p_v3&&m->payload[41]<=3?m->payload[41]:0;
                    for(size_t z=0;z<4;z++)s->pairs[j].metrics[k][z]=p2p_get64(m->payload+9+8*z);
                    s->pairs[j].metrics_known[k]=1;
                }
            }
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
            if(r==CENTRAL_FORWARD_IPV4)p2p_offer(s,c,target,&f.route.packet,m->payload,m->length);
        }else {s->drops[r]++;c->violations++;
            if(now_sec()-c->last_violation>=60){event(s,"violation",c,
                r==CENTRAL_DROP_SOURCE_IP?"source_ip":r==CENTRAL_DROP_DESTINATION?"destination":
                r==CENTRAL_DROP_POLICY?"policy":r==CENTRAL_DROP_SOURCE_MAC?"source_mac":"guard_rejection");
                c->last_violation=now_sec();}
        }
        return 1;
    }
    return 0;
}
static int reload(server *s,int preview,char *report,size_t cap) {
    size_t line,n,i;SSL *revoked[CENTRAL_MAX_EDGES];
    const char *reason;
    central_server_candidate *next=central_server_load(s->path,&line,&reason),*old=s->cfg;
    if(!next){if(!preview)event(s,"reload",NULL,"rejected");fprintf(stderr,"reload rejected: %s (line %zu)\n",reason,line);return 0;}
    if(strcmp(next->config.listen,old->config.listen)||next->config.port!=old->config.port||
       next->config.allow_p2p!=old->config.allow_p2p||next->config.p2p_port!=old->config.p2p_port||
       next->config.history_days!=old->config.history_days||next->config.allow_tcp!=old->config.allow_tcp||next->config.allow_udp!=old->config.allow_udp||
       X509_cmp(next->identity.cert,old->identity.cert)) {
        fprintf(stderr,"reload rejected: listener/identity changes require restart\n");goto fail;
    }
    if(preview){
        size_t retained=0,revoked_count=0,added=0;
        for(i=0;i<old->authz->edge_count;i++){
            size_t j;
            for(j=0;j<next->authz->edge_count;j++)
                if(central_authz_unchanged(old->authz,i,next->authz,j))break;
            if(j<next->authz->edge_count&&next->config.allow_edge_to_edge==old->config.allow_edge_to_edge)retained++;
            else revoked_count++;
        }
        for(i=0;i<next->authz->edge_count;i++){
            size_t j;for(j=0;j<old->authz->edge_count;j++)
                if(!strcmp(next->authz->edges[i].id,old->authz->edges[j].id))break;
            if(j==old->authz->edge_count)added++;
        }
        snprintf(report,cap,"OK retained_authorizations=%zu changed_or_removed=%zu added_edges=%zu\n",retained,revoked_count,added);
        central_server_candidate_free(next);return 1;
    }
    cookie_policy(next);
    if(!central_sessions_reload(&s->sessions,next->authz,next->tcp.ctx?&next->tcp:&next->udp,revoked,CENTRAL_MAX_EDGES,&n))goto fail;
    for(i=0;i<MAX_CLIENTS;i++) {
        client *c=&s->clients[i];size_t j;
        if(c->fd<0)continue;
        if(!c->generation) {close_client(s,c);continue;}
        /* Global relay policy affects every direct grant. Per-community
         * ACL/route changes are already revoked by central_sessions_reload. */
        if(c->p2p_capable&&next->config.allow_edge_to_edge!=old->config.allow_edge_to_edge){
            c->reason="p2p_policy_reload";close_client(s,c);continue;
        }
        for(j=0;j<n;j++)if(c->ssl==revoked[j]){c->reason="configuration_revoked";close_client(s,c);break;}
        if(c->fd>=0&&c->write_wait) {
            central_tx_item *item=tx_front(&c->queue);
            if(item&&item->route.source_generation&&(!next->config.allow_edge_to_edge||
               central_sessions_target(&s->sessions,&item->route)!=c->ssl))
                close_client(s,c); /* Never resume a partially revoked TLS record. */
        }
    }
    /* Keep observation identity independent of config index. */
    s->cfg=next;central_server_candidate_free(old);
    for(i=0;i<CENTRAL_MAX_EDGES;i++)if(s->obs[i].id[0]){
        size_t j;for(j=0;j<next->authz->edge_count;j++)if(!strcmp(s->obs[i].id,next->authz->edges[j].id))break;
        if(j==next->authz->edge_count)memset(&s->obs[i],0,sizeof(s->obs[i]));
    }
    event(s,"reload",NULL,"accepted");return 1;
fail:
    central_server_candidate_free(next);if(!preview)event(s,"reload",NULL,"rejected");return 0;
}
static void service(server *s,client *c,short events) {
    int r;
    context x={s,c};
    if(events&(POLLERR|POLLHUP|POLLNVAL)){c->reason="socket_closed_or_error";c->dead=1;return;}
    if(!c->ready) {
        if(c->udp) {
            if(DTLSv1_handle_timeout(c->ssl)<0){c->dead=1;return;}
        }
        if(!(events&c->hs_wait))return;
        ERR_clear_error();r=SSL_accept(c->ssl);
        if(r==1) {
            if(central_tls_authenticated_peer(policy(s,c),c->ssl)==SIZE_MAX){authentication_failure(s,c,"peer_identity");c->dead=1;return;}
            c->ready=1;c->last=now_sec();c->read_wait=POLLIN;
        }else if(!(c->hs_wait=want(c->ssl,r))){authentication_failure(s,c,"tls_handshake");c->dead=1;}
        return;
    }
    if(tx_pending(&c->queue)&&c->read_wait!=POLLOUT&&(!c->write_wait||(events&c->write_wait))) {
        central_tx_item *item=tx_front(&c->queue);
        if(!route_valid(s,c,item)){
            if(c->write_wait){c->dead=1;return;}
            tx_pop(&c->queue);s->queue_drops++;s->last_queue_drop=now_sec();s->stale_drops++;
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
        }else if(!(c->read_wait=want(c->ssl,r))){c->reason=SSL_get_error(c->ssl,r)==SSL_ERROR_ZERO_RETURN?"peer_closed":"tls_read_error";c->dead=1;}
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
    char cmd[512],out[200000];size_t used=0,i,online=0,udp=0;
    ssize_t n=recv(fd,cmd,sizeof(cmd)-1,MSG_TRUNC);
    if(n<=0||n>=(ssize_t)sizeof(cmd))return;
    cmd[n]=0;
    if(strlen(cmd)!=(size_t)n)return;
    for(i=0;i<s->cfg->authz->edge_count;i++) {
        client *c=find_client(s,s->sessions.live[i].channel);
        if(c){online++;if(c->udp)udp++;}
    }
#define APP(...) do { int app_written=snprintf(out+used,sizeof(out)-used,__VA_ARGS__); \
    if(app_written<0||(size_t)app_written>=sizeof(out)-used){strcpy(out,"ERROR response too large\n");used=strlen(out);goto send_output;} used+=(size_t)app_written; } while(0)
    if(!strcmp(cmd,"native-upgrades-json")){
        APP("[");unsigned count=s->update_count<16?s->update_count:16;
        for(unsigned i=0;i<count;i++){
            native_task *t=&s->updates[(s->update_count-count+i)%16];
            APP("%s{\"id\":\"%s\",\"host\":\"%s\",\"installation\":\"%s\",\"from\":\"%s\",\"version\":\"%s\",\"state\":\"%s\",\"report_version\":\"%s\",\"reviewed\":%s,\"edges\":[",i?",":"",t->job.id,t->job.host,t->job.installation,t->job.from,t->job.target,t->state,t->report_version,t->reviewed?"true":"false");
            for(unsigned k=0;k<t->count;k++){APP("%s\"%s\"",k?",":"",t->members[k]);}
            APP("]}");
        }
        APP("]\n");
    }else if(!strncmp(cmd,"native-upgrade ",15)){
        char host[33]={0},inst[33]={0},target[32]={0},extra[2],result[128];
        if(sscanf(cmd+15,"%32s %32s %31s %1s",host,inst,target,extra)!=3||!native_schedule(s,host,inst,target,result))APP("ERROR native upgrade unavailable, ambiguous or previous task needs review\n");
        else APP("%s\n",result);
    }else if(!strncmp(cmd,"native-review ",14)){
        native_task *t=native_latest(s);
        if(!s->update_store_ok||!t||strcmp(t->job.id,cmd+14)||(!central_update_terminal(t->state)&&strcmp(t->state,"unknown")))APP("ERROR task not reviewable\n");
        else {t->reviewed=1;if(native_persist(s))APP("OK\n");else APP("ERROR native task storage unavailable\n");}
    }else if(!strcmp(cmd,"config-revision")){
        for(size_t h=0;h<32;h++)APP("%02x",s->cfg->authz_digest[h]);
        APP("\n");
    }else if(!strcmp(cmd,"communities-json")){
        APP("[");
        for(i=0;i<s->cfg->authz->community_count;i++){
            central_community *c=&s->cfg->authz->communities[i];size_t members=0,up=0;
            for(size_t j=0;j<s->cfg->authz->edge_count;j++)if(s->cfg->authz->bindings[j].community==i+1){
                members++;if(find_client(s,s->sessions.live[j].channel))up++;
            }
            APP("%s{\"community\":\"%s\",\"subnet\":\"%u.%u.%u.%u/%u\",\"allow_p2p\":%s,\"edges\":%zu,\"online\":%zu}",i?",":"",c->name,c->network[0],c->network[1],c->network[2],c->network[3],c->prefix,c->allow_p2p?"true":"false",members,up);
        }
        APP("]\n");
    }else if(!strcmp(cmd,"status")) {
        APP("running version=" CENTRAL_VERSION " uptime=%llu communities=%zu edges=%zu online=%zu tcp=%zu udp=%zu reload=%s\n",
            (unsigned long long)(now_sec()-s->start),s->cfg->authz->community_count,s->cfg->authz->edge_count,online,online-udp,udp,s->reload_ok?"ok":"failed");
    }else if(!strcmp(cmd,"health")||!strcmp(cmd,"health-json")) {
        size_t enabled=0,expected=0,planned=0,unexpected=0,exempt=0,exempt_offline=0;time_t now=time(NULL);
        for(i=0;i<s->cfg->authz->edge_count;i++) {
            if(!s->cfg->authz->bindings[i].enabled)continue;
            enabled++;
            int live=find_client(s,s->sessions.live[i].channel)!=NULL;
            central_edge_auth *e=&s->cfg->authz->edges[i];
            if(health_exempt(e,now)){exempt++;if(!live)exempt_offline++;continue;}
            if(!live&&planned_now(e,now)){planned++;continue;}
            expected++;
            if(!live)unexpected++;
        }
        const char *health=!expected?"UNKNOWN":unexpected==expected?"CRITICAL":
            unexpected||!s->reload_ok||(s->last_queue_drop&&now_sec()-s->last_queue_drop<300)||(s->last_history_drop&&now_sec()-s->last_history_drop<300)||(s->history_enabled&&s->history_fd<0)?"DEGRADED":"HEALTHY";
        if(!strcmp(cmd,"health-json"))APP("{\"health\":\"%s\",\"online\":%zu,\"enabled\":%zu,\"required_now\":%zu,\"exempt\":%zu,\"exempt_offline\":%zu,\"planned_offline\":%zu,\"unexpected_offline\":%zu,\"queue_drops_since_start\":%llu,\"history_enqueue_failures\":%llu,\"reload_ok\":%s,\"rtt\":null,\"loss\":null}\n",
            health,online,enabled,expected,exempt,exempt_offline,planned,unexpected,(unsigned long long)s->queue_drops,
            (unsigned long long)s->history_drops,s->reload_ok?"true":"false");
        else APP("%s online=%zu enabled=%zu required_now=%zu exempt=%zu exempt_offline=%zu planned_offline=%zu unexpected_offline=%zu tcp=%zu udp=%zu queue_drops_since_start=%llu reload=%s history=%s history_enqueue_failures=%llu rtt=N/A loss=N/A\n",
            health,online,enabled,expected,exempt,exempt_offline,planned,unexpected,online-udp,udp,(unsigned long long)s->queue_drops,
            s->reload_ok?"ok":"failed",s->history_fd>=0?"enabled":"unavailable",(unsigned long long)s->history_drops);
    }else if(!strcmp(cmd,"list-wide")||!strcmp(cmd,"list-json")||!strcmp(cmd,"list-csv")||!strncmp(cmd,"show-wide ",10)) {
        int json=!strcmp(cmd,"list-json"),csv=!strcmp(cmd,"list-csv"),single=!strncmp(cmd,"show-wide ",10);
        int iw=7,cw=9,printed=0;
        for(i=0;i<s->cfg->authz->edge_count;i++) {
            central_edge_auth *e=&s->cfg->authz->edges[i];int a=(int)strlen(e->id),b=(int)strlen(e->community_name);
            if(a>iw)iw=a;
            if(b>cw)cw=b;
        }
        if(json)APP("[");
        else if(csv)APP("edge,community,virtual_ip,remote_ip,remote_port,state,transport,connected_seconds,reconnects,transport_switches,last_disconnect_reason,version,health_policy,maintenance_until\n");
        else APP("%-*s %-*s %-15s %-21s %-9s %-5s %12s %12s %12s %-24s %-24s %s\n",iw,"EDGE ID",cw,"COMMUNITY","VIRTUAL IP","ENDPOINT","STATE","PROTO","AGE(s)","RECONNECTS","SWITCHES","LAST REASON","VERSION","HEALTH POLICY");
        for(i=0;i<s->cfg->authz->edge_count;i++) {
            central_edge_auth *e=&s->cfg->authz->edges[i];central_binding *b=&s->cfg->authz->bindings[i];
            client *c=find_client(s,s->sessions.live[i].channel);observation *o=observe(s,e->id);
            char ip[16],remote[INET_ADDRSTRLEN],ep[32];unsigned port=remote_endpoint(c,remote);
            const char *state=!b->enabled?"disabled":c?"online":planned_now(e,time(NULL))?"planned":"offline",*proto=c?(c->udp?"udp":"tcp"):"-";
            const char *reason=o&&o->last_reason?o->last_reason:"N/A";
            const char *ver=c&&c->version[0]?c->version:"UNKNOWN";
            const char *hp=health_policy(e,time(NULL));
            const central_host_info empty_host={0},*hi=c?&c->host:o?&o->host:&empty_host;
            const char *platform=c&&c->platform==1?"linux-amd64":c&&c->platform==2?"linux-arm64":c&&c->platform==3?"linux-armv7":c&&c->platform==4?"linux-i686":"UNKNOWN";
            unsigned long long age=(unsigned long long)(c?now_sec()-c->started:0),rec=(unsigned long long)(o?o->reconnects:0),sw=(unsigned long long)(o?o->switches:0);
            if(single&&strcmp(cmd+10,e->id))continue;
            snprintf(ip,sizeof(ip),"%u.%u.%u.%u",b->ip[0],b->ip[1],b->ip[2],b->ip[3]);
            snprintf(ep,sizeof(ep),"%s:%u",remote,port);
            if(json)APP("%s{\"edge\":\"%s\",\"community\":\"%s\",\"virtual_ip\":\"%s\",\"remote_ip\":\"%s\",\"remote_port\":%u,\"state\":\"%s\",\"transport\":\"%s\",\"connected_seconds\":%llu,\"reconnects_since_start\":%llu,\"transport_switches_since_start\":%llu,\"last_disconnect_reason\":\"%s\",\"rtt\":null,\"loss\":null,\"version\":\"%s\",\"health_policy\":\"%s\",\"maintenance_until\":%llu,\"platform\":\"%s\",\"host_id\":\"%s\",\"installation_id\":\"%s\",\"boot_id\":\"%s\",\"distribution\":\"%s\",\"distribution_version\":\"%s\",\"install_kind\":\"%s\",\"native_upgrade\":%s,\"native_reason\":\"%s\",\"native_job\":\"%s\",\"native_state\":\"%s\"}",
                printed?",":"",e->id,e->community_name,ip,remote,port,state,proto,age,rec,sw,reason,ver,hp,(unsigned long long)e->maintenance_until,platform,hi->host,hi->installation,hi->boot,hi->distribution,hi->release,hi->kind,s->update_store_ok&&c&&c->update_capable&&(!c->update_tunnel||s->update_repo>=0)&&c->update_seen&&now_sec()-c->update_seen<=20?"true":"false",!s->update_store_ok?"central-storage-unavailable":c&&c->update_tunnel&&s->update_repo<0?"central-repository-unavailable":c&&c->update_seen&&now_sec()-c->update_seen<=20?update_reason(c->update_reason_code):"not-negotiated",c?c->update_report.id:"",c?c->update_report.state:"");
            else if(csv)APP("%s,%s,%s,%s,%u,%s,%s,%llu,%llu,%llu,%s,%s,%s,%llu\n",e->id,e->community_name,ip,remote,port,state,proto,age,rec,sw,reason,ver,hp,(unsigned long long)e->maintenance_until);
            else APP("%-*s %-*s %-15s %-21s %-9s %-5s %12llu %12llu %12llu %-24s %-24s %s\n",iw,e->id,cw,e->community_name,ip,ep,state,proto,age,rec,sw,reason,ver,hp);
            if(single) {
                APP("session_rx_packets=%llu session_tx_packets=%llu session_rx_bytes=%llu session_tx_bytes=%llu session_violations=%llu control_queue=%u data_queue=%u rtt=N/A loss=N/A\n",
                    (unsigned long long)(c?c->rx_packets:0),(unsigned long long)(c?c->tx_packets:0),
                    (unsigned long long)(c?c->rxbytes:0),(unsigned long long)(c?c->txbytes:0),
                    (unsigned long long)(c?c->violations:0),c?c->queue.cn:0,c?c->queue.dn:0);
                for(size_t j=0;j<s->cfg->authz->routing.route_count;j++)if(s->cfg->authz->routing.routes[j].owner==i) {
                    central_cidr *p=&s->cfg->authz->routing.routes[j].cidr;
                    APP("allowed_subnet=%u.%u.%u.%u/%u state=%s\n",p->network[0],p->network[1],p->network[2],p->network[3],p->prefix,c?"ACTIVE":"INACTIVE");
                }
            }
            printed++;
        }
        if(json)APP("]\n");
        if(single&&!printed){strcpy(out,"ERROR unknown edge\n");used=strlen(out);}
    }else if(!strcmp(cmd,"p2p-candidates")){
        APP("EDGE COMMUNITY ENDPOINT VERIFIED_AGE(s) ACTIVE VALIDITY\n");
        for(i=0;i<s->cfg->authz->edge_count;i++){
            central_edge_auth *e=&s->cfg->authz->edges[i];client *c=find_client(s,s->sessions.live[i].channel);
            if(!c)continue;
            for(size_t j=0;j<P2P_CANDIDATES;j++){
                p2p_candidate *pc=&c->candidates[j];
                if(!pc->verified)continue;
                char address[INET_ADDRSTRLEN]="N/A";(void)inet_ntop(AF_INET,&pc->endpoint.sin_addr,address,sizeof(address));
                uint64_t age=now_sec()-pc->verified;
                APP("%s %s %s:%u %llu %s %s\n",e->id,e->community_name,address,ntohs(pc->endpoint.sin_port),(unsigned long long)age,
                    p2p_endpoint_equal(&pc->endpoint,&c->p2p_endpoint)&&now_sec()-c->p2p_seen<=P2P_LEASE?"yes":"no",age<=P2P_LEASE?"verified":"expired");
            }
        }
    }else if(!strcmp(cmd,"p2p")||!strcmp(cmd,"p2p-wide")){
        APP("EDGE COMMUNITY REGISTRATION ENDPOINT PROOF AGE(s)\n");
        for(i=0;i<s->cfg->authz->edge_count;i++){
            central_edge_auth *e=&s->cfg->authz->edges[i];client *c=find_client(s,s->sessions.live[i].channel);
            char address[INET_ADDRSTRLEN]="N/A";unsigned port=0;uint64_t age=c&&c->p2p_seen?now_sec()-c->p2p_seen:0;
            int registered=c&&c->p2p_seen&&age<=P2P_LEASE;
            if(registered){(void)inet_ntop(AF_INET,&c->p2p_endpoint.sin_addr,address,sizeof(address));port=ntohs(c->p2p_endpoint.sin_port);}
            APP("%s %s %s %s:%u %s %llu\n",e->id,e->community_name,!c?"OFFLINE":!c->p2p_capable?"NOT_NEGOTIATED":registered?"REGISTERED":"WAITING_REGISTRATION",
                address,port,registered?(c->p2p_v2?"challenge_verified":"legacy_same_ip"):"UNKNOWN",(unsigned long long)age);
        }
    }else if(!strcmp(cmd,"paths-json")||!strcmp(cmd,"paths-wide")||!strcmp(cmd,"paths")||!strncmp(cmd,"paths ",6)) {
        int json=!strcmp(cmd,"paths-json"),wide=!strcmp(cmd,"paths-wide"),printed=0;
        const char *community=cmd[5]==' '?cmd+6:NULL;uint64_t t=now_sec();
        if(json)APP("[");else APP("EDGE_A EDGE_B COMMUNITY PATH TRANSPORT LEASE_REMAINING(s)%s\n",wide?" A_TX A_RX A_PROBE_TX A_PROBE_RX B_TX B_RX B_PROBE_TX B_PROBE_RX":"");
        for(size_t j=0;j<P2P_MAX_PAIRS;j++){
            p2p_pair *p=&s->pairs[j];client *c[2];size_t ix[2];
            if(!p->id||!p2p_live_pair(s,p,c,ix))continue;
            if(community&&strcmp(community,c[0]->community))continue;
            int ready=p->reported[0]&&p->reported[1]&&t-p->reported[0]<=P2P_READY&&t-p->reported[1]<=P2P_READY;
            uint64_t wall=(uint64_t)time(NULL);
            unsigned long long lease=(unsigned long long)(p->expires>wall?p->expires-wall:0);
            if(json)APP("%s{\"edge_a\":\"%s\",\"edge_b\":\"%s\",\"community\":\"%s\",\"path\":\"%s\",\"lease_seconds\":%llu,\"pair_id\":%llu,\"metrics_source\":\"edge_self_report\"",printed?",":"",c[0]->edge_id,c[1]->edge_id,c[0]->community,ready?"DIRECT_READY":"RELAY_FALLBACK",lease,(unsigned long long)p->id);
            else APP("%s %s %s %s udp %llu",c[0]->edge_id,c[1]->edge_id,c[0]->community,ready?"DIRECT_READY":"RELAY_FALLBACK",lease);
            if(json){
                const char *kind[4]={"UNKNOWN","LAN_DIRECT","OBSERVED_DIRECT","PRIVATE_ROUTED_DIRECT"};
                APP(",\"a_candidate_type\":\"%s\",\"b_candidate_type\":\"%s\"",ready?kind[p->path_kind[0]]:"UNKNOWN",ready?kind[p->path_kind[1]]:"UNKNOWN");
            }
            if(json||wide)for(unsigned k=0;k<2;k++){
                if(json)APP(",\"%c_metrics\":",k?'b':'a');
                if(p->metrics_known[k]){
                    if(json)APP("{\"direct_tx\":%llu,\"direct_rx\":%llu,\"probe_tx\":%llu,\"probe_rx\":%llu}",(unsigned long long)p->metrics[k][0],(unsigned long long)p->metrics[k][1],(unsigned long long)p->metrics[k][2],(unsigned long long)p->metrics[k][3]);
                    else for(size_t z=0;z<4;z++)APP(" %llu",(unsigned long long)p->metrics[k][z]);
                }else APP("%s",json?"null":" N/A N/A N/A N/A");
            }
            if(json)APP("}");else APP("\n");
            printed++;
        }
        if(json)APP("]\n");
    }else if(!strncmp(cmd,"routes",6)&&(cmd[6]==0||cmd[6]==' ')) {
        const char *arg=cmd+6;char filter[64]="";int by=0,json=0,printed=0;
        while(*arg==' ')arg++;
        if(!strcmp(arg,"json"))json=1;
        else if(sscanf(arg,"community %63s",filter)==1)by=1;
        else if(sscanf(arg,"edge %63s",filter)==1)by=2;
        else if(*arg){APP("ERROR invalid routes filter\n");goto send_output;}
        if(json)APP("[");else APP("COMMUNITY PREFIX NEXT-HOP OWNER STATE\n");
        for(i=0;i<s->cfg->authz->edge_count+s->cfg->authz->routing.route_count;i++) {
            size_t owner=i;central_cidr r;
            if(i<s->cfg->authz->edge_count){memcpy(r.network,s->cfg->authz->bindings[i].ip,4);r.prefix=32;}
            else {central_route *p=&s->cfg->authz->routing.routes[i-s->cfg->authz->edge_count];owner=p->owner;r=p->cidr;}
            central_binding *b=&s->cfg->authz->bindings[owner];central_edge_auth *e=&s->cfg->authz->edges[owner];
            if((by==1&&strcmp(filter,e->community_name))||(by==2&&strcmp(filter,e->id)))continue;
            char prefix[32],hop[16];snprintf(prefix,sizeof(prefix),"%u.%u.%u.%u/%u",r.network[0],r.network[1],r.network[2],r.network[3],r.prefix);
            snprintf(hop,sizeof(hop),"%u.%u.%u.%u",b->ip[0],b->ip[1],b->ip[2],b->ip[3]);
            const char *state=b->enabled&&find_client(s,s->sessions.live[owner].channel)?"ACTIVE":"INACTIVE";
            if(json)APP("%s{\"community\":\"%s\",\"prefix\":\"%s\",\"next_hop\":\"%s\",\"owner\":\"%s\",\"state\":\"%s\"}",printed?",":"",e->community_name,prefix,hop,e->id,state);
            else APP("%s %s %s %s %s\n",e->community_name,prefix,hop,e->id,state);
            printed++;
        }
        if(json)APP("]\n");
    }else if(!strncmp(cmd,"route-get ",10)) {
        char community[64],address[16],extra[2];uint8_t ip[4];unsigned prefix;size_t owner,ci;
        if(sscanf(cmd+10,"%63s %15s %1s",community,address,extra)!=2||inet_pton(AF_INET,address,ip)!=1){APP("ERROR usage: route-get COMMUNITY IPv4\n");goto send_output;}
        for(ci=0;ci<s->cfg->authz->community_count;ci++)if(!strcmp(community,s->cfg->authz->communities[ci].name))break;
        if(ci==s->cfg->authz->community_count){APP("ERROR unknown community\n");goto send_output;}
        owner=central_route_lookup(s->cfg->authz->bindings,s->cfg->authz->edge_count,&s->cfg->authz->routing,(uint32_t)ci+1,ip,&prefix);
        if(owner==SIZE_MAX){APP("ERROR no authorized route\n");goto send_output;}
        central_binding *b=&s->cfg->authz->bindings[owner];client *c=find_client(s,s->sessions.live[owner].channel);
        uint32_t net,mask=prefix?UINT32_MAX<<(32-prefix):0;memcpy(&net,ip,4);net=htonl(ntohl(net)&mask);
        char network[16];(void)inet_ntop(AF_INET,&net,network,sizeof(network));
        APP("community=%s prefix=%s/%u next_hop=%u.%u.%u.%u owner=%s state=%s transport=%s\n",community,network,prefix,b->ip[0],b->ip[1],b->ip[2],b->ip[3],
            s->cfg->authz->edges[owner].id,b->enabled&&c?"ACTIVE":"INACTIVE",c?(c->udp?"udp":"tcp"):"-");
    }else if(!strncmp(cmd,"acl-test ",9)){
        char edge[64],src[16],dst[16],extra[2];uint8_t sip[4],dip[4];size_t source,target;
        central_authz *auth=s->cfg->authz;
        if(sscanf(cmd+9,"%63s %15s %15s %1s",edge,src,dst,extra)!=3||inet_pton(AF_INET,src,sip)!=1||inet_pton(AF_INET,dst,dip)!=1){
            APP("ERROR usage: acl-test EDGE SOURCE_IP DESTINATION_IP\n");goto send_output;
        }
        for(source=0;source<auth->edge_count;source++)if(!strcmp(edge,auth->edges[source].id))break;
        if(source==auth->edge_count){APP("ERROR unknown edge\n");goto send_output;}
        uint32_t comm=auth->bindings[source].community;
        size_t owner=central_route_lookup(auth->bindings,auth->edge_count,&auth->routing,comm,sip,NULL);
        target=central_route_lookup(auth->bindings,auth->edge_count,&auth->routing,comm,dip,NULL);
        if(owner!=source||target==SIZE_MAX||target==source){
            APP("{\"permitted\":false,\"reason\":\"source_ownership_or_destination\"}\n");goto send_output;
        }
        int allowed=central_acl_permits(&auth->routing,comm,source,target,sip,dip);
        int online=auth->bindings[source].enabled&&auth->bindings[target].enabled&&auth->bindings[source].online&&auth->bindings[target].online;
        int globally=s->cfg->config.allow_edge_to_edge;
        APP("{\"permitted\":%s,\"acl_allowed\":%s,\"both_online\":%s,\"global_allowed\":%s,\"destination_edge\":\"%s\",\"reason\":\"simulation_only\"}\n",
            allowed&&online&&globally?"true":"false",allowed?"true":"false",online?"true":"false",globally?"true":"false",auth->edges[target].id);
    }else if(!strncmp(cmd,"acl",3)&&(cmd[3]==0||cmd[3]==' ')) {
        const char *filter=cmd[3]?cmd+4:"";
        APP("RULE COMMUNITY PRIORITY SRC DST SRC-EDGE DST-EDGE ACTION HITS\n");
        for(i=0;i<s->cfg->authz->routing.policy_count;i++){
            central_acl *p=&s->cfg->authz->routing.policies[i];
            if(*filter&&strcmp(filter,p->community_name))continue;
            APP("%s %s %u %u.%u.%u.%u/%u %u.%u.%u.%u/%u %s %s %s %llu\n",p->id,p->community_name,p->priority,
              p->src.network[0],p->src.network[1],p->src.network[2],p->src.network[3],p->src.prefix,
              p->dst.network[0],p->dst.network[1],p->dst.network[2],p->dst.network[3],p->dst.prefix,
              *p->src_edge?p->src_edge:"*",*p->dst_edge?p->dst_edge:"*",p->allow?"allow":"deny",(unsigned long long)p->hits);
        }
    }else if(!strcmp(cmd,"reload-check")||!strcmp(cmd,"reload-diff")) {
        char report[256];
        if(reload(s,1,report,sizeof(report)))APP("%s",report);else APP("ERROR invalid candidate or restart required\n");
    }else if(!strncmp(cmd,"reconnect-community ",20)){
        size_t matched=0,closed=0;
        for(i=0;i<s->cfg->authz->edge_count;i++)if(!strcmp(cmd+20,s->cfg->authz->edges[i].community_name)){
            client *c=find_client(s,s->sessions.live[i].channel);matched++;
            if(c){c->reason="administrator";close_client(s,c);closed++;}
        }
        if(matched)APP("OK matched=%zu reconnected=%zu\n",matched,closed);else APP("ERROR unknown community\n");
    }else if(!strcmp(cmd,"reload")) {
        s->reload_ok=reload(s,0,NULL,0);APP("%s\n",s->reload_ok?"OK":"ERROR invalid candidate");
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
        APP("p2p_challenges=%llu p2p_verified=%llu p2p_migrations=%llu p2p_proof_rejected=%llu\n",
            (unsigned long long)s->p2p_challenges,(unsigned long long)s->p2p_verified,
            (unsigned long long)s->p2p_migrations,(unsigned long long)s->p2p_proof_rejected);
    }else if(!strcmp(cmd,"list")||!strncmp(cmd,"show ",5)||!strncmp(cmd,"disconnect ",11)) {
        int all=!strcmp(cmd,"list"),disc=!strncmp(cmd,"disconnect ",11),found=0;
        const char *id=all?cmd:cmd+(disc?11:5);
        for(i=0;i<s->cfg->authz->edge_count;i++) {
            central_binding *b=&s->cfg->authz->bindings[i];central_edge_auth *e=&s->cfg->authz->edges[i];
            client *c=find_client(s,s->sessions.live[i].channel);
            if(!all&&strcmp(id,e->id))continue;
            found=1;
            if(disc){if(c){c->reason="administrator";close_client(s,c);}APP("OK\n");break;}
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
    const char *path=NULL,*sock=CENTRAL_SOCKET,*reason,*history=NULL,*check_edges=NULL,*update_path=NULL,*repo_path=NATIVE_REPO_DEFAULT;
    int check=0;
    int lfd=-1,ufd=-1,mfd=-1,ctl=-1,rc=1;size_t i,line;uint64_t ctl_start=0;
    server *s;
    struct pollfd pf[MAX_CLIENTS+5];
    size_t map[MAX_CLIENTS];
    if(argc==2&&!strcmp(argv[1],"--version")){version();return 0;}
    for(int j=1;j<argc;j++) {
        if(!strcmp(argv[j],"--config")&&j+1<argc)path=argv[++j];
        else if(!strcmp(argv[j],"--check-config"))check=1;
        else if(!strcmp(argv[j],"--check-edges")&&j+1<argc){check=1;check_edges=argv[++j];}
        else if(!strcmp(argv[j],"--socket")&&j+1<argc)sock=argv[++j];
        else if(!strcmp(argv[j],"--native-repository")&&j+1<argc)repo_path=argv[++j];
        else if(!strcmp(argv[j],"--native-state-dir")&&j+1<argc)update_path=argv[++j];
        else if(!strcmp(argv[j],"--history-dir")&&j+1<argc)history=argv[++j];
        else {path=NULL;break;}
    }
    if(!path){fprintf(stderr,"usage: n2n-central-supernode --config FILE [--socket PATH]\n");return 1;}
    if(check){
        central_server_candidate *candidate=central_server_load_edges(path,check_edges,&line,&reason);
        if(!candidate){fprintf(stderr,"configuration rejected: %s (line %zu)\n",reason,line);return 1;}
        central_server_candidate_free(candidate);puts("OK");return 0;
    }
    s=calloc(1,sizeof(*s));if(!s)return 1;
    for(i=0;i<MAX_CLIENTS;i++)s->clients[i].fd=-1;
    s->p2p_fd=-1;s->path=path;s->start=now_sec();s->reload_ok=1;s->history_fd=-1;s->update_dir=-1;s->update_repo=-1;
    s->cfg=central_server_load(path,&line,&reason);
    if(!s->cfg){fprintf(stderr,"startup rejected: %s (line %zu)\n",reason,line);goto done;}
    if(!central_sessions_init(&s->sessions,s->cfg->authz))goto done;
    signal(SIGPIPE,SIG_IGN);
    if(!history&&!strcmp(sock,CENTRAL_SOCKET))history=CENTRAL_HISTORY;
    s->history_enabled=history!=NULL;
    if(history)s->history_fd=history_start(history,s->cfg->config.history_days,&s->history_child);
    if(history&&s->history_fd<0)fprintf(stderr,"history unavailable; relay continues\n");
    if(!update_path&&!strcmp(sock,CENTRAL_SOCKET))update_path=CENTRAL_HISTORY;
    if(update_path&&!native_load(s,update_path))fprintf(stderr,"native task store not ready; upgrades disabled\n");
    s->update_repo=native_repo_dir(AT_FDCWD,repo_path);
    if(s->cfg->config.allow_tcp){lfd=listener(&s->cfg->config);if(lfd<0){perror("TCP listener");goto done;}}
    if(s->cfg->config.allow_udp) {
        if(RAND_bytes(cookie_key,sizeof(cookie_key))!=1)goto done;
        cookie_policy(s->cfg);
        ufd=udp_socket(&s->cfg->config,NULL);if(ufd<0){perror("UDP listener");goto done;}
    }
    if(s->cfg->config.allow_p2p){
        s->p2p_fd=p2p_socket(s->cfg->config.listen,s->cfg->config.p2p_port);
        if(s->p2p_fd<0){perror("P2P rendezvous unavailable; relay continues");}
    }
    umask(077);mfd=management_listener(sock);if(mfd<0){fprintf(stderr,"management socket: private owned directory required; no existing socket\n");goto done;}
    signal(SIGPIPE,SIG_IGN);signal(SIGINT,sig);signal(SIGTERM,sig);signal(SIGHUP,sig);
    fprintf(stderr,"Central secure listeners ready\n");
    rc=0;
    while(!stopping) {
        int timeout=250;size_t nfds=5;
        sample_history(s);
        if(reloading){reloading=0;s->reload_ok=reload(s,0,NULL,0);}
        p2p_tick(s);native_tick(s);
        pf[0]=(struct pollfd){lfd,POLLIN,0};pf[1]=(struct pollfd){mfd,ctl<0?POLLIN:0,0};
        pf[2]=(struct pollfd){ctl,POLLIN,0};pf[3]=(struct pollfd){ufd,POLLIN,0};
        pf[4]=(struct pollfd){s->p2p_fd,POLLIN,0};
        for(i=0;i<MAX_CLIENTS;i++) {
            client *c=&s->clients[i];short e=0;
            if(c->fd>=0) {
                if(!c->ready)e=(short)c->hs_wait;
                else if(c->write_wait)e=(short)c->write_wait;
                else {e=(short)c->read_wait;if(tx_pending(&c->queue))e|=POLLOUT;if(SSL_pending(c->ssl))timeout=0;}
            }
            if(c->fd>=0){map[nfds-5]=i;pf[nfds++]=(struct pollfd){c->fd,e,0};}
        }
        if(poll(pf,(nfds_t)nfds,timeout)<0){if(errno==EINTR)continue;perror("runtime poll");rc=1;break;}
        /* Process existing clients before accepting or management mutation. */
        for(i=5;i<nfds;i++) {
            client *c=&s->clients[map[i-5]];uint64_t t=now_sec();
            if(c->fd<0)continue;
            if(c->dead||(!c->generation&&t-c->started>=(c->probe?75u:HANDSHAKE_TIMEOUT))) {close_client(s,c);continue;}
            if(c->generation&&t-c->last>=s->cfg->config.session_timeout) {
                s->session_timeouts++;c->reason="session_timeout";close_client(s,c);continue;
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
        if(pf[4].revents&POLLIN)p2p_rendezvous(s);
    }
done:
    if(ctl>=0)close(ctl);
    if(mfd>=0){close(mfd);unlink(sock);}
    if(lfd>=0)close(lfd);
    if(ufd>=0)close(ufd);
    if(s->p2p_fd>=0)close(s->p2p_fd);
    OPENSSL_cleanse(cookie_key,sizeof(cookie_key));
    for(i=0;i<MAX_CLIENTS;i++){s->clients[i].reason="server_shutdown";close_client(s,&s->clients[i]);}
    history_stop(s->history_fd,s->history_child);
    if(s->update_dir>=0)close(s->update_dir);
    if(s->update_repo>=0)close(s->update_repo);
    central_server_candidate_free(s->cfg);free(s);return rc;
}

