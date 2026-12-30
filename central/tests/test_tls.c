/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "central_sessions.h"
#include "../src/linux_queue.h"
#include <openssl/err.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <fcntl.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#endif
#define CHECK(c) do { if (!(c)) { fprintf(stderr,"line %d: %s\n",__LINE__,#c); ERR_print_errors_fp(stderr); exit(1); } } while (0)

static int step(SSL *s) {
    int r=SSL_do_handshake(s), e;
    if (r==1) return 1;
    e=SSL_get_error(s,r);
    return e==SSL_ERROR_WANT_READ||e==SSL_ERROR_WANT_WRITE ? 0 : -1;
}
static int handshake(SSL *a,SSL *b) {
    unsigned i;
    for(i=0;i<10000;++i) {
        if (step(a)<0||step(b)<0) return 0;
        if (SSL_is_init_finished(a)&&SSL_is_init_finished(b)) return 1;
    }
    return 0;
}
static void pair_tls(SSL *a,SSL *b) {
    BIO *ab=NULL,*ba=NULL;
    CHECK(BIO_new_bio_pair(&ab,0,&ba,0)==1);
    SSL_set_bio(a,ab,ab); SSL_set_bio(b,ba,ba);
}
#ifndef _WIN32
static void pair_dtls(SSL *a,SSL *b,int fd[2]) {
    struct sockaddr_in addr[2];
    unsigned i;
    for(i=0;i<2;++i) {
        socklen_t len=sizeof(addr[i]);
        memset(&addr[i],0,sizeof(addr[i]));
        addr[i].sin_family=AF_INET;
        addr[i].sin_addr.s_addr=htonl(INADDR_LOOPBACK);
        fd[i]=socket(AF_INET,SOCK_DGRAM,0);
        CHECK(fd[i]>=0);
        CHECK(bind(fd[i],(struct sockaddr *)&addr[i],sizeof(addr[i]))==0);
        CHECK(getsockname(fd[i],(struct sockaddr *)&addr[i],&len)==0);
        CHECK(fcntl(fd[i],F_SETFL,O_NONBLOCK)==0);
    }
    for(i=0;i<2;++i) {
        BIO *bio;
        CHECK(connect(fd[i],(struct sockaddr *)&addr[1-i],sizeof(addr[1-i]))==0);
        bio=BIO_new_dgram(fd[i],BIO_NOCLOSE);
        CHECK(bio);
        CHECK(BIO_ctrl(bio,BIO_CTRL_DGRAM_SET_CONNECTED,0,&addr[1-i])>0);
        SSL_set_bio(i?b:a,bio,bio);
    }
}
#endif
static void run_pair(const central_identity *server,const central_identity *client,
    X509 *expected_server,central_authz *auth,central_secure_transport transport,int expected) {
    central_tls_policy sp={0},cp={0};
    SSL *a,*b;
    int ok;
#ifndef _WIN32
    int fd[2]={-1,-1};
#endif
    CHECK(central_tls_server(&sp,transport,server,auth));
    CHECK(central_tls_client(&cp,transport,client,expected_server));
    a=SSL_new(sp.ctx); b=SSL_new(cp.ctx);
    CHECK(a&&b);
    SSL_set_accept_state(a); SSL_set_connect_state(b);
    CHECK(central_tls_authenticated_peer(&sp,a)==SIZE_MAX);
    CHECK(central_tls_authenticated_peer(&cp,b)==SIZE_MAX);
    if (transport==CENTRAL_TCP_TLS) pair_tls(a,b);
#ifndef _WIN32
    else pair_dtls(a,b,fd);
#else
    else CHECK(0);
#endif
    ok=handshake(a,b);
    if (expected) {
        const char msg[]="authenticated test payload";
        char buf[sizeof(msg)];
        size_t sent=0,got=0;
        CHECK(ok);
        CHECK(central_tls_authenticated_peer(&sp,a)==0);
        CHECK(central_tls_authenticated_peer(&cp,b)==0);
        CHECK(!SSL_session_reused(a)&&!SSL_session_reused(b));
        CHECK(SSL_write_ex(b,msg,sizeof(msg),&sent)==1&&sent==sizeof(msg));
        CHECK(SSL_read_ex(a,buf,sizeof(buf),&got)==1&&got==sizeof(buf));
        CHECK(!memcmp(msg,buf,sizeof(msg)));
        CHECK(SSL_version(a)==(transport==CENTRAL_TCP_TLS?TLS1_3_VERSION:DTLS1_2_VERSION));
    } else {
        CHECK(!ok);
        CHECK(central_tls_authenticated_peer(&sp,a)==SIZE_MAX ||
              central_tls_authenticated_peer(&cp,b)==SIZE_MAX);
    }
    SSL_free(a); SSL_free(b);
#ifndef _WIN32
    if (fd[0]>=0) { close(fd[0]);close(fd[1]); }
#endif
    central_tls_clear(&sp);central_tls_clear(&cp);
    ERR_clear_error();
}
static void session_pair(const central_tls_policy *sp,const central_tls_policy *cp,
                         SSL **server,SSL **client) {
    *server=SSL_new(sp->ctx);*client=SSL_new(cp->ctx);
    CHECK(*server&&*client);
    SSL_set_accept_state(*server);SSL_set_connect_state(*client);
    pair_tls(*server,*client);CHECK(handshake(*server,*client));
}
static void session_tests(const central_identity *server,const central_identity *a,
                          const central_identity *b,const char *grant_a) {
    char grant_b[CENTRAL_KEY_MAX+1],token_b[CENTRAL_KEY_MAX+1],config[2*CENTRAL_KEY_MAX+512];
    central_tls_policy sp={0},ap={0},bp={0},nextp={0};
    central_authz *auth,*next;
    central_sessions *sessions=calloc(1,sizeof(*sessions));
    SSL *sa,*ca,*sb,*cb,*dup,*dupc,*revoked[2];
    uint64_t ga,gb;
    size_t n=0;
    central_dispatch d;
    central_forward forwarded,arp_queued;
    uint8_t eth[34],arp[42]={0};
    central_message message;
    central_assignment assignment;
    uint8_t assigned[CENTRAL_WIRE_MAX];
    size_t assigned_len;
    uint8_t packet[20]={0x45,0,0,20,0,0,0,0,64,1,0,0,10,10,0,2,10,10,0,3};
    CHECK(sessions);
    CHECK(central_edge_tokens(b,server->cert,grant_b,sizeof(grant_b),token_b,sizeof(token_b)));
    CHECK(snprintf(config,sizeof(config),"[community:t]\nsubnet=10.10.0.0/24\n[edge:a]\ncommunity=t\nip=10.10.0.2\nkey=%s\nenabled=true\n[edge:b]\ncommunity=t\nip=10.10.0.3\nkey=%s\nenabled=true\n",grant_a,grant_b)>0);
    auth=central_authz_parse(config,strlen(config),NULL,NULL);CHECK(auth);
    CHECK(central_tls_server(&sp,CENTRAL_TCP_TLS,server,auth));
    CHECK(central_tls_client(&ap,CENTRAL_TCP_TLS,a,server->cert));
    CHECK(central_tls_client(&bp,CENTRAL_TCP_TLS,b,server->cert));
    CHECK(central_sessions_init(sessions,auth));
    session_pair(&sp,&ap,&sa,&ca);session_pair(&sp,&bp,&sb,&cb);
    CHECK(central_sessions_dispatch(sessions,sa,1,packet,sizeof(packet),&d)==CENTRAL_DROP_SESSION);
    CHECK(!central_sessions_assignment(sessions,sa,assigned,sizeof(assigned)));
    ga=central_sessions_admit(sessions,&sp,sa,CENTRAL_IPV4);
    gb=central_sessions_admit(sessions,&sp,sb,CENTRAL_ETHERNET);
    CHECK(ga&&gb&&ga!=gb);
    assigned_len=central_sessions_assignment(sessions,sa,assigned,sizeof(assigned));
    CHECK(assigned_len&&central_wire_datagram(assigned,assigned_len,&message));
    CHECK(central_wire_decode_assignment(&message,&assignment)&&assignment.ip[3]==2);
    session_pair(&sp,&ap,&dup,&dupc);
    CHECK(!central_sessions_admit(sessions,&sp,dup,CENTRAL_IPV4));
    CHECK(central_sessions_dispatch(sessions,dup,1,packet,sizeof(packet),&d)==CENTRAL_DROP_SESSION);
    CHECK(central_sessions_dispatch(sessions,sa,1,packet,sizeof(packet),&d)==CENTRAL_FORWARD_IPV4);
    CHECK(central_sessions_target(sessions,&d)==sb);
    packet[15]=3;
    CHECK(central_sessions_dispatch(sessions,sa,1,packet,sizeof(packet),&d)==CENTRAL_DROP_SOURCE_IP);
    packet[15]=2;
    CHECK(central_sessions_dispatch(sessions,sa,1,packet,sizeof(packet),&d)==CENTRAL_FORWARD_IPV4);
    CHECK(central_sessions_forward(sessions,sa,1,packet,sizeof(packet),&forwarded)==CENTRAL_FORWARD_IPV4);
    CHECK(central_sessions_target(sessions,&forwarded.route)==sb);
    CHECK(central_wire_datagram(forwarded.wire,forwarded.length,&message)&&message.length==34);
    CHECK(!memcmp(message.payload,auth->bindings[1].mac,6)&&!memcmp(message.payload+6,auth->bindings[0].mac,6));
    CHECK(!memcmp(message.payload+14,packet,sizeof(packet)));
    memcpy(eth,auth->bindings[0].mac,6);memcpy(eth+6,auth->bindings[1].mac,6);
    eth[12]=8;eth[13]=0;memcpy(eth+14,packet,sizeof(packet));eth[29]=3;eth[33]=2;
    CHECK(central_sessions_forward(sessions,sb,1,eth,sizeof(eth),&forwarded)==CENTRAL_FORWARD_IPV4);
    CHECK(central_sessions_target(sessions,&forwarded.route)==sa);
    CHECK(central_wire_datagram(forwarded.wire,forwarded.length,&message)&&message.length==20);
    CHECK(!memcmp(message.payload,eth+14,20));
    memset(arp,255,6);memcpy(arp+6,auth->bindings[1].mac,6);
    arp[12]=8;arp[13]=6;arp[15]=1;arp[16]=8;arp[18]=6;arp[19]=4;arp[21]=1;
    memcpy(arp+22,auth->bindings[1].mac,6);memcpy(arp+28,auth->bindings[1].ip,4);
    memcpy(arp+38,auth->bindings[0].ip,4);
    CHECK(central_sessions_forward(sessions,sb,1,arp,sizeof(arp),&arp_queued)==CENTRAL_PROXY_ARP);
    CHECK(central_sessions_target(sessions,&arp_queued.route)==sb);
    CHECK(central_wire_datagram(arp_queued.wire,arp_queued.length,&message)&&message.length==42);
    CHECK(message.payload[21]==2&&!memcmp(message.payload+22,auth->bindings[0].mac,6));
    /* Replacement must match the authenticated identity and exact old generation.
     * Older deferred close cannot remove the newly admitted generation. */
    CHECK(!central_sessions_admit_replacing(sessions,&sp,dup,CENTRAL_IPV4,gb));
    CHECK(central_sessions_target(sessions,&arp_queued.route)==sb);
    uint64_t old=ga;
    ga=central_sessions_admit_replacing(sessions,&sp,dup,CENTRAL_IPV4,old);
    CHECK(ga&&ga!=old&&!central_sessions_disconnect(sessions,old));
    CHECK(!central_sessions_target(sessions,&arp_queued.route));
    CHECK(central_sessions_dispatch(sessions,sa,1,packet,sizeof(packet),&d)==CENTRAL_DROP_SESSION);
    SSL_free(sa);SSL_free(ca);sa=dup;ca=dupc;
    session_pair(&sp,&ap,&dup,&dupc);
    CHECK(central_sessions_forward(sessions,sb,1,arp,sizeof(arp),&arp_queued)==CENTRAL_PROXY_ARP);
    /* Revoking the queried peer invalidates proxy ARP even while requester stays online. */
    CHECK(central_sessions_disconnect(sessions,ga));
    CHECK(!central_sessions_target(sessions,&arp_queued.route));
    SSL_free(sa);SSL_free(ca);session_pair(&sp,&ap,&sa,&ca);
    ga=central_sessions_admit(sessions,&sp,sa,CENTRAL_IPV4);
    CHECK(ga&&!central_sessions_target(sessions,&arp_queued.route));
    CHECK(central_sessions_dispatch(sessions,sa,1,packet,sizeof(packet),&d)==CENTRAL_FORWARD_IPV4);
    /* Remove B. Candidate credential validation + reload must preserve A,
       invalidate B immediately and reject a queued forwarding decision. */
    CHECK(snprintf(config,sizeof(config),"[community:t]\nsubnet=10.10.0.0/24\n[edge:a]\ncommunity=t\nip=10.10.0.2\nkey=%s\nenabled=true\n",grant_a)>0);
    next=central_authz_parse(config,strlen(config),NULL,NULL);CHECK(next);
    CHECK(central_tls_server(&nextp,CENTRAL_TCP_TLS,server,next));
    CHECK(!central_sessions_reload(sessions,next,NULL,revoked,2,&n));
    CHECK(!central_sessions_reload(sessions,next,&nextp,revoked,0,&n));
    CHECK(central_sessions_target(sessions,&d)==sb);
    CHECK(central_sessions_reload(sessions,next,&nextp,revoked,2,&n));
    CHECK(n==1&&revoked[0]==sb&&next->bindings[0].online);
    CHECK(!central_sessions_target(sessions,&d));
    CHECK(!central_sessions_assignment(sessions,sb,assigned,sizeof(assigned)));
    CHECK(central_sessions_dispatch(sessions,sb,1,packet,sizeof(packet),&d)==CENTRAL_DROP_SESSION);
    CHECK(central_sessions_dispatch(sessions,sa,1,packet,sizeof(packet),&d)==CENTRAL_DROP_DESTINATION);
    CHECK(central_sessions_disconnect(sessions,ga)&&!next->bindings[0].online);
    CHECK(!central_sessions_admit(sessions,&sp,dup,CENTRAL_IPV4));
    SSL_free(sa);SSL_free(ca);SSL_free(sb);SSL_free(cb);SSL_free(dup);SSL_free(dupc);
    central_tls_clear(&sp);central_tls_clear(&ap);central_tls_clear(&bp);central_tls_clear(&nextp);
    central_authz_destroy(auth);central_authz_destroy(next);free(sessions);
    OPENSSL_cleanse(token_b,sizeof(token_b));
    puts("Authenticated session admission, guard and atomic reload checks: PASS");
}
static void routed_session_tests(const central_identity *server,const central_identity *a,
          const central_identity *b,const char *grant_a) {
    char grant_b[CENTRAL_KEY_MAX+1],token[CENTRAL_KEY_MAX+1],config[2*CENTRAL_KEY_MAX+1024];
    const char *policy="[policy:deny-all]\ncommunity=t\nsrc=0.0.0.0/0\ndst=0.0.0.0/0\naction=deny\n";
    central_tls_policy sp={0},ap={0},bp={0},np={0};central_authz *auth,*next;
    central_sessions *sessions=calloc(1,sizeof(*sessions));
    SSL *sa,*ca,*sb,*cb,*revoked[2];size_t count=0;
    central_forward f;central_message m;central_dispatch old;
    uint8_t packet[20]={0x45,0,0,20,0,0,0,0,64,17,0,0,192,168,20,7,10,0,0,3};
    CHECK(sessions&&central_edge_tokens(b,server->cert,grant_b,sizeof(grant_b),token,sizeof(token)));
    CHECK(snprintf(config,sizeof(config),"[community:t]\nsubnet=10.10.0.0/24\n[edge:a]\ncommunity=t\nip=10.10.0.2\nkey=%s\nenabled=true\nallowed-subnets=192.168.20.0/24\n[edge:b]\ncommunity=t\nip=10.10.0.3\nkey=%s\nenabled=true\nallowed-subnets=10.0.0.0/28\n",grant_a,grant_b)>0);
    auth=central_authz_parse(config,strlen(config),NULL,NULL);CHECK(auth);
    CHECK(central_tls_server(&sp,CENTRAL_TCP_TLS,server,auth)&&central_tls_client(&ap,CENTRAL_TCP_TLS,a,server->cert)&&central_tls_client(&bp,CENTRAL_TCP_TLS,b,server->cert));
    CHECK(central_sessions_init(sessions,auth));
    session_pair(&sp,&ap,&sa,&ca);session_pair(&sp,&bp,&sb,&cb);
    CHECK(central_sessions_admit(sessions,&sp,sa,CENTRAL_IPV4)&&central_sessions_admit(sessions,&sp,sb,CENTRAL_ETHERNET));
    CHECK(central_sessions_forward(sessions,sa,1,packet,sizeof(packet),&f)==CENTRAL_FORWARD_IPV4);
    CHECK(central_sessions_target(sessions,&f.route)==sb&&central_wire_datagram(f.wire,f.length,&m)&&m.length==34);
    CHECK(!memcmp(m.payload,auth->bindings[1].mac,6)&&!memcmp(m.payload+14,packet,20));
    old=f.route;
    CHECK(strlen(config)+strlen(policy)<sizeof(config));strcat(config,policy);
    next=central_authz_parse(config,strlen(config),NULL,NULL);CHECK(next&&central_tls_server(&np,CENTRAL_TCP_TLS,server,next));
    CHECK(!central_sessions_reload(sessions,next,&np,revoked,1,&count));
    CHECK(central_sessions_target(sessions,&old)==sb);
    CHECK(central_sessions_reload(sessions,next,&np,revoked,2,&count)&&count==2);
    CHECK(!central_sessions_target(sessions,&old));
    SSL_free(sa);SSL_free(ca);SSL_free(sb);SSL_free(cb);
    session_pair(&np,&ap,&sa,&ca);session_pair(&np,&bp,&sb,&cb);
    CHECK(central_sessions_admit(sessions,&np,sa,CENTRAL_IPV4)&&central_sessions_admit(sessions,&np,sb,CENTRAL_ETHERNET));
    CHECK(central_sessions_forward(sessions,sa,1,packet,sizeof(packet),&f)==CENTRAL_DROP_POLICY);
    CHECK(next->routing.policies[0].hits==1);
    SSL_free(sa);SSL_free(ca);SSL_free(sb);SSL_free(cb);
    central_tls_clear(&sp);central_tls_clear(&ap);central_tls_clear(&bp);central_tls_clear(&np);
    central_authz_destroy(auth);central_authz_destroy(next);free(sessions);OPENSSL_cleanse(token,sizeof(token));
    puts("Authenticated subnet dispatch and atomic ACL revocation: PASS");
}
static void test_queue(void) {
    central_tx_queue q={0};
    uint8_t data[CENTRAL_WIRE_MAX],ping[CENTRAL_WIRE_MAX],payload[20]={0};
    size_t n=central_wire_encode(CENTRAL_MSG_DATA,payload,20,data,sizeof(data));
    size_t p=central_wire_encode(CENTRAL_MSG_PING,payload,8,ping,sizeof(ping));
    for(unsigned i=0;i<CENTRAL_DATA_SLOTS;i++)CHECK(tx_push(&q,data,n,NULL));
    CHECK(!tx_push(&q,data,n,NULL));
    central_tx_item *active=tx_front(&q);
    CHECK(active->wire[4]==CENTRAL_MSG_DATA);
    CHECK(tx_push(&q,ping,p,NULL));
    CHECK(tx_front(&q)==active); /* WANT retry must not move buffer. */
    tx_pop(&q);CHECK(tx_front(&q)->wire[4]==CENTRAL_MSG_PING);
    tx_pop(&q);
    while(tx_pending(&q)){CHECK(tx_front(&q)->wire[4]==CENTRAL_MSG_DATA);tx_pop(&q);}
    for(unsigned i=0;i<CENTRAL_CONTROL_SLOTS;i++) {
        ping[CENTRAL_WIRE_HEADER]=(uint8_t)i;
        CHECK(tx_push(&q,ping,p,NULL));
    }
    CHECK(!tx_push(&q,ping,p,NULL));
    CHECK(tx_push(&q,data,n,NULL));
    for(unsigned i=0;i<CENTRAL_CONTROL_SLOTS;i++){
        CHECK(tx_front(&q)->wire[CENTRAL_WIRE_HEADER]==i);tx_pop(&q);
    }
    CHECK(tx_front(&q)->wire[4]==CENTRAL_MSG_DATA);tx_pop(&q);
    CHECK(!tx_pending(&q));
}
int main(void) {
    test_queue();
    central_identity server={0},edge={0},other={0},fake={0},decoded={0},sd={0};
    char server_token[CENTRAL_KEY_MAX+1],grant[CENTRAL_KEY_MAX+1],token[CENTRAL_KEY_MAX+1];
    char config[CENTRAL_KEY_MAX+512];
    X509 *pinned=NULL,*pub=NULL;
    central_authz *auth;
    central_tls_policy rejected={0};
    CHECK(central_identity_generate(&server,1,365));
    CHECK(central_identity_generate(&edge,0,365));
    CHECK(central_identity_generate(&other,0,365));
    CHECK(central_identity_generate(&fake,1,365));
    CHECK(central_server_token(&server,server_token,sizeof(server_token)));
    CHECK(central_server_decode(server_token,&sd));
    CHECK(central_edge_tokens(&edge,server.cert,grant,sizeof(grant),token,sizeof(token)));
    CHECK(central_edge_decode(token,&decoded,&pinned));
    pub=central_grant_decode(grant); CHECK(pub&&X509_cmp(pub,decoded.cert)==0);
    CHECK(X509_cmp(pinned,sd.cert)==0);
    CHECK(!central_grant_decode(token));
    CHECK(!central_grant_decode("nca1.AAAA"));
    CHECK(snprintf(config,sizeof(config),"[community:test]\nsubnet=10.10.0.0/24\n[edge:a]\ncommunity=test\nip=10.10.0.2\nkey=%s\nenabled=true\n",grant)>0);
    auth=central_authz_parse(config,strlen(config),NULL,NULL);CHECK(auth);
    run_pair(&sd,&decoded,pinned,auth,CENTRAL_TCP_TLS,1);
    run_pair(&sd,&other,pinned,auth,CENTRAL_TCP_TLS,0);
    run_pair(&fake,&decoded,pinned,auth,CENTRAL_TCP_TLS,0);
#ifndef _WIN32
    run_pair(&sd,&decoded,pinned,auth,CENTRAL_UDP_DTLS,1);
    run_pair(&sd,&other,pinned,auth,CENTRAL_UDP_DTLS,0);
    run_pair(&fake,&decoded,pinned,auth,CENTRAL_UDP_DTLS,0);
#endif
    auth->bindings[0].enabled=0;
    run_pair(&sd,&decoded,pinned,auth,CENTRAL_TCP_TLS,0);
#ifndef _WIN32
    run_pair(&sd,&decoded,pinned,auth,CENTRAL_UDP_DTLS,0);
#endif
    auth->bindings[0].enabled=1;
    session_tests(&server,&edge,&other,grant);
    routed_session_tests(&server,&edge,&other,grant);
    auth->edges[0].enrollment_key[0]='x';
    CHECK(!central_tls_server(&rejected,CENTRAL_TCP_TLS,&server,auth));
    central_authz_destroy(auth);
    X509_free(pub);X509_free(pinned);
    central_identity_clear(&server);central_identity_clear(&edge);central_identity_clear(&other);
    central_identity_clear(&fake);central_identity_clear(&decoded);central_identity_clear(&sd);
    OPENSSL_cleanse(server_token,sizeof(server_token));OPENSSL_cleanse(token,sizeof(token));
    puts("TLS 1.3 mutual authentication and credential checks: PASS");
#ifndef _WIN32
    puts("DTLS 1.2 mutual authentication loopback checks: PASS");
#endif
    return 0;
}
