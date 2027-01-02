/* SPDX-License-Identifier: GPL-3.0-or-later */
#define main central_supernode_main
#include "../src/linux_supernode.c"
#undef main
#define CHECK(x) do{if(!(x)){fprintf(stderr,"FAIL %d: %s\n",__LINE__,#x);exit(1);}}while(0)
static int test_tunnel(server *s,const char *dir,const char *host,const char *inst){
    client *c=&s->clients[0],*other=&s->clients[1];char result[128],repo[PATH_MAX];
    snprintf(repo,sizeof(repo),"%s/repository",dir);CHECK(!mkdir(repo,0700));
    s->update_repo=native_repo_dir(AT_FDCWD,repo);CHECK(s->update_repo>=0);
    char platform[PATH_MAX];snprintf(platform,sizeof(platform),"%s/repository/debian-12-amd64-deb",dir);
    CHECK(!mkdir(platform,0700));
    int platform_fd=native_repo_dir(s->update_repo,"debian-12-amd64-deb");CHECK(platform_fd>=0);
    const char versions[][32]={"v3.0-central.3-dev.8","v3.0-central.3-dev.9"};
    const char *files[]={"package.pkg","package.manifest","package.sig"};
    uint8_t body[2*UPDATE_CHUNK]={0};body[UPDATE_CHUNK]=0x42;
    for(unsigned i=0;i<2;i++){
        CHECK(!mkdirat(platform_fd,versions[i],0700));
        int v=native_repo_dir(platform_fd,versions[i]);CHECK(v>=0);
        for(unsigned j=0;j<3;j++){
            int fd=openat(v,files[j],O_CREAT|O_EXCL|O_WRONLY,0600);CHECK(fd>=0);
            size_t size=j?32:sizeof(body);CHECK(write(fd,body,size)==(ssize_t)size);close(fd);
        }
        close(v);
    }
    strcpy(c->version,versions[0]);strcpy(other->version,versions[0]);
    context x={s,c},y={s,other};central_message cap={CENTRAL_MSG_PING,update_tunnel_cap,8},msg;
    CHECK(receive(&x,&cap)&&receive(&y,&cap)&&c->update_tunnel&&other->update_tunnel);
    while(tx_pending(&c->queue)){CHECK(tx_front(&c->queue));tx_pop(&c->queue); }
    while(tx_pending(&other->queue)){CHECK(tx_front(&other->queue));tx_pop(&other->queue); }
    CHECK(native_schedule(s,host,inst,versions[1],result));
    native_task *t=native_latest(s);CHECK(t&&native_tunnel_job(&t->job));
    uint8_t req[UPDATE_REQ_SIZE]={0};memcpy(req,t->job.id,33);req[33]=0;update_put32(req+34,UPDATE_CHUNK);
    native_chunk(s,c,req);CHECK(c->queue.bn==1);
    central_tx_item *item=tx_front(&c->queue);
    CHECK(item&&central_wire_datagram(item->wire,item->length,&msg)&&msg.type==CENTRAL_MSG_UPDATE_CHUNK&&
        update_u32(msg.payload+38)==sizeof(body)&&msg.payload[UPDATE_CHUNK_HEADER]==0x42);
    tx_pop(&c->queue);
    req[0]=req[0]=='a'?'b':'a';native_chunk(s,c,req);CHECK(!c->queue.bn);memcpy(req,t->job.id,33);
    strcpy(other->host.installation,host);native_chunk(s,other,req);CHECK(!other->queue.bn);strcpy(other->host.installation,inst);
    update_put32(req+34,2*UPDATE_CHUNK);native_chunk(s,c,req);CHECK(!c->queue.bn); /* end of file */
    update_put32(req+34,0);native_chunk(s,c,req);CHECK(c->queue.bn==1);
    uint8_t ping[8]={0},wire[CENTRAL_WIRE_MAX];
    size_t n=central_wire_encode(CENTRAL_MSG_PONG,ping,8,wire,sizeof(wire));CHECK(n&&tx_push(&c->queue,wire,n,NULL));
    CHECK(tx_front(&c->queue)->wire[4]==CENTRAL_MSG_PONG);tx_pop(&c->queue);
    CHECK(tx_front(&c->queue)->wire[4]==CENTRAL_MSG_UPDATE_CHUNK);tx_pop(&c->queue);CHECK(!tx_pending(&c->queue));
    strcpy(t->state,"unknown");native_chunk(s,c,req);CHECK(!c->queue.bn);
    for(unsigned i=0;i<2;i++){
        int v=native_repo_dir(platform_fd,versions[i]);CHECK(v>=0);
        for(unsigned j=0;j<3;j++)CHECK(!unlinkat(v,files[j],0));
        close(v);CHECK(!unlinkat(platform_fd,versions[i],AT_REMOVEDIR));
    }
    close(platform_fd);CHECK(!unlinkat(s->update_repo,"debian-12-amd64-deb",AT_REMOVEDIR));close(s->update_repo);
    CHECK(!rmdir(repo));puts("Native tunnel repo: authenticated scope, offsets, queue priority, unknown-task block PASS");return 0;
}
int main(void){
    server *s=calloc(1,sizeof(*s));central_server_candidate *cfg=calloc(1,sizeof(*cfg));central_authz *auth=calloc(1,sizeof(*auth));
    CHECK(s&&cfg&&auth);char dir[]="/tmp/n2n-native-test.XXXXXX";CHECK(mkdtemp(dir)&&native_load(s,dir));s->cfg=cfg;cfg->authz=auth;auth->edge_count=2;
    const char *host="0123456789abcdef0123456789abcdef",*inst="fedcba9876543210fedcba9876543210";
    for(size_t i=0;i<MAX_CLIENTS;i++)s->clients[i].fd=-1;
    for(unsigned i=0;i<2;i++){
        client *c=&s->clients[i];c->fd=(int)i;c->generation=i+1;c->ssl=(SSL *)(uintptr_t)(i+1);
        snprintf(c->edge_id,sizeof(c->edge_id),"test-%u",i);strcpy(auth->edges[i].id,c->edge_id);s->sessions.live[i].channel=c->ssl;
        strcpy(c->host.host,host);strcpy(c->host.installation,inst);strcpy(c->host.boot,host);
        strcpy(c->host.distribution,"debian");strcpy(c->host.release,"12");strcpy(c->host.kind,"deb");
        strcpy(c->version,"v3.0-central.3-dev.7");c->platform=1;c->host_capable=1;
        context x={s,c};central_message m={CENTRAL_MSG_PING,update_cap,8},reply;
        CHECK(receive(&x,&m)&&c->update_capable);
        central_tx_item *item=tx_front(&c->queue);
        CHECK(item&&central_wire_datagram(item->wire,item->length,&reply)&&!memcmp(reply.payload,update_ack,8));
        tx_pop(&c->queue);
    }
    char result[128],target[32]="v3.0-central.3-dev.8",h[33],ins[33];strcpy(h,host);strcpy(ins,inst);
    strcpy(s->clients[1].host.boot,inst);CHECK(!native_schedule(s,h,ins,target,result));
    strcpy(s->clients[1].host.boot,host);
    CHECK(native_schedule(s,h,ins,target,result));native_task *t=native_latest(s);CHECK(t&&t->count==2&&!strcmp(t->job.members,"2"));
    CHECK(!native_schedule(s,h,ins,target,result));native_tick(s);
    server *restored=calloc(1,sizeof(*restored));CHECK(restored&&native_load(restored,dir));
    CHECK(!strcmp(native_latest(restored)->state,"unknown")&&!strcmp(native_latest(restored)->job.id,t->job.id));
    CHECK(native_blocked(native_latest(restored)));close(restored->update_dir);free(restored);
    central_tx_item *item=tx_front(&s->clients[0].queue);central_message m;
    CHECK(item&&central_wire_datagram(item->wire,item->length,&m)&&m.type==CENTRAL_MSG_UPDATE_JOB&&!memcmp(m.payload,&t->job,sizeof(t->job)));
    CHECK(!tx_front(&s->clients[1].queue));central_update_job invalid=t->job;strcpy(invalid.target,"https://bad");
    uint8_t wire[CENTRAL_WIRE_MAX];CHECK(!central_wire_encode(CENTRAL_MSG_UPDATE_JOB,(uint8_t *)&invalid,sizeof(invalid),wire,sizeof(wire)));
    central_update_report r={0};strcpy(r.id,t->job.id);strcpy(r.state,"succeeded");strcpy(r.version,target);
    native_report(s,&s->clients[0],&r);CHECK(!strcmp(t->state,"confirming"));
    strcpy(s->clients[0].version,target);strcpy(s->clients[1].version,target);native_report(s,&s->clients[0],&r);CHECK(!strcmp(t->state,"succeeded"));
    restored=calloc(1,sizeof(*restored));CHECK(restored&&native_load(restored,dir));
    CHECK(!strcmp(native_latest(restored)->state,"succeeded"));close(restored->update_dir);free(restored);
    CHECK(!test_tunnel(s,dir,h,ins));
    CHECK(!unlinkat(s->update_dir,"native-tasks.v1",0));close(s->update_dir);CHECK(!rmdir(dir));
    free(auth);free(cfg);free(s);puts("Native task negotiation, conflict block, single delivery, group confirmation PASS");
    return 0;
}
