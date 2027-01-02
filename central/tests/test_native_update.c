/* SPDX-License-Identifier: GPL-3.0-or-later */
#define main central_supernode_main
#include "../src/linux_supernode.c"
#undef main
#define CHECK(x) do{if(!(x)){fprintf(stderr,"FAIL %d: %s\n",__LINE__,#x);exit(1);}}while(0)
int main(void){
    server *s=calloc(1,sizeof(*s));central_server_candidate *cfg=calloc(1,sizeof(*cfg));central_authz *auth=calloc(1,sizeof(*auth));
    CHECK(s&&cfg&&auth);s->cfg=cfg;cfg->authz=auth;auth->edge_count=2;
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
    central_tx_item *item=tx_front(&s->clients[0].queue);central_message m;
    CHECK(item&&central_wire_datagram(item->wire,item->length,&m)&&m.type==CENTRAL_MSG_UPDATE_JOB&&!memcmp(m.payload,&t->job,sizeof(t->job)));
    CHECK(!tx_front(&s->clients[1].queue));central_update_job invalid=t->job;strcpy(invalid.target,"https://bad");
    uint8_t wire[CENTRAL_WIRE_MAX];CHECK(!central_wire_encode(CENTRAL_MSG_UPDATE_JOB,(uint8_t *)&invalid,sizeof(invalid),wire,sizeof(wire)));
    central_update_report r={0};strcpy(r.id,t->job.id);strcpy(r.state,"succeeded");strcpy(r.version,target);
    native_report(s,&s->clients[0],&r);CHECK(!strcmp(t->state,"confirming"));
    strcpy(s->clients[0].version,target);strcpy(s->clients[1].version,target);native_report(s,&s->clients[0],&r);CHECK(!strcmp(t->state,"succeeded"));
    free(auth);free(cfg);free(s);puts("Native task negotiation, conflict block, single delivery, group confirmation PASS");
    return 0;
}
