/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef CENTRAL_UPDATE_H
#define CENTRAL_UPDATE_H
#include "central_host.h"
#include <stdlib.h>
/* ASCII fixed records: no native endian, pointers, command, or URL fields. */
typedef struct {
    char id[33],host[33],installation[33],boot[33],from[32],target[32],expires[21],members[5];
} central_update_job;
typedef struct {char id[33],state[24],version[32];} central_update_report;
#define CENTRAL_UPDATE_JOB_SIZE 222u
#define CENTRAL_UPDATE_REPORT_SIZE 89u
#define update_cap ((const uint8_t *)"N2UPGD01")
#define update_ack ((const uint8_t *)"N2UPAK01")
#define update_tunnel_cap ((const uint8_t *)"N2UPGD02")
#define update_tunnel_ack ((const uint8_t *)"N2UPAK02")
#define UPDATE_FILE_COUNT 6u
#define UPDATE_CHUNK 1024u
#define UPDATE_REQ_SIZE 38u
#define UPDATE_CHUNK_HEADER 42u
#define UPDATE_MAX_FILE (64u*1024u*1024u)
#define UPDATE_TUNNEL_EXPIRY 3600u
#define UPDATE_DIAG_PREFIX "N2UPDIA"
static inline const char *update_reason(unsigned code){
    const char *r[]={"configured","unsupported-platform-or-install","invalid-host-identity","colocated-supernode","unsafe-local-permissions","missing-or-invalid-release-key","missing-or-invalid-repository-policy","missing-curl","activation-not-enabled"};
    return code<sizeof(r)/sizeof(r[0])?r[code]:"not-negotiated";
}
static inline int update_id(const char *id){return host_field(id,33,1)&&id[0];}
/* Big-endian offsets; no remote filename, URL, or command. */
static inline uint32_t update_u32(const uint8_t *v){
    return ((uint32_t)v[0]<<24)|((uint32_t)v[1]<<16)|((uint32_t)v[2]<<8)|v[3];
}
static inline void update_put32(uint8_t *v,uint32_t n){
    v[0]=(uint8_t)(n>>24);v[1]=(uint8_t)(n>>16);v[2]=(uint8_t)(n>>8);v[3]=(uint8_t)n;
}
static inline uint32_t update_file_limit(unsigned i){
    return i>=UPDATE_FILE_COUNT?0:i%3==0?UPDATE_MAX_FILE:i%3==1?511:8191;
}
static inline int update_request_valid(const uint8_t *v){
    uint32_t off=update_u32(v+34);
    return update_id((const char*)v)&&v[33]<UPDATE_FILE_COUNT&&!(off%UPDATE_CHUNK)&&off<update_file_limit(v[33]);
}
static inline int update_chunk_valid(const uint8_t *v,size_t n){
    if(n<=UPDATE_CHUNK_HEADER||n>UPDATE_CHUNK_HEADER+UPDATE_CHUNK||!update_request_valid(v))return 0;
    uint32_t off=update_u32(v+34),total=update_u32(v+38);
    if(!total||total>update_file_limit(v[33])||off>=total)return 0;
    uint32_t remain=total-off;
    return n-UPDATE_CHUNK_HEADER==(remain<UPDATE_CHUNK?remain:UPDATE_CHUNK);
}
static inline int update_version(const char *v){
    const char *prefix="v3.0-central.3-dev.";
    if(!host_field(v,32,0)||strncmp(v,prefix,strlen(prefix)))return 0;
    const char *n=v+strlen(prefix);
    return n[0]>='1'&&n[0]<='9'&&(!n[1]||(n[1]>='0'&&n[1]<='9'&&!n[2]));
}
static inline int update_decimal(const char *v,size_t cap){
    if(!host_field(v,cap,0)||!v[0])return 0;
    for(;*v;v++)if(*v<'0'||*v>'9')return 0;
    return 1;
}
static inline int central_update_job_valid(const central_update_job *j){
    return sizeof(*j)==CENTRAL_UPDATE_JOB_SIZE&&update_id(j->id)&&update_id(j->host)&&
        update_id(j->installation)&&update_id(j->boot)&&update_version(j->from)&&update_version(j->target)&&
        atoi(j->from+strlen("v3.0-central.3-dev."))>=7&&atoi(j->target+strlen("v3.0-central.3-dev."))>=7&&strcmp(j->from,j->target)&&update_decimal(j->expires,sizeof(j->expires))&&strlen(j->expires)<=10&&
        update_decimal(j->members,sizeof(j->members))&&atoi(j->members)>0&&atoi(j->members)<=32;
}
static inline int central_update_report_valid(const central_update_report *r){
    if(sizeof(*r)!=CENTRAL_UPDATE_REPORT_SIZE||!update_id(r->id)||!host_field(r->state,sizeof(r->state),0)||!update_version(r->version))return 0;
    const char *states[]={"queued","downloading","installing","confirming","succeeded","failed","rolled-back","recovery-required"};
    for(size_t i=0;i<sizeof(states)/sizeof(states[0]);i++)if(!strcmp(r->state,states[i]))return 1;
    return 0;
}
static inline int central_update_terminal(const char *s){
    return !strcmp(s,"succeeded")||!strcmp(s,"failed")||!strcmp(s,"rolled-back")||!strcmp(s,"recovery-required");
}
#endif
