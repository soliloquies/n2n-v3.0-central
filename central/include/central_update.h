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
static inline int update_id(const char *id){return host_field(id,33,1)&&id[0];}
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
