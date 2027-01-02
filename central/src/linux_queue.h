/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef CENTRAL_LINUX_QUEUE_H
#define CENTRAL_LINUX_QUEUE_H
#include "central_sessions.h"
#include <string.h>
#define CENTRAL_CONTROL_SLOTS 8u
#define CENTRAL_DATA_SLOTS 16u
#define CENTRAL_BULK_SLOTS 8u
typedef struct {
    uint8_t wire[CENTRAL_WIRE_MAX];
    size_t length;
    central_dispatch route;
} central_tx_item;
typedef struct {
    central_tx_item control[CENTRAL_CONTROL_SLOTS], data[CENTRAL_DATA_SLOTS], bulk[CENTRAL_BULK_SLOTS];
    unsigned ch,cn,dh,dn,bh,bn;
    int active; /* 1 control, 2 data; pinned across SSL WANT retries */
} central_tx_queue;
static inline int tx_pending(const central_tx_queue *q){return q->cn||q->dn||q->bn;}
static inline int tx_push(central_tx_queue *q,const uint8_t *wire,size_t len,const central_dispatch *route) {
    central_tx_item *item;
    if(len<CENTRAL_WIRE_HEADER||len>CENTRAL_WIRE_MAX)return 0;
    if(wire[4]==CENTRAL_MSG_UPDATE_REQUEST||wire[4]==CENTRAL_MSG_UPDATE_CHUNK){
        if(route||q->bn==CENTRAL_BULK_SLOTS)return 0;
        item=&q->bulk[(q->bh+q->bn++)%CENTRAL_BULK_SLOTS];
    }else if(route||wire[4]==CENTRAL_MSG_DATA) {
        if(q->dn==CENTRAL_DATA_SLOTS)return 0;
        item=&q->data[(q->dh+q->dn++)%CENTRAL_DATA_SLOTS];
    }else{
        if(q->cn==CENTRAL_CONTROL_SLOTS)return 0;
        item=&q->control[(q->ch+q->cn++)%CENTRAL_CONTROL_SLOTS];
    }
    memcpy(item->wire,wire,len);item->length=len;
    if(route)item->route=*route;else memset(&item->route,0,sizeof(item->route));
    return 1;
}
static inline central_tx_item *tx_front(central_tx_queue *q) {
    if(!q->active)q->active=q->cn?1:q->dn?2:q->bn?3:0;
    return q->active==1?&q->control[q->ch]:q->active==2?&q->data[q->dh]:q->active==3?&q->bulk[q->bh]:NULL;
}
static inline void tx_pop(central_tx_queue *q) {
    if(q->active==1){OPENSSL_cleanse(&q->control[q->ch],sizeof(q->control[q->ch]));q->ch=(q->ch+1)%CENTRAL_CONTROL_SLOTS;q->cn--;}
    else if(q->active==2){q->dh=(q->dh+1)%CENTRAL_DATA_SLOTS;q->dn--;}
    else if(q->active==3){OPENSSL_cleanse(&q->bulk[q->bh],sizeof(q->bulk[q->bh]));q->bh=(q->bh+1)%CENTRAL_BULK_SLOTS;q->bn--;}
    q->active=0;
}
#endif
