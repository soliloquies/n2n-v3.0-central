/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef CENTRAL_HOST_H
#define CENTRAL_HOST_H
#include <stdint.h>
#include <string.h>
/* Fixed-size, ASCII-only wire record. Empty fields mean unknown.
 * IDs are correlation hints, never authorization or proof of co-location. */
#define CENTRAL_HOST_SIZE 160u
typedef struct {
    char host[33],installation[33],boot[33],distribution[20],release[20],kind[9],reserved[12];
} central_host_info;
static inline int host_field(const char *s,size_t n,int hex){
    size_t i=0;
    for(;i<n&&s[i];i++){
        unsigned char c=(unsigned char)s[i];
        if(hex? !((c>='0'&&c<='9')||(c>='a'&&c<='f')):
                !((c>='0'&&c<='9')||(c>='a'&&c<='z')||(c>='A'&&c<='Z')||c=='-'||c=='_'||c=='.'))return 0;
    }
    if(i==n||(hex&&i!=0&&i!=32))return 0;
    for(;i<n;i++)if(s[i])return 0;
    return 1;
}
static inline int central_host_valid(const central_host_info *h){
    return sizeof(*h)==CENTRAL_HOST_SIZE&&host_field(h->host,sizeof(h->host),1)&&
        host_field(h->installation,sizeof(h->installation),1)&&host_field(h->boot,sizeof(h->boot),1)&&
        host_field(h->distribution,sizeof(h->distribution),0)&&host_field(h->release,sizeof(h->release),0)&&
        host_field(h->kind,sizeof(h->kind),0)&&
        (!h->kind[0]||!strcmp(h->kind,"deb")||!strcmp(h->kind,"rpm")||!strcmp(h->kind,"binary"))&&host_field(h->reserved,sizeof(h->reserved),0)&&!h->reserved[0]&&
        (!h->installation[0]||h->host[0]);
}
/* Different reply from old servers' echo: never send new message to legacy. */
#define host_cap ((const uint8_t *)"N2HOST01")
#define host_ack ((const uint8_t *)"N2HACK01")
#endif
