/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "central_startup.h"
#include <stdlib.h>

void central_server_candidate_free(central_server_candidate *c) {
    if(!c) return;
    central_tls_clear(&c->tcp);central_tls_clear(&c->udp);
    central_identity_clear(&c->identity);central_authz_destroy(c->authz);
    central_secret_clear(c,sizeof(*c));free(c);
}
void central_edge_candidate_free(central_edge_candidate *c) {
    if(!c) return;
    central_tls_clear(&c->tcp);central_tls_clear(&c->udp);
    central_identity_clear(&c->identity);X509_free(c->server);
    central_secret_clear(c,sizeof(*c));free(c);
}
static void clear_buffer(char *p,size_t cap) {
    if(p) {central_secret_clear(p,cap);free(p);}
}
central_server_candidate *central_server_load_edges(const char *path,const char *override_edges,size_t *line,const char **reason) {
    central_server_candidate *c=calloc(1,sizeof(*c));
    size_t cap=CENTRAL_CONFIG_MAX+1u,n;
    char *buf=malloc(cap);
    const char *error="allocation failed";
    size_t error_line=0;
    if(!c||!buf) goto fail;
    error="cannot read private supernode config";
    n=central_private_read(path,buf,CENTRAL_RUNTIME_CONFIG_MAX+1u);
    if(!n) goto fail;
    if(!central_server_config_parse(buf,n,&c->config,&error_line,&error)) goto fail;
    central_secret_clear(buf,n);
    error="cannot read private server identity";
    n=central_private_read(c->config.server_key_file,buf,CENTRAL_KEY_MAX+2u);
    if(!n) goto fail;
    if(buf[n-1]=='\n') buf[--n]=0;
    error="invalid server identity";
    if(!central_server_decode(buf,&c->identity)) goto fail;
    central_secret_clear(buf,CENTRAL_KEY_MAX+2u);
    error="cannot read private authorization config";
    n=central_private_read(override_edges?override_edges:c->config.edge_config,buf,cap);
    if(!n) goto fail;
    unsigned digest_len=0;
    if(EVP_Digest(buf,n,c->authz_digest,&digest_len,EVP_sha256(),NULL)!=1||digest_len!=32)goto fail;
    c->authz=central_authz_parse(buf,n,&error_line,&error);
    if(!c->authz) goto fail;
    error="invalid authorization credentials or secure transport policy";
    if(c->config.allow_tcp&&!central_tls_server(&c->tcp,CENTRAL_TCP_TLS,&c->identity,c->authz)) goto fail;
    if(c->config.allow_udp&&!central_tls_server(&c->udp,CENTRAL_UDP_DTLS,&c->identity,c->authz)) goto fail;
    clear_buffer(buf,cap);
    if(line) *line=0;
    if(reason) *reason=NULL;
    return c;
fail:
    clear_buffer(buf,cap);central_server_candidate_free(c);
    if(line) *line=error_line;
    if(reason) *reason=error;
    return NULL;
}
central_server_candidate *central_server_load(const char *path,size_t *line,const char **reason) {
    return central_server_load_edges(path,NULL,line,reason);
}
central_edge_candidate *central_edge_load(const char *path,size_t *line,const char **reason) {
    central_edge_candidate *c=calloc(1,sizeof(*c));
    size_t cap=CENTRAL_RUNTIME_CONFIG_MAX+1u,n;
    char *buf=malloc(cap);
    const char *error="allocation failed";
    size_t error_line=0;
    if(!c||!buf) goto fail;
    error="cannot read private edge config";
    n=central_private_read(path,buf,cap);
    if(!n) goto fail;
    if(!central_edge_config_parse(buf,n,&c->config,&error_line,&error)) goto fail;
    error="invalid edge enrollment identity";
    if(!central_edge_decode(c->config.key,&c->identity,&c->server)) goto fail;
    central_secret_clear(c->config.key,sizeof(c->config.key));
    error="invalid secure transport policy";
    if(c->config.transport!=CENTRAL_UDP&&!central_tls_client(&c->tcp,CENTRAL_TCP_TLS,&c->identity,c->server)) goto fail;
    if(c->config.transport!=CENTRAL_TCP&&!central_tls_client(&c->udp,CENTRAL_UDP_DTLS,&c->identity,c->server)) goto fail;
    clear_buffer(buf,cap);
    if(line) *line=0;
    if(reason) *reason=NULL;
    return c;
fail:
    clear_buffer(buf,cap);central_edge_candidate_free(c);
    if(line) *line=error_line;
    if(reason) *reason=error;
    return NULL;
}
