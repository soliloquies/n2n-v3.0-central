/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "central_startup.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(c) do {if(!(c)){fprintf(stderr,"line %d: %s\n",__LINE__,#c);exit(1);}}while(0)
int main(int argc,char **argv) {
    central_server_candidate *s;
    central_edge_candidate *e;
    const char *reason=NULL;size_t line=0;
    CHECK(argc==5);
    s=central_server_load(argv[1],&line,&reason);
    CHECK(s&&s->authz->edge_count==1&&s->tcp.ctx&&s->udp.ctx);
    e=central_edge_load(argv[2],&line,&reason);
    CHECK(e&&e->tcp.ctx&&e->udp.ctx&&e->config.key[0]==0&&e->config.port==57654);
    CHECK(!central_server_load(argv[3],&line,&reason)&&reason);
    CHECK(!central_edge_load(argv[4],&line,&reason)&&reason);
    central_server_candidate_free(s);central_edge_candidate_free(e);
    puts("Central startup candidate checks: PASS");
    return 0;
}
