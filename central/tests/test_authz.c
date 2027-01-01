/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "central_authz.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(c) do { if (!(c)) { fprintf(stderr,"line %d: %s\n",__LINE__,#c); exit(1); } } while (0)
/* Synthetic syntax fixtures only. They are not valid generated credentials. */
#define KEY_A "test-key-A-000000000000000000000000000000000000000"
#define KEY_B "test-key-B-000000000000000000000000000000000000000"
#define COMM "[community:private]\nsubnet=10.10.11.0/24\n"
#define EDGE_A "[edge:alpha]\ncommunity=private\nip=10.10.11.11\nkey=" KEY_A "\nenabled=true\n"
#define EDGE_B "[edge:beta]\ncommunity=private\nip=10.10.11.12\nkey=" KEY_B "\nenabled=true\n"
static central_authz *parse(const char *s) {
    size_t line=0; const char *reason=NULL;
    return central_authz_parse(s,strlen(s),&line,&reason);
}
int main(void) {
    central_authz *a=parse(COMM EDGE_A EDGE_B);
    central_authz *b;
    uint8_t original_mac[6];
    CHECK(a && a->edge_count==2 && a->community_count==1);
    CHECK(a->bindings[0].enabled && !a->bindings[0].online);
    CHECK(a->bindings[0].community==1 && a->bindings[0].ip[3]==11);
    CHECK((a->bindings[0].mac[0]&3)==2);
    memcpy(original_mac,a->bindings[0].mac,6);
    b=parse(EDGE_B COMM EDGE_A);
    CHECK(b && central_authz_unchanged(a,0,b,1) && central_authz_unchanged(a,1,b,0));
    central_authz_destroy(b);
    b=parse(COMM EDGE_A "mac=02:00:00:00:00:99\n");
    CHECK(b && !central_authz_unchanged(a,0,b,0));central_authz_destroy(b);
    b=parse(COMM "[edge:alpha]\ncommunity=private\nip=10.10.11.11\nkey=" KEY_B "\nenabled=true\n");
    CHECK(b && !central_authz_unchanged(a,0,b,0));central_authz_destroy(b);
    b=parse(COMM "[edge:alpha]\ncommunity=private\nip=10.10.11.11\nkey=" KEY_A "\nenabled=false\n");
    CHECK(b && !central_authz_unchanged(a,0,b,0));central_authz_destroy(b);
    /* ACL changes in one community do not revoke another. */
    const char *other="[community:other]\nsubnet=192.0.2.0/24\n[edge:gamma]\ncommunity=other\nip=192.0.2.2\nkey=test-key-C-000000000000000000000000000000000000000\nenabled=true\n";
    char config[4096];
    snprintf(config,sizeof(config),"%s%s",COMM EDGE_A EDGE_B,other);
    central_authz *old=parse(config);
    CHECK(old);
    strcat(config,"[policy:test]\ncommunity=other\nsrc=0.0.0.0/0\ndst=0.0.0.0/0\naction=deny\n");
    b=parse(config);
    CHECK(b&&central_authz_unchanged(old,0,b,0)&&central_authz_unchanged(old,1,b,1)&&!central_authz_unchanged(old,2,b,2));
    central_authz_destroy(old);central_authz_destroy(b);
    b=parse(COMM EDGE_A "health-optional=true\nmaintenance-until=1893456000\nplanned-timezone=UTC\n");
    CHECK(b&&b->edges[0].health_optional&&b->edges[0].maintenance_until==1893456000&&b->edges[0].planned_utc);
    CHECK(central_authz_unchanged(a,0,b,0));central_authz_destroy(b);
    CHECK(!parse(COMM EDGE_A "health-optional=true\nhealth-optional=false\n"));
    CHECK(!parse(COMM EDGE_A "maintenance-until=99999999999999999999\n"));
    CHECK(!parse(COMM COMM EDGE_A));
    CHECK(!parse(COMM EDGE_A EDGE_A));
    CHECK(!parse(COMM EDGE_A "enabled=false\n"));
    CHECK(!parse(COMM EDGE_A "unknown=x\n"));
    CHECK(!parse(COMM EDGE_A "[edge:beta]\ncommunity=private\nip=10.10.11.11\nkey=" KEY_B "\nenabled=true\n"));
    CHECK(!parse(COMM EDGE_A "[edge:beta]\ncommunity=private\nip=10.10.11.12\nkey=" KEY_A "\nenabled=true\n"));
    CHECK(!parse(COMM EDGE_A "mac=02:00:00:00:00:01\n" EDGE_B "mac=02:00:00:00:00:01\n"));
    CHECK(!parse(COMM "[edge:bad]\ncommunity=private\nip=10.10.11.0\nkey=" KEY_A "\nenabled=true\n"));
    CHECK(!parse(COMM "[edge:bad]\ncommunity=private\nip=10.10.11.255\nkey=" KEY_A "\nenabled=true\n"));
    CHECK(!parse(COMM "[edge:bad]\ncommunity=private\nip=10.10.12.11\nkey=" KEY_A "\nenabled=true\n"));
    CHECK(!parse(COMM "[edge:bad]\ncommunity=private\nip=10.10.11.11\nkey=short\nenabled=true\n"));
    CHECK(!parse(COMM "[edge:bad]\ncommunity=missing\nip=10.10.11.11\nkey=" KEY_A "\nenabled=true\n"));
    CHECK(!parse("[community:x]\nsubnet=10.10.11.1/24\n"));
    CHECK(!parse("[community:x]\nsubnet=10.10.11.0/32\n"));
    CHECK(!parse("[community:x]\nsubnet=10.10.11.0/\n"));
    CHECK(!parse("[community:x]\nsubnet=10.10.11.0\n"));
    CHECK(!parse("[community:x]\nsubnet=010.10.11.0/24\n"));
    CHECK(!parse(COMM EDGE_A "mac=01:00:00:00:00:00\n"));
    CHECK(!parse(COMM "[edge:bad]\ncommunity=private\n"));
    /* Whole candidate parse failure cannot mutate previously active snapshot. */
    CHECK(a->bindings[0].ip[3]==11 && a->edge_count==2);
    CHECK(!memcmp(original_mac,a->bindings[0].mac,6));
    CHECK(!central_authz_parse(COMM "\0" EDGE_A, sizeof(COMM "\0" EDGE_A)-1, NULL, NULL));
    central_authz_destroy(a);
    puts("central authorization parser tests: PASS");
    return 0;
}
