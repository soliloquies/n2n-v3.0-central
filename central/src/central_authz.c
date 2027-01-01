/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "central_authz.h"

#include <stdlib.h>
#include <string.h>

static void wipe(void *p, size_t n) {
    volatile unsigned char *q = p;
    while (n--) *q++ = 0;
}

void central_authz_destroy(central_authz *a) {
    if (a) { wipe(a, sizeof(*a)); free(a); }
}

static char *trim(char *s) {
    char *end;
    while (*s == ' ' || *s == '\t') ++s;
    end = s + strlen(s);
    while (end > s && (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\r'))
        *--end = 0;
    return s;
}

static int valid_name(const char *s) {
    size_t n = strlen(s), i;
    if (!n || n > CENTRAL_NAME_MAX) return 0;
    for (i = 0; i < n; ++i) {
        char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.'))
            return 0;
    }
    return 1;
}

static int number(const char **p, unsigned max, unsigned *result) {
    const char *s = *p;
    unsigned n = 0;
    if (*s < '0' || *s > '9') return 0;
    if (*s == '0' && s[1] >= '0' && s[1] <= '9') return 0;
    do {
        n = n * 10u + (unsigned)(*s++ - '0');
        if (n > max) return 0;
    } while (*s >= '0' && *s <= '9');
    *p = s; *result = n; return 1;
}

static int ip4(const char **p, uint8_t ip[4]) {
    unsigned i, n;
    for (i = 0; i < 4; ++i) {
        if (!number(p, 255, &n)) return 0;
        ip[i] = (uint8_t)n;
        if (i != 3) {
            if (**p != '.') return 0;
            ++*p;
        }
    }
    return 1;
}

static int cidr(const char **p,central_cidr *c) {
    uint8_t i;
    if(!ip4(p,c->network)||**p!='/')return 0;
    ++*p;
    if(!number(p,32,&c->prefix))return 0;
    for(i=0;i<32;i++)if(i>=c->prefix&&(c->network[i/8]&(128u>>(i%8))))return 0;
    return 1;
}
static int route_cidr_valid(const central_cidr *c) {
    static const central_cidr forbidden[]={{{0,0,0,0},8},{{127,0,0,0},8},
        {{169,254,0,0},16},{{224,0,0,0},3}};
    size_t i;
    if(!c->prefix)return 0;
    for(i=0;i<sizeof(forbidden)/sizeof(forbidden[0]);i++)
        if(central_cidr_overlap(c,&forbidden[i]))return 0;
    return 1;
}
static int hex_digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
static int parse_mac(const char *s, uint8_t mac[6]) {
    size_t i;
    if (strlen(s) != 17) return 0;
    for (i = 0; i < 6; ++i) {
        int h = hex_digit(s[3*i]), l = hex_digit(s[3*i+1]);
        if (h < 0 || l < 0 || (i < 5 && s[3*i+2] != ':')) return 0;
        mac[i] = (uint8_t)(h * 16 + l);
    }
    return central_valid_mac(mac);
}
static void auto_mac(const char *s, uint8_t mac[6]) {
    /* FNV-1a only for stable non-secret logical MAC allocation; not crypto.
     * Collisions (including manually assigned MACs) are rejected below. */
    uint64_t h = UINT64_C(14695981039346656037);
    unsigned i;
    while (*s) { h ^= (uint8_t)*s++; h *= UINT64_C(1099511628211); }
    for (i = 0; i < 6; ++i) { mac[i] = (uint8_t)h; h >>= 8; }
    mac[0] = (uint8_t)((mac[0] & 0xfcu) | 2u);
}
static int valid_key_token(const char *s) {
    size_t i, n = strlen(s);
    /* Size floor is not an entropy test; crypto decoder must validate format. */
    if (n < 43 || n > CENTRAL_KEY_MAX) return 0;
    for (i = 0; i < n; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (c <= 32 || c >= 127 || c == '<' || c == '>') return 0;
    }
    return 1;
}

central_authz *central_authz_parse(const char *data, size_t length,
    size_t *error_line, const char **error_reason) {
    central_authz *a = NULL;
    size_t pos = 0, line_no = 0, i, j, idx = 0;
    unsigned char cf[CENTRAL_MAX_COMMUNITIES] = {0};
    unsigned short ef[CENTRAL_MAX_EDGES] = {0};
    unsigned char pf[CENTRAL_MAX_POLICIES] = {0};
    char line[CENTRAL_KEY_MAX + 128u] = {0};
    const char *err = "invalid configuration";
    enum { NONE, COMMUNITY, EDGE, POLICY } section = NONE;
#define FAIL(s) do { err = (s); goto fail; } while (0)
    if (error_line) *error_line = 0;
    if (error_reason) *error_reason = NULL;
    if (!data || !length || length > CENTRAL_CONFIG_MAX || memchr(data, 0, length))
        FAIL("invalid input size or embedded NUL");
    a = calloc(1, sizeof(*a));
    if (!a) FAIL("allocation failed");
    while (pos < length) {
        size_t begin = pos, n;
        char *s, *v, *end;
        ++line_no;
        while (pos < length && data[pos] != '\n') ++pos;
        n = pos - begin;
        if (pos < length) ++pos;
        if (n >= sizeof(line)) FAIL("line too long");
        wipe(line, sizeof(line));
        memcpy(line, data + begin, n); line[n] = 0;
        s = trim(line);
        if (!*s || *s == '#' || *s == ';') continue;
        if (*s == '[') {
            end = strrchr(s, ']');
            if (!end || end[1]) FAIL("invalid section");
            *end = 0;
            if (!strncmp(s, "[community:", 11)) {
                s += 11;
                if (!valid_name(s) || a->community_count >= CENTRAL_MAX_COMMUNITIES)
                    FAIL("invalid community name or limit exceeded");
                for (i = 0; i < a->community_count; ++i)
                    if (!strcmp(s, a->communities[i].name)) FAIL("duplicate community");
                section = COMMUNITY; idx = a->community_count++;
                memcpy(a->communities[idx].name, s, strlen(s)+1u);
            } else if (!strncmp(s, "[edge:", 6)||!strncmp(s,"[edge ",6)) {
                s += 6;
                if (!valid_name(s) || a->edge_count >= CENTRAL_MAX_EDGES)
                    FAIL("invalid edge ID or limit exceeded");
                for (i = 0; i < a->edge_count; ++i)
                    if (!strcmp(s, a->edges[i].id)) FAIL("duplicate edge ID");
                section = EDGE; idx = a->edge_count++;
                memcpy(a->edges[idx].id, s, strlen(s)+1u);
                auto_mac(s, a->bindings[idx].mac);
            } else if (!strncmp(s,"[policy:",8)||!strncmp(s,"[policy ",8)) {
                s+=8;
                if(!valid_name(s)||a->routing.policy_count>=CENTRAL_MAX_POLICIES)FAIL("invalid policy name or limit");
                for(i=0;i<a->routing.policy_count;i++)if(!strcmp(s,a->routing.policies[i].id))FAIL("duplicate policy");
                section=POLICY;idx=a->routing.policy_count++;
                memcpy(a->routing.policies[idx].id,s,strlen(s)+1u);
                a->routing.policies[idx].source=a->routing.policies[idx].destination=SIZE_MAX;
                a->routing.policies[idx].priority=1000u+(unsigned)idx;
            } else FAIL("unknown section");
            continue;
        }
        v = strchr(s, '=');
        if (!v || section == NONE) FAIL("invalid field");
        *v++ = 0; s = trim(s); v = trim(v);
        if (section == COMMUNITY) {
            const char *p = v;
            central_community *c = &a->communities[idx];
            if (!strcmp(s,"allow-p2p")) {
                if(cf[idx]&2)FAIL("duplicate P2P setting");
                if(!strcmp(v,"true"))c->allow_p2p=1;
                else if(strcmp(v,"false"))FAIL("invalid P2P setting");
                cf[idx]|=2;continue;
            }
            if (strcmp(s, "subnet") || (cf[idx]&1)) FAIL("unknown or duplicate community field");
            if (!ip4(&p, c->network) || *p++ != '/' ||
                !number(&p, 30, &c->prefix) || *p || !c->prefix)
                FAIL("invalid IPv4 subnet");
            /* Verify canonical subnet base, including unused communities. */
            {
                uint8_t probe[4];
                memcpy(probe, c->network, 4);
                probe[3] |= 1u;
                if (!central_valid_host(c->network, c->prefix, probe))
                    FAIL("invalid or noncanonical IPv4 subnet");
            }
            cf[idx] |= 1;
        } else if(section==POLICY) {
            central_acl *p=&a->routing.policies[idx];unsigned bit;
            const char *q=v;
            if(!strcmp(s,"community"))bit=1;
            else if(!strcmp(s,"src"))bit=2;
            else if(!strcmp(s,"dst"))bit=4;
            else if(!strcmp(s,"action"))bit=8;
            else if(!strcmp(s,"priority"))bit=16;
            else if(!strcmp(s,"src-edge"))bit=32;
            else if(!strcmp(s,"dst-edge"))bit=64;
            else FAIL("unknown policy field");
            if(pf[idx]&bit)FAIL("duplicate policy field");
            pf[idx]|=(unsigned char)bit;
            if(bit==1||bit==32||bit==64) {
                if(!valid_name(v))FAIL("invalid policy reference");
                strcpy(bit==1?p->community_name:bit==32?p->src_edge:p->dst_edge,v);
            } else if(bit==2||bit==4) {
                if(!cidr(&q,bit==2?&p->src:&p->dst)||*q)FAIL("invalid policy CIDR");
            } else if(bit==8) {
                if(!strcmp(v,"allow"))p->allow=1;
                else if(strcmp(v,"deny"))FAIL("invalid policy action");
            } else if(!number(&q,65535,&p->priority)||*q)FAIL("invalid policy priority");
        } else {
            central_binding *b = &a->bindings[idx];
            central_edge_auth *e = &a->edges[idx];
            unsigned bit;
            if (!strcmp(s,"community")) bit=1;
            else if (!strcmp(s,"ip")) bit=2;
            else if (!strcmp(s,"key")) bit=4;
            else if (!strcmp(s,"enabled")) bit=8;
            else if (!strcmp(s,"mac")) bit=16;
            else if (!strcmp(s,"allowed-subnets")) bit=32;
            else if (!strcmp(s,"planned-offline")) bit=64;
            else if (!strcmp(s,"allow-p2p")) bit=128;
            else if (!strcmp(s,"health-optional")) bit=256;
            else if (!strcmp(s,"maintenance-until")) bit=512;
            else if (!strcmp(s,"planned-timezone")) bit=1024;
            else FAIL("unknown edge field");
            if (ef[idx] & bit) FAIL("duplicate edge field");
            ef[idx] |= (unsigned short)bit;
            if (bit == 1) {
                if (!valid_name(v)) FAIL("invalid community reference");
                memcpy(e->community_name,v,strlen(v)+1u);
            } else if (bit == 2) {
                const char *p = v;
                if (!ip4(&p,b->ip) || *p) FAIL("invalid IPv4 address");
            } else if (bit == 4) {
                if (!valid_key_token(v)) FAIL("invalid enrollment key token");
                memcpy(e->enrollment_key,v,strlen(v)+1u);
            } else if (bit == 8) {
                if (!strcmp(v,"true")) b->enabled=1;
                else if (strcmp(v,"false")) FAIL("invalid enabled value");
            } else if(bit==16) {
                if(!parse_mac(v,b->mac))FAIL("invalid MAC address");
            } else if(bit==128) {
                if(!strcmp(v,"true"))e->allow_p2p=1;
                else if(strcmp(v,"false"))FAIL("invalid P2P setting");
            } else if(bit==256) {
                if(!strcmp(v,"true"))e->health_optional=1;
                else if(strcmp(v,"false"))FAIL("invalid health policy");
            } else if(bit==512) {
                uint64_t stamp=0;const char *q=v;
                if(!*q)FAIL("invalid maintenance deadline");
                for(;*q;q++){
                    if(*q<'0'||*q>'9'||stamp>UINT64_C(410244480))FAIL("invalid maintenance deadline");
                    stamp=stamp*10u+(unsigned)(*q-'0');
                }
                if(stamp>UINT64_C(4102444800))FAIL("invalid maintenance deadline");
                e->maintenance_until=stamp;
            } else if(bit==1024) {
                if(!strcmp(v,"UTC"))e->planned_utc=1;
                else if(strcmp(v,"local"))FAIL("invalid planned timezone");
            } else if(bit==64) {
                unsigned h,m,h2,m2;
                if(strlen(v)!=11||v[2]!=':'||v[5]!='-'||v[8]!=':')FAIL("invalid planned window");
                for(i=0;i<11;i++)if(i!=2&&i!=5&&i!=8&&(v[i]<'0'||v[i]>'9'))FAIL("invalid planned window");
                h=(unsigned)(v[0]-'0')*10u+(unsigned)(v[1]-'0');
                m=(unsigned)(v[3]-'0')*10u+(unsigned)(v[4]-'0');
                h2=(unsigned)(v[6]-'0')*10u+(unsigned)(v[7]-'0');
                m2=(unsigned)(v[9]-'0')*10u+(unsigned)(v[10]-'0');
                if(h>23||h2>23||m>59||m2>59||h*60+m==h2*60+m2)FAIL("invalid planned window");
                e->planned=1;e->planned_start=h*60+m;e->planned_end=h2*60+m2;
            } else {
                const char *q=v;size_t added=0;
                do {
                    central_route *r;
                    while(*q==' '||*q=='\t')q++;
                    if(a->routing.route_count>=CENTRAL_MAX_ROUTES||added++>=16)FAIL("subnet limit");
                    r=&a->routing.routes[a->routing.route_count++];
                    r->owner=idx;
                    if(!cidr(&q,&r->cidr)||!route_cidr_valid(&r->cidr))FAIL("invalid routed subnet");
                    while(*q==' '||*q=='\t')q++;
                    if(!*q)break;
                    if(*q++!=',')FAIL("invalid subnet separator");
                }while(1);
            }
        }
    }
    /* Validate entire candidate before publishing. No partial reload. */
    line_no = 0;
    if (!a->community_count) FAIL("no communities configured");
    for (i = 0; i < a->community_count; ++i)
        if (!(cf[i]&1)) FAIL("missing subnet");
    for (i = 0; i < a->edge_count; ++i) {
        central_binding *b = &a->bindings[i];
        if ((ef[i] & 15u) != 15u) FAIL("missing required edge field");
        for (j = 0; j < a->community_count; ++j)
            if (!strcmp(a->edges[i].community_name,a->communities[j].name)) break;
        if (j == a->community_count) FAIL("unknown edge community");
        b->community = (uint32_t)j + 1u;
        if (!central_valid_host(a->communities[j].network,
                a->communities[j].prefix,b->ip)) FAIL("invalid edge host address");
        for (j = 0; j < i; ++j) {
            if (!memcmp(b->ip,a->bindings[j].ip,4)) FAIL("duplicate edge IP");
            if (!memcmp(b->mac,a->bindings[j].mac,6)) FAIL("duplicate edge MAC");
            if (!strcmp(a->edges[i].enrollment_key,a->edges[j].enrollment_key))
                FAIL("duplicate enrollment key");
        }
    }
    for(i=0;i<a->routing.route_count;i++) {
        central_route *r=&a->routing.routes[i];
        uint32_t comm=a->bindings[r->owner].community;
        central_cidr overlay;
        memcpy(overlay.network,a->communities[comm-1].network,4);
        overlay.prefix=a->communities[comm-1].prefix;
        if(central_cidr_overlap(&r->cidr,&overlay))FAIL("routed subnet overlaps community overlay");
        for(j=0;j<a->edge_count;j++)if(j!=r->owner&&central_cidr_contains(&r->cidr,a->bindings[j].ip))
            FAIL("routed subnet covers another edge virtual address");
        for(j=0;j<i;j++) {
            central_route *q=&a->routing.routes[j];
            if(a->bindings[q->owner].community==comm&&central_cidr_overlap(&r->cidr,&q->cidr)&&
                (r->owner!=q->owner||r->cidr.prefix==q->cidr.prefix))FAIL("conflicting or duplicate routed subnet");
        }
    }
    for(i=0;i<a->routing.policy_count;i++) {
        central_acl *p=&a->routing.policies[i];
        if((pf[i]&15u)!=15u)FAIL("missing policy field");
        for(j=0;j<a->community_count;j++)if(!strcmp(p->community_name,a->communities[j].name))break;
        if(j==a->community_count)FAIL("unknown policy community");
        p->community=(uint32_t)j+1;
        for(j=0;j<a->edge_count;j++) {
            if(!strcmp(p->src_edge,a->edges[j].id))p->source=j;
            if(!strcmp(p->dst_edge,a->edges[j].id))p->destination=j;
        }
        if((*p->src_edge&&(p->source==SIZE_MAX||a->bindings[p->source].community!=p->community))||
           (*p->dst_edge&&(p->destination==SIZE_MAX||a->bindings[p->destination].community!=p->community)))
            FAIL("invalid policy edge reference");
        for(j=0;j<i;j++)if(a->routing.policies[j].community==p->community&&a->routing.policies[j].priority==p->priority)
            FAIL("duplicate policy priority");
    }
    wipe(line,sizeof(line));
    return a;
fail:
    wipe(line,sizeof(line));
    central_authz_destroy(a);
    if (error_line) *error_line = line_no;
    if (error_reason) *error_reason = err;
    return NULL;
#undef FAIL
}

int central_authz_unchanged(const central_authz *old, size_t oi,
    const central_authz *next, size_t ni) {
    const central_binding *a, *b;
    const central_community *ac, *bc;
    if (!old || !next || oi >= old->edge_count || ni >= next->edge_count) return 0;
    if(strcmp(old->edges[oi].id,next->edges[ni].id))return 0;
    a = &old->bindings[oi]; b = &next->bindings[ni];
    if (!a->enabled || !b->enabled || a->community == 0 || b->community == 0 ||
        a->community > old->community_count || b->community > next->community_count) return 0;
    ac = &old->communities[a->community-1]; bc = &next->communities[b->community-1];
    /* Compare only policies and routed ownership in this community. Stable
     * names, not snapshot indexes, identify owners across reloads. */
    /* Linear comparison, conservatively invalidate reordered rules within
     * the same community instead of quadratic matching during reload. */
    size_t ri=0,rj=0;
    for(;;){
        while(ri<old->routing.route_count&&old->bindings[old->routing.routes[ri].owner].community!=a->community)ri++;
        while(rj<next->routing.route_count&&next->bindings[next->routing.routes[rj].owner].community!=b->community)rj++;
        if(ri==old->routing.route_count||rj==next->routing.route_count){
            if(ri!=old->routing.route_count||rj!=next->routing.route_count)return 0;
            break;
        }
        const central_route *r=&old->routing.routes[ri++],*q=&next->routing.routes[rj++];
        if(strcmp(old->edges[r->owner].id,next->edges[q->owner].id)||
           r->cidr.prefix!=q->cidr.prefix||memcmp(r->cidr.network,q->cidr.network,4))return 0;
    }
    ri=rj=0;
    for(;;){
        while(ri<old->routing.policy_count&&old->routing.policies[ri].community!=a->community)ri++;
        while(rj<next->routing.policy_count&&next->routing.policies[rj].community!=b->community)rj++;
        if(ri==old->routing.policy_count||rj==next->routing.policy_count){
            if(ri!=old->routing.policy_count||rj!=next->routing.policy_count)return 0;
            break;
        }
        const central_acl *r=&old->routing.policies[ri++],*q=&next->routing.policies[rj++];
        if(strcmp(r->id,q->id)||r->priority!=q->priority||r->allow!=q->allow||
           strcmp(r->src_edge,q->src_edge)||strcmp(r->dst_edge,q->dst_edge)||
           r->src.prefix!=q->src.prefix||r->dst.prefix!=q->dst.prefix||
           memcmp(r->src.network,q->src.network,4)||memcmp(r->dst.network,q->dst.network,4))return 0;
    }
    return !strcmp(old->edges[oi].id,next->edges[ni].id) &&
           !strcmp(old->edges[oi].enrollment_key,next->edges[ni].enrollment_key) &&
           !strcmp(ac->name,bc->name) && ac->prefix == bc->prefix &&
           ac->allow_p2p==bc->allow_p2p && old->edges[oi].allow_p2p==next->edges[ni].allow_p2p &&
           !memcmp(ac->network,bc->network,4) &&
           !memcmp(a->ip,b->ip,4) && !memcmp(a->mac,b->mac,6);
}
