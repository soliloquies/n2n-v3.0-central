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
    unsigned char ef[CENTRAL_MAX_EDGES] = {0};
    char line[CENTRAL_KEY_MAX + 128u] = {0};
    const char *err = "invalid configuration";
    enum { NONE, COMMUNITY, EDGE } section = NONE;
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
            } else if (!strncmp(s, "[edge:", 6)) {
                s += 6;
                if (!valid_name(s) || a->edge_count >= CENTRAL_MAX_EDGES)
                    FAIL("invalid edge ID or limit exceeded");
                for (i = 0; i < a->edge_count; ++i)
                    if (!strcmp(s, a->edges[i].id)) FAIL("duplicate edge ID");
                section = EDGE; idx = a->edge_count++;
                memcpy(a->edges[idx].id, s, strlen(s)+1u);
                auto_mac(s, a->bindings[idx].mac);
            } else FAIL("unknown section");
            continue;
        }
        v = strchr(s, '=');
        if (!v || section == NONE) FAIL("invalid field");
        *v++ = 0; s = trim(s); v = trim(v);
        if (section == COMMUNITY) {
            const char *p = v;
            central_community *c = &a->communities[idx];
            if (strcmp(s, "subnet") || cf[idx]) FAIL("unknown or duplicate community field");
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
            cf[idx] = 1;
        } else {
            central_binding *b = &a->bindings[idx];
            central_edge_auth *e = &a->edges[idx];
            unsigned bit;
            if (!strcmp(s,"community")) bit=1;
            else if (!strcmp(s,"ip")) bit=2;
            else if (!strcmp(s,"key")) bit=4;
            else if (!strcmp(s,"enabled")) bit=8;
            else if (!strcmp(s,"mac")) bit=16;
            else FAIL("unknown edge field");
            if (ef[idx] & bit) FAIL("duplicate edge field");
            ef[idx] |= (unsigned char)bit;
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
            } else if (!parse_mac(v,b->mac)) FAIL("invalid MAC address");
        }
    }
    /* Validate entire candidate before publishing. No partial reload. */
    line_no = 0;
    if (!a->community_count) FAIL("no communities configured");
    for (i = 0; i < a->community_count; ++i)
        if (!cf[i]) FAIL("missing subnet");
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
    a = &old->bindings[oi]; b = &next->bindings[ni];
    if (!a->enabled || !b->enabled || a->community == 0 || b->community == 0 ||
        a->community > old->community_count || b->community > next->community_count) return 0;
    ac = &old->communities[a->community-1]; bc = &next->communities[b->community-1];
    return !strcmp(old->edges[oi].id,next->edges[ni].id) &&
           !strcmp(old->edges[oi].enrollment_key,next->edges[ni].enrollment_key) &&
           !strcmp(ac->name,bc->name) && ac->prefix == bc->prefix &&
           !memcmp(ac->network,bc->network,4) &&
           !memcmp(a->ip,b->ip,4) && !memcmp(a->mac,b->mac,6);
}
