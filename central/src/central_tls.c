/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "central_tls.h"
#include <openssl/crypto.h>
#include <openssl/rand.h>
#include <openssl/x509v3.h>
#include <openssl/ec.h>
#include <openssl/bn.h>
#include <limits.h>
#include <string.h>

#define PART_MAX 2048u

static int add_ext(X509 *cert, int nid, const char *value) {
    X509_EXTENSION *ext = X509V3_EXT_conf_nid(NULL,NULL,nid,(char *)value);
    int ok = ext && X509_add_ext(cert,ext,-1);
    X509_EXTENSION_free(ext);
    return ok;
}
void central_identity_clear(central_identity *id) {
    if (id) { X509_free(id->cert); EVP_PKEY_free(id->key); memset(id,0,sizeof(*id)); }
}
int central_identity_generate(central_identity *out, int server, unsigned days) {
    EVP_PKEY_CTX *ctx = NULL;
    central_identity id = {0};
    X509_NAME *name;
    unsigned char serial[16];
    char serial_name[33];
    size_t i;
    static const char hex[]="0123456789abcdef";
    BIGNUM *bn = NULL;
    ASN1_INTEGER *sn = NULL;
    int ok = 0;
    if (!out || !days || days > 3650u) return 0;
    memset(out,0,sizeof(*out));
    ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC,NULL);
    if (!ctx || EVP_PKEY_keygen_init(ctx) <= 0 ||
        EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx,NID_secp384r1) <= 0 ||
        EVP_PKEY_keygen(ctx,&id.key) <= 0) goto done;
    id.cert = X509_new();
    if (!id.cert || RAND_bytes(serial,sizeof(serial)) != 1) goto done;
    serial[0] = (unsigned char)((serial[0] & 0x7fu) | 1u);
    for(i=0;i<sizeof(serial);++i) {
        serial_name[2*i]=hex[serial[i]>>4]; serial_name[2*i+1]=hex[serial[i]&15];
    }
    serial_name[32]=0;
    bn = BN_bin2bn(serial,sizeof(serial),NULL);
    if (!bn || !(sn=BN_to_ASN1_INTEGER(bn,NULL)) ||
        !X509_set_version(id.cert,2) || !X509_set_serialNumber(id.cert,sn) ||
        !X509_gmtime_adj(X509_getm_notBefore(id.cert),-60) ||
        !X509_gmtime_adj(X509_getm_notAfter(id.cert),(long)days*86400L) ||
        !X509_set_pubkey(id.cert,id.key)) goto done;
    name = X509_get_subject_name(id.cert);
    if (!name || !X509_NAME_add_entry_by_txt(name,"CN",MBSTRING_ASC,
        (const unsigned char *)(server ? "n2n-central-server" : "n2n-central-edge"),-1,-1,0) ||
        !X509_NAME_add_entry_by_txt(name,"serialNumber",MBSTRING_ASC,
            (const unsigned char *)serial_name,-1,-1,0) ||
        !X509_set_issuer_name(id.cert,name) ||
        !add_ext(id.cert,NID_basic_constraints,"critical,CA:FALSE") ||
        !add_ext(id.cert,NID_key_usage,"critical,digitalSignature") ||
        !add_ext(id.cert,NID_ext_key_usage,server ? "serverAuth" : "clientAuth") ||
        X509_sign(id.cert,id.key,EVP_sha384()) <= 0) goto done;
    *out = id;
    memset(&id,0,sizeof(id));
    ok = 1;
done:
    OPENSSL_cleanse(serial,sizeof(serial));
    ASN1_INTEGER_free(sn); BN_free(bn); EVP_PKEY_CTX_free(ctx);
    central_identity_clear(&id);
    return ok;
}

/* Require the exact self-signed, non-CA leaf profile. TLS verifies certificate
 * chain and proof of possession independently during each handshake. */
static int cert_valid(X509 *cert, int server) {
    EVP_PKEY *pub;
    char group[80];
    int ok;
    if (!cert || X509_get_version(cert) != 2 ||
        X509_NAME_cmp(X509_get_subject_name(cert),X509_get_issuer_name(cert)) != 0 ||
        X509_check_ca(cert) != 0 ||
        X509_cmp_current_time(X509_get0_notBefore(cert)) != -1 ||
        X509_cmp_current_time(X509_get0_notAfter(cert)) != 1 ||
        X509_check_purpose(cert,server ? X509_PURPOSE_SSL_SERVER : X509_PURPOSE_SSL_CLIENT,0) != 1)
        return 0;
    pub = X509_get_pubkey(cert);
    ok = pub && EVP_PKEY_is_a(pub,"EC") &&
        EVP_PKEY_get_group_name(pub,group,sizeof(group),NULL) == 1 &&
        !strcmp(group,"secp384r1") &&
        X509_verify(cert,pub) == 1;
    EVP_PKEY_free(pub);
    return ok;
}
static int identity_valid(const central_identity *id, int server) {
    return id && id->key && cert_valid(id->cert,server) &&
           X509_check_private_key(id->cert,id->key) == 1;
}

static int part_encode(const unsigned char *der, int len, char *out, size_t cap) {
    size_t need;
    if (!der || !out || len <= 0 || len > (int)PART_MAX) return 0;
    need = 4u * (((size_t)len + 2u)/3u);
    if (cap <= need) return 0;
    return EVP_EncodeBlock((unsigned char *)out,der,len) == (int)need;
}
static int append_part(char *out,size_t cap,size_t *pos,X509 *cert,EVP_PKEY *key) {
    unsigned char *der = NULL;
    int len = cert ? i2d_X509(cert,&der) : i2d_PrivateKey(key,&der);
    int ok = 0;
    if (len > 0 && *pos + 1 < cap) {
        out[(*pos)++]='.';
        if (part_encode(der,len,out+*pos,cap-*pos)) {
            *pos += strlen(out+*pos);
            ok = 1;
        }
    }
    if (der) OPENSSL_clear_free(der,len > 0 ? (size_t)len : 0);
    return ok;
}
static int encode_token(const char *prefix,const central_identity *id,X509 *server,
    int include_key,char *out,size_t cap) {
    size_t pos = strlen(prefix);
    if (!out || cap <= pos || cap > CENTRAL_KEY_MAX+1u) return 0;
    memset(out,0,cap);
    memcpy(out,prefix,pos);
    if (!append_part(out,cap,&pos,id->cert,NULL) ||
        (include_key && !append_part(out,cap,&pos,NULL,id->key)) ||
        (server && !append_part(out,cap,&pos,server,NULL))) {
        OPENSSL_cleanse(out,cap); return 0;
    }
    return 1;
}

int central_server_token(const central_identity *id,char *out,size_t cap) {
    return identity_valid(id,1) && encode_token("ncs1",id,NULL,1,out,cap);
}
int central_edge_tokens(const central_identity *edge,X509 *server,
    char *grant,size_t grant_cap,char *token,size_t token_cap) {
    if (!identity_valid(edge,0) || !cert_valid(server,1)) return 0;
    if (!encode_token("nca1",edge,NULL,0,grant,grant_cap)) return 0;
    if (!encode_token("nce1",edge,server,1,token,token_cap)) {
        OPENSSL_cleanse(grant,grant_cap); return 0;
    }
    return 1;
}

/* Decode canonical base64 and consume one dot-delimited DER part.
 * No ignored suffixes, embedded NULs, alternate encodings or oversized DER. */
static int read_part(const char **p,unsigned char der[PART_MAX+3u],size_t *n) {
    const char *s;
    size_t len,pad=0,i;
    char canonical[4u*((PART_MAX+2u)/3u)+1u];
    int decoded;
    if (**p != '.') return 0;
    s = ++*p;
    while (**p && **p != '.') ++*p;
    len = (size_t)(*p-s);
    if (!len || len%4u || len >= sizeof(canonical)) return 0;
    if (s[len-1]=='=') ++pad;
    if (s[len-2]=='=') ++pad;
    for (i=0;i<len-pad;++i) {
        unsigned char c=(unsigned char)s[i];
        if (!((c>='A'&&c<='Z')||(c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='+'||c=='/'))
            return 0;
    }
    decoded=EVP_DecodeBlock(der,(const unsigned char *)s,(int)len);
    if (decoded < 0 || (size_t)decoded <= pad || (size_t)decoded-pad > PART_MAX) return 0;
    *n=(size_t)decoded-pad;
    if (!part_encode(der,(int)*n,canonical,sizeof(canonical))) return 0;
    i = strlen(canonical)==len && !memcmp(canonical,s,len);
    OPENSSL_cleanse(canonical,sizeof(canonical));
    return i != 0;
}
static X509 *read_cert(const char **p) {
    unsigned char der[PART_MAX+3u];
    size_t n;
    const unsigned char *q=der;
    X509 *cert=NULL;
    if (read_part(p,der,&n)) {
        cert=d2i_X509(NULL,&q,(long)n);
        if (!cert || q != der+n) { X509_free(cert); cert=NULL; }
    }
    OPENSSL_cleanse(der,sizeof(der));
    return cert;
}
static EVP_PKEY *read_key(const char **p) {
    unsigned char der[PART_MAX+3u];
    size_t n;
    const unsigned char *q=der;
    EVP_PKEY *key=NULL;
    if (read_part(p,der,&n)) {
        key=d2i_AutoPrivateKey(NULL,&q,(long)n);
        if (!key || q != der+n) { EVP_PKEY_free(key); key=NULL; }
    }
    OPENSSL_cleanse(der,sizeof(der));
    return key;
}
static int token_prefix(const char *s,const char *prefix) {
    return s && strlen(s)<=CENTRAL_KEY_MAX && !strncmp(s,prefix,4) && s[4]=='.';
}
X509 *central_grant_decode(const char *grant) {
    const char *p;
    X509 *cert;
    if (!token_prefix(grant,"nca1")) return NULL;
    p=grant+4; cert=read_cert(&p);
    if (*p || !cert_valid(cert,0)) { X509_free(cert); return NULL; }
    return cert;
}
int central_server_decode(const char *token,central_identity *out) {
    const char *p;
    if (!out) return 0;
    memset(out,0,sizeof(*out));
    if (!token_prefix(token,"ncs1")) return 0;
    p=token+4;
    out->cert=read_cert(&p); out->key=read_key(&p);
    if (*p || !identity_valid(out,1)) { central_identity_clear(out); return 0; }
    return 1;
}
int central_edge_decode(const char *token,central_identity *out,X509 **server) {
    const char *p;
    if (!out || !server) return 0;
    memset(out,0,sizeof(*out)); *server=NULL;
    if (!token_prefix(token,"nce1")) return 0;
    p=token+4;
    out->cert=read_cert(&p); out->key=read_key(&p); *server=read_cert(&p);
    if (*p || !identity_valid(out,0) || !cert_valid(*server,1)) {
        central_identity_clear(out); X509_free(*server); *server=NULL; return 0;
    }
    return 1;
}
static int pin(X509 *cert,unsigned char out[CENTRAL_PIN_LEN]) {
    unsigned n=0;
    return cert && X509_digest(cert,EVP_sha256(),out,&n) && n==CENTRAL_PIN_LEN;
}
void central_tls_clear(central_tls_policy *p) {
    if (p) { SSL_CTX_free(p->ctx); memset(p,0,sizeof(*p)); }
}
static int init_policy(central_tls_policy *p,central_secure_transport transport,
                       const central_identity *id,int server) {
    int version;
    if (!p) return 0;
    memset(p,0,sizeof(*p));
    if (!identity_valid(id,server) ||
        (transport!=CENTRAL_TCP_TLS && transport!=CENTRAL_UDP_DTLS)) return 0;
    p->server=server; p->transport=transport;
    p->ctx=SSL_CTX_new(transport==CENTRAL_TCP_TLS ? TLS_method() : DTLS_method());
    if (!p->ctx) return 0;
    version=transport==CENTRAL_TCP_TLS ? TLS1_3_VERSION : DTLS1_2_VERSION;
    if (!SSL_CTX_set_min_proto_version(p->ctx,version) ||
        !SSL_CTX_set_max_proto_version(p->ctx,version) ||
        !SSL_CTX_use_certificate(p->ctx,id->cert) ||
        !SSL_CTX_use_PrivateKey(p->ctx,id->key) ||
        !SSL_CTX_check_private_key(p->ctx) ||
        !SSL_CTX_set1_groups_list(p->ctx,"P-384") ||
        !SSL_CTX_set_ciphersuites(p->ctx,"TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256") ||
        !SSL_CTX_set_cipher_list(p->ctx,"ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305") ||
        !SSL_CTX_set_num_tickets(p->ctx,0) ||
        !SSL_CTX_set_max_early_data(p->ctx,0)) {
        central_tls_clear(p); return 0;
    }
    SSL_CTX_set_options(p->ctx,SSL_OP_NO_TICKET|SSL_OP_NO_RENEGOTIATION|SSL_OP_NO_COMPRESSION);
    SSL_CTX_set_session_cache_mode(p->ctx,SSL_SESS_CACHE_OFF);
    SSL_CTX_set_verify(p->ctx,SSL_VERIFY_PEER|(server?SSL_VERIFY_FAIL_IF_NO_PEER_CERT:0),NULL);
    SSL_CTX_set_verify_depth(p->ctx,0);
    return 1;
}
int central_tls_server(central_tls_policy *p,central_secure_transport transport,
                       const central_identity *id,const central_authz *snapshot) {
    size_t i,j;
    if (!snapshot || snapshot->edge_count>CENTRAL_MAX_EDGES ||
        !init_policy(p,transport,id,1)) return 0;
    p->snapshot=snapshot; p->count=snapshot->edge_count;
    for (i=0;i<p->count;++i) {
        X509 *cert=central_grant_decode(snapshot->edges[i].enrollment_key);
        int ok=pin(cert,p->pins[i]);
        for (j=0;ok&&j<i;++j)
            if (!CRYPTO_memcmp(p->pins[i],p->pins[j],CENTRAL_PIN_LEN)) ok=0;
        p->enabled[i]=snapshot->bindings[i].enabled;
        if (ok&&p->enabled[i]) ok=X509_STORE_add_cert(SSL_CTX_get_cert_store(p->ctx),cert);
        X509_free(cert);
        if (!ok) { central_tls_clear(p); return 0; }
    }
    return 1;
}
int central_tls_client(central_tls_policy *p,central_secure_transport transport,
                       const central_identity *edge,X509 *server) {
    if (!cert_valid(server,1) || !init_policy(p,transport,edge,0)) return 0;
    if (!pin(server,p->server_pin) || !X509_STORE_add_cert(SSL_CTX_get_cert_store(p->ctx),server)) {
        central_tls_clear(p); return 0;
    }
    return 1;
}
size_t central_tls_authenticated_peer(const central_tls_policy *p,SSL *ssl) {
    unsigned char peer[CENTRAL_PIN_LEN];
    X509 *cert;
    size_t i;
    if (!p || !p->ctx || !ssl || SSL_get_SSL_CTX(ssl)!=p->ctx ||
        !SSL_is_init_finished(ssl) || SSL_session_reused(ssl) ||
        !!SSL_is_server(ssl)!=!!p->server || SSL_get_verify_result(ssl)!=X509_V_OK ||
        SSL_version(ssl)!=(p->transport==CENTRAL_TCP_TLS?TLS1_3_VERSION:DTLS1_2_VERSION))
        return SIZE_MAX;
    cert=SSL_get1_peer_certificate(ssl);
    if (!cert_valid(cert,!p->server) || !pin(cert,peer)) { X509_free(cert); return SIZE_MAX; }
    X509_free(cert);
    if (!p->server) return CRYPTO_memcmp(peer,p->server_pin,CENTRAL_PIN_LEN)?SIZE_MAX:0;
    for (i=0;i<p->count;++i)
        if (p->enabled[i] && !CRYPTO_memcmp(peer,p->pins[i],CENTRAL_PIN_LEN)) return i;
    return SIZE_MAX;
}
