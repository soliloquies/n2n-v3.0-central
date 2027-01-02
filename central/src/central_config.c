/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif
#include "central_config.h"
#include <string.h>
#ifndef _WIN32
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

void central_secret_clear(void *p,size_t len) {
    volatile unsigned char *q=p;
    while(len--) *q++=0;
}
static int digit(char c) { return c>='0'&&c<='9'; }
static int alnum_ascii(char c) {
    return digit(c)||(c>='a'&&c<='z')||(c>='A'&&c<='Z');
}
static int number(const char **p,unsigned max,unsigned *out) {
    unsigned val=0;
    if(!digit(**p)||(**p=='0'&&digit((*p)[1]))) return 0;
    do {
        unsigned d=(unsigned)(**p-'0');
        if(d>max||val>(max-d)/10u) return 0;
        val=val*10u+d;++*p;
    } while(digit(**p));
    *out=val;return 1;
}
static int scalar(const char *s,unsigned min,unsigned max,unsigned *out) {
    return number(&s,max,out)&&!*s&&*out>=min;
}
static int ipv4(const char *s) {
    unsigned i,n;
    for(i=0;i<4;++i) {
        if(!number(&s,255,&n)) return 0;
        if(i<3&&*s++!='.') return 0;
    }
    return !*s;
}
/* Limit opt-in routed hints to a canonical subnet wholly within RFC1918. */
static int private_prefix(const char *v,uint32_t *base,uint32_t *mask) {
    unsigned octet,bits,min;uint32_t a=0,m;
    for(unsigned i=0;i<4;i++){
        if(!number(&v,255,&octet))return 0;
        a=(a<<8)|octet;
        if(i<3&&*v++!='.')return 0;
    }
    if(*v++!='/'||!scalar(v,1,32,&bits))return 0;
    min=(a>>24)==10?8:(a>>20)==0xac1?12:(a>>16)==0xc0a8?16:33;
    if(bits<min)return 0;
    m=UINT32_MAX<<(32-bits);if(a&~m)return 0;
    *base=a;*mask=m;return 1;
}
static int host_valid(const char *s,size_t n) {
    size_t i,label=0;
    if(!n||n>CENTRAL_HOST_MAX) return 0;
    for(i=0;i<n;++i) {
        char c=s[i];
        if(c=='.') {
            if(!label||s[i-1]=='-') return 0;
            label=0;
        } else {
            if((!alnum_ascii(c)&&c!='-')||(!label&&c=='-')||++label>63) return 0;
        }
    }
    return label&&s[n-1]!='-';
}
static int endpoint(const char *s,central_edge_config *e) {
    const char *colon=strchr(s,':');
    size_t n;
    if(!colon) return 0;
    n=(size_t)(colon-s);
    if(!host_valid(s,n)||!scalar(colon+1,1,65535,&e->port)) return 0;
    memcpy(e->host,s,n);e->host[n]=0;return 1;
}
static int copy_printable(char *out,size_t cap,const char *s,int token) {
    size_t i,n=strlen(s);
    if(!n||n>=cap) return 0;
    for(i=0;i<n;++i) {
        unsigned char c=(unsigned char)s[i];
        if(c<32||c==127||(token&&(c<=32||c>=127||c=='<'||c=='>'))) return 0;
    }
    memcpy(out,s,n+1);return 1;
}
static int boolean(const char *s,int *out) {
    if(!strcmp(s,"true")) {*out=1;return 1;}
    if(!strcmp(s,"false")) {*out=0;return 1;}
    return 0;
}
static char *trim(char *s) {
    char *end;
    while(*s==' '||*s=='\t') ++s;
    end=s+strlen(s);
    while(end>s&&(end[-1]==' '||end[-1]=='\t')) *--end=0;
    return s;
}
static const char *const server_fields[]={
    "listen","port","edge-config","server-key-file","allow-tcp","allow-udp",
    "allow-edge-to-edge","allow-ipv6","single-session","session-timeout",
    "management-transport","log-level","history-days","allow-p2p","p2p-port"
};
static const char *const edge_fields[]={"server","key","transport","interface","p2p-bind","p2p-private-route"};

static int server_field(central_server_config *s,size_t i,const char *v) {
    switch(i) {
    case 0:return ipv4(v)&&copy_printable(s->listen,sizeof(s->listen),v,0);
    case 1:return scalar(v,1,65535,&s->port);
    case 2:return copy_printable(s->edge_config,sizeof(s->edge_config),v,0);
    case 3:return copy_printable(s->server_key_file,sizeof(s->server_key_file),v,0);
    case 4:return boolean(v,&s->allow_tcp);
    case 5:return boolean(v,&s->allow_udp);
    case 6:return boolean(v,&s->allow_edge_to_edge);
    case 7:return !strcmp(v,"false"); /* no IPv6 data plane */
    case 8:return !strcmp(v,"true");  /* mandatory single session */
    case 9:return scalar(v,1,86400,&s->session_timeout);
    case 10:return !strcmp(v,"local"); /* TCP management not implemented */
    case 11:
        if(!strcmp(v,"error")) s->log_level=CENTRAL_LOG_ERROR;
        else if(!strcmp(v,"warn")) s->log_level=CENTRAL_LOG_WARN;
        else if(!strcmp(v,"info")) s->log_level=CENTRAL_LOG_INFO;
        else if(!strcmp(v,"debug")) s->log_level=CENTRAL_LOG_DEBUG;
        else return 0;
        return 1;
    case 12:return scalar(v,1,90,&s->history_days);
    case 13:return boolean(v,&s->allow_p2p);
    case 14:return scalar(v,1,65535,&s->p2p_port);
    default:return 0;
    }
}
/* Restrict names to safe literal Linux interface names. "auto" is reserved
 * for kernel-allocated n2nc%d; never accept user-supplied format strings. */
static int interface_valid(const char *v) {
    size_t n=strlen(v),i;
    if(!n||n>CENTRAL_INTERFACE_MAX||!alnum_ascii(v[0])||!strcmp(v,"all")||!strcmp(v,"default")) return 0;
    for(i=1;i<n;++i)
        if(!alnum_ascii(v[i])&&v[i]!='_'&&v[i]!='-'&&v[i]!='.') return 0;
    return 1;
}
static int edge_field(central_edge_config *e,size_t i,const char *v) {
    switch(i) {
    case 0:return endpoint(v,e);
    case 1:return strlen(v)>=43&&copy_printable(e->key,sizeof(e->key),v,1);
    case 2:
        if(!strcmp(v,"auto")) e->transport=CENTRAL_AUTO;
        else if(!strcmp(v,"tcp")) e->transport=CENTRAL_TCP;
        else if(!strcmp(v,"udp")) e->transport=CENTRAL_UDP;
        else return 0;
        return 1;
    case 3:return interface_valid(v)&&copy_printable(e->interface,sizeof(e->interface),v,0);
    case 4:return ipv4(v)&&copy_printable(e->p2p_bind,sizeof(e->p2p_bind),v,0);
    case 5:return private_prefix(v,&e->p2p_private_base,&e->p2p_private_mask);
    default:return 0;
    }
}
static int parse(const char *data,size_t len,central_server_config *s,central_edge_config *e,
                 size_t *line,const char **reason) {
    const char *const *fields=s?server_fields:edge_fields;
    size_t count=s?sizeof(server_fields)/sizeof(*server_fields):sizeof(edge_fields)/sizeof(*edge_fields);
    size_t pos=0,lno=0,i;
    unsigned seen=0;
    char buf[CENTRAL_PATH_MAX+128u]={0};
    const char *error=NULL;
#define FAIL(msg) do {error=msg;goto done;} while(0)
    if(!data||!len||len>CENTRAL_RUNTIME_CONFIG_MAX||memchr(data,0,len))
        FAIL("invalid input size or embedded NUL");
    while(pos<len) {
        size_t start=pos,n;
        char *k,*v;
        ++lno;
        while(pos<len&&data[pos]!='\n') ++pos;
        n=pos-start;
        if(pos<len) ++pos;
        if(n&&data[start+n-1]=='\r') --n;
        if(n>=sizeof(buf)) FAIL("line too long");
        for(i=0;i<n;++i) {
            unsigned char c=(unsigned char)data[start+i];
            if((c<32&&c!='\t')||c==127) FAIL("invalid control character");
        }
        central_secret_clear(buf,sizeof(buf));
        memcpy(buf,data+start,n);buf[n]=0;k=trim(buf);
        if(!*k||*k=='#'||*k==';') continue;
        v=strchr(k,'=');
        if(!v) FAIL("expected key=value");
        *v++=0;k=trim(k);v=trim(v);
        for(i=0;i<count;++i) if(!strcmp(k,fields[i])) break;
        if(i==count) FAIL("unknown setting");
        if(seen&(1u<<i)) FAIL("duplicate setting");
        seen|=1u<<i;
        if(!(s?server_field(s,i,v):edge_field(e,i,v))) FAIL("invalid or unsupported setting");
    }
    if(s&&s->allow_p2p&&s->p2p_port==s->port) FAIL("P2P rendezvous requires a separate UDP port");
    if(s&&!s->allow_tcp&&!s->allow_udp) FAIL("at least one transport required");
    if(e&&(seen&3u)!=3u) FAIL("server and key required");
done:
    central_secret_clear(buf,sizeof(buf));
    if(line) *line=error?lno:0;
    if(reason) *reason=error;
    return error==NULL;
#undef FAIL
}
int central_server_config_parse(const char *data,size_t len,central_server_config *out,
                                size_t *line,const char **reason) {
    central_server_config s={0};
    if(!out) return 0;
    memcpy(s.listen,"0.0.0.0",8);
    memcpy(s.edge_config,"/etc/n2n-central/edges.conf",sizeof("/etc/n2n-central/edges.conf"));
    memcpy(s.server_key_file,"/etc/n2n-central/server.key",sizeof("/etc/n2n-central/server.key"));
    s.port=57654;s.session_timeout=120;s.allow_tcp=1;s.allow_udp=1;s.allow_edge_to_edge=1;
    s.log_level=CENTRAL_LOG_INFO;s.history_days=30;s.p2p_port=57655;
    if(!parse(data,len,&s,NULL,line,reason)) return 0;
    *out=s;return 1;
}
int central_edge_config_parse(const char *data,size_t len,central_edge_config *out,
                              size_t *line,const char **reason) {
    central_edge_config e={0};
    int ok;
    if(!out) return 0;
    memcpy(e.interface,"n2nc0",sizeof("n2nc0"));
    memcpy(e.p2p_bind,"0.0.0.0",sizeof("0.0.0.0"));
    ok=parse(data,len,NULL,&e,line,reason);
    if(ok) *out=e;
    central_secret_clear(&e,sizeof(e));return ok;
}
size_t central_private_read(const char *path,char *out,size_t cap) {
    if(!out||!cap) return 0;
#ifndef _WIN32
    if(path&&*path) {
        int fd=open(path,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
        if(fd>=0) {
            struct stat before,after;
            size_t n=0;
            int good=0;
            if(fstat(fd,&before)||!S_ISREG(before.st_mode)||before.st_uid!=geteuid()||
               (before.st_mode&077)||before.st_nlink!=1||before.st_size<=0||
               (uintmax_t)before.st_size>=cap) goto done;
            while(n<cap) {
                ssize_t r=read(fd,out+n,cap-n);
                if(r<0&&errno==EINTR) continue;
                if(r<0) goto done;
                if(!r) break;
                n+=(size_t)r;
            }
            if(n>=cap||n!=(size_t)before.st_size||memchr(out,0,n)||fstat(fd,&after)||
               after.st_uid!=before.st_uid||after.st_mode!=before.st_mode||
               after.st_nlink!=1||after.st_size!=before.st_size||
               after.st_mtime!=before.st_mtime||after.st_ctime!=before.st_ctime) goto done;
            out[n]=0;good=1;
done:
            if(close(fd)) good=0;
            if(good) return n;
        }
    }
#else
    (void)path;
#endif
    central_secret_clear(out,cap);return 0;
}
