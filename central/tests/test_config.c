/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "central_config.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(c) do {if(!(c)){fprintf(stderr,"line %d: %s\n",__LINE__,#c);exit(1);}}while(0)
#define TOKEN "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
#define EDGE "server=vpn.example.com:57654\nkey=" TOKEN "\n"
static void bad_server(const char *v) {
    central_server_config s,old;
    size_t line=0;const char *reason=NULL;
    memset(&s,0x35,sizeof(s));memcpy(&old,&s,sizeof(s));
    CHECK(!central_server_config_parse(v,strlen(v),&s,&line,&reason));
    CHECK(reason&&line&&!memcmp(&s,&old,sizeof(s)));
}
static void bad_edge(const char *v) {
    central_edge_config e,old;
    size_t line=0;const char *reason=NULL;
    memset(&e,0x35,sizeof(e));memcpy(&old,&e,sizeof(e));
    CHECK(!central_edge_config_parse(v,strlen(v),&e,&line,&reason));
    CHECK(reason&&line&&!strstr(reason,TOKEN)&&!memcmp(&e,&old,sizeof(e)));
}
int main(void) {
    central_server_config s;
    central_edge_config e;
    const char *server="# defaults\r\n";
    const char *custom="listen=127.0.0.1\r\nport=12345\nallow-udp=false\nallow-edge-to-edge=false\n"
                       "session-timeout=45\nedge-config=/tmp/private/edges.conf\nlog-level=warn\n";
    size_t line;const char *reason;
    CHECK(central_server_config_parse(server,strlen(server),&s,&line,&reason));
    CHECK(s.port==57654&&s.session_timeout==120&&s.allow_tcp&&s.allow_udp&&s.allow_edge_to_edge);
    CHECK(!strcmp(s.listen,"0.0.0.0")&&!strcmp(s.edge_config,"/etc/n2n-central/edges.conf"));
    CHECK(central_server_config_parse(custom,strlen(custom),&s,&line,&reason));
    CHECK(s.port==12345&&!s.allow_udp&&!s.allow_edge_to_edge&&s.session_timeout==45&&s.log_level==CENTRAL_LOG_WARN);
    bad_server("allow-tcp=false\nallow-udp=false");
    bad_server("single-session=false");bad_server("allow-ipv6=true");
    bad_server("management-transport=tcp");bad_server("management-bind=0.0.0.0");
    bad_server("port=0");bad_server("port=65536");bad_server("port=9999999999999999");
    bad_server("port=080");bad_server("port=1\nport=2");
    bad_server("listen=256.0.0.1");bad_server("listen=1.2.3");bad_server("listen=1.2.3.4abc");
    bad_server("listen=::");bad_server("allow-udp=yes");bad_server("session-timeout=0");
    bad_server("edge-config=\t");bad_server("edge-config=/tmp/a\rb");
    CHECK(central_edge_config_parse(EDGE,strlen(EDGE),&e,&line,&reason));
    CHECK(!strcmp(e.host,"vpn.example.com")&&e.port==57654&&e.transport==CENTRAL_AUTO&&!strcmp(e.key,TOKEN));
    CHECK(central_edge_config_parse(EDGE "transport=udp",strlen(EDGE "transport=udp"),&e,NULL,NULL)&&e.transport==CENTRAL_UDP);
    CHECK(!strcmp(e.interface,"n2nc0"));
    CHECK(central_edge_config_parse(EDGE "interface=n2nc1",strlen(EDGE "interface=n2nc1"),&e,NULL,NULL)&&!strcmp(e.interface,"n2nc1"));
    CHECK(central_edge_config_parse(EDGE "interface=auto",strlen(EDGE "interface=auto"),&e,NULL,NULL)&&!strcmp(e.interface,"auto"));
    CHECK(central_edge_config_parse(EDGE "interface=tap-foo_1.abcde",strlen(EDGE "interface=tap-foo_1.abcde"),&e,NULL,NULL));
    CHECK(!strcmp(e.p2p_bind,"0.0.0.0"));
    CHECK(central_edge_config_parse(EDGE "p2p-bind=192.0.2.1",strlen(EDGE "p2p-bind=192.0.2.1"),&e,NULL,NULL)&&!strcmp(e.p2p_bind,"192.0.2.1"));
    CHECK(!e.p2p_private_mask);
    CHECK(central_edge_config_parse(EDGE "p2p-private-route=10.0.0.0/8",strlen(EDGE "p2p-private-route=10.0.0.0/8"),&e,NULL,NULL)&&e.p2p_private_base==0x0a000000u&&e.p2p_private_mask==0xff000000u);
    bad_edge(EDGE "p2p-private-route=0.0.0.0/0");bad_edge(EDGE "p2p-private-route=10.1.0.0/8");bad_edge(EDGE "p2p-private-route=172.16.0.0/11");
    bad_edge(EDGE "p2p-bind=::1");bad_edge(EDGE "p2p-bind=256.0.0.1");
    bad_edge(EDGE "interface=all");bad_edge(EDGE "interface=default");
    bad_edge(EDGE "interface=");bad_edge(EDGE "interface=abcdefghijklmnop");
    bad_edge(EDGE "interface=n2nc%d");bad_edge(EDGE "interface=../lo");
    bad_edge(EDGE "interface=a/b");bad_edge(EDGE "interface=a:b");bad_edge(EDGE "interface=a b");
    bad_edge(EDGE "interface=n2nc0\ninterface=n2nc1");
    bad_edge("server=vpn.example.com:1234");bad_edge("key=" TOKEN);
    bad_edge("server=-vpn.example.com:1234\nkey=" TOKEN);
    bad_edge("server=vpn..example.com:1234\nkey=" TOKEN);
    bad_edge("server=vpn.example.com:0\nkey=" TOKEN);
    bad_edge("server=vpn.example.com:57654\nkey=short");
    bad_edge(EDGE "ip=10.10.11.12");bad_edge(EDGE "community=other");
    bad_edge(EDGE "key=" TOKEN);bad_edge(EDGE "transport=legacy");
    CHECK(!central_edge_config_parse(EDGE "\0junk",sizeof(EDGE "\0junk")-1,&e,&line,&reason));
    CHECK(!central_edge_config_parse(EDGE,CENTRAL_RUNTIME_CONFIG_MAX+1u,&e,&line,&reason));
    central_secret_clear(&e,sizeof(e));
    puts("Central runtime config checks: PASS");
    return 0;
}
