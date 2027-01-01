/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef CENTRAL_LINUX_RUNTIME_H
#define CENTRAL_LINUX_RUNTIME_H
#define _GNU_SOURCE
#include "central_startup.h"
#include "central_version.h"
#include "central_sessions.h"
#include <openssl/err.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#ifndef CENTRAL_GIT_COMMIT
#define CENTRAL_GIT_COMMIT "unknown"
#endif
#ifndef CENTRAL_BUILD_DATE
#define CENTRAL_BUILD_DATE "unknown"
#endif
#if defined(__aarch64__)
#define CENTRAL_CPU "arm64"
#elif defined(__arm__)
#define CENTRAL_CPU "armv7"
#elif defined(__i386__)
#define CENTRAL_CPU "i686"
#else
#define CENTRAL_CPU "amd64"
#endif
#define CENTRAL_SOCKET "/run/n2n-central/control.sock"
static inline void version(void) {
    puts("Project: n2n-v3.0-central\nVersion: " CENTRAL_VERSION "\n"
         "Architecture: linux-" CENTRAL_CPU "\nGit Commit: " CENTRAL_GIT_COMMIT
         "\nBuild Date: " CENTRAL_BUILD_DATE);
}
static inline uint64_t now_sec(void) {
    struct timespec t;
    if(clock_gettime(CLOCK_MONOTONIC,&t)) abort();
    return (uint64_t)t.tv_sec;
}
static inline int tcp_options(int fd) {
    int one=1;
    return setsockopt(fd,IPPROTO_TCP,TCP_NODELAY,&one,sizeof(one))==0 &&
           setsockopt(fd,SOL_SOCKET,SO_KEEPALIVE,&one,sizeof(one))==0;
}
static inline int want(SSL *ssl,int result) {
    int e=SSL_get_error(ssl,result);
    return e==SSL_ERROR_WANT_READ?POLLIN:e==SSL_ERROR_WANT_WRITE?POLLOUT:0;
}
static inline int setup_dtls(SSL *ssl,int fd,const struct sockaddr_in *peer) {
    BIO *bio=BIO_new_dgram(fd,BIO_NOCLOSE);
    if(!bio)return 0;
    if(peer&&BIO_ctrl(bio,BIO_CTRL_DGRAM_SET_CONNECTED,0,(void *)peer)<=0){BIO_free(bio);return 0;}
    SSL_set_bio(ssl,bio,bio);
    SSL_set_options(ssl,SSL_OP_NO_QUERY_MTU);
    return SSL_set_mtu(ssl,1400)>0;
}
static inline int unix_address(const char *path,struct sockaddr_un *a) {
    memset(a,0,sizeof(*a));a->sun_family=AF_UNIX;
    if(strlen(path)>=sizeof(a->sun_path))return 0;
    strcpy(a->sun_path,path);return 1;
}
#endif

