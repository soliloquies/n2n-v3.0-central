/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif
#include "central_tls.h"
#include "central_version.h"
#include "central_config.h"
#include <stdio.h>
#include <string.h>
#ifndef _WIN32
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#ifndef CENTRAL_GIT_COMMIT
#define CENTRAL_GIT_COMMIT "unknown"
#endif
#ifndef CENTRAL_BUILD_DATE
#define CENTRAL_BUILD_DATE "unknown"
#endif
#if defined(_WIN32)
#define CENTRAL_OS "windows"
#elif defined(__APPLE__)
#define CENTRAL_OS "macos"
#elif defined(__linux__)
#define CENTRAL_OS "linux"
#else
#define CENTRAL_OS "unknown"
#endif
#if defined(__aarch64__) || defined(_M_ARM64)
#define CENTRAL_CPU "arm64"
#elif defined(__arm__) || defined(_M_ARM)
#define CENTRAL_CPU "armv7"
#elif defined(__i386__) || defined(_M_IX86)
#define CENTRAL_CPU "i686"
#elif defined(__x86_64__) || defined(_M_X64)
#ifdef _WIN32
#define CENTRAL_CPU "x64"
#else
#define CENTRAL_CPU "amd64"
#endif
#else
#define CENTRAL_CPU "unknown"
#endif

static void usage(void) {
    puts("n2n-central-keygen --init-server <server.key>\n"
         "n2n-central-keygen --edge <server.key> <edge.grant> <edge.key>\n"
         "n2n-central-keygen --version\n"
         "Use a private directory. Existing files are never overwritten.");
}
#ifndef _WIN32
static int private_read(const char *path,char *out,size_t cap) {
    size_t n=central_private_read(path,out,cap);
    if(n&&out[n-1]=='\n') out[--n]=0;
    if(!n) {central_secret_clear(out,cap);return 0;}
    return 1;
}
static int private_write(const char *path,const char *data) {
    int fd=open(path,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    size_t n=0,len=strlen(data);
    int good=0;
    if(fd<0) return 0;
    while(n<len) {
        ssize_t r=write(fd,data+n,len-n);
        if(r<0&&errno==EINTR) continue;
        if(r<=0) goto done;
        n+=(size_t)r;
    }
    if(fsync(fd)==0) good=1;
done:
    if(close(fd)) good=0;
    /* Do not unlink arbitrary paths in a potentially modified directory.
     * A failed exclusive creation leaves a private partial file; report it. */
    return good;
}
#endif

int main(int argc,char **argv) {
    if(argc==2&&!strcmp(argv[1],"--version")) {
        puts("Project: n2n-v3.0-central\nVersion: " CENTRAL_VERSION "\n"
             "Architecture: " CENTRAL_OS "-" CENTRAL_CPU "\n"
             "Git Commit: " CENTRAL_GIT_COMMIT "\nBuild Date: " CENTRAL_BUILD_DATE);
        return 0;
    }
    if(argc==2&&(!strcmp(argv[1],"--help")||!strcmp(argv[1],"-h"))) { usage();return 0; }
#ifdef _WIN32
    (void)argc;(void)argv;
    fputs("Windows key generation is not enabled until private-file ACL handling is implemented.\n",stderr);
    return 1;
#else
    {
        central_identity server={0},edge={0};
        char secret[CENTRAL_KEY_MAX+1u]={0},grant[CENTRAL_KEY_MAX+1u]={0},
             token[CENTRAL_KEY_MAX+1u]={0};
        int ok=0;
        if(argc==3&&!strcmp(argv[1],"--init-server")) {
            if(central_identity_generate(&server,1,3650)&&
               central_server_token(&server,secret,sizeof(secret))&&private_write(argv[2],secret)) {
                puts("Created server identity (private file).");ok=1;
            }
        } else if(argc==5&&!strcmp(argv[1],"--edge")) {
            if(private_read(argv[2],secret,sizeof(secret))&&central_server_decode(secret,&server)&&
               central_identity_generate(&edge,0,365)&&
               central_edge_tokens(&edge,server.cert,grant,sizeof(grant),token,sizeof(token))&&
               private_write(argv[3],grant)&&private_write(argv[4],token)) {
                puts("Created public Edge grant and private enrollment key.");ok=1;
            }
        } else usage();
        if(!ok) fputs("Key generation failed; check permissions and paths. Existing or partial output files may need manual review. No keys printed.\n",stderr);
        central_identity_clear(&server);central_identity_clear(&edge);
        OPENSSL_cleanse(secret,sizeof(secret));OPENSSL_cleanse(grant,sizeof(grant));
        OPENSSL_cleanse(token,sizeof(token));
        return ok?0:1;
    }
#endif
}

