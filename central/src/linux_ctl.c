/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "linux_runtime.h"
int main(int argc,char **argv) {
    const char *path=CENTRAL_SOCKET;char cmd[128],out[200000];struct sockaddr_un a;
    int fd,i=1,n;ssize_t r;struct timeval timeout={5,0};
    if(argc==2&&!strcmp(argv[1],"--version")){version();return 0;}
    if(argc>3&&!strcmp(argv[1],"--socket")){path=argv[2];i=3;}
    if(argc-i<1||argc-i>2||!unix_address(path,&a))return 1;
    n=snprintf(cmd,sizeof(cmd),"%s%s%s",argv[i],argc-i==2?" ":"",argc-i==2?argv[i+1]:"");
    if(n<1||(size_t)n>=sizeof(cmd))return 1;
    fd=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0);if(fd<0)return 1;
    if(setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout))||
       setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout))||
       connect(fd,(struct sockaddr *)&a,sizeof(a))||send(fd,cmd,(size_t)n,MSG_NOSIGNAL)!=n){
        perror("control connection");close(fd);return 1;}
    r=recv(fd,out,sizeof(out)-1,MSG_TRUNC);close(fd);
    if(r<=0||r>=(ssize_t)sizeof(out))return 1;
    out[r]=0;fputs(out,stdout);return !strncmp(out,"ERROR",5);
}
