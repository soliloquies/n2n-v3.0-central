/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef CENTRAL_LINUX_HOST_H
#define CENTRAL_LINUX_HOST_H
#include "central_host.h"
#include <limits.h>
#include <sys/wait.h>
static central_host_info local_host;
static int host_uuid(const char *path,char out[33]){
    char raw[64]={0};struct stat st;
    int fd=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    if(fd<0)return 0;
    ssize_t n=read(fd,raw,sizeof(raw)-1);
    int ok=!fstat(fd,&st)&&S_ISREG(st.st_mode)&&st.st_uid==0&&!(st.st_mode&022);
    close(fd);
    if(!ok||n<32)return 0;
    size_t j=0;
    for(ssize_t i=0;i<n&&raw[i]!='\n';i++){
        if(raw[i]=='-')continue;
        if(j>=32||!((raw[i]>='0'&&raw[i]<='9')||(raw[i]>='a'&&raw[i]<='f')))return 0;
        out[j++]=raw[i];
    }
    return j==32;
}
static void host_hash(const char *data,char out[33]){
    unsigned char hash[32];unsigned int n=0;
    if(EVP_Digest(data,strlen(data),hash,&n,EVP_sha256(),NULL)!=1||n!=32)return;
    for(size_t i=0;i<16;i++)snprintf(out+i*2,3,"%02x",hash[i]);
}
static void host_os_field(const char *v,char *out,size_t cap){
    size_t n=strcspn(v,"\r\n");
    if(n>=2&&((v[0]=='"'&&v[n-1]=='"')||(v[0]=='\''&&v[n-1]=='\''))){v++;n-=2;}
    if(n>=cap)return;
    memcpy(out,v,n);out[n]=0;
    if(!host_field(out,cap,0))memset(out,0,cap);
}
static int host_owned(const char *program,const char *arg1,const char *arg2,const char *path){
    /* Exact argv, never a shell. Verify ownership of the running executable.
       Package manager queries run once at startup, before network processing. */
    if(access(program,X_OK))return 0;
    pid_t p=fork();
    if(p<0)return 0;
    if(!p){int null=open("/dev/null",O_RDWR);if(null<0)_exit(127);
        if(dup2(null,STDOUT_FILENO)<0||dup2(null,STDERR_FILENO)<0||dup2(null,STDIN_FILENO)<0)_exit(127);
        if(null>2)close(null);
        if(arg2)execl(program,program,arg1,arg2,path,(char *)NULL);
        else execl(program,program,arg1,path,(char *)NULL);
        _exit(127);
    }
    int status=0;
    for(unsigned i=0;i<50;i++){
        pid_t r=waitpid(p,&status,WNOHANG);
        if(r==p)return WIFEXITED(status)&&WEXITSTATUS(status)==0;
        if(r<0&&errno!=EINTR)return 0;
        struct timespec delay={0,20000000};nanosleep(&delay,NULL);
    }
    kill(p,SIGKILL);while(waitpid(p,&status,0)<0&&errno==EINTR){}
    return 0;
}
static void discover_host(void){
    char raw[33]={0},boot[33]={0},exe[PATH_MAX]={0},combined[PATH_MAX+64];char line[256];
    memset(&local_host,0,sizeof(local_host));
    if(host_uuid("/etc/n2n-central/host-id",raw))host_hash(raw,local_host.host);
    if(host_uuid("/proc/sys/kernel/random/boot_id",boot))host_hash(boot,local_host.boot);
    ssize_t n=readlink("/proc/self/exe",exe,sizeof(exe)-1);
    if(n>0&&n<(ssize_t)sizeof(exe)-1&&local_host.host[0]&&!strstr(exe," (deleted)")){
        snprintf(combined,sizeof(combined),"%s:%s",local_host.host,exe);
        host_hash(combined,local_host.installation);
    }
    FILE *f=fopen("/etc/os-release","r");
    if(!f)f=fopen("/usr/lib/os-release","r");
    if(f){while(fgets(line,sizeof(line),f)){
        if(!strncmp(line,"ID=",3))host_os_field(line+3,local_host.distribution,sizeof(local_host.distribution));
        else if(!strncmp(line,"VERSION_ID=",11))host_os_field(line+11,local_host.release,sizeof(local_host.release));
    }fclose(f);}
    if(n>0&&n<(ssize_t)sizeof(exe)-1){
        if(host_owned("/usr/bin/dpkg-query","-S",NULL,exe))strcpy(local_host.kind,"deb");
        else if(host_owned("/usr/bin/rpm","-qf",NULL,exe)||host_owned("/bin/rpm","-qf",NULL,exe))strcpy(local_host.kind,"rpm");
        /* An absent/unavailable package DB is not proof of manual install. */
    }
}
#endif
