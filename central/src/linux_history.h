/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef CENTRAL_LINUX_HISTORY_H
#define CENTRAL_LINUX_HISTORY_H
#include "linux_runtime.h"
#include <dirent.h>
#include <sys/wait.h>
#define CENTRAL_HISTORY "/var/lib/n2n-central"
#define HISTORY_LIMIT (8u*1024u*1024u)
#define HISTORY_ROW 512
/* Private directory; never follow final symlink. Parent writes nonblocking
 * messages <= PIPE_BUF. Worker alone touches disk; EOF drains on shutdown.
 * Files bounded by day and retention (90 days maximum); no credentials. */
static inline int history_dir(const char *path,int create) {
    struct stat st;int fd;
    if(create&&mkdir(path,0700)&&errno!=EEXIST)return -1;
    fd=open(path,O_DIRECTORY|O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    if(fd<0)return -1;
    if(fstat(fd,&st)||(st.st_uid!=geteuid()&&(create||geteuid()!=0))||(st.st_mode&077)){close(fd);return -1;}
    return fd;
}
static inline int history_filename(const char *s) {
    if(strlen(s)!=12||strcmp(s+8,".log"))return 0;
    for(unsigned i=0;i<8;i++)if(s[i]<'0'||s[i]>'9')return 0;
    return 1;
}
static inline void history_cleanup(int dirfd,time_t now,unsigned days) {
    char cutoff[16];struct tm tm;DIR *d;struct dirent *e;
    time_t limit=now-(time_t)(days-1)*86400;
    if(!gmtime_r(&limit,&tm)||!strftime(cutoff,sizeof(cutoff),"%Y%m%d",&tm))return;
    d=fdopendir(dup(dirfd));if(!d)return;
    rewinddir(d);
    while((e=readdir(d)))if(history_filename(e->d_name)&&strncmp(e->d_name,cutoff,8)<0)
        (void)unlinkat(dirfd,e->d_name,0);
    closedir(d);
}
static inline void history_worker(int fd,const char *path,unsigned days) {
    int dirfd=history_dir(path,1),file=-1;FILE *in;char line[HISTORY_ROW],name[16],current[16]="";
    if(dirfd<0)_exit(1);
    in=fdopen(fd,"r");if(!in)_exit(1);
    while(fgets(line,sizeof(line),in)) {
        struct tm tm;time_t t=time(NULL);struct stat st;size_t len=strlen(line);
        if(!len||line[len-1]!='\n'||!gmtime_r(&t,&tm)||!strftime(name,sizeof(name),"%Y%m%d.log",&tm))continue;
        if(strcmp(current,name)) {
            if(file>=0)close(file);
            history_cleanup(dirfd,t,days);
            file=openat(dirfd,name,O_WRONLY|O_APPEND|O_CREAT|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK,0600);
            if(file<0)_exit(1);
            if(file>=0&&(fstat(file,&st)||!S_ISREG(st.st_mode)||st.st_uid!=geteuid()||st.st_nlink!=1||(st.st_mode&077))) {close(file);_exit(1);}
            strcpy(current,name);
        }
        if(file>=0&&!fstat(file,&st)&&st.st_size>=0&&(uint64_t)st.st_size+len<=HISTORY_LIMIT) {
            ssize_t n=write(file,line,len);
            if(n!=(ssize_t)len){close(file);_exit(1);}
        }else _exit(1);
    }
    if(file>=0)close(file);
    fclose(in);close(dirfd);_exit(0);
}
static inline int history_start(const char *path,unsigned days,pid_t *child) {
    int p[2],flags;pid_t pid;
    if(!path||!*path||pipe2(p,O_CLOEXEC))return -1;
    flags=fcntl(p[1],F_GETFL);
    if(flags<0||fcntl(p[1],F_SETFL,flags|O_NONBLOCK)){close(p[0]);close(p[1]);return -1;}
    pid=fork();
    if(pid<0){close(p[0]);close(p[1]);return -1;}
    if(!pid){close(p[1]);history_worker(p[0],path,days);}
    close(p[0]);*child=pid;return p[1];
}
static inline int history_emit(int fd,const char *line) {
    size_t n=strlen(line);
    return fd>=0&&n<HISTORY_ROW&&write(fd,line,n)==(ssize_t)n;
}
static inline void history_stop(int fd,pid_t child) {
    if(fd>=0)close(fd);
    if(child>0) { /* Do not block service shutdown on storage IO. */
        for(int i=0;i<20;i++) {if(waitpid(child,NULL,WNOHANG)==child)return;usleep(10000);}
        (void)kill(child,SIGTERM);
    }
}
static inline int planned_now(const central_edge_auth *e,time_t now) {
    struct tm tm;unsigned minute;
    if(!e->planned||!(e->planned_utc?gmtime_r(&now,&tm):localtime_r(&now,&tm)))return 0;
    minute=(unsigned)(tm.tm_hour*60+tm.tm_min);
    return e->planned_start<e->planned_end?
      minute>=e->planned_start&&minute<e->planned_end:minute>=e->planned_start||minute<e->planned_end;
}
static inline const char *health_policy(const central_edge_auth *e,time_t now) {
    if(e->health_optional)return "optional";
    if(now>=0&&e->maintenance_until>(uint64_t)now)return "maintenance";
    if(e->planned)return "scheduled";
    return "required";
}
static inline int health_exempt(const central_edge_auth *e,time_t now) {
    return e->health_optional||(now>=0&&e->maintenance_until>(uint64_t)now);
}
#endif
