/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef CENTRAL_LINUX_UPDATE_LOCAL_H
#define CENTRAL_LINUX_UPDATE_LOCAL_H
#include "central_update.h"
#define UP_ROOT "/var/lib/n2n-central-native"
#define UP_INBOX UP_ROOT "/inbox"
#define UP_READY UP_ROOT "/ready"
#define UP_PENDING UP_INBOX "/job"
#define UP_JOURNAL UP_ROOT "/journal"
#define UP_RESULT UP_ROOT "/result"
#define UP_POLICY "/etc/n2n-central/native-upgrade.conf"
#define UP_KEY "/etc/n2n-central/native-release.pem"
#define UP_EDGE "/usr/local/sbin/n2n-central-edge"
static int up_secure_dir(const char *p){
    struct stat s;
    return !lstat(p,&s)&&S_ISDIR(s.st_mode)&&s.st_uid==0&&!(s.st_mode&077);
}
static int up_open(const char *p){
    struct stat s;int fd=open(p,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
    if(fd<0)return -1;
    if(fstat(fd,&s)||!S_ISREG(s.st_mode)||s.st_uid!=0||(s.st_mode&022)||s.st_nlink!=1){close(fd);return -1;}
    return fd;
}
static int up_read(const char *p,void *buf,size_t n){
    int fd=up_open(p);if(fd<0)return 0;
    size_t len=0;ssize_t r;while(len<n){r=read(fd,(char *)buf+len,n-len);if(r<=0)break;len+=(size_t)r;}
    char extra;int ok=len==n&&read(fd,&extra,1)==0;close(fd);return ok;
}
static int up_syncdir(const char *path){
    int fd=open(path,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(fd<0)return 0;
    int ok=!fsync(fd);close(fd);return ok;
}
static int up_write(const char *path,const void *buf,size_t n,int exclusive,int durable){
    char tmp[PATH_MAX],dir[PATH_MAX];int fd,ok=0;
    if(snprintf(tmp,sizeof(tmp),"%s.tmp.XXXXXX",path)>=(int)sizeof(tmp)||strlen(path)>=sizeof(dir))return 0;
    strcpy(dir,path);char *slash=strrchr(dir,'/');if(!slash)return 0;*slash=0;
    if(!up_secure_dir(dir))return 0;
    fd=mkstemp(tmp);if(fd<0)return 0;
    size_t used=0;while(used<n){ssize_t w=write(fd,(const char *)buf+used,n-used);if(w<=0)break;used+=(size_t)w;}
    ok=used==n&&(!durable||!fsync(fd));if(close(fd))ok=0;
    if(ok)ok=exclusive?!link(tmp,path):!rename(tmp,path);
    unlink(tmp);
    if(ok&&durable)ok=up_syncdir(dir);
    return ok;
}
static int up_policy_ready(void){
    struct stat parent;
    if(lstat("/etc/n2n-central",&parent)||!S_ISDIR(parent.st_mode)||parent.st_uid!=0||(parent.st_mode&022))return 0;
    int p=up_open(UP_POLICY),k=up_open(UP_KEY);
    int ok=p>=0&&k>=0&&up_secure_dir(UP_ROOT)&&up_secure_dir(UP_INBOX)&&up_secure_dir(UP_READY);
    if(p>=0)close(p);
    if(k>=0)close(k);
    return ok;
}
static int up_edge_capable(void){
    char exe[PATH_MAX]={0};ssize_t n=readlink("/proc/self/exe",exe,sizeof(exe)-1);
    return n>0&&n<(ssize_t)sizeof(exe)-1&&!strcmp(exe,UP_EDGE)&&!strcmp(CENTRAL_CPU,"amd64")&&
        update_id(local_host.host)&&update_id(local_host.installation)&&update_id(local_host.boot)&&
        ((!strcmp(local_host.distribution,"debian")&&(!strcmp(local_host.release,"11")||!strcmp(local_host.release,"12"))&&!strcmp(local_host.kind,"deb"))||
         (!strcmp(local_host.distribution,"centos")&&!strcmp(local_host.release,"7")&&!strcmp(local_host.kind,"rpm")))&&
        up_policy_ready()&&!access(UP_INBOX,W_OK)&&!access(UP_READY,W_OK);
}
static int up_queue(const central_update_job *j){
    if(!central_update_job_valid(j)||!up_edge_capable()||
       strcmp(j->host,local_host.host)||strcmp(j->installation,local_host.installation)||strcmp(j->boot,local_host.boot)||
       strcmp(j->from,CENTRAL_VERSION)||atoll(j->expires)<(long long)time(NULL)||atoll(j->expires)>(long long)time(NULL)+900)return 0;
    central_update_report r={0};central_update_job pending={0};
    if(up_read(UP_RESULT,&r,sizeof(r))&&central_update_report_valid(&r)&&!strcmp(r.id,j->id))return 1;
    if(up_read(UP_PENDING,&pending,sizeof(pending)))return !memcmp(&pending,j,sizeof(*j));
    if(!access(UP_JOURNAL,F_OK))return 0;
    return up_write(UP_PENDING,j,sizeof(*j),1,1);
}
typedef struct {char version[32];uint64_t at;} up_ready;
static void up_mark_ready(void){
    if(!up_edge_capable())return;
    char path[128];up_ready r={0};strcpy(r.version,CENTRAL_VERSION);r.at=now_sec();
    snprintf(path,sizeof(path),UP_READY "/%ld",(long)getpid());(void)up_write(path,&r,sizeof(r),0,0);
}
static void up_clear_ready(void){
    char path[128];snprintf(path,sizeof(path),UP_READY "/%ld",(long)getpid());(void)unlink(path);
}
static int up_report(central_update_report *r){
    if(up_read(UP_RESULT,r,sizeof(*r))&&central_update_report_valid(r))return 1;
    central_update_job j={0};if(!up_read(UP_PENDING,&j,sizeof(j))||!central_update_job_valid(&j))return 0;
    memset(r,0,sizeof(*r));strcpy(r->id,j.id);strcpy(r->state,"queued");strcpy(r->version,CENTRAL_VERSION);return 1;
}
#endif
