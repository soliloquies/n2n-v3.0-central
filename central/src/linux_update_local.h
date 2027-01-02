/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef CENTRAL_LINUX_UPDATE_LOCAL_H
#define CENTRAL_LINUX_UPDATE_LOCAL_H
#include "central_update.h"
#include <openssl/pem.h>
#include <sys/file.h>
#define UP_ROOT "/var/lib/n2n-central-native"
#define UP_INBOX UP_ROOT "/inbox"
#define UP_READY UP_ROOT "/ready"
#define UP_PENDING UP_INBOX "/job"
#define UP_JOURNAL UP_ROOT "/journal"
#define UP_RESULT UP_ROOT "/result"
#define UP_POLICY "/etc/n2n-central/native-upgrade.conf"
#define UP_KEY "/etc/n2n-central/native-release.pem"
#define UP_EDGE "/usr/local/sbin/n2n-central-edge"
#define UP_STAGE UP_INBOX "/staged-progress"
#define UP_STAGE_LOCK UP_INBOX "/staged-lock"
#define UP_STAGE_RESULT UP_INBOX "/staged-result"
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
static int up_base(char *base,size_t cap){
    int fd=up_open(UP_POLICY);if(fd<0)return 0;
    ssize_t n=read(fd,base,cap-1);char extra;int end=read(fd,&extra,1)==0;close(fd);
    if(n<9||!end)return 0;
    while(n>0&&(base[n-1]=='\n'||base[n-1]=='\r'||base[n-1]=='/'))n--;
    base[n]=0;if(strncmp(base,"https://",8)||!base[8]||strstr(base,".."))return 0;
    for(ssize_t i=8;i<n;i++){
        char c=base[i];if(!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='.'||c=='-'||c=='_'||c=='/'||c==':'))return 0;
    }
    return base[8]!='/';
}
static int up_policy_ready(void){
    struct stat parent;
    if(lstat("/etc/n2n-central",&parent)||!S_ISDIR(parent.st_mode)||parent.st_uid!=0||(parent.st_mode&022))return 0;
    int key=up_open(UP_KEY);if(key<0)return 0;close(key);
    return up_secure_dir(UP_ROOT)&&up_secure_dir(UP_INBOX)&&up_secure_dir(UP_READY);
}
/* Local prerequisites only, never evidence that an HTTPS repository is
 * reachable or that the target and rollback packages are trusted. */
static unsigned up_local_reason(void){
    char exe[PATH_MAX]={0};struct stat parent;
    ssize_t n=readlink("/proc/self/exe",exe,sizeof(exe)-1);
    if(n<=0||n>=(ssize_t)sizeof(exe)-1||strcmp(exe,UP_EDGE)||strcmp(CENTRAL_CPU,"amd64")||
       !((!strcmp(local_host.distribution,"debian")&&(!strcmp(local_host.release,"11")||!strcmp(local_host.release,"12"))&&!strcmp(local_host.kind,"deb"))||
       (!strcmp(local_host.distribution,"centos")&&!strcmp(local_host.release,"7")&&!strcmp(local_host.kind,"rpm"))))return 1;
    if(!update_id(local_host.host)||!update_id(local_host.installation)||!update_id(local_host.boot))return 2;
    if(!lstat("/etc/n2n-central/supernode.conf",&parent))return 3;
    if(lstat("/etc/n2n-central",&parent)||!S_ISDIR(parent.st_mode)||parent.st_uid!=0||(parent.st_mode&022)||
       !up_secure_dir(UP_ROOT)||!up_secure_dir(UP_INBOX)||!up_secure_dir(UP_READY)||
       access(UP_INBOX,W_OK)||access(UP_READY,W_OK))return 4;
    int k=up_open(UP_KEY);if(k<0)return 5;
    FILE *f=fdopen(k,"r");if(!f){close(k);return 5;}
    EVP_PKEY *pk=PEM_read_PUBKEY(f,NULL,NULL,NULL);fclose(f);
    if(!pk)return 5;
    EVP_PKEY_free(pk);
    if(access("/etc/systemd/system/multi-user.target.wants/n2n-central-native-update.path",F_OK)||
       access("/etc/systemd/system/multi-user.target.wants/n2n-central-native-update.service",F_OK))return 8;
    return 0;
}
static int up_edge_capable(void){return up_local_reason()==0;}
static int up_queue(const central_update_job *j){
    if(!central_update_job_valid(j)||!up_edge_capable()||
       strcmp(j->host,local_host.host)||strcmp(j->installation,local_host.installation)||strcmp(j->boot,local_host.boot)||
       strcmp(j->from,CENTRAL_VERSION)||atoll(j->expires)<(long long)time(NULL)||atoll(j->expires)>(long long)time(NULL)+UPDATE_TUNNEL_EXPIRY)return 0;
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
typedef struct {central_update_job job;uint32_t file,offset,total;} up_progress;
static int up_progress_valid(const up_progress *p){
    if(!central_update_job_valid(&p->job)||p->file>UPDATE_FILE_COUNT)return 0;
    if(p->file==UPDATE_FILE_COUNT)return p->offset==0&&p->total==0;
    return p->total<=update_file_limit(p->file)&&!(p->offset%UPDATE_CHUNK)&&
        (!p->total?!p->offset:p->offset<p->total);
}
static int up_stage_path(char *path,size_t cap,unsigned index){
    return index<UPDATE_FILE_COUNT&&snprintf(path,cap,UP_INBOX "/stage-%u",index)<(int)cap;
}
static int up_get_progress(up_progress *p){return up_read(UP_STAGE,p,sizeof(*p))&&up_progress_valid(p);}
static int up_report(central_update_report *r){
    central_update_report last={0},stage={0};central_update_job j={0};up_progress progress={0};
    int have=up_read(UP_RESULT,&last,sizeof(last))&&central_update_report_valid(&last);
    int staged=up_read(UP_STAGE_RESULT,&stage,sizeof(stage))&&central_update_report_valid(&stage);
    if(up_read(UP_PENDING,&j,sizeof(j))&&central_update_job_valid(&j)){
        if(have&&!strcmp(last.id,j.id)){*r=last;return 1;}
        memset(r,0,sizeof(*r));strcpy(r->id,j.id);strcpy(r->state,"queued");strcpy(r->version,CENTRAL_VERSION);return 1;
    }
    if(up_get_progress(&progress)){
        if(have&&!strcmp(last.id,progress.job.id)){*r=last;return 1;}
        if(staged&&!strcmp(stage.id,progress.job.id)){*r=stage;return 1;}
        memset(r,0,sizeof(*r));strcpy(r->id,progress.job.id);strcpy(r->state,atoll(progress.job.expires)<(long long)time(NULL)?"failed":"downloading");strcpy(r->version,CENTRAL_VERSION);return 1;
    }
    if(have){*r=last;return 1;}
    if(staged){*r=stage;return 1;}
    return 0;
}
#endif
