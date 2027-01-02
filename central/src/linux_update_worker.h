/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef CENTRAL_LINUX_UPDATE_WORKER_H
#define CENTRAL_LINUX_UPDATE_WORKER_H
#include <openssl/pem.h>
#include <dirent.h>
#include <sys/file.h>
#include <sys/resource.h>
#define UP_TXN UP_ROOT "/txn"
#define UP_LOCK UP_ROOT "/lock"
#define UP_RECOVERY UP_ROOT "/recovery-edge"
#define UP_CONFIG_BACKUP UP_ROOT "/last-config.tar"
#define UP_OLD UP_TXN "/old.pkg"
#define UP_NEW UP_TXN "/new.pkg"
#define UP_MAX_FILE (64u*1024u*1024u)
#define UP_UNITS 32u
typedef struct {
    central_update_job job;
    unsigned count;
    char units[UP_UNITS][96];
} up_journal;
static int up_status(const central_update_job *j,const char *state,const char *ver){
    central_update_report r={0};strcpy(r.id,j->id);snprintf(r.state,sizeof(r.state),"%s",state);snprintf(r.version,sizeof(r.version),"%s",ver);
    if(!up_write(UP_RESULT,&r,sizeof(r),0,1)){fprintf(stderr,"native update: could not persist status\n");return 0;}
    return 1;
}
/* Execute only fixed program/argv; bound runtime and output. No shell. */
static int up_run_internal(const char *const argv[],char *output,size_t cap,unsigned timeout,int download,int install_log){
    int pipes[2]={-1,-1};if(output&&(!cap||pipe2(pipes,O_CLOEXEC|O_NONBLOCK)))return 0;
    pid_t p=fork();if(p<0){if(output){close(pipes[0]);close(pipes[1]);}return 0;}
    if(!p){
        (void)setpgid(0,0);
        int null=open("/dev/null",O_RDWR);if(null<0)_exit(127);
        if(dup2(null,STDIN_FILENO)<0||dup2(output?pipes[1]:install_log?STDERR_FILENO:null,STDOUT_FILENO)<0)_exit(127);
        if(output){close(pipes[0]);close(pipes[1]);int flags=fcntl(STDOUT_FILENO,F_GETFL);if(flags<0||fcntl(STDOUT_FILENO,F_SETFL,flags&~O_NONBLOCK)<0)_exit(127);}
        if(null>2)close(null);
        if(download){struct rlimit limit={UP_MAX_FILE,UP_MAX_FILE};if(setrlimit(RLIMIT_FSIZE,&limit))_exit(127);}
        clearenv();setenv("PATH","/usr/sbin:/usr/bin:/sbin:/bin",1);setenv("HOME","/root",1);setenv("LC_ALL","C",1);setenv("DEBIAN_FRONTEND","noninteractive",1);
        execv(argv[0],(char *const *)argv);_exit(127);
    }
    (void)setpgid(p,p);if(output)close(pipes[1]);
    unsigned long long deadline=now_sec()+timeout;size_t used=0;int status=0,done=0,ok=1;
    do{
        if(output){
            char b[1024];ssize_t n;
            while((n=read(pipes[0],b,sizeof(b)))>0){
                if((size_t)n>=cap-used){ok=0;break;}
                memcpy(output+used,b,(size_t)n);used+=(size_t)n;
            }
        }
        pid_t r=waitpid(p,&status,WNOHANG);if(r==p)done=1;else if(r<0&&errno!=EINTR){ok=0;break;}
        if(!ok||done)break;
        struct timespec pause={0,50000000};nanosleep(&pause,NULL);
    }while(now_sec()<deadline);
    if(!done){kill(-p,SIGKILL);kill(p,SIGKILL);while(waitpid(p,&status,0)<0&&errno==EINTR){}ok=0;}
    if(output){
        char b[1024];ssize_t n;
        while((n=read(pipes[0],b,sizeof(b)))>0){
            if((size_t)n>=cap-used){ok=0;break;}
            memcpy(output+used,b,(size_t)n);used+=(size_t)n;
        }
        close(pipes[0]);output[used]=0;
    }
    if(install_log&&(!ok||!done||!WIFEXITED(status)||WEXITSTATUS(status)!=0)){
        if(done&&WIFEXITED(status))fprintf(stderr,"native update: package manager exit status %d\n",WEXITSTATUS(status));
        else fprintf(stderr,"native update: package manager interrupted or timed out\n");
    }
    return ok&&done&&WIFEXITED(status)&&WEXITSTATUS(status)==0;
}
static int up_run(const char *const argv[],char *output,size_t cap,unsigned timeout,int download){
    return up_run_internal(argv,output,cap,timeout,download,0);
}
static const char *up_systemctl(void){return !access("/usr/bin/systemctl",X_OK)?"/usr/bin/systemctl":"/bin/systemctl";}
static int up_unit_name(const char *unit){
    if(!strcmp(unit,"n2n-central-edge.service"))return 1;
    const char *p="n2n-central-edge@",*suffix=".service";size_t n=strlen(unit),pre=strlen(p),end=strlen(suffix);
    if(n<=pre+end||n>=96||strncmp(unit,p,pre)||strcmp(unit+n-end,suffix))return 0;
    for(size_t i=pre;i<n-end;i++){char c=unit[i];if(!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='-'||c=='_'||c=='.'))return 0;}
    return 1;
}
static long up_pid(const char *unit){
    char result[128];const char *args[]={up_systemctl(),"show","-p","MainPID",unit,NULL};
    if(!up_run(args,result,sizeof(result),5,0)||strncmp(result,"MainPID=",8))return -1;
    char *end;long pid=strtol(result+8,&end,10);return pid>=0&&(*end=='\n'||!*end)?pid:-1;
}
static int up_process_path(long pid,const char *expected){
    char path[64],exe[PATH_MAX]={0};snprintf(path,sizeof(path),"/proc/%ld/exe",pid);
    ssize_t n=readlink(path,exe,sizeof(exe)-1);
    return n>0&&n<(ssize_t)sizeof(exe)-1&&(!strcmp(exe,expected)||
        (!strncmp(exe,expected,strlen(expected))&&!strcmp(exe+strlen(expected)," (deleted)")));
}
/* RPM may temporarily rename and unlink a replaced executable. Its
 * /proc/PID/exe spelling is not a stable identifier across the transaction.
 * Capture the known executable's device/inode before install and require
 * the same running service PID and executable identity afterwards. */
typedef struct {long pid;dev_t dev;ino_t ino;} up_process_identity;
static int up_process_identity_read(long pid,up_process_identity *identity){
    char path[64];struct stat st;
    if(pid<=0)return 0;
    snprintf(path,sizeof(path),"/proc/%ld/exe",pid);
    if(stat(path,&st)||!S_ISREG(st.st_mode))return 0;
    identity->pid=pid;identity->dev=st.st_dev;identity->ino=st.st_ino;
    return 1;
}
static int up_process_unchanged(const up_process_identity *before,long pid){
    up_process_identity current={0};
    return before->pid==pid&&up_process_identity_read(pid,&current)&&
        current.dev==before->dev&&current.ino==before->ino;
}
/* The official package contains Supernode too. Do not mutate a configured
 * Supernode host or an installation with unknown running Edge instances. */
static int up_inventory(up_journal *j){
    if(!access("/etc/n2n-central/supernode.conf",F_OK))return 0;
    const char *sup[]={up_systemctl(),"is-active","--quiet","n2n-central-supernode.service",NULL};
    const char *enabled[]={up_systemctl(),"is-enabled","--quiet","n2n-central-supernode.service",NULL};
    if(up_run(sup,NULL,0,5,0)||up_run(enabled,NULL,0,5,0))return 0;
    char out[32768];const char *args[]={up_systemctl(),"list-units","--type=service","--state=running","--no-legend","--no-pager","--plain",NULL};
    if(!up_run(args,out,sizeof(out),10,0))return 0;
    long pids[UP_UNITS];char *save=NULL;j->count=0;
    for(char *line=strtok_r(out,"\n",&save);line;line=strtok_r(NULL,"\n",&save)){
        char unit[192];if(sscanf(line,"%191s",unit)!=1)continue;
        if(strncmp(unit,"n2n-central-edge",16))continue;
        if(!up_unit_name(unit)||j->count>=UP_UNITS)return 0;
        long pid=up_pid(unit);if(pid<=0||!up_process_path(pid,UP_EDGE))return 0;
        for(unsigned i=0;i<j->count;i++)if(pids[i]==pid)return 0;
        pids[j->count]=pid;strcpy(j->units[j->count++],unit);
    }
    if(j->count!=(unsigned)atoi(j->job.members))return 0;
    DIR *d=opendir("/proc");if(!d)return 0;
    int ok=1;struct dirent *ent;
    while((ent=readdir(d))){
        char *end;long pid=strtol(ent->d_name,&end,10);if(pid<=0||*end||pid==(long)getpid())continue;
        if(up_process_path(pid,"/usr/local/sbin/n2n-central-supernode")){ok=0;break;}
        if(up_process_path(pid,UP_EDGE)){
            int seen=0;for(unsigned i=0;i<j->count;i++)if(pid==pids[i])seen=1;
            if(!seen){ok=0;break;}
        }
    }
    closedir(d);return ok;
}
static int up_journal_valid(const up_journal *j){
    if(!central_update_job_valid(&j->job)||j->count==0||j->count>UP_UNITS||j->count!=(unsigned)atoi(j->job.members))return 0;
    for(unsigned i=0;i<j->count;i++){
        if(!memchr(j->units[i],0,sizeof(j->units[i]))||!up_unit_name(j->units[i]))return 0;
        for(unsigned k=0;k<i;k++)if(!strcmp(j->units[i],j->units[k]))return 0;
    }
    return 1;
}
static int up_download(const char *url,const char *path){
    const char *args[]={"/usr/bin/curl","--disable","--fail","--silent","--show-error","--proto","=https","--connect-timeout","15","--max-time","90","--max-filesize","67108864","--output",path,url,NULL};
    unlink(path);return up_run(args,NULL,0,100,1);
}
static int up_hash_file(const char *p,char out[65],unsigned long long *size){
    int fd=up_open(p);if(fd<0)return 0;
    struct stat st;
    if(fstat(fd,&st)||st.st_size<=0||st.st_size>UP_MAX_FILE){close(fd);return 0;}
    EVP_MD_CTX *ctx=EVP_MD_CTX_new();uint8_t b[16384],hash[32];unsigned int count=0;ssize_t n;*size=0;
    int ok=ctx&&EVP_DigestInit_ex(ctx,EVP_sha256(),NULL)==1;
    while(ok&&(n=read(fd,b,sizeof(b)))>0){*size+=(unsigned long long)n;ok=*size<=UP_MAX_FILE&&EVP_DigestUpdate(ctx,b,(size_t)n)==1;}
    if(ok)ok=n==0&&*size==(unsigned long long)st.st_size&&EVP_DigestFinal_ex(ctx,hash,&count)==1&&count==32;
    EVP_MD_CTX_free(ctx);close(fd);if(!ok)return 0;
    for(unsigned i=0;i<32;i++)snprintf(out+i*2,3,"%02x",hash[i]);
    return 1;
}
static int up_small(const char *p,uint8_t *buf,size_t cap,size_t *n){
    int fd=up_open(p);if(fd<0)return 0;struct stat st;int ok=!fstat(fd,&st)&&st.st_size>0&&(size_t)st.st_size<cap;
    *n=0;if(ok){ssize_t got=read(fd,buf,(size_t)st.st_size);ok=got==st.st_size;if(ok)*n=(size_t)got;}
    close(fd);return ok;
}
static int up_verify_signature(EVP_PKEY *pk,const uint8_t *body,size_t bodylen,const uint8_t *sig,size_t siglen){
    EVP_MD_CTX *ctx=EVP_MD_CTX_new();
    int ok=pk&&ctx&&EVP_DigestVerifyInit(ctx,NULL,EVP_sha256(),NULL,pk)==1&&
        EVP_DigestVerifyUpdate(ctx,body,bodylen)==1&&EVP_DigestVerifyFinal(ctx,sig,siglen)==1;
    EVP_MD_CTX_free(ctx);return ok;
}
static int up_signature(const char *key,const uint8_t *body,size_t bodylen,const uint8_t *sig,size_t siglen){
    int fd=up_open(key);if(fd<0)return 0;
    FILE *f=fdopen(fd,"r");if(!f){close(fd);return 0;}
    EVP_PKEY *pk=PEM_read_PUBKEY(f,NULL,NULL,NULL);fclose(f);
    int ok=up_verify_signature(pk,body,bodylen,sig,siglen);EVP_PKEY_free(pk);return ok;
}
static int up_platform(char *p,size_t cap){
    if(strcmp(CENTRAL_CPU,"amd64"))return 0;
    if(!strcmp(local_host.distribution,"debian")&&(!strcmp(local_host.release,"11")||!strcmp(local_host.release,"12"))&&!strcmp(local_host.kind,"deb")){
        snprintf(p,cap,"debian-%s-amd64-deb",local_host.release);return 1;
    }
    if(!strcmp(local_host.distribution,"centos")&&!strcmp(local_host.release,"7")&&!strcmp(local_host.kind,"rpm")){snprintf(p,cap,"centos-7-amd64-rpm");return 1;}
    return 0;
}
static int up_metadata(const char *pkg,const char *version,int installed){
    char result[512],expected[128],native[64];const char *num=version+strlen("v3.0-central.3-dev.");
    if(!update_version(version))return 0;
    if(!strcmp(local_host.kind,"deb")){
        snprintf(native,sizeof(native),"3.0.3~dev.%s",num);
        if(installed){
            const char *args[]={"/usr/bin/dpkg-query","-W","--showformat=${Package}|${Version}|${Architecture}|${Status}","n2n-central",NULL};
            if(!up_run(args,result,sizeof(result),10,0))return 0;
            snprintf(expected,sizeof(expected),"n2n-central|%s|amd64|install ok installed",native);
        }else{
            const char *args[]={"/usr/bin/dpkg-deb","-W","--showformat=${Package}|${Version}|${Architecture}",pkg,NULL};
            if(!up_run(args,result,sizeof(result),10,0))return 0;
            snprintf(expected,sizeof(expected),"n2n-central|%s|amd64",native);
        }
    }else if(!strcmp(local_host.kind,"rpm")){
        snprintf(native,sizeof(native),"3.0.3-0.dev.%s",num);
        const char *args[]={"/usr/bin/rpm",installed?"-q":"-qp","--qf","%{NAME}|%{VERSION}-%{RELEASE}|%{ARCH}",installed?"n2n-central":pkg,NULL};
        if(!up_run(args,result,sizeof(result),10,0))return 0;
        snprintf(expected,sizeof(expected),"n2n-central|%s|x86_64",native);
    }else return 0;
    result[strcspn(result,"\n")]=0;return !strcmp(result,expected);
}
static int up_verify(const char *pkg,const char *version,const char *platform,const char *key,int metadata){
    char m[PATH_MAX],s[PATH_MAX],hash[65],canonical[512];
    uint8_t body[512],sig[8192];size_t bodylen,siglen;unsigned long long size;
    if(snprintf(m,sizeof(m),"%s.manifest",pkg)>=(int)sizeof(m)||snprintf(s,sizeof(s),"%s.sig",pkg)>=(int)sizeof(s))return 0;
    if(!up_small(m,body,sizeof(body),&bodylen)||!up_small(s,sig,sizeof(sig),&siglen)||
       !up_signature(key,body,bodylen,sig,siglen)||!up_hash_file(pkg,hash,&size))return 0;
    int n=snprintf(canonical,sizeof(canonical),"N2N-CENTRAL-PACKAGE-1\nversion=%s\nplatform=%s\nsize=%llu\nsha256=%s\n",version,platform,size,hash);
    return n>0&&(size_t)n==bodylen&&!memcmp(body,canonical,bodylen)&&(!metadata||up_metadata(pkg,version,0));
}
static int up_fetch(const char *base,const char *platform,const char *version,const char *path){
    char url[1024],file[PATH_MAX];const char *suffixes[]={".manifest",".sig",".pkg"};
    for(unsigned i=0;i<3;i++){
        if(snprintf(url,sizeof(url),"%s/%s/%s/package%s",base,platform,version,suffixes[i])>=(int)sizeof(url)||
           snprintf(file,sizeof(file),"%s%s",path,i==2?"":suffixes[i])>=(int)sizeof(file)||!up_download(url,file))return 0;
    }
    return up_verify(path,version,platform,UP_KEY,1);
}
/* Transfer files were written by the same root-owned host installation.
 * Move only the six fixed staged files into the protected transaction dir;
 * signatures, exact package metadata and digests are verified afterwards. */
static int up_import_staged(const central_update_job *j,const char *platform){
    up_progress p={0};
    if(!up_get_progress(&p)||p.file!=UPDATE_FILE_COUNT||memcmp(&p.job,j,sizeof(*j)))return 0;
    const char *files[]={UP_OLD,UP_OLD ".manifest",UP_OLD ".sig",UP_NEW,UP_NEW ".manifest",UP_NEW ".sig"};
    for(unsigned i=0;i<UPDATE_FILE_COUNT;i++){
        char path[PATH_MAX];struct stat st;
        if(!up_stage_path(path,sizeof(path),i))return 0;
        int fd=up_open(path);if(fd<0)return 0;
        int ok=!fstat(fd,&st)&&st.st_size>0&&st.st_size<=update_file_limit(i)&&!fsync(fd);close(fd);
        if(!ok||rename(path,files[i]))return 0;
    }
    if(!up_syncdir(UP_INBOX)||!up_syncdir(UP_TXN))return 0;
    return up_verify(UP_OLD,j->from,platform,UP_KEY,1)&&up_verify(UP_NEW,j->target,platform,UP_KEY,1);
}
static int up_binary_version(const char *version){
    const char *args[]={UP_EDGE,"--version",NULL};char out[1024],expected[96];
    if(!up_run(args,out,sizeof(out),10,0))return 0;
    snprintf(expected,sizeof(expected),"Version: %s",version);
    char *save=NULL;
    for(char *line=strtok_r(out,"\n",&save);line;line=strtok_r(NULL,"\n",&save))if(!strcmp(line,expected))return 1;
    return 0;
}
static int up_install(const char *p){
    if(!strcmp(local_host.kind,"deb")){
        const char *args[]={"/usr/bin/dpkg","--force-confold","-i",p,NULL};return up_run_internal(args,NULL,0,180,0,1);
    }
    if(!strcmp(local_host.kind,"rpm")){
        const char *args[]={"/usr/bin/rpm","-U","--oldpackage","--replacepkgs",p,NULL};return up_run_internal(args,NULL,0,180,0,1);
    }
    return 0;
}
static int up_batch(const up_journal *j,const char *action){
    const char *args[UP_UNITS+3];args[0]=up_systemctl();args[1]=action;
    for(unsigned i=0;i<j->count;i++)args[2+i]=j->units[i];
    args[2+j->count]=NULL;return up_run(args,NULL,0,90,0);
}
static int up_stop(const up_journal *j){
    int ok=up_batch(j,"stop");
    if(!ok)fprintf(stderr,"native update: systemd stop failed\n");
    for(unsigned i=0;i<j->count;i++)if(up_pid(j->units[i])!=0)ok=0;
    DIR *d=opendir("/proc");if(!d)return 0;struct dirent *ent;
    while((ent=readdir(d))){
        char *end;long pid=strtol(ent->d_name,&end,10);
        if(pid>0&&!*end&&pid!=(long)getpid()&&
           (up_process_path(pid,UP_EDGE)||up_process_path(pid,"/usr/local/sbin/n2n-central-supernode"))){ok=0;break;}
    }
    closedir(d);return ok;
}
static int up_start(const up_journal *j){
    int ok=up_batch(j,"start");
    if(!ok)fprintf(stderr,"native update: systemd start failed\n");
    return ok;
}
static int up_confirm(const up_journal *j,const char *version){
    unsigned stable=0;uint64_t start=now_sec(),end=start+90;
    while(now_sec()<end){
        int ok=1;
        for(unsigned i=0;i<j->count;i++){
            long pid=up_pid(j->units[i]);char path[128];up_ready r={0};
            snprintf(path,sizeof(path),UP_READY "/%ld",pid);
            if(pid<=0||!up_process_path(pid,UP_EDGE)||!up_read(path,&r,sizeof(r))||
               !host_field(r.version,sizeof(r.version),0)||strcmp(r.version,version)||r.at<start||r.at>now_sec()||now_sec()-r.at>12){ok=0;break;}
        }
        if(ok){if(++stable>=3)return 1;}else stable=0;
        sleep(3);
    }
    return 0;
}
static void up_clean(void){
    /* Commit/removal order: keep rollback material until the durable journal
       has been removed. Never delete the only recovery binary mid-transaction. */
    if(unlink(UP_JOURNAL)&&errno!=ENOENT)return;
    if(!up_syncdir(UP_ROOT))return;
    unlink(UP_PENDING);unlink(UP_STAGE);unlink(UP_STAGE_RESULT);
    for(unsigned i=0;i<UPDATE_FILE_COUNT;i++){char path[PATH_MAX];if(up_stage_path(path,sizeof(path),i))unlink(path);}
    (void)up_syncdir(UP_INBOX);
    unlink(UP_OLD);unlink(UP_OLD ".manifest");unlink(UP_OLD ".sig");
    unlink(UP_NEW);unlink(UP_NEW ".manifest");unlink(UP_NEW ".sig");
    unlink(UP_RECOVERY);(void)up_syncdir(UP_ROOT);(void)up_syncdir(UP_TXN);
}
static int up_config_backup(void){
    char tmp[]=UP_ROOT "/config.XXXXXX";int fd=mkstemp(tmp);
    if(fd<0)return 0;
    close(fd);
    const char *args[]={"/usr/bin/tar","-cpf",tmp,"-C","/etc","n2n-central",NULL};
    int ok=up_run(args,NULL,0,30,1);
    if(ok){fd=up_open(tmp);if(fd<0)ok=0;else{ok=!fsync(fd);close(fd);}}
    if(ok)ok=!rename(tmp,UP_CONFIG_BACKUP)&&up_syncdir(UP_ROOT);
    unlink(tmp);return ok;
}
static int up_recovery_copy(void){
    int in=up_open(UP_EDGE);if(in<0)return 0;
    char tmp[]=UP_ROOT "/recovery.XXXXXX";int out=mkstemp(tmp);if(out<0){close(in);return 0;}
    uint8_t buf[16384];ssize_t n;size_t total=0;int ok=1;
    while((n=read(in,buf,sizeof(buf)))>0){
        total+=(size_t)n;if(total>UP_MAX_FILE||write(out,buf,(size_t)n)!=n){ok=0;break;}
    }
    ok=ok&&n==0&&total&&!fchmod(out,0700)&&!fsync(out);close(in);if(close(out))ok=0;
    if(ok)ok=!rename(tmp,UP_RECOVERY)&&up_syncdir(UP_ROOT);
    unlink(tmp);return ok;
}
static int up_rollback(const up_journal *j,const char *platform){
    if(!up_verify(UP_OLD,j->job.from,platform,UP_KEY,1)||!up_stop(j)||!up_install(UP_OLD)||
       !up_metadata(NULL,j->job.from,1)||!up_binary_version(j->job.from)||!up_start(j)||!up_confirm(j,j->job.from)){
        up_status(&j->job,"recovery-required",j->job.from);unlink(UP_PENDING);(void)up_syncdir(UP_INBOX);return 1;
    }
    if(!up_status(&j->job,"rolled-back",j->job.from))return 1;
    up_clean();return 0;
}
static int up_worker(void){
    if(geteuid()!=0||!up_policy_ready())return 1;
    int lock=open(UP_LOCK,O_CREAT|O_RDWR|O_NOFOLLOW|O_CLOEXEC,0600);
    if(lock<0)return 1;
    if(flock(lock,LOCK_EX|LOCK_NB)){close(lock);return 0;}
    int rc=1;up_journal j={0};char platform[64],base[768];
    discover_host();
    /* Recovery may execute the preserved binary after a partially unpacked
       package. Its authoritative installation path remains UP_EDGE. */
    if(!access(UP_JOURNAL,F_OK)&&local_host.host[0]){
        char combined[PATH_MAX+64];snprintf(combined,sizeof(combined),"%s:%s",local_host.host,UP_EDGE);
        host_hash(combined,local_host.installation);
        if(!strcmp(local_host.distribution,"debian"))strcpy(local_host.kind,"deb");
        else if(!strcmp(local_host.distribution,"centos"))strcpy(local_host.kind,"rpm");
    }
    if(!up_platform(platform,sizeof(platform))||!up_secure_dir(UP_TXN))goto done;
    if(!access(UP_JOURNAL,F_OK)){
        /* Recover conservatively after process/system interruption. The
           boot identifier may change; stable host/install must still match. */
        if(up_read(UP_JOURNAL,&j,sizeof(j))&&up_journal_valid(&j)&&!strcmp(j.job.host,local_host.host)&&!strcmp(j.job.installation,local_host.installation)){
            central_update_report result={0};
            if(up_read(UP_RESULT,&result,sizeof(result))&&central_update_report_valid(&result)&&!strcmp(result.id,j.job.id)&&
               ((!strcmp(result.state,"succeeded")&&!strcmp(result.version,j.job.target))||(!strcmp(result.state,"rolled-back")&&!strcmp(result.version,j.job.from)))&&up_metadata(NULL,result.version,1)){
                up_clean();rc=0;
            }else rc=up_rollback(&j,platform);
        }
        goto done;
    }
    if(access(UP_PENDING,F_OK)){rc=0;goto done;}
    int read_job=0;for(unsigned attempt=0;attempt<5&&!read_job;attempt++){read_job=up_read(UP_PENDING,&j.job,sizeof(j.job));if(!read_job){struct timespec delay={0,100000000};nanosleep(&delay,NULL);}}
    if(!read_job||!central_update_job_valid(&j.job)){fprintf(stderr,"native update: invalid pending job\n");unlink(UP_PENDING);(void)up_syncdir(UP_INBOX);goto done;}
    central_update_report last={0};
    if(up_read(UP_RESULT,&last,sizeof(last))&&central_update_report_valid(&last)&&!strcmp(last.id,j.job.id)&&central_update_terminal(last.state)){up_clean();rc=0;goto done;}
    if(strcmp(j.job.host,local_host.host)||strcmp(j.job.installation,local_host.installation)||strcmp(j.job.boot,local_host.boot)||
       strcmp(j.job.from,CENTRAL_VERSION)||atoll(j.job.expires)<(long long)time(NULL)||
       !up_metadata(NULL,j.job.from,1)||!up_inventory(&j)){up_status(&j.job,"failed",CENTRAL_VERSION);up_clean();goto done;}
    up_status(&j.job,"downloading",j.job.from);
    /* HTTPS is retained as a legacy, explicitly configured fallback only
       when no tunnel staging record exists. Never fall back after an invalid
       or incomplete tunnel transfer. */
    int prepared=!access(UP_STAGE,F_OK)?up_import_staged(&j.job,platform):
        up_base(base,sizeof(base))&&up_fetch(base,platform,j.job.from,UP_OLD)&&up_fetch(base,platform,j.job.target,UP_NEW);
    if(!prepared||atoll(j.job.expires)<(long long)time(NULL)||!up_inventory(&j)){
        up_status(&j.job,"failed",j.job.from);up_clean();goto done;
    }
    /* Ensure rollback files and their directory are durable before writing
       journal; on recovery any incomplete transaction returns to old version. */
    const char *files[]={UP_OLD,UP_OLD ".manifest",UP_OLD ".sig",UP_NEW,UP_NEW ".manifest",UP_NEW ".sig"};
    int durable=1;
    for(unsigned i=0;i<6;i++){int fd=up_open(files[i]);if(fd<0){durable=0;break;}if(fsync(fd))durable=0;close(fd);}
    if(!durable||!up_syncdir(UP_TXN)||!up_config_backup()||!up_recovery_copy()||!up_write(UP_JOURNAL,&j,sizeof(j),1,1)){up_status(&j.job,"failed",j.job.from);unlink(UP_PENDING);(void)up_syncdir(UP_INBOX);goto done;}
    up_status(&j.job,"installing",j.job.from);
    /* Package scripts must not restart running Edge instances. Linux keeps
       the existing executable mapping until stop; install and validate the
       new on-disk binary before intentionally interrupting forwarding. */
    up_process_identity before[UP_UNITS]={0};int installed=1;
    for(unsigned i=0;i<j.count;i++){
        long pid=up_pid(j.units[i]);
        if(pid<=0||!up_process_path(pid,UP_EDGE)||!up_process_identity_read(pid,&before[i])){
            fprintf(stderr,"native update: could not snapshot unit %s before installation\n",j.units[i]);installed=0;
        }
    }
    if(installed&&!up_install(UP_NEW)){fprintf(stderr,"native update: package manager installation failed\n");installed=0;}
    if(installed&&!up_metadata(NULL,j.job.target,1)){fprintf(stderr,"native update: installed package metadata mismatch\n");installed=0;}
    if(installed&&!up_binary_version(j.job.target)){fprintf(stderr,"native update: installed Edge version mismatch\n");installed=0;}
    for(unsigned i=0;i<j.count;i++)if(!up_process_unchanged(&before[i],up_pid(j.units[i]))){
        fprintf(stderr,"native update: original process for %s changed during package installation\n",j.units[i]);installed=0;
    }
    if(installed)fprintf(stderr,"native update: target installed and verified, original Edge processes unchanged; restarting units\n");
    if(!installed||!up_stop(&j)){
        fprintf(stderr,"native update: install or stop verification failed; rolling back\n");
        rc=up_rollback(&j,platform);goto done;
    }
    /* Do not start a replacement while any original mapped process survives
       under its RPM temporary executable name. */
    for(unsigned i=0;i<j.count;i++)if(up_process_unchanged(&before[i],before[i].pid)){
        fprintf(stderr,"native update: original process survived systemd stop; rolling back\n");
        rc=up_rollback(&j,platform);goto done;
    }
    if(!up_start(&j)){
        fprintf(stderr,"native update: target start failed; rolling back\n");
        rc=up_rollback(&j,platform);goto done;
    }
    up_status(&j.job,"confirming",j.job.target);
    if(!up_confirm(&j,j.job.target)){fprintf(stderr,"native update: target readiness confirmation failed; rolling back\n");rc=up_rollback(&j,platform);goto done;}
    if(up_status(&j.job,"succeeded",j.job.target)){up_clean();rc=0;}
done:
    close(lock);return rc;
}
#endif
