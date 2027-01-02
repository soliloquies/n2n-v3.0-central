/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "linux_history.h"
#include "central_update.h"
typedef struct {
    char id[64],community[64],proto[8];
    long long last,covered,online,expected,expected_online,planned_time,exempt_time,offline_start,recovery_total,recovery_max;
    unsigned recovered,reconnects,planned_reconnects,switches;
    int prev_online,prev_planned,prev_exempt,local;
    unsigned long long age,rx,tx;
} hist_edge;
typedef struct { long long t;char kind[32],id[64],community[64],proto[8],reason[64];
    unsigned long long generation;int planned; } hist_event;
static hist_edge *record(hist_edge *rows,size_t *count,const char *id,const char *community) {
    for(size_t i=0;i<*count;i++)if(!strcmp(rows[i].id,id)&&!strcmp(rows[i].community,community))return &rows[i];
    if(*count>=CENTRAL_MAX_EDGES)return NULL;
    hist_edge *r=&rows[(*count)++];strcpy(r->id,id);strcpy(r->community,community);return r;
}
static int query(const char *path,const char *cmd) {
    char out[200000];struct sockaddr_un a;int fd;ssize_t r;struct timeval timeout={5,0};
    if(!unix_address(path,&a)||strlen(cmd)>=512)return 1;
    fd=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0);if(fd<0)return 1;
    size_t n=strlen(cmd);
    if(setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout))||
       setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout))||
       connect(fd,(struct sockaddr *)&a,sizeof(a))||send(fd,cmd,n,MSG_NOSIGNAL)!=(ssize_t)n){
        perror("control connection");close(fd);return 1;}
    r=recv(fd,out,sizeof(out)-1,MSG_TRUNC);close(fd);
    if(r<=0||r>=(ssize_t)sizeof(out))return 1;
    out[r]=0;fputs(out,stdout);return !strncmp(out,"ERROR",5);
}
static long long period(const char *s) {
    char *end;errno=0;unsigned long n=strtoul(s,&end,10);
    if(errno||!n||n>2160||strlen(end)!=1)return 0;
    long long sec=(long long)n*(*end=='h'?3600:*end=='d'?86400:0);
    return sec<=90*86400LL?sec:0;
}
static int log_filter(const struct dirent *entry) {return history_filename(entry->d_name);}
static int safe_name(const char *s) {
    if(!*s)return 0;
    for(;*s;s++)if(!((*s>='A'&&*s<='Z')||(*s>='a'&&*s<='z')||(*s>='0'&&*s<='9')||*s=='_'||*s=='-'||*s=='.'))return 0;
    return 1;
}
static int selected(const char *value,const char *filter) {return !filter||!strcmp(value,filter);}
static int historical(const char *path,int events,int argc,char **argv) {
    long long range=86400,now=(long long)time(NULL),from;size_t last=20,count=0,event_count=0;
    const char *edge=NULL,*community=NULL;int local=0,json=0,dir,files;
    hist_edge *rows=NULL;hist_event *ring=NULL;struct dirent **names=NULL;
    unsigned skipped=0;
    for(int i=0;i<argc;i++) {
        if((!strcmp(argv[i],"--period")||!strcmp(argv[i],"--since"))&&i+1<argc) {
            range=period(argv[++i]);if(!range)return 1;
        }else if(!strcmp(argv[i],"--community")&&i+1<argc)community=argv[++i];
        else if(!strcmp(argv[i],"--last")&&events&&i+1<argc){
            char *end;unsigned long v=strtoul(argv[++i],&end,10);if(*end||!v||v>10000)return 1;last=(size_t)v;
        }else if(!strcmp(argv[i],"--local")&&!events)local=1;
        else if(!strcmp(argv[i],"--json")&&!events)json=1;
        else if(argv[i][0]!='-'&&!edge)edge=argv[i];
        else return 1;
    }
    from=now-range;
    dir=history_dir(path,0);if(dir<0){puts("UNKNOWN history unavailable");return 1;}
    struct stat directory_stat;
    if(fstat(dir,&directory_stat)){close(dir);return 1;}
    files=scandirat(dir,".",&names,log_filter,alphasort);
    if(files<0){close(dir);puts("UNKNOWN history unavailable");return 1;}
    rows=calloc(CENTRAL_MAX_EDGES,sizeof(*rows));ring=calloc(last,sizeof(*ring));
    if(!rows||!ring){for(int f=0;f<files;f++)free(names[f]);free(names);close(dir);free(rows);free(ring);return 1;}
    for(int f=0;f<files;f++) {
        char day[16];struct tm tm;time_t begin=(time_t)(from-120);
        if(gmtime_r(&begin,&tm)&&strftime(day,sizeof(day),"%Y%m%d",&tm)&&strncmp(names[f]->d_name,day,8)<0){free(names[f]);continue;}
        int fd=openat(dir,names[f]->d_name,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
        free(names[f]);struct stat st;
        if(fd<0){skipped++;continue;}
        if(fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_uid!=directory_stat.st_uid||(st.st_mode&077)||st.st_nlink!=1||st.st_size>HISTORY_LIMIT){close(fd);skipped++;continue;}
        FILE *in=fdopen(fd,"r");if(!in){close(fd);skipped++;continue;}
        char line[HISTORY_ROW];
        while(fgets(line,sizeof(line),in)){
            long long t;char type,id[64],comm[64],proto[8],kind[32],reason[64];
            unsigned long long generation,age,rx,tx,rb,tb,viol;int online,planned,is_local,exempt=0;
            if(sscanf(line,"%lld %c",&t,&type)!=2||t<from-120||t>now)continue;
            if(type=='E'){
                if(sscanf(line,"%lld E %31s %63s %63s %7s %llu %d %63s",&t,kind,id,comm,proto,&generation,&planned,reason)!=8||
                   t<from||!safe_name(id)||!safe_name(comm)||!safe_name(kind)||!safe_name(proto)||!safe_name(reason)||!selected(id,edge)||!selected(comm,community))continue;
                if(events){
                    hist_event *e=&ring[event_count++%last];e->t=t;e->generation=generation;e->planned=planned;
                    strcpy(e->kind,kind);strcpy(e->id,id);strcpy(e->community,comm);strcpy(e->proto,proto);strcpy(e->reason,reason);
                }else if(strcmp(id,"-")) {
                    hist_edge *r=record(rows,&count,id,comm);if(!r)continue;
                    if(!strcmp(kind,"reconnect")){if(planned)r->planned_reconnects++;else r->reconnects++;}
                    if(!strcmp(kind,"switch"))r->switches++;
                }
            }else if(type=='S'&&!events) {
                int fields=sscanf(line,"%lld S %63s %63s %d %d %7s %llu %llu %llu %llu %llu %llu %llu %d %d",
                    &t,id,comm,&online,&planned,proto,&generation,&age,&rx,&tx,&rb,&tb,&viol,&is_local,&exempt);
                if((fields!=14&&fields!=15)||(exempt!=0&&exempt!=1)||
                    !safe_name(id)||!safe_name(comm)||!safe_name(proto)||!selected(id,edge)||!selected(comm,community)||(online!=0&&online!=1)||(planned!=0&&planned!=1))continue;
                hist_edge *r=record(rows,&count,id,comm);if(!r)continue;
                if(r->last&&t<=r->last)continue;
                if(r->last&&t-r->last<=120){
                    long long delta=t-(r->last<from?from:r->last);
                    if(delta>0){
                        r->covered+=delta;if(r->prev_online)r->online+=delta;
                        if(r->prev_exempt)r->exempt_time+=delta;
                        else if(r->prev_planned&&!r->prev_online)r->planned_time+=delta;
                        else {r->expected+=delta;if(r->prev_online)r->expected_online+=delta;}
                        if(r->prev_online&&!online)r->offline_start=t;
                        else if(!r->prev_online&&online&&r->offline_start){
                            long long recovery=t-r->offline_start;r->recovery_total+=recovery;r->recovered++;
                            if(recovery>r->recovery_max)r->recovery_max=recovery;
                            r->offline_start=0;
                        }
                    }
                }else r->offline_start=0;
                r->last=t;r->prev_online=online;r->prev_planned=planned;r->prev_exempt=exempt;r->local=is_local;
                strcpy(r->proto,proto);r->age=age;r->rx=rx;r->tx=tx;
            }
        }
        fclose(in);
    }
    free(names);close(dir);
    if(events) {
        puts("UNIX_TIME EVENT EDGE COMMUNITY PROTO GENERATION PLANNED REASON");
        for(size_t i=event_count>last?event_count-last:0;i<event_count;i++){
            hist_event *e=&ring[i%last];printf("%lld %s %s %s %s %llu %d %s\n",e->t,e->kind,e->id,e->community,e->proto,e->generation,e->planned,e->reason);
        }
        if(!event_count)puts("No recorded events; coverage may be incomplete.");
    }else {
        size_t printed=0;
        if(json)puts("[");else puts("EDGE COMMUNITY HEALTH COVERAGE% RAW_AVAIL% EFFECTIVE_AVAIL% DOWNTIME(s) PLANNED_OFFLINE(s) RECONNECTS PLANNED_RECONNECTS SWITCHES AGE(s) RECOVERY_AVG(s) RECOVERY_MAX(s) REASON");
        for(size_t i=0;i<count;i++) {
            hist_edge *r=&rows[i];if(local&&!r->local)continue;
            double coverage=100.0*r->covered/range;
            double avail=r->covered?100.0*r->online/r->covered:0,eff=r->expected?100.0*r->expected_online/r->expected:0;
            const char *status="UNKNOWN",*reason="insufficient_coverage";char a[32]="N/A",b[32]="N/A",avg[32]="N/A",max[32]="N/A";
            if(r->covered)snprintf(a,sizeof(a),"%.2f",avail);
            if(r->expected)snprintf(b,sizeof(b),"%.2f",eff);
            if(r->recovered){snprintf(avg,sizeof(avg),"%.1f",(double)r->recovery_total/r->recovered);snprintf(max,sizeof(max),"%lld",r->recovery_max);}
            if(!r->last||now-r->last>120)reason="no_recent_observation";
            else if(!r->prev_online&&r->prev_exempt){status="EXEMPT";reason="health_policy";}
            else if(!r->prev_online){status=r->prev_planned?"PLANNED":"OFFLINE";reason=r->prev_planned?"planned_window":"observed_offline";}
            else if(coverage>=80.0&&r->expected){
                if(r->reconnects>=3){status="UNSTABLE";reason="repeated_reconnects";}
                else if(r->reconnects||r->switches||eff<99.5){status="DEGRADED";reason="reconnect_switch_or_availability";}
                else {status="STABLE";reason="sufficient_samples_no_reconnect";}
            }
            if(json)printf("%s{\"edge\":\"%s\",\"community\":\"%s\",\"health\":\"%s\",\"coverage_percent\":%.2f,\"availability_percent\":%s,\"effective_availability_percent\":%s,\"observed_downtime_seconds\":%lld,\"planned_offline_seconds\":%lld,\"health_exempt_seconds\":%lld,\"reconnects_outside_planned_window\":%u,\"planned_reconnects\":%u,\"switches\":%u,\"rtt\":null,\"loss\":null,\"reason\":\"%s\"}",printed?",\n":"",r->id,r->community,status,coverage,r->covered?a:"null",r->expected?b:"null",r->covered-r->online,r->planned_time,r->exempt_time,r->reconnects,r->planned_reconnects,r->switches,reason);
            else printf("%s %s %s %.2f %s %s %lld %lld %u %u %u %llu %s %s %s\n",r->id,r->community,status,coverage,a,b,r->covered-r->online,r->planned_time,r->reconnects,r->planned_reconnects,r->switches,r->age,avg,max,reason);
            printed++;
        }
        if(json)puts("\n]");else if(!printed)puts("UNKNOWN no matching history");
    }
    if(skipped)fprintf(stderr,"WARNING: %u history files unreadable or invalid\n",skipped);
    fprintf(stderr,"History metrics are sample-based, missing intervals excluded; RTT/loss=N/A.\n");
    free(rows);free(ring);return 0;
}
static int usage(void) {
    fputs("Usage: n2n-central-ctl [--socket PATH] [--history-dir PATH] COMMAND\n"
          "status | statistics | list [--raw|--wide|--json|--csv] | show ID [--wide] | disconnect ID | reconnect ID | reconnect --community NAME | reload [--check|--diff]\n"
          "health [--json] | paths [--community NAME] | routes [--community NAME|--edge ID|--json] | route-get --community NAME IP | acl [--community NAME] [--statistics]\n"
          "communities | config-revision | acl-test EDGE SRC DST\n"
          "stability [ID] [--period 24h|72h|7d] [--community NAME] [--local] [--json]\n"
          "native-upgrades | native-upgrade HOST INSTALLATION VERSION | native-review JOB\n          events [ID] [--last N] [--since 24h] [--community NAME] | watch [--interval SECONDS]\n",stderr);
    return 1;
}
int main(int argc,char **argv) {
    const char *path=CENTRAL_SOCKET,*history=CENTRAL_HISTORY,*command;char cmd[512];int i=1;
    if(argc==2&&!strcmp(argv[1],"--version")){version();return 0;}
    while(i+1<argc) {
        if(!strcmp(argv[i],"--socket")){path=argv[i+1];i+=2;}
        else if(!strcmp(argv[i],"--history-dir")){history=argv[i+1];i+=2;}
        else break;
    }
    if(i>=argc)return usage();
    command=argv[i++];
    if(!strcmp(command,"events")||!strcmp(command,"stability"))return historical(history,!strcmp(command,"events"),argc-i,argv+i);
    if(!strcmp(command,"watch")){
        unsigned long interval=5;char *end;
        if(i<argc){if(argc-i!=2||strcmp(argv[i],"--interval"))return usage();interval=strtoul(argv[i+1],&end,10);if(*end||!interval||interval>3600)return usage();}
        do{if(query(path,"status"))return 1;fflush(stdout);sleep((unsigned)interval);}while(1);
    }
    if(!strcmp(command,"native-upgrades")&&i==argc)return query(path,"native-upgrades-json");
    if(!strcmp(command,"native-upgrade")&&argc-i==3&&strlen(argv[i])==32&&strlen(argv[i+1])==32&&strlen(argv[i+2])<32){
        snprintf(cmd,sizeof(cmd),"native-upgrade %s %s %s",argv[i],argv[i+1],argv[i+2]);return query(path,cmd);
    }
    if(!strcmp(command,"native-review")&&argc-i==1&&strlen(argv[i])==32){
        snprintf(cmd,sizeof(cmd),"native-review %s",argv[i]);return query(path,cmd);
    }
    if(!strcmp(command,"list")){
        const char *mode=isatty(STDOUT_FILENO)?"list-wide":"list";
        for(;i<argc;i++) {
            if(!strcmp(argv[i],"--no-color"))continue;
            if(!strcmp(argv[i],"--raw"))mode="list";
            else if(!strcmp(argv[i],"--wide"))mode="list-wide";
            else if(!strcmp(argv[i],"--json"))mode="list-json";
            else if(!strcmp(argv[i],"--csv"))mode="list-csv";else return usage();
        }
        return query(path,mode);
    }
    if(!strcmp(command,"health")){
        if(i==argc)return query(path,"health");
        if(argc-i==1&&!strcmp(argv[i],"--json"))return query(path,"health-json");
        return usage();
    }
    if(!strcmp(command,"p2p")){
        if(i==argc)return query(path,"p2p");
        if(argc-i==1&&!strcmp(argv[i],"--wide"))return query(path,"p2p-wide");
        if(argc-i==1&&!strcmp(argv[i],"candidates"))return query(path,"p2p-candidates");
        return usage();
    }
    if(!strcmp(command,"paths")){
        if(i==argc)return query(path,"paths");
        if(argc-i==1&&!strcmp(argv[i],"--wide"))return query(path,"paths-wide");
        if(argc-i==1&&!strcmp(argv[i],"--json"))return query(path,"paths-json");
        if(argc-i==2&&!strcmp(argv[i],"--community")){
            snprintf(cmd,sizeof(cmd),"paths %s",argv[i+1]);return query(path,cmd);
        }
    }
    if(!strcmp(command,"routes")){
        if(i==argc)return query(path,"routes");
        if(argc-i==1&&!strcmp(argv[i],"--json"))return query(path,"routes json");
        if(argc-i==2&&(!strcmp(argv[i],"--community")||!strcmp(argv[i],"--edge"))&&strlen(argv[i+1])<=63){
            snprintf(cmd,sizeof(cmd),"routes %s %s",argv[i]+2,argv[i+1]);return query(path,cmd);}
        return usage();
    }
    if(!strcmp(command,"route-get")){
        if(argc-i!=3||strcmp(argv[i],"--community")||strlen(argv[i+1])>63||strlen(argv[i+2])>15)return usage();
        snprintf(cmd,sizeof(cmd),"route-get %s %s",argv[i+1],argv[i+2]);return query(path,cmd);
    }
    if(!strcmp(command,"communities")&&i==argc)return query(path,"communities-json");
    if(!strcmp(command,"config-revision")&&i==argc)return query(path,"config-revision");
    if(!strcmp(command,"acl-test")){
        if(argc-i!=3||!safe_name(argv[i])||strlen(argv[i])>63||strlen(argv[i+1])>15||strlen(argv[i+2])>15)return usage();
        snprintf(cmd,sizeof(cmd),"acl-test %s %s %s",argv[i],argv[i+1],argv[i+2]);return query(path,cmd);
    }
    if(!strcmp(command,"acl")){
        const char *filter="";
        for(;i<argc;i++){if(!strcmp(argv[i],"--statistics"))continue;
            if(!strcmp(argv[i],"--community")&&i+1<argc&&strlen(argv[i+1])<=63)filter=argv[++i];else return usage();}
        snprintf(cmd,sizeof(cmd),"acl%s%s",*filter?" ":"",filter);return query(path,cmd);
    }
    if(!strcmp(command,"show")){
        if(i>=argc||strlen(argv[i])>63)return usage();
        const char *id=argv[i++];int wide=isatty(STDOUT_FILENO);
        if(i<argc){if(argc-i!=1)return usage();
            if(!strcmp(argv[i],"--wide"))wide=1;else if(!strcmp(argv[i],"--raw"))wide=0;else return usage();}
        snprintf(cmd,sizeof(cmd),"show%s %s",wide?"-wide":"",id);return query(path,cmd);
    }
    if(!strcmp(command,"reload")&&argc-i==1){
        if(!strcmp(argv[i],"--check"))return query(path,"reload-check");
        if(!strcmp(argv[i],"--diff"))return query(path,"reload-diff");
        return usage();
    }
    if(!strcmp(command,"reconnect")&&argc-i==2&&!strcmp(argv[i],"--community")&&safe_name(argv[i+1])&&strlen(argv[i+1])<=63){
        snprintf(cmd,sizeof(cmd),"reconnect-community %s",argv[i+1]);return query(path,cmd);
    }
    if((!strcmp(command,"disconnect")||!strcmp(command,"reconnect"))&&argc-i==1&&strlen(argv[i])<=63){
        snprintf(cmd,sizeof(cmd),"disconnect %s",argv[i]);return query(path,cmd);}
    if(i==argc&&(!strcmp(command,"status")||!strcmp(command,"statistics")||!strcmp(command,"reload")))
        return query(path,command);
    return usage();
}
