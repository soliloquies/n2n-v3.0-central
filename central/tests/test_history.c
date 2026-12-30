/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "../src/linux_history.h"
#define CHECK(x) do{if(!(x)){fprintf(stderr,"line %d: %s\n",__LINE__,#x);exit(1);}}while(0)
int main(int argc,char **argv) {
    pid_t child=0;int fd;char row[HISTORY_ROW],name[16],full[4096];struct tm tm;time_t now=time(NULL);FILE *f;
    CHECK(argc==2);signal(SIGPIPE,SIG_IGN);
    fd=history_start(argv[1],30,&child);CHECK(fd>=0);
    for(int i=3;i>=0;i--){
        CHECK(snprintf(row,sizeof(row),"%lld S test-edge test-community %d %d udp 1 100 0 0 0 0 0 1\n",
            (long long)now-60*i,i!=2,i==2)>0);
        CHECK(history_emit(fd,row));
    }
    CHECK(snprintf(row,sizeof(row),"%lld E reconnect test-edge test-community udp 2 1 authenticated_registration\n",(long long)now)>0);
    CHECK(history_emit(fd,row));history_stop(fd,child);
    CHECK(gmtime_r(&now,&tm)&&strftime(name,sizeof(name),"%Y%m%d.log",&tm));
    CHECK(snprintf(full,sizeof(full),"%s/%s",argv[1],name)>0);
    f=fopen(full,"r");CHECK(f&&fgets(row,sizeof(row),f));fclose(f);
    child=0;fd=history_start(argv[1],30,&child);CHECK(fd>=0);
    CHECK(snprintf(row,sizeof(row),"%lld E switch test-edge test-community udp 3 0 transport_changed\n",(long long)now)>0);
    CHECK(history_emit(fd,row));history_stop(fd,child);
    puts("Nonblocking worker persistence across restart: PASS");return 0;
}
