/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef CENTRAL_LINUX_UPDATE_TRANSFER_H
#define CENTRAL_LINUX_UPDATE_TRANSFER_H
/* Receiver holds only one host-wide staging lock. Writes are confined to
 * fixed, root-owned inbox files; the privileged worker is separately
 * activated only after all six files are durably staged. */
#define UP_WINDOW 8u
typedef struct {
    up_progress progress;
    int lock,fd;
    uint64_t requested[UP_WINDOW];
    unsigned received;
    uint8_t blocks[UP_WINDOW][UPDATE_CHUNK];
} up_transfer;
static void up_transfer_close(up_transfer *t){
    if(t->fd>=0)close(t->fd);
    if(t->lock>=0)close(t->lock);
    memset(t,0,sizeof(*t));t->lock=t->fd=-1;
}
static int up_transfer_valid_job(const central_update_job *j){
    if(!central_update_job_valid(j))return 0;
    long long left=atoll(j->expires)-(long long)time(NULL);
    return left>=0&&left<=UPDATE_TUNNEL_EXPIRY&&
        !strcmp(j->host,local_host.host)&&!strcmp(j->installation,local_host.installation)&&
        !strcmp(j->boot,local_host.boot)&&!strcmp(j->from,CENTRAL_VERSION)&&
        atoi(j->target+strlen("v3.0-central.3-dev."))>atoi(j->from+strlen("v3.0-central.3-dev."));
}
static int up_stage_open(up_transfer *t){
    char path[PATH_MAX];struct stat st;
    if(!up_stage_path(path,sizeof(path),t->progress.file))return 0;
    t->fd=open(path,O_RDWR|O_CREAT|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK,0600);
    if(t->fd<0)return 0;
    if(fstat(t->fd,&st)||!S_ISREG(st.st_mode)||st.st_uid!=0||st.st_nlink!=1||(st.st_mode&077)||
       st.st_size<(off_t)t->progress.offset||ftruncate(t->fd,t->progress.offset)){
        close(t->fd);t->fd=-1;return 0;
    }
    return 1;
}
static void up_stage_remove_files(void){
    char path[PATH_MAX];
    for(unsigned i=0;i<UPDATE_FILE_COUNT;i++)if(up_stage_path(path,sizeof(path),i))unlink(path);
}
static int up_stage_fail(up_transfer *t){
    central_update_report r={0};strcpy(r.id,t->progress.job.id);strcpy(r.state,"failed");strcpy(r.version,CENTRAL_VERSION);
    (void)up_write(UP_STAGE_RESULT,&r,sizeof(r),0,1);
    up_transfer_close(t);return 0;
}
static int up_transfer_start(up_transfer *t,const central_update_job *j){
    central_update_report r={0};
    if(!up_transfer_valid_job(j)||!up_edge_capable()||!access(UP_JOURNAL,F_OK)||!access(UP_PENDING,F_OK))return 0;
    if(up_read(UP_RESULT,&r,sizeof(r))&&central_update_report_valid(&r)&&!strcmp(r.id,j->id))return 0;
    if(up_read(UP_STAGE_RESULT,&r,sizeof(r))&&central_update_report_valid(&r)&&!strcmp(r.id,j->id))return 0;
    if(t->lock>=0)return !memcmp(&t->progress.job,j,sizeof(*j));
    int lock=open(UP_STAGE_LOCK,O_CREAT|O_RDWR|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK,0600);
    struct stat st;
    if(lock<0)return 0;
    if(fstat(lock,&st)||!S_ISREG(st.st_mode)||st.st_uid!=0||st.st_nlink!=1||(st.st_mode&077)||flock(lock,LOCK_EX|LOCK_NB)){close(lock);return 0;}
    t->lock=lock;t->fd=-1;
    if(!up_get_progress(&t->progress)||memcmp(&t->progress.job,j,sizeof(*j))){
        if(up_progress_valid(&t->progress)&&atoll(t->progress.job.expires)>(long long)time(NULL)){
            central_update_report prior={0};
            if(!up_read(UP_STAGE_RESULT,&prior,sizeof(prior))||!central_update_report_valid(&prior)||
               strcmp(prior.id,t->progress.job.id)||!central_update_terminal(prior.state)){up_transfer_close(t);return 0;}
        }
        memset(&t->progress,0,sizeof(t->progress));t->progress.job=*j;
        up_stage_remove_files();unlink(UP_STAGE_RESULT);
        if(!up_write(UP_STAGE,&t->progress,sizeof(t->progress),0,1))return up_stage_fail(t);
    }
    if(t->progress.file==UPDATE_FILE_COUNT){
        int ok=up_queue(j);up_transfer_close(t);return ok;
    }
    if(!up_stage_open(t))return up_stage_fail(t);
    return 1;
}
static unsigned up_block_count(const up_progress *p){
    if(!p->total)return 1;
    unsigned n=(p->total-p->offset+UPDATE_CHUNK-1)/UPDATE_CHUNK;
    return n>UP_WINDOW?UP_WINDOW:n;
}
static void up_transfer_tick(up_transfer *t,central_tx_queue *q){
    if(t->lock<0||t->fd<0)return;
    if(!up_transfer_valid_job(&t->progress.job)){(void)up_stage_fail(t);return;}
    if(q->dn||q->cn>=CENTRAL_CONTROL_SLOTS-1)return;
    uint64_t now=now_sec();unsigned count=up_block_count(&t->progress);
    for(unsigned i=0;i<count&&q->bn<CENTRAL_BULK_SLOTS;i++){
        if((t->received&(1u<<i))||(t->requested[i]&&now-t->requested[i]<1))continue;
        uint8_t req[UPDATE_REQ_SIZE]={0},wire[CENTRAL_WIRE_MAX];
        memcpy(req,t->progress.job.id,33);req[33]=(uint8_t)t->progress.file;
        update_put32(req+34,t->progress.offset+i*UPDATE_CHUNK);
        size_t n=central_wire_encode(CENTRAL_MSG_UPDATE_REQUEST,req,sizeof(req),wire,sizeof(wire));
        if(n&&tx_push(q,wire,n,NULL))t->requested[i]=now;
    }
}
static int up_transfer_chunk(up_transfer *t,const uint8_t *v,size_t n){
    if(t->lock<0||t->fd<0||!update_chunk_valid(v,n)||
       strcmp(t->progress.job.id,(const char*)v)||v[33]!=t->progress.file)return 0;
    uint32_t off=update_u32(v+34),total=update_u32(v+38);
    if(off<t->progress.offset)return 0;
    unsigned slot=(off-t->progress.offset)/UPDATE_CHUNK;
    if(slot>=UP_WINDOW||off!=t->progress.offset+slot*UPDATE_CHUNK||!t->requested[slot])return 0;
    if(t->progress.total&&t->progress.total!=total)return up_stage_fail(t);
    t->progress.total=total;
    if(slot>=up_block_count(&t->progress))return 0;
    if(t->received&(1u<<slot))return 0;
    memcpy(t->blocks[slot],v+UPDATE_CHUNK_HEADER,n-UPDATE_CHUNK_HEADER);t->received|=1u<<slot;
    return 1;
}
/* Commit a complete bounded window; a reconnect truncates uncommitted bytes
 * to the durable checkpoint, then requests only missing windows. */
static int up_transfer_write_window(up_transfer *t){
    if(t->lock<0||t->fd<0||!t->progress.total)return 0;
    unsigned count=up_block_count(&t->progress);
    if(t->received!=((1u<<count)-1))return 0;
    for(unsigned i=0;i<count;i++){
        uint32_t left=t->progress.total-t->progress.offset;
        size_t len=left<UPDATE_CHUNK?left:UPDATE_CHUNK;
        if(pwrite(t->fd,t->blocks[i],len,t->progress.offset)!=(ssize_t)len)return -1;
        t->progress.offset+=(uint32_t)len;
    }
    return fsync(t->fd)?-1:1;
}
static int up_transfer_commit(up_transfer *t){
    int wrote=up_transfer_write_window(t);
    if(wrote<=0)return wrote<0?up_stage_fail(t):0;
    if(t->progress.offset==t->progress.total){
        close(t->fd);t->fd=-1;t->progress.file++;t->progress.offset=t->progress.total=0;
        if(!up_syncdir(UP_INBOX))return up_stage_fail(t);
    }
    if(!up_write(UP_STAGE,&t->progress,sizeof(t->progress),0,1))return up_stage_fail(t);
    memset(t->requested,0,sizeof(t->requested));t->received=0;
    if(t->progress.file==UPDATE_FILE_COUNT){
        int ok=up_queue(&t->progress.job);
        if(!ok)return up_stage_fail(t);
        up_transfer_close(t);return 1;
    }
    if(t->fd<0&&!up_stage_open(t))return up_stage_fail(t);
    return 1;
}
#endif
