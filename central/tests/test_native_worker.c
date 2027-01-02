/* SPDX-License-Identifier: GPL-3.0-or-later */
#define main central_edge_main
#include "../src/linux_edge.c"
#undef main
#include <openssl/rsa.h>
#define CHECK(x) do{if(!(x)){fprintf(stderr,"FAIL %d: %s\n",__LINE__,#x);exit(1);}}while(0)
int main(void){
    EVP_PKEY_CTX *gen=EVP_PKEY_CTX_new_id(EVP_PKEY_RSA,NULL);EVP_PKEY *key=NULL;
    CHECK(gen&&EVP_PKEY_keygen_init(gen)==1&&EVP_PKEY_CTX_set_rsa_keygen_bits(gen,2048)==1&&EVP_PKEY_keygen(gen,&key)==1);
    EVP_PKEY_CTX_free(gen);EVP_MD_CTX *ctx=EVP_MD_CTX_new();
    uint8_t body[]="N2N-CENTRAL-PACKAGE-1\nversion=v3.0-central.3-dev.8\n",signature[512];size_t n=sizeof(signature);
    CHECK(ctx&&EVP_DigestSignInit(ctx,NULL,EVP_sha256(),NULL,key)==1&&EVP_DigestSignUpdate(ctx,body,sizeof(body)-1)==1&&EVP_DigestSignFinal(ctx,signature,&n)==1);
    CHECK(up_verify_signature(key,body,sizeof(body)-1,signature,n));
    body[0]^=1;CHECK(!up_verify_signature(key,body,sizeof(body)-1,signature,n));
    EVP_MD_CTX_free(ctx);EVP_PKEY_free(key);
    CHECK(up_unit_name("n2n-central-edge.service"));
    CHECK(up_unit_name("n2n-central-edge@vpn-01.service"));
    CHECK(!up_unit_name("n2n-central-supernode.service"));
    CHECK(!up_unit_name("n2n-central-edge@x;bad.service"));
    const char *args[]={"/bin/echo","native-worker",NULL};char result[128];
    CHECK(up_run(args,result,sizeof(result),3,0)&&!strcmp(result,"native-worker\n"));
    const char *bad[]={"/bin/false",NULL};CHECK(!up_run(bad,NULL,0,3,0));
    const char *slow[]={"/bin/sleep","3",NULL};CHECK(!up_run(slow,NULL,0,1,0));
    /* Simulate an RPM replacing a running executable at its installed path.
     * The old inode survives under a temporary pathname; path equality must
     * not be used to decide whether the original service was restarted. */
    char dir[]="/tmp/native-proc-XXXXXX";CHECK(mkdtemp(dir));
    char exe[128],renamed[128];snprintf(exe,sizeof(exe),"%s/worker",dir);
    snprintf(renamed,sizeof(renamed),"%s/worker;rpm-old",dir);
    int in=open("/bin/sleep",O_RDONLY),out=open(exe,O_WRONLY|O_CREAT|O_EXCL,0700);CHECK(in>=0&&out>=0);
    char copy[4096];ssize_t count;
    while((count=read(in,copy,sizeof(copy)))>0)CHECK(write(out,copy,(size_t)count)==count);
    CHECK(count==0);close(in);CHECK(!close(out));
    pid_t child=fork();CHECK(child>=0);
    if(!child){execl(exe,exe,"30",(char*)NULL);_exit(127);}
    up_process_identity identity={0};
    for(unsigned i=0;i<100&&!up_process_path(child,exe);i++){struct timespec delay={0,10000000};nanosleep(&delay,NULL);}
    CHECK(up_process_path(child,exe)&&up_process_identity_read(child,&identity));
    CHECK(!rename(exe,renamed)&&!unlink(renamed));
    CHECK(!up_process_path(child,exe)&&up_process_unchanged(&identity,child));
    CHECK(!kill(child,SIGTERM));CHECK(waitpid(child,NULL,0)==child);
    CHECK(!up_process_unchanged(&identity,child));CHECK(!rmdir(dir));
    puts("Native worker executable identity survives RPM rename/unlink PASS");
    puts("Native worker signature, tamper rejection, unit validation, subprocess bounds PASS");
    return 0;
}
