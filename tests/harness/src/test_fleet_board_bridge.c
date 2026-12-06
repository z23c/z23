/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#define _POSIX_C_SOURCE 200809L
#include "test/test_core.h"
#include <stdio.h>

#if !defined(_WIN32)
#include "base/cleanse.h"
#include "base/hex.h"
#include "config/boot_fleet_board.h"
#include "config/boot_internal.h"
#include "config/runtime.h"
#include "crypto/ed25519.h"
#include "json/json.h"
#include "models/fleet_board_post.h"
#include "platform/private_file.h"
#include "platform/rng.h"
#include "session/fleet_board_proto_pq.h"
#include "test/fleet_board_two_node_fixture.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static const char *bridge_bin(void)
{
    const char *p=getenv("ZCL_FLEET_BOARD_BRIDGE_BIN");
    return p&&*p?p:"build/bin/fleet-board-bridge";
}
static int run(const char *dir,const char *const args[],char *out,size_t cap,
               const char *agent,const char *ref)
{
    int pipefd[2];if(pipe(pipefd)!=0)return -1;pid_t pid=fork();if(pid<0){close(pipefd[0]);close(pipefd[1]);return -1;}
    if(pid==0){(void)dup2(pipefd[1],STDOUT_FILENO);close(pipefd[0]);close(pipefd[1]);
        if(agent)setenv("BOARD_AGENT",agent,1);else unsetenv("BOARD_AGENT");
        if(ref)setenv("BOARD_REF",ref,1);else unsetenv("BOARD_REF");
        char *av[24];size_t n=0;av[n++]=(char*)bridge_bin();av[n++]="--board-dir";av[n++]=(char*)dir;
        for (size_t i = 0; args[i] && n + 1 < 24; i++)
            av[n++] = (char *)args[i];
        av[n] = NULL;
        execv(av[0], av);
        _exit(127);
    }
    close(pipefd[1]);size_t used=0;while(used+1<cap){ssize_t n=read(pipefd[0],out+used,cap-1-used);if(n<0)continue;if(!n)break;used+=(size_t)n;}out[used]=0;close(pipefd[0]);int status=0;
    return waitpid(pid,&status,0)==pid&&WIFEXITED(status)?WEXITSTATUS(status):-1;
}
static int run_with_temp_collisions(const char *dir,const char *peer,
                                    const char *incoming,char *out,size_t cap,
                                    pid_t *child_out)
{
    int pipefd[2];if(pipe(pipefd)!=0)return -1;
    pid_t pid=fork();if(pid<0){close(pipefd[0]);close(pipefd[1]);return -1;}
    if(pid==0){
        (void)dup2(pipefd[1],STDOUT_FILENO);close(pipefd[0]);close(pipefd[1]);
        for(unsigned attempt=0;attempt<64;attempt++){
            char path[PATH_MAX];
            if(snprintf(path,sizeof(path),"%s/.%s.merge.%ld.%u",dir,peer,
                        (long)getpid(),attempt)>=(int)sizeof(path))_exit(126);
            int fd=open(path,O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0600);
            if(fd<0||write(fd,"sentinel",8)!=8||close(fd)!=0)_exit(126);
        }
        char *av[]={(char*)bridge_bin(),"--board-dir",(char*)dir,"merge",
                    (char*)peer,(char*)incoming,NULL};
        execv(av[0],av);_exit(127);
    }
    *child_out=pid;close(pipefd[1]);size_t used=0;
    while(used+1<cap){ssize_t n=read(pipefd[0],out+used,cap-1-used);if(n<0&&errno==EINTR)continue;if(n<=0)break;used+=(size_t)n;}
    out[used]=0;close(pipefd[0]);int status=0;
    return waitpid(pid,&status,0)==pid&&WIFEXITED(status)?WEXITSTATUS(status):-1;
}
static bool put(const char *dir,const char *name,const char *text)
{
    char p[PATH_MAX];if(snprintf(p,sizeof(p),"%s/%s",dir,name)>=(int)sizeof(p))return false;
    int fd=open(p,O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC,0600);if(fd<0)return false;size_t n=strlen(text);bool ok=write(fd,text,n)==(ssize_t)n&&close(fd)==0;return ok;
}
static bool get(const char *dir,const char *name,char *out,size_t cap)
{
    char p[PATH_MAX];if(!cap||snprintf(p,sizeof(p),"%s/%s",dir,name)>=(int)sizeof(p))return false;
    int fd=open(p,O_RDONLY|O_CLOEXEC);if(fd<0)return false;size_t used=0;bool ok=true;
    while(used+1<cap){ssize_t n=read(fd,out+used,cap-1-used);if(n<0&&errno==EINTR)continue;if(n<0){ok=false;break;}if(!n)break;used+=(size_t)n;}
    char extra;ssize_t more=ok?read(fd,&extra,1):-1;if(more!=0)ok=false;out[used]=0;if(close(fd)!=0)ok=false;return ok;
}
static bool put_fill(const char *dir,const char *name,size_t count)
{
    char p[PATH_MAX];if(snprintf(p,sizeof(p),"%s/%s",dir,name)>=(int)sizeof(p))return false;
    int fd=open(p,O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC,0600);if(fd<0)return false;
    char block[1024];memset(block,'x',sizeof(block));bool ok=true;
    while(ok&&count){size_t n=count<sizeof(block)?count:sizeof(block);ssize_t w=write(fd,block,n);if(w<0&&errno==EINTR)continue;if(w<=0)ok=false;else count-=(size_t)w;}
    if(ok)ok=write(fd,"\n",1)==1;
    if(close(fd)!=0)ok=false;
    return ok;
}
static bool host_name(char out[128])
{
    if(gethostname(out,128)!=0)return false;
    out[127]=0;char *dot=strchr(out,'.');if(dot)*dot=0;return out[0]!=0;
}
static bool cleanup(const char *root)
{
    DIR *d=opendir(root);if(!d)return false;bool ok=true;struct dirent *e;while((e=readdir(d))){if(!strcmp(e->d_name,".")||!strcmp(e->d_name,".."))continue;char p[PATH_MAX];if(snprintf(p,sizeof(p),"%s/%s",root,e->d_name)>=(int)sizeof(p)||unlink(p)!=0)ok=false;}if(closedir(d)!=0)ok=false;return rmdir(root)==0&&ok;
}
#define ROW(ts,id,host,kind,ref,text) "{\"ts\":\"" ts "\",\"id\":\"" id "\",\"host\":\"" host "\",\"agent\":\"worker\",\"kind\":\"" kind "\",\"ref\":\"" ref "\",\"text\":\"" text "\"}\n"
static size_t lines(const char *s){size_t n=0;for(;*s;s++)if(*s=='\n')n++;return n;}

static int test_fleet_board_bridge_basics(void)
{
    int failures=0;
    TEST("fleet board bridge: checked JSON, ordering, open refs, and writers") {
        char root[]="/tmp/zcl-fleet-board-bridge.XXXXXX",out[65536];ASSERT(mkdtemp(root)!=NULL);
        const char *post[]={"--json","post","note","quoted \"word\" and line\nbreak",NULL};
        ASSERT(run(root,post,out,sizeof(out),"test-agent",NULL)==0);ASSERT(strlen(out)>1);
        const char *list_json[]={"--json","list",NULL};ASSERT(run(root,list_json,out,sizeof(out),NULL,NULL)==0);
        struct json_value parsed;json_init(&parsed);char *nl=strchr(out,'\n');ASSERT(nl!=NULL);*nl=0;
        ASSERT(json_read(&parsed,out,strlen(out)));ASSERT_STR_EQ(json_get_str(json_get(&parsed,"text")),"quoted \"word\" and line\nbreak");json_free(&parsed);

        ASSERT(put(root,"ordered.jsonl",ROW("2026-09-05T00:00:01Z","one","alpha","need","","one") ROW("2026-09-05T00:00:02Z","two","alpha","need","","two") ROW("2026-09-05T00:00:03Z","three","alpha","need","","three")));
        const char *latest[]={"list","--host","alpha","-n","2",NULL};ASSERT(run(root,latest,out,sizeof(out),NULL,NULL)==0);
        ASSERT(strstr(out,"one")==NULL);char *two=strstr(out,"two"),*three=strstr(out,"three");ASSERT(two&&three&&two<three);
        const char *badn[]={"list","-n","2x",NULL};ASSERT(run(root,badn,out,sizeof(out),NULL,NULL)!=0);
        ASSERT(put(root,"legacy.jsonl",
            "{\"ts\":\"2026-09-05T00:00:04Z\",\"id\":\"legacy-cost\","
            "\"host\":\"alpha\",\"agent\":\"agent with spaces\","
            "\"kind\":\"cost\",\"ref\":\"scope/with/slashes\","
            "\"text\":\"legacy metric\"}\n"));
        const char *legacy[]={"list","--kind","cost",NULL};
        ASSERT(run(root,legacy,out,sizeof(out),NULL,NULL)==0);
        ASSERT(strstr(out,"legacy metric")!=NULL);

        ASSERT(put(root,"chat.jsonl",
            ROW("2026-09-05T00:00:05Z","chat-a","alpha","chat","","planning conversation")));
        const char *chat[]={"list","--kind","chat",NULL};
        ASSERT(run(root,chat,out,sizeof(out),NULL,NULL)==0);
        ASSERT(strstr(out,"planning conversation")!=NULL);
        ASSERT(put(root,"ask.jsonl",
            ROW("2026-09-05T00:00:06Z","ask-a","alpha","ask","","informational ask")));
        const char *ask[]={"list","--kind","ask",NULL};
        ASSERT(run(root,ask,out,sizeof(out),NULL,NULL)==0);
        ASSERT(strstr(out,"informational ask")!=NULL);
        const char *post_chat[]={"post","chat","reply",NULL};
        ASSERT(run(root,post_chat,out,sizeof(out),"chat-agent",NULL)==0);
        char chat_host[128];ASSERT(host_name(chat_host));
        const char *chat_written[]={"--json","list","--kind","chat","--host",chat_host,NULL};
        ASSERT(run(root,chat_written,out,sizeof(out),NULL,NULL)==0);
        ASSERT(lines(out)==1);json_init(&parsed);
        ASSERT(json_read(&parsed,out,strlen(out)));
        ASSERT_STR_EQ(json_get_str(json_get(&parsed,"kind")),"chat");
        ASSERT_STR_EQ(json_get_str(json_get(&parsed,"text")),"reply");
        ASSERT_STR_EQ(json_get_str(json_get(&parsed,"agent")),"chat-agent");
        json_free(&parsed);
        const char *unknown_kind[]={"post","unknown-kind","must refuse",NULL};
        ASSERT(run(root,unknown_kind,out,sizeof(out),"chat-agent",NULL)!=0);

        ASSERT(put(root,"open-a.jsonl",ROW("2026-09-05T01:00:00Z","need-a","alpha","need","","claimed need") ROW("2026-09-05T01:00:01Z","problem-a","alpha","problem","","still open") ROW("2026-09-05T01:00:02Z","note-a","alpha","note","","ordinary note")));
        ASSERT(put(root,"open-b.jsonl",ROW("2026-09-05T01:00:03Z","claim-b","beta","claim","need-a","cross host claim")));
        const char *open[]={"list","--open","--host","alpha",NULL};ASSERT(run(root,open,out,sizeof(out),NULL,NULL)==0);
        ASSERT(strstr(out,"still open")&& !strstr(out,"claimed need")&&!strstr(out,"ordinary note"));
        ASSERT(strstr(out,"informational ask")==NULL);

        pid_t kids[8];for(size_t i=0;i<8;i++){kids[i]=fork();ASSERT(kids[i]>=0);if(kids[i]==0){char tmp[256];const char *p[]={"post","note","parallel",NULL};_exit(run(root,p,tmp,sizeof(tmp),"parallel-agent",NULL));}}
        for(size_t i=0;i<8;i++){int st=0;ASSERT(waitpid(kids[i],&st,0)==kids[i]);ASSERT(WIFEXITED(st)&&WEXITSTATUS(st)==0);}
        const char *parallel[]={"list","--kind","note","-n","20",NULL};ASSERT(run(root,parallel,out,sizeof(out),NULL,NULL)==0);ASSERT(lines(out)>=9);

        ASSERT(put(root,"bad.jsonl","{not-json}\n"));ASSERT(run(root,list_json,out,sizeof(out),NULL,NULL)!=0);char p[PATH_MAX];snprintf(p,sizeof(p),"%s/bad.jsonl",root);ASSERT(unlink(p)==0);
        ASSERT(put(root,"bad.jsonl",ROW("2026-09-05T00:00:07Z","unknown-a","alpha","unknown-kind","","must refuse")));
        ASSERT(run(root,list_json,out,sizeof(out),NULL,NULL)!=0);ASSERT(unlink(p)==0);
        snprintf(p,sizeof(p),"%s/link.jsonl",root);ASSERT(symlink("/dev/null",p)==0);ASSERT(run(root,list_json,out,sizeof(out),NULL,NULL)!=0);ASSERT(unlink(p)==0);
        ASSERT(cleanup(root));PASS();
    } _test_next:;
    return failures;
}
static int test_fleet_board_bridge_merge(void)
{
    int failures=0;
    TEST("fleet board bridge: snapshot merge is monotonic, idempotent, and fail closed") {
        char root[]="/tmp/zcl-fleet-board-merge.XXXXXX",out[65536],before[65536],after[65536];
        ASSERT(mkdtemp(root)!=NULL);
        ASSERT(put(root,"beta.jsonl",
            ROW("2026-09-05T02:00:00Z","beta-old","beta","note","","old")
            ROW("2026-09-05T02:00:02Z","beta-new","beta","status","","newer local copy")));
        ASSERT(put(root,"stale.snapshot",
            ROW("2026-09-05T02:00:00Z","beta-old","beta","note","","old")));
        const char *merge_stale[]={"merge","beta","",NULL};
        char incoming[PATH_MAX];ASSERT(snprintf(incoming,sizeof(incoming),"%s/stale.snapshot",root)<(int)sizeof(incoming));
        merge_stale[2]=incoming;
        ASSERT(run(root,merge_stale,out,sizeof(out),NULL,NULL)==0);
        ASSERT(get(root,"beta.jsonl",before,sizeof(before)));ASSERT(lines(before)==2);
        ASSERT(strstr(before,"newer local copy")!=NULL);
        ASSERT(run(root,merge_stale,out,sizeof(out),NULL,NULL)==0);
        ASSERT(get(root,"beta.jsonl",after,sizeof(after)));ASSERT_STR_EQ(after,before);

        ASSERT(put(root,"conflict.snapshot",
            ROW("2026-09-05T02:00:00Z","beta-old","beta","note","","changed")));
        ASSERT(snprintf(incoming,sizeof(incoming),"%s/conflict.snapshot",root)<(int)sizeof(incoming));
        const char *merge_conflict[]={"merge","beta",incoming,NULL};
        ASSERT(run(root,merge_conflict,out,sizeof(out),NULL,NULL)!=0);
        ASSERT(get(root,"beta.jsonl",after,sizeof(after)));ASSERT_STR_EQ(after,before);
        ASSERT(put(root,"cross.snapshot",
            ROW("2026-09-05T02:00:03Z","wrong-host","alpha","note","","wrong")));
        ASSERT(snprintf(incoming,sizeof(incoming),"%s/cross.snapshot",root)<(int)sizeof(incoming));
        const char *merge_cross[]={"merge","beta",incoming,NULL};
        ASSERT(run(root,merge_cross,out,sizeof(out),NULL,NULL)!=0);
        ASSERT(get(root,"beta.jsonl",after,sizeof(after)));ASSERT_STR_EQ(after,before);
        ASSERT(put(root,"malformed.snapshot","{not-json}\n"));
        ASSERT(snprintf(incoming,sizeof(incoming),"%s/malformed.snapshot",root)<(int)sizeof(incoming));
        const char *merge_bad[]={"merge","beta",incoming,NULL};
        ASSERT(run(root,merge_bad,out,sizeof(out),NULL,NULL)!=0);
        ASSERT(get(root,"beta.jsonl",after,sizeof(after)));ASSERT_STR_EQ(after,before);
        char linked[PATH_MAX];ASSERT(snprintf(linked,sizeof(linked),"%s/linked.snapshot",root)<(int)sizeof(linked));
        ASSERT(symlink("stale.snapshot",linked)==0);
        const char *merge_link[]={"merge","beta",linked,NULL};
        ASSERT(run(root,merge_link,out,sizeof(out),NULL,NULL)!=0);
        ASSERT(get(root,"beta.jsonl",after,sizeof(after)));ASSERT_STR_EQ(after,before);

        char own[128],own_row[1024];ASSERT(host_name(own));
        ASSERT(snprintf(own_row,sizeof(own_row),
            "{\"ts\":\"2026-09-05T02:00:04Z\",\"id\":\"own-id\",\"host\":\"%s\",\"agent\":\"worker\",\"kind\":\"note\",\"ref\":\"\",\"text\":\"own\"}\n",own)<(int)sizeof(own_row));
        ASSERT(put(root,"own.snapshot",own_row));
        ASSERT(snprintf(incoming,sizeof(incoming),"%s/own.snapshot",root)<(int)sizeof(incoming));
        const char *merge_own[]={"merge",own,incoming,NULL};
        ASSERT(run(root,merge_own,out,sizeof(out),NULL,NULL)!=0);

        ASSERT(put(root,"gamma.snapshot",
            ROW("2026-09-05T02:00:05Z","gamma-id","gamma","offer","","shared")));
        ASSERT(snprintf(incoming,sizeof(incoming),"%s/gamma.snapshot",root)<(int)sizeof(incoming));
        pid_t kids[8];
        for(size_t i=0;i<8;i++){kids[i]=fork();ASSERT(kids[i]>=0);if(kids[i]==0){char tmp[256];if(i<4){const char *a[]={"merge","gamma",incoming,NULL};_exit(run(root,a,tmp,sizeof(tmp),NULL,NULL));}const char *a[]={"post","note","during merge",NULL};_exit(run(root,a,tmp,sizeof(tmp),"merge-test",NULL));}}
        for(size_t i=0;i<8;i++){int st=0;ASSERT(waitpid(kids[i],&st,0)==kids[i]);ASSERT(WIFEXITED(st)&&WEXITSTATUS(st)==0);}
        ASSERT(get(root,"gamma.jsonl",after,sizeof(after)));ASSERT(lines(after)==1);
        const char *list_notes[]={"list","--kind","note","-n","20",NULL};
        ASSERT(run(root,list_notes,out,sizeof(out),NULL,NULL)==0);ASSERT(lines(out)>=5);
        ASSERT(cleanup(root));PASS();
    } _test_next:;
    return failures;
}
static int test_fleet_board_bridge_merge_bounds(void)
{
    int failures=0;
    TEST("fleet board bridge: snapshot merge preserves bounds and target type") {
        char root[]="/tmp/zcl-fleet-board-merge-bounds.XXXXXX",out[1024],incoming[PATH_MAX],target[PATH_MAX];
        ASSERT(mkdtemp(root)!=NULL);ASSERT(put_fill(root,"large.snapshot",32769));
        ASSERT(snprintf(incoming,sizeof(incoming),"%s/large.snapshot",root)<(int)sizeof(incoming));
        const char *merge_large[]={"merge","delta",incoming,NULL};
        ASSERT(run(root,merge_large,out,sizeof(out),NULL,NULL)!=0);
        ASSERT(snprintf(incoming,sizeof(incoming),"%s/pipe.snapshot",root)<(int)sizeof(incoming));
        ASSERT(mkfifo(incoming,0600)==0);
        const char *merge_fifo[]={"merge","delta",incoming,NULL};
        ASSERT(run(root,merge_fifo,out,sizeof(out),NULL,NULL)!=0);
        ASSERT(put(root,"valid.snapshot",ROW("2026-09-05T03:00:00Z","delta-id","delta","note","","valid")));
        ASSERT(snprintf(incoming,sizeof(incoming),"%s/valid.snapshot",root)<(int)sizeof(incoming));
        pid_t collision_pid=0;
        ASSERT(run_with_temp_collisions(root,"delta",incoming,out,sizeof(out),&collision_pid)!=0);
        for(unsigned attempt=0;attempt<64;attempt++){
            char name[192],contents[32];
            ASSERT(snprintf(name,sizeof(name),".delta.merge.%ld.%u",
                            (long)collision_pid,attempt)<(int)sizeof(name));
            ASSERT(get(root,name,contents,sizeof(contents)));
            ASSERT_STR_EQ(contents,"sentinel");
        }
        ASSERT(snprintf(target,sizeof(target),"%s/delta.jsonl",root)<(int)sizeof(target));
        ASSERT(symlink("/dev/null",target)==0);
        const char *merge_target[]={"merge","delta",incoming,NULL};
        ASSERT(run(root,merge_target,out,sizeof(out),NULL,NULL)!=0);
        struct stat st;ASSERT(lstat(target,&st)==0&&S_ISLNK(st.st_mode));
        ASSERT(cleanup(root));PASS();
    } _test_next:;
    return failures;
}
static int run_readonly_stdout(const char *dir,const char *const args[])
{
    pid_t pid=fork();
    if(pid<0)return -1;
    if(pid==0) {
        char path[PATH_MAX];
        if(snprintf(path,sizeof(path),"%s/output",dir)>=(int)sizeof(path))_exit(126);
        int fd=open(path,O_RDONLY|O_CLOEXEC);
        if(fd<0||dup2(fd,STDOUT_FILENO)<0)_exit(126);
        if(fd!=STDOUT_FILENO)close(fd);
        char *av[24];size_t n=0;
        av[n++]=(char*)bridge_bin();av[n++]="--board-dir";av[n++]=(char*)dir;
        for(size_t i=0;args[i]&&n+1<24;i++)av[n++]=(char*)args[i];
        av[n]=NULL;execv(av[0],av);_exit(127);
    }
    int status=0;
    return waitpid(pid,&status,0)==pid&&WIFEXITED(status)?WEXITSTATUS(status):-1;
}
static int test_fleet_board_bridge_stdout(void)
{
    int failures=0;
    TEST("fleet board bridge: buffered output failure cannot report success") {
        char root[PATH_MAX],out[4096];
        ASSERT(test_mkdtemp(root,sizeof(root),"fleet-board-stdout")!=NULL);
        ASSERT(put(root,"output",""));
        ASSERT(put(root,"beta.jsonl",ROW("2026-09-05T02:00:00Z","old","beta","note","","preserved")));
        const char *text[]={"list",NULL},*json[]={"--json","list",NULL};
        const char *help[]={"--help",NULL};
        ASSERT(run_readonly_stdout(root,text)==1);
        ASSERT(run_readonly_stdout(root,json)==1);
        ASSERT(run_readonly_stdout(root,help)==1);
        ASSERT(get(root,"output",out,sizeof(out)));ASSERT_STR_EQ(out,"");
        ASSERT(run(root,json,out,sizeof(out),NULL,NULL)==0);
        ASSERT(strstr(out,"preserved")!=NULL);
        ASSERT(cleanup(root));PASS();
    } _test_next:;
    return failures;
}
static int test_fleet_board_bridge_post_file_bound(void)
{
    int failures=0;
    TEST("fleet board bridge: post preserves file cap and existing local projection") {
        char root[]="/tmp/zcl-fleet-board-post-bound.XXXXXX",out[1024];
        char own[128],local[160],path[PATH_MAX];
        ASSERT(mkdtemp(root)!=NULL);ASSERT(host_name(own));
        ASSERT(snprintf(local,sizeof(local),"%s.jsonl",own)<(int)sizeof(local));
        for(unsigned i=0;i<256;i++) {
            char name[160];
            ASSERT(snprintf(name,sizeof(name),"bound-%u.jsonl",i)<(int)sizeof(name));
            ASSERT(strcmp(name,local)!=0);ASSERT(put(root,name,""));
        }
        const char *post[]={"post","note","bounded append",NULL};
        ASSERT(run(root,post,out,sizeof(out),"bound-test",NULL)!=0);
        ASSERT(snprintf(path,sizeof(path),"%s/%s",root,local)<(int)sizeof(path));
        struct stat st;ASSERT(lstat(path,&st)!=0&&errno==ENOENT);
        ASSERT(snprintf(path,sizeof(path),"%s/bound-0.jsonl",root)<(int)sizeof(path));
        ASSERT(unlink(path)==0);
        ASSERT(run(root,post,out,sizeof(out),"bound-test",NULL)==0);
        ASSERT(run(root,post,out,sizeof(out),"bound-test",NULL)==0);
        ASSERT(get(root,local,out,sizeof(out)));ASSERT(lines(out)==2);
        ASSERT(cleanup(root));PASS();
    } _test_next:;
    return failures;
}

static bool fbpq_test_all_byte(const uint8_t *buf, size_t len, uint8_t val)
{
    for (size_t i = 0; i < len; i++)
        if (buf[i] != val)
            return false;
    return true;
}

static bool fbpq_test_fail_rng(void *self, uint8_t *out, size_t len)
{
    (void)self;
    (void)out;
    (void)len;
    return false;
}

static void fbpq_test_fill_note(struct fleet_board_post *p)
{
    memset(p, 0, sizeof(*p));
    p->kind = FLEET_BOARD_KIND_NOTE;
    p->scope = FLEET_BOARD_SCOPE_FLEET;
    p->created_at = UINT64_C(1800000200);
    p->ttl = FLEET_BOARD_TTL_DEFAULT;
    strcpy(p->agent, "gemini-r2");
    strcpy(p->text, "pure-PQ SLH-DSA fleet board post");
    p->text_len = (uint32_t)strlen(p->text);
}

static void fbpq_test_fill_wiki(struct fleet_board_post *p)
{
    memset(p, 0, sizeof(*p));
    p->kind = FLEET_BOARD_KIND_WIKI;
    p->scope = FLEET_BOARD_SCOPE_PUBLIC;
    p->created_at = UINT64_C(1800000300);
    p->ttl = FLEET_BOARD_TTL_MAX;
    strcpy(p->room, "general");
    strcpy(p->agent, "gemini-r2");
    strcpy(p->slug, "pq-platform-doctrine");
    strcpy(p->title, "Post-Quantum No-ECC Platform");
    strcpy(p->text, "SLH-DSA-SHAKE-128s signs board and wiki posts without ECC.");
    p->text_len = (uint32_t)strlen(p->text);
}

static int test_fleet_board_pq_id_oracle(void)
{
    /* Independently framed bytes and digests: OpenSSL 3.6.4 SHA3-256. */
    static const char body_hex[] =
        "7a636c2e666c6565745f626f6172645f706f73742e7632000601000000000000"
        "002c010000000000000000000000000000000000000000000000000000000000"
        "0000000000313131313131313131313131313131313131313131313131313131"
        "3131313131020000010061000000000000000000000000000000000000000000"
        "00000000000000000000000000000000000100000078";
    static const char id_hex[] = "090962ee262ffefdce3056d0218ea801b52ee7a99c7ddfafc08e807071f03a67";
    static const char missing_nul_hex[] = "f8a12b893dde1b95e93197f6f94ef2c6f161f49604adbf1159c99aeb10e53953";
    int failures = 0;
    TEST_CASE("PQ board ID matches independent SHA3 canonical-byte oracle") {
        struct fleet_board_post p = {0};
        p.kind = FLEET_BOARD_KIND_NOTE;
        p.scope = FLEET_BOARD_SCOPE_FLEET;
        p.created_at = 1;
        p.ttl = 300;
        memset(p.host_pubkey, '1', sizeof(p.host_pubkey));
        strcpy(p.agent, "a");
        strcpy(p.text, "x");
        p.text_len = 1;
        uint8_t expected[150], expected_id[32], no_nul[32], body[FLEET_BOARD_BODY_MAX], id[32], changed[32];
        size_t body_len = 0;
        ASSERT(zcl_hex_decode_lower(body_hex, expected, sizeof(expected)));
        ASSERT(zcl_hex_decode_lower(id_hex, expected_id, sizeof(expected_id)));
        ASSERT(zcl_hex_decode_lower(missing_nul_hex, no_nul, sizeof(no_nul)));
        ASSERT_EQ(fleet_board_post_canonical(&p, body, sizeof(body), &body_len), FLEET_BOARD_OK);
        ASSERT_EQ(body_len, sizeof(expected));
        ASSERT(memcmp(body, expected, body_len) == 0);
        ASSERT_EQ(fleet_board_post_pq_compute_id(&p, id), FLEET_BOARD_OK);
        ASSERT(memcmp(id, expected_id, sizeof(id)) == 0);
        ASSERT(memcmp(id, no_nul, sizeof(id)) != 0);
        p.text[0] = 'y';
        ASSERT_EQ(fleet_board_post_pq_compute_id(&p, changed), FLEET_BOARD_OK);
        ASSERT(memcmp(id, changed, sizeof(id)) != 0);
        p.text[0] = 'x';
        p.host_pubkey[0] ^= 1;
        ASSERT_EQ(fleet_board_post_pq_compute_id(&p, changed), FLEET_BOARD_OK);
        ASSERT(memcmp(id, changed, sizeof(id)) != 0);
        p.scope = FLEET_BOARD_SCOPE_LEGACY_PUBLIC;
        ASSERT_EQ(fleet_board_post_pq_compute_id(&p, changed), FLEET_BOARD_ERR_SCOPE);
    } TEST_END
    return failures;
}

static int test_fleet_board_pq_roundtrip_and_wiki(void)
{
    int failures = 0;
    uint8_t pk[FLEET_BOARD_PQ_PUBKEY_BYTES] = {0};
    uint8_t sk[FLEET_BOARD_PQ_SECRET_BYTES] = {0};
    static struct fleet_board_post_pq pq_in, pq_out;
    static uint8_t wire[FLEET_BOARD_PQ_WIRE_MAX];
    static uint8_t frame[FLEET_BOARD_FRAME_PQ_MAX];
    TEST_CASE("pure-PQ SLH-DSA fleet board note and wiki posts round-trip") {
        ASSERT_EQ(fleet_board_pq_keygen(pk, sk), FLEET_BOARD_OK);
        ASSERT(memcmp(sk + FLEET_BOARD_PQ_PUBKEY_BYTES, pk, sizeof(pk)) == 0);

        memset(&pq_in, 0, sizeof(pq_in));
        fbpq_test_fill_note(&pq_in.post);
        ASSERT_EQ(fleet_board_post_pq_sign(&pq_in, sk, pk), FLEET_BOARD_OK);
        ASSERT(fbpq_test_all_byte(pq_in.post.signature,
                                  sizeof(pq_in.post.signature), 0));
        ASSERT_EQ(fleet_board_post_pq_verify(&pq_in), FLEET_BOARD_OK);

        /* Pure-PQ post id must be domain-separated from legacy id. */
        uint8_t legacy_id[FLEET_BOARD_ID_BYTES];
        ASSERT_EQ(fleet_board_post_compute_id(&pq_in.post, legacy_id),
                  FLEET_BOARD_OK);
        ASSERT(memcmp(legacy_id, pq_in.post.id, sizeof(legacy_id)) != 0);

        /* Size query + exact wire encode/decode. */
        size_t need = 0, used = 0;
        ASSERT_EQ(fleet_board_post_pq_encode(&pq_in, NULL, 0, &need),
                  FLEET_BOARD_ERR_CAPACITY);
        ASSERT(need > FLEET_BOARD_PQ_SIG_BYTES);
        ASSERT_EQ(fleet_board_post_pq_encode(&pq_in, wire, need - 1u, &used),
                  FLEET_BOARD_ERR_CAPACITY);
        ASSERT_EQ(used, need);
        ASSERT_EQ(fleet_board_post_pq_encode(&pq_in, wire, need, &used),
                  FLEET_BOARD_OK);
        ASSERT_EQ(used, need);
        ASSERT_EQ(fleet_board_post_pq_decode(wire, used, &pq_out),
                  FLEET_BOARD_OK);
        ASSERT(memcmp(pq_out.post.id, pq_in.post.id, FLEET_BOARD_ID_BYTES) == 0);
        ASSERT_STR_EQ(pq_out.post.text, pq_in.post.text);

        /* Wiki post over ZFBQ gossip frame (distinct from legacy ZFB1). */
        memset(&pq_in, 0, sizeof(pq_in));
        fbpq_test_fill_wiki(&pq_in.post);
        /* Exercise the largest body through the single-hash decode path. */
        memset(pq_in.post.text, 'w', FLEET_BOARD_WIKI_TEXT_MAX);
        pq_in.post.text[FLEET_BOARD_WIKI_TEXT_MAX] = '\0';
        pq_in.post.text_len = FLEET_BOARD_WIKI_TEXT_MAX;
        ASSERT_EQ(fleet_board_post_pq_sign(&pq_in, sk, pk), FLEET_BOARD_OK);
        size_t fneed = 0, fused = 0;
        ASSERT_EQ(fleet_board_frame_encode_pq_post(&pq_in, NULL, 0, &fneed),
                  FLEET_BOARD_ERR_CAPACITY);
        ASSERT_EQ(fleet_board_frame_encode_pq_post(&pq_in, frame, fneed, &fused),
                  FLEET_BOARD_OK);
        ASSERT_EQ(fused, fneed);
        ASSERT(fleet_board_frame_is_pq(frame, fused));
        ASSERT(!fleet_board_frame_is_board(frame, fused));
        ASSERT_EQ(fleet_board_frame_decode_pq_post(frame, fused, &pq_out),
                  FLEET_BOARD_OK);
        ASSERT_STR_EQ(pq_out.post.slug, "pq-platform-doctrine");
        ASSERT_STR_EQ(pq_out.post.room, "general");
        ASSERT_EQ(pq_out.post.text_len, FLEET_BOARD_WIKI_TEXT_MAX);
        ASSERT_STR_EQ(pq_out.post.text, pq_in.post.text);
        ASSERT(memcmp(pq_out.post.id, pq_in.post.id, FLEET_BOARD_ID_BYTES) == 0);
    } TEST_END
    memory_cleanse(sk, sizeof(sk));
    return failures;
}

static int test_fleet_board_pq_policy_and_tamper(void)
{
    int failures = 0;
    uint8_t pk[FLEET_BOARD_PQ_PUBKEY_BYTES] = {0};
    uint8_t sk[FLEET_BOARD_PQ_SECRET_BYTES] = {0};
    uint8_t ed_seed[32], ed_pk[32], ed_sk[64];
    static struct fleet_board_post_pq pq, bad_pq, decoded;
    static uint8_t wire[FLEET_BOARD_PQ_WIRE_MAX + 4u];
    static uint8_t frame[FLEET_BOARD_FRAME_PQ_MAX];
    TEST_CASE("pure-PQ policy blocks Ed25519 and rejects tamper/framing faults") {
        ASSERT_EQ(fleet_board_pq_keygen(pk, sk), FLEET_BOARD_OK);
        memset(&pq, 0, sizeof(pq));
        fbpq_test_fill_note(&pq.post);
        ASSERT_EQ(fleet_board_post_pq_sign(&pq, sk, pk), FLEET_BOARD_OK);

        /* Legacy Ed25519 sign/verify/decode/frame-decode all respect PQ_ONLY. */
        memset(ed_seed, 0x33, sizeof(ed_seed));
        ed25519_keypair(ed_pk, ed_sk, ed_seed);
        struct fleet_board_post legacy, legacy_dec;
        uint8_t legacy_wire[FLEET_BOARD_BODY_MAX + FLEET_BOARD_SIG_BYTES];
        uint8_t legacy_frame[FLEET_BOARD_BODY_MAX + FLEET_BOARD_SIG_BYTES + 8u];
        size_t legacy_wlen = 0, legacy_flen = 0;
        fbpq_test_fill_note(&legacy);
        ASSERT_EQ(fleet_board_post_sign(&legacy, ed_seed, ed_pk),
                  FLEET_BOARD_OK);
        ASSERT_EQ(fleet_board_post_encode(&legacy, legacy_wire,
                                          sizeof(legacy_wire), &legacy_wlen),
                  FLEET_BOARD_OK);
        ASSERT_EQ(fleet_board_frame_encode_post(&legacy, legacy_frame,
                                                sizeof(legacy_frame),
                                                &legacy_flen),
                  FLEET_BOARD_OK);
        ASSERT_EQ(fleet_board_crypto_policy_get(), FLEET_BOARD_CRYPTO_COMPAT);
        ASSERT_EQ(fleet_board_post_verify(&legacy), FLEET_BOARD_OK);
        ASSERT_EQ(fleet_board_post_decode(legacy_wire, legacy_wlen, &legacy_dec),
                  FLEET_BOARD_OK);
        fleet_board_crypto_policy_set(FLEET_BOARD_CRYPTO_PQ_ONLY);
        ASSERT_EQ(fleet_board_post_verify(&legacy), FLEET_BOARD_ERR_SIGNATURE);
        ASSERT_EQ(fleet_board_post_sign(&legacy_dec, ed_seed, ed_pk),
                  FLEET_BOARD_ERR_SIGNATURE);
        ASSERT_EQ(fleet_board_post_decode(legacy_wire, legacy_wlen, &legacy_dec),
                  FLEET_BOARD_ERR_SIGNATURE);
        ASSERT_EQ(fleet_board_frame_decode_post(legacy_frame, legacy_flen,
                                                &legacy_dec),
                  FLEET_BOARD_ERR_SIGNATURE);
        ASSERT_EQ(fleet_board_post_pq_verify(&pq), FLEET_BOARD_OK);
        /* Unknown enum clamps fail-closed to PQ_ONLY. */
        fleet_board_crypto_policy_set((enum fleet_board_crypto_policy)99);
        ASSERT_EQ(fleet_board_crypto_policy_get(), FLEET_BOARD_CRYPTO_PQ_ONLY);
        ASSERT_EQ(fleet_board_post_verify(&legacy), FLEET_BOARD_ERR_SIGNATURE);

        /* Signature-context substitution (empty ctx on exact id) must fail. */
        bad_pq = pq;
        ASSERT_EQ(zcl_slhdsa_sign_deterministic(
                      ZCL_SLHDSA_SHAKE_128S, sk, sizeof(sk),
                      bad_pq.post.id, sizeof(bad_pq.post.id),
                      NULL, 0, bad_pq.pq_signature, sizeof(bad_pq.pq_signature)),
                  ZCL_SLHDSA_OK);
        ASSERT_EQ(fleet_board_post_pq_verify(&bad_pq), FLEET_BOARD_ERR_SIGNATURE);

        /* Tamper signature, id, legacy sig field, and mismatched sk/pk. */
        bad_pq = pq;
        bad_pq.pq_signature[0] ^= 1u;
        ASSERT_EQ(fleet_board_post_pq_verify(&bad_pq), FLEET_BOARD_ERR_SIGNATURE);
        bad_pq = pq;
        bad_pq.post.id[0] ^= 1u;
        ASSERT_EQ(fleet_board_post_pq_verify(&bad_pq), FLEET_BOARD_ERR_ID);
        bad_pq = pq;
        bad_pq.post.signature[0] = 1u;
        ASSERT_EQ(fleet_board_post_pq_verify(&bad_pq), FLEET_BOARD_ERR_SIGNATURE);
        size_t wlen = 0;
        ASSERT_EQ(fleet_board_post_pq_encode(&bad_pq, wire, sizeof(wire), &wlen),
                  FLEET_BOARD_ERR_SIGNATURE);
        uint8_t wrong_pk[FLEET_BOARD_PQ_PUBKEY_BYTES];
        memcpy(wrong_pk, pk, sizeof(wrong_pk));
        wrong_pk[0] ^= 1u;
        ASSERT_EQ(fleet_board_post_pq_sign(&bad_pq, sk, wrong_pk),
                  FLEET_BOARD_ERR_SIGNATURE);

        /* Wire tamper, malformed inner body, truncation, trailing, bad frame. */
        ASSERT_EQ(fleet_board_post_pq_encode(&pq, wire, sizeof(wire), &wlen),
                  FLEET_BOARD_OK);
        wire[FLEET_BOARD_PQ_HEADER_BYTES] ^= 1u;
        memset(&decoded, 0xa5, sizeof(decoded));
        ASSERT_EQ(fleet_board_post_pq_decode(wire, wlen, &decoded),
                  FLEET_BOARD_ERR_KIND);
        ASSERT(fbpq_test_all_byte((const uint8_t *)&decoded, sizeof(decoded), 0));
        wire[FLEET_BOARD_PQ_HEADER_BYTES] ^= 1u;
        wire[wlen - 1u] ^= 1u;
        memset(&decoded, 0xa5, sizeof(decoded));
        ASSERT_EQ(fleet_board_post_pq_decode(wire, wlen, &decoded),
                  FLEET_BOARD_ERR_SIGNATURE);
        ASSERT(fbpq_test_all_byte((const uint8_t *)&decoded, sizeof(decoded), 0));
        wire[wlen - 1u] ^= 1u;
        ASSERT_EQ(fleet_board_post_pq_decode(wire, wlen - 1u, &decoded),
                  FLEET_BOARD_ERR_TRUNCATED);
        wire[wlen] = 0;
        ASSERT_EQ(fleet_board_post_pq_decode(wire, wlen + 1u, &decoded),
                  FLEET_BOARD_ERR_TRAILING);

        size_t flen = 0;
        ASSERT_EQ(fleet_board_frame_encode_pq_post(&pq, frame, sizeof(frame),
                                                   &flen),
                  FLEET_BOARD_OK);
        frame[3] = '1';
        ASSERT(!fleet_board_frame_is_pq(frame, flen));
        ASSERT_EQ(fleet_board_frame_decode_pq_post(frame, flen, &decoded),
                  FLEET_BOARD_ERR_KIND);
        ASSERT_EQ(fleet_board_frame_decode_pq_post(frame, 3u, &decoded),
                  FLEET_BOARD_ERR_TRUNCATED);

        /* LEGACY_PUBLIC scope is refused in pure-PQ mode. */
        bad_pq = pq;
        bad_pq.post.scope = FLEET_BOARD_SCOPE_LEGACY_PUBLIC;
        ASSERT_EQ(fleet_board_post_pq_sign(&bad_pq, sk, pk),
                  FLEET_BOARD_ERR_SCOPE);
        ASSERT_EQ(fleet_board_post_pq_verify(&bad_pq), FLEET_BOARD_ERR_SCOPE);
    } TEST_END
    fleet_board_crypto_policy_set(FLEET_BOARD_CRYPTO_COMPAT);
    memory_cleanse(sk, sizeof(sk));
    memory_cleanse(ed_seed, sizeof(ed_seed));
    memory_cleanse(ed_sk, sizeof(ed_sk));
    return failures;
}

static int test_fleet_board_pq_overlap_and_rng_failure(void)
{
    int failures = 0;
    uint8_t adj[FLEET_BOARD_PQ_PUBKEY_BYTES + FLEET_BOARD_PQ_SECRET_BYTES];
    uint8_t pk[FLEET_BOARD_PQ_PUBKEY_BYTES];
    uint8_t sk[FLEET_BOARD_PQ_SECRET_BYTES];
    static struct fleet_board_post_pq pq;
    TEST_CASE("pure-PQ rejects overlap/NULL and cleanses on RNG failure") {
        uint8_t *adj_pk = adj;
        uint8_t *adj_sk = adj + FLEET_BOARD_PQ_PUBKEY_BYTES;
        ASSERT_EQ(fleet_board_pq_keygen(adj_pk, adj_sk), FLEET_BOARD_OK);
        ASSERT_EQ(fleet_board_pq_keygen(NULL, adj_sk), FLEET_BOARD_ERR_ARGS);
        ASSERT_EQ(fleet_board_pq_keygen(adj_pk, adj_sk - 1),
                  FLEET_BOARD_ERR_ARGS);

        memset(&pq, 0, sizeof(pq));
        fbpq_test_fill_note(&pq.post);
        ASSERT_EQ(fleet_board_post_pq_compute_id(&pq.post, pq.post.id),
                  FLEET_BOARD_ERR_ARGS);
        ASSERT_EQ(fleet_board_post_pq_sign(NULL, adj_sk, adj_pk),
                  FLEET_BOARD_ERR_ARGS);
        ASSERT_EQ(fleet_board_post_pq_sign(&pq, adj_sk, pq.post.host_pubkey),
                  FLEET_BOARD_ERR_ARGS);

        /* Decode NULL and overlap refusals must clear pre-populated output. */
        memset(&pq, 0xa5, sizeof(pq));
        ASSERT_EQ(fleet_board_post_pq_decode(NULL, 64u, &pq),
                  FLEET_BOARD_ERR_ARGS);
        ASSERT(fbpq_test_all_byte((const uint8_t *)&pq, sizeof(pq), 0));
        memset(&pq, 0xa5, sizeof(pq));
        ASSERT_EQ(fleet_board_post_pq_decode((const uint8_t *)&pq, 64u, &pq),
                  FLEET_BOARD_ERR_ARGS);
        ASSERT(fbpq_test_all_byte((const uint8_t *)&pq, sizeof(pq), 0));
        memset(&pq, 0xa5, sizeof(pq));
        ASSERT_EQ(fleet_board_frame_decode_pq_post(NULL, 64u, &pq),
                  FLEET_BOARD_ERR_ARGS);
        ASSERT(fbpq_test_all_byte((const uint8_t *)&pq, sizeof(pq), 0));
        memset(&pq, 0xa5, sizeof(pq));
        ASSERT_EQ(fleet_board_frame_decode_pq_post((const uint8_t *)&pq, 64u,
                                                   &pq),
                  FLEET_BOARD_ERR_ARGS);
        ASSERT(fbpq_test_all_byte((const uint8_t *)&pq, sizeof(pq), 0));
        fbpq_test_fill_note(&pq.post);

        static const rng_iface_t fail_rng = {
            .fill = fbpq_test_fail_rng,
            .self = NULL,
        };
        memset(pk, 0xa5, sizeof(pk));
        memset(sk, 0xa5, sizeof(sk));
        memset(pq.post.id, 0xa5, sizeof(pq.post.id));
        memset(pq.pq_signature, 0xa5, sizeof(pq.pq_signature));
        rng_set_default(&fail_rng);
        ASSERT_EQ(fleet_board_pq_keygen(pk, sk), FLEET_BOARD_ERR_SIGNATURE);
        ASSERT(fbpq_test_all_byte(pk, sizeof(pk), 0));
        ASSERT(fbpq_test_all_byte(sk, sizeof(sk), 0));
        ASSERT_EQ(fleet_board_post_pq_sign(&pq, adj_sk, adj_pk),
                  FLEET_BOARD_ERR_SIGNATURE);
        ASSERT(fbpq_test_all_byte(pq.post.id, sizeof(pq.post.id), 0));
        ASSERT(fbpq_test_all_byte(pq.pq_signature, sizeof(pq.pq_signature), 0));
    } TEST_END
    rng_reset_default();
    memory_cleanse(adj, sizeof(adj));
    memory_cleanse(sk, sizeof(sk));
    return failures;
}

static bool fbpq_test_write_key(const char *path)
{
    uint8_t pk[FLEET_BOARD_PQ_PUBKEY_BYTES];
    uint8_t sk[FLEET_BOARD_PQ_SECRET_BYTES];
    struct platform_private_file file;
    platform_private_file_init(&file);
    bool ok = fleet_board_pq_keygen(pk, sk) == FLEET_BOARD_OK &&
              platform_private_file_create(path, &file) &&
              platform_private_file_write_at(&file, sk, sizeof(sk), 0);
    platform_private_file_close(&file);
    memory_cleanse(sk, sizeof(sk));
    return ok;
}

static int test_fleet_board_live_pq(void)
{
    int failures = 0;
    static struct node_db mesh;
    static struct db_fleet_board_post row;
    static struct fleet_board_post post, decoded;
    static uint8_t frame[FLEET_BOARD_FRAME_PQ_MAX];
    struct boot_svc_ctx svc = {.mesh_db = &mesh};
    struct app_runtime_context runtime = {.mesh_db = &mesh};
    const char *env = "ZCL_FLEET_BOARD_PQ_KEY";
    char dir[256], path[512] = {0};
    TEST_CASE("live SLH-DSA board publish persists, relays, and rejects tamper") {
        ASSERT(test_mkdtemp(dir, sizeof(dir), "board-pq"));
        ASSERT(snprintf(path, sizeof(path), "%s/key", dir) > 0);
        ASSERT(fbpq_test_write_key(path));
        ASSERT_EQ(setenv(env, path, 1), 0);
        ASSERT(mesh_db_open(&mesh, ":memory:"));
        app_runtime_set_current(&runtime);
        boot_fleet_board_wire(&svc);
        fbpq_test_fill_note(&post);
        post.scope = FLEET_BOARD_SCOPE_PUBLIC;
        strcpy(post.room, "contrib");
        ASSERT_EQ(boot_fleet_board_publish(&post, (int64_t)post.created_at),
                  FLEET_BOARD_OK);
        ASSERT(db_fleet_board_post_find(&mesh, post.id, &row));
        ASSERT_EQ(row.post.pq_signature_len, FLEET_BOARD_PQ_SIG_BYTES);
        ASSERT_EQ(fleet_board_post_verify(&row.post), FLEET_BOARD_OK);
        size_t len = 0;
        ASSERT_EQ(fleet_board_frame_encode_post(&row.post, frame, sizeof(frame),
                                               &len), FLEET_BOARD_OK);
        ASSERT(fleet_board_frame_is_pq(frame, len));
        ASSERT_EQ(fleet_board_frame_decode_post(frame, len, &decoded),
                  FLEET_BOARD_OK);
        ASSERT(memcmp(decoded.id, post.id, sizeof(post.id)) == 0);
        frame[len - 1] ^= 1u;
        ASSERT_EQ(fleet_board_frame_decode_post(frame, len, &decoded),
                  FLEET_BOARD_ERR_SIGNATURE);
        frame[len - 1] ^= 1u;
        frame[len - FLEET_BOARD_PQ_SIG_BYTES - 1] ^= 1u;
        ASSERT_EQ(fleet_board_frame_decode_post(frame, len, &decoded),
                  FLEET_BOARD_ERR_SIGNATURE);
        row.post.pq_signature_len = 0;
        ASSERT_EQ(fleet_board_post_verify(&row.post), FLEET_BOARD_ERR_ID);
        ASSERT(node_db_exec(&mesh,
                     "UPDATE fleet_board_posts SET pq_signature=zeroblob(7856)"));
        ASSERT(!db_fleet_board_post_find(&mesh, post.id, &row));
    } TEST_END
    boot_fleet_board_shutdown();
    app_runtime_set_current(NULL);
    if (mesh.open) mesh_db_close(&mesh);
    if (path[0]) {
        unlink(path);
        rmdir(dir);
        unsetenv(env);
    }
    return failures;
}

static int test_fleet_board_mesh_runtime(void)
{
    int failures = 0;
    static struct node_db node;
    static struct db_fleet_board_post row;
    static struct fleet_board_post post;
    struct db_service service = {.node_db = &node, .started = true};
    struct app_runtime_context boot_runtime = {.db_service = &service};
    struct boot_svc_ctx svc = {.node_db = &node,
                               .runtime = {.db_service = &service}};
    const char *env = "ZCL_FLEET_BOARD_PQ_KEY";
    char dir[512], node_path[544], key_path[544];
    test_make_tmpdir(dir, sizeof(dir), "board-mesh-runtime", "restart");

    TEST_CASE("board publish and runtime lookup share mesh.db across restart") {
        ASSERT(snprintf(node_path, sizeof(node_path), "%s/node.db", dir) > 0);
        ASSERT(snprintf(key_path, sizeof(key_path), "%s/key", dir) > 0);
        ASSERT(fbpq_test_write_key(key_path));
        ASSERT_EQ(setenv(env, key_path, 1), 0);
        ASSERT(node_db_open(&node, node_path));
        ASSERT(node_db_migrate(&node, dir) >= 0);
        int node_changes = sqlite3_total_changes(node.db);
        app_runtime_set_current(&svc.runtime);
        ASSERT(app_runtime_mesh_db() == &node);

        ASSERT(app_runtime_open_mesh_db(&boot_runtime, dir));
        svc.mesh_db = boot_runtime.mesh_db;
        svc.runtime.mesh_db = svc.mesh_db;
        app_runtime_set_current(&svc.runtime);
        ASSERT(app_runtime_mesh_db() == svc.mesh_db);
        ASSERT(app_runtime_mesh_db() != app_runtime_node_db());
        boot_fleet_board_wire(&svc);

        /* Reproduce the missing mesh handle in the service runtime. */
        svc.runtime.mesh_db = NULL;
        app_runtime_set_current(&svc.runtime);
        fbpq_test_fill_note(&post);
        post.scope = FLEET_BOARD_SCOPE_PUBLIC;
        strcpy(post.room, "contrib");
        ASSERT_EQ(boot_fleet_board_publish(&post, (int64_t)post.created_at),
                  FLEET_BOARD_OK);
        ASSERT(app_runtime_mesh_db() == svc.mesh_db);
        ASSERT(db_fleet_board_post_find(app_runtime_mesh_db(), post.id, &row));
        ASSERT(!db_fleet_board_post_find(&node, post.id, &row));
        ASSERT_EQ(sqlite3_total_changes(node.db), node_changes);

        boot_fleet_board_shutdown();
        app_runtime_close_mesh_db();
        ASSERT(app_runtime_mesh_db() == svc.mesh_db);
        ASSERT(!svc.mesh_db->open);
        app_runtime_set_current(NULL);
        app_runtime_set_current(&svc.runtime);
        ASSERT(app_runtime_mesh_db() == &node);
        app_runtime_set_current(NULL);
        node_db_close(&node);

        ASSERT(node_db_open(&node, node_path));
        ASSERT(app_runtime_open_mesh_db(&boot_runtime, dir));
        app_runtime_set_current(&svc.runtime);
        ASSERT(app_runtime_mesh_db() == boot_runtime.mesh_db);
        ASSERT(db_fleet_board_post_find(app_runtime_mesh_db(), post.id, &row));
        ASSERT(!db_fleet_board_post_find(&node, post.id, &row));
    } TEST_END
    boot_fleet_board_shutdown();
    app_runtime_close_mesh_db();
    app_runtime_set_current(NULL);
    node_db_close(&node);
    unsetenv(env);
    (void)test_rm_rf_recursive(dir);
    return failures;
}

static int test_fleet_board_pq_schema_upgrade(void)
{
    int failures = 0;
    static struct node_db mesh;
    static struct fleet_board_post legacy;
    static struct db_fleet_board_post row;
    char dir[256], path[512] = {0};
    TEST_CASE("legacy mesh schema upgrades and retains verifiable board posts") {
        ASSERT(test_mkdtemp(dir, sizeof(dir), "board-pq-upgrade"));
        ASSERT(snprintf(path, sizeof(path), "%s/mesh.db", dir) > 0);
        ASSERT(mesh_db_open(&mesh, dir));
        uint8_t pk[32], seed[32];
        fb_test_identity(23, seed, pk);
        fbpq_test_fill_note(&legacy);
        legacy.scope = FLEET_BOARD_SCOPE_PUBLIC;
        strcpy(legacy.room, "contrib");
        ASSERT_EQ(fleet_board_post_sign(&legacy, seed, pk), FLEET_BOARD_OK);
        bool stored = false;
        ASSERT_EQ(db_fleet_board_post_ingest(&mesh, &legacy,
                     (int64_t)legacy.created_at, &stored), FLEET_BOARD_OK);
        ASSERT(stored);
        ASSERT(node_db_exec(&mesh, "ALTER TABLE fleet_board_posts DROP COLUMN stored_bytes"));
        ASSERT(node_db_exec(&mesh, "ALTER TABLE fleet_board_posts DROP COLUMN pq_signature"));
        mesh_db_close(&mesh);
        ASSERT(mesh_db_open(&mesh, dir));
        ASSERT(db_fleet_board_post_find(&mesh, legacy.id, &row));
        ASSERT_EQ(row.post.pq_signature_len, 0);
        mesh_db_close(&mesh);
        ASSERT(mesh_db_open(&mesh, dir));
        ASSERT(db_fleet_board_post_find(&mesh, legacy.id, &row));
    } TEST_END
    if (mesh.open) mesh_db_close(&mesh);
    if (path[0]) {
        unlink(path);
        rmdir(dir);
    }
    return failures;
}
#endif /* !_WIN32: the bridge requires POSIX child and filesystem semantics. */

int test_fleet_board_bridge(void)
{
#if defined(_WIN32)
    printf("fleet_board_bridge: UNAVAILABLE on native Windows "
           "(POSIX subprocess and filesystem fixture)\n");
    return 1;
#else
    return test_fleet_board_bridge_basics()+test_fleet_board_bridge_merge()+
           test_fleet_board_bridge_merge_bounds()+test_fleet_board_bridge_post_file_bound()+
           test_fleet_board_bridge_stdout()+
           test_fleet_board_pq_id_oracle()+test_fleet_board_pq_roundtrip_and_wiki()+
           test_fleet_board_pq_policy_and_tamper()+
           test_fleet_board_pq_overlap_and_rng_failure()+test_fleet_board_live_pq()+
           test_fleet_board_pq_schema_upgrade()+test_fleet_board_mesh_runtime();
#endif
}
