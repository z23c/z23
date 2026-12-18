/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "sky_combat/openworld_tv.h"
#include <stdatomic.h>
#include <string.h>
#include <sys/stat.h>
#define OW_FILTER "scale=640:360:force_original_aspect_ratio=decrease,pad=640:360:(ow-iw)/2:(oh-ih)/2"
#ifdef _WIN32
#include <windows.h>
#include <process.h>
#include <io.h>
#include <fcntl.h>
static HANDLE worker,child;
static void rest(void) { Sleep(2); }

static FILE *convert(const char *path)
{
    char command[4096];
    if(strchr(path,'"')) return NULL;
    int n=snprintf(command,sizeof command,
        "ffmpeg -nostdin -loglevel error -stream_loop -1 -i \"file:%s\" "
        "-vf " OW_FILTER " -r 30 -pix_fmt yuv420p -f yuv4mpegpipe -",path);
    if(n<0 || (size_t)n>=sizeof command) return NULL;
    SECURITY_ATTRIBUTES sa={sizeof sa,NULL,TRUE};
    HANDLE rd,wr;
    if(!CreatePipe(&rd,&wr,&sa,0)) return NULL;
    STARTUPINFOA si={.cb=sizeof si,.dwFlags=STARTF_USESTDHANDLES,.hStdOutput=wr,
        .hStdError=GetStdHandle(STD_ERROR_HANDLE),.hStdInput=GetStdHandle(STD_INPUT_HANDLE)};
    PROCESS_INFORMATION pi;
    bool ok=SetHandleInformation(rd,HANDLE_FLAG_INHERIT,0) &&
        CreateProcessA(NULL,command,NULL,NULL,TRUE,CREATE_NO_WINDOW,NULL,NULL,&si,&pi);
    CloseHandle(wr);
    if(!ok){ CloseHandle(rd); return NULL; }
    CloseHandle(pi.hThread);
    child=pi.hProcess;
    int fd=_open_osfhandle((intptr_t)rd,_O_RDONLY|_O_BINARY);
    if(fd<0){ CloseHandle(rd); return NULL; }
    FILE *f=_fdopen(fd,"rb");
    if(!f) _close(fd);
    return f;
}

static void interrupt_child(void)
{
    if(!child) return;
    TerminateProcess(child,0);
    WaitForSingleObject(child,INFINITE);
    CloseHandle(child);
    child=NULL;
}
#else
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
extern char **environ;
static pthread_t worker;
static pid_t child;
static void rest(void) { nanosleep(&(struct timespec){.tv_nsec=2000000},NULL); }

static FILE *convert(const char *path)
{
    char input[4096];
    int n=snprintf(input,sizeof input,"file:%s",path);
    if(n<0 || (size_t)n>=sizeof input) return NULL;
    char *args[]={"ffmpeg","-nostdin","-loglevel","error","-stream_loop","-1","-i",input,
        "-vf",OW_FILTER,"-r","30","-pix_fmt","yuv420p","-f","yuv4mpegpipe","-",NULL};
    int p[2];
    posix_spawn_file_actions_t actions;
    if(posix_spawn_file_actions_init(&actions)) return NULL;
    if(pipe(p)){ posix_spawn_file_actions_destroy(&actions); return NULL; }
    pid_t pid;
    bool ok=!posix_spawn_file_actions_addclose(&actions,p[0]) &&
        !posix_spawn_file_actions_adddup2(&actions,p[1],STDOUT_FILENO) &&
        (p[1]==STDOUT_FILENO || !posix_spawn_file_actions_addclose(&actions,p[1])) &&
        !posix_spawnp(&pid,args[0],&actions,NULL,args,environ);
    posix_spawn_file_actions_destroy(&actions);
    close(p[1]);
    if(ok) child=pid;
    FILE *f=ok ? fdopen(p[0],"rb"):NULL;
    if(!f) close(p[0]);
    return f;
}

static void interrupt_child(void)
{
    if(!child) return;
    kill(child,SIGKILL);
    while(waitpid(child,NULL,0)<0 && errno==EINTR) {}
    child=0;
}
#endif

/* Single producer, single consumer. Only the owner of the slot touches its bytes. */
static struct {
    atomic_int status;
    atomic_bool stop;
    bool started, converted;
    FILE *stream;
    struct ow_video video;
    uint8_t planes[OW_PIXELS*3/2], rgba[OW_PIXELS*4], rgb[3];
} feed;

static FILE *source(const char *path)
{
    struct stat st;
    if(stat(path,&st) || !S_ISREG(st.st_mode)) return NULL;
    const char *ext=strrchr(path,'.');
    feed.converted=!ext || (strcmp(ext,".y4m") && strcmp(ext,".Y4M"));
    return feed.converted ? convert(path):fopen(path,"rb");
}

static bool next_frame(FILE *f,bool converted)
{
    if(ow_video_frame(f,feed.video,feed.planes,feed.rgba,feed.rgb)) return true;
    if(converted || !feof(f) || fseek(f,0,SEEK_SET)) return false;
    return ow_video_header(f,&feed.video) &&
           ow_video_frame(f,feed.video,feed.planes,feed.rgba,feed.rgb);
}

static void decode(void)
{
    FILE *f=feed.stream;
    if(f && ow_video_header(f,&feed.video)){
        while(!atomic_load(&feed.stop)){
            if(atomic_load(&feed.status)==OW_FILE){ rest(); continue; }
            if(!next_frame(f,feed.converted)) break;
            atomic_store(&feed.status,OW_FILE);
        }
    }
    atomic_store(&feed.status,OW_FAILED);
    fclose(f);
}

#ifdef _WIN32
static unsigned __stdcall run(void *arg) { (void)arg; decode(); return 0; }
#else
static void *run(void *arg) { (void)arg; decode(); return NULL; }
#endif

void ow_feed_start(const char *path)
{
    if(!path || feed.started) return;
    feed.stream=source(path);
    if(!feed.stream){ interrupt_child(); atomic_store(&feed.status,OW_FAILED); return; }
    atomic_store(&feed.stop,false);
    atomic_store(&feed.status,OW_WAIT);
#ifdef _WIN32
    worker=(HANDLE)_beginthreadex(NULL,0,run,NULL,0,NULL);
    feed.started=worker!=NULL;
#else
    feed.started=pthread_create(&worker,NULL,run,NULL)==0;
#endif
    if(!feed.started){ fclose(feed.stream); interrupt_child(); atomic_store(&feed.status,OW_FAILED); }
}

enum ow_status ow_feed_read(struct ow_video *v,uint8_t *rgba,uint8_t rgb[3])
{
    enum ow_status status=atomic_load(&feed.status);
    if(status==OW_FILE){
        *v=feed.video;
        memcpy(rgba,feed.rgba,4*v->width*v->height);
        memcpy(rgb,feed.rgb,3);
        atomic_store(&feed.status,OW_WAIT);
    }
    return status;
}

void ow_feed_stop(void)
{
    if(feed.started){
        atomic_store(&feed.stop,true);
        interrupt_child();
#ifdef _WIN32
        WaitForSingleObject(worker,INFINITE);
        CloseHandle(worker);
#else
        pthread_join(worker,NULL);
#endif
        feed.started=false;
    }
    atomic_store(&feed.status,OW_CHANNEL);
}

void ow_feed_wait(void)
{
    for(int i=0;i<1000 && atomic_load(&feed.status)==OW_WAIT;i++) rest();
}
