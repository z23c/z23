/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "sky_combat/aurora_dialogue.h"
#include "sky_combat/aurora_display.h"
#include <assert.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static const int64_t epoch = 946684800;
static char json[4096];
static unsigned char pixels[1920*600*4];

static size_t load(const char *kit, const char *file)
{
    char path[4096];
    int n = snprintf(path,sizeof path,"%s/%s",kit,file);
    assert(n > 0 && (size_t)n < sizeof path);
    FILE *f = fopen(path,"rb");
    if (!f) { perror(path); exit(1); }
    size_t len = fread(json,1,sizeof json,f);
    assert(len && len < sizeof json && feof(f) && !ferror(f));
    assert(!fclose(f));
    json[len] = 0;
    return len;
}

static void replace(aurora_snapshot *s, const char *from, const char *to, bool valid)
{
    const char *p = strstr(json,from);
    assert(p);
    char buf[4096];
    int len = snprintf(buf,sizeof buf,"%.*s%s%s",(int)(p-json),json,to,p+strlen(from));
    assert(len > 0 && (size_t)len < sizeof buf);
    unsigned char saved[sizeof *s];
    memcpy(saved,s,sizeof saved);
    assert(aurora_snapshot_accept(s,buf,(size_t)len) == valid);
    if (!valid) assert(!memcmp(saved,s,sizeof saved));
}

static void answer(const aurora_snapshot *s, int id, int q, const char *contains, bool stale)
{
    char text[640];
    assert(aurora_dialogue_answer(id,q,s,epoch+61,text,sizeof text));
    assert(strstr(text,contains) && !strstr(text,"9,999,999"));
    assert((strstr(text,"STALE SNAPSHOT (61 seconds old)") != NULL) == stale);
}

static unsigned hash_region(int width, int x, int y, int w, int h)
{
    unsigned hash = 2166136261u;
    for (int j = y; j < y+h; ++j)
        for (int i = x; i < x+w; ++i) {
            const unsigned char *p = pixels + 4*(width*j+i);
            assert(p[3] == 255);
            for (int k = 0; k < 3; ++k) hash = (hash ^ p[k])*16777619u;
        }
    return hash;
}

static int wall(aurora_texture *t, const aurora_snapshot *s, int64_t now)
{
    return aurora_display_render(t,AURORA_CH_OVERVIEW,s,now,pixels,sizeof pixels,960,300);
}

static void capture(const char *dir, const char *name, size_t n)
{
    if (!dir) return;
    char path[4096];
    int len = snprintf(path,sizeof path,"%s/%s.rgba",dir,name);
    assert(len > 0 && (size_t)len < sizeof path);
    FILE *f = fopen(path,"wb");
    assert(f && fwrite(pixels,1,n,f) == n);
    assert(!fclose(f));
}

static void invalid_inputs(aurora_snapshot s)
{
    static const char *const bad[][2] = {
        {"4012345","-1"},{"4012345","3.14"},{"4012345","01"},{"4012345","1e"},
        {"4012345","1e309"},{"4012345","1."},{"4012345","1e-400"},
        {"93","-2"},{"86","-0.1"},{"4.5","NaN"},{"28","101"},{"28","-1"},
        {"91","100.000000000000001"},{"91","-1"},{"false","0"},{"TEST-A","bad/alias"},
        {"snapshot","live"},{"\"2000-01-01T00:00:00Z\"","null"},
        {"2000-01-01","1900-02-29"},{"2000-01-01","2001-04-31"},
        {"00:00:00Z","24:00:00Z"},{"00:00:00Z","00:00:00+00:00"},
        {"00:00:00Z","00:60:00Z"},{"00:00:00Z","00:00:60Z"},
        {"\"ci\"","\"landed\""},{"\"ci\"","\"unknown\""},{"91","91,"},
        {"{","{]"},{"\"mode\"","\"mode\":\"simulation\",\"mode\""},
        {"[","[{\"label\":\"X\",\"online\":true,\"cpuPct\":2},"
             "{\"label\":\"Y\",\"online\":true,\"cpuPct\":2},"}
    };
    for (size_t i = 0; i < sizeof bad/sizeof bad[0]; ++i)
        replace(&s,bad[i][0],bad[i][1],false);
    for (size_t i = 0; i < strlen(json)-2; ++i)
        assert(!aurora_snapshot_accept(&s,json,i));
    assert(!aurora_snapshot_accept(&s,json,strlen(json)+1));
    replace(&s,"4012345","null",true);
    answer(&s,0,0,"unavailable",true);
    replace(&s,"15","null",true);
    assert(!s.fields[AU_PEERS].source);
    answer(&s,3,0,"unavailable",true);
    replace(&s,"true","null",true);
    assert(!s.fields[AU_ONLINE].source);
    answer(&s,2,0,"unavailable",true);
    replace(&s,"2000-01-01","2000-02-29",true);
    assert(s.observed_sec == epoch + 59*86400);
    replace(&s,"snapshot","simulation",true);
    assert(aurora_snapshot_status(&s,epoch+61).is_stale);
    replace(&s,"91","1e2",true);
    assert(s.fields[AU_PASS_PCT].value == 100);
}

static void fixtures(const char *kit, const char *dir)
{
    aurora_snapshot s = aurora_snapshot_default_sim();
    assert(s.mode == AURORA_SIMULATION && s.generation == 1);
    assert(aurora_snapshot_accept(&s,json,load(kit,"logic/snapshot.json")));
    assert(s.generation == 1);
    aurora_texture t = {0};
    assert(wall(&t,&s,epoch) == AURORA_DRAWN);
    unsigned original = hash_region(960,22,108,208,36);
    assert(aurora_snapshot_accept(&s,json,load(kit,"checks/fixtures/01-change.json")));
    assert(s.generation == 2 && s.fields[AU_HEIGHT].source == AURORA_SIMULATION);
    assert(s.fields[AU_HEIGHT].value == 4012345 && !s.fields[AU_SYNCED].value);
    answer(&s,0,0,"4,012,345",false);
    answer(&s,0,0,"still syncing",false);
    answer(&s,1,0,"17 changes landed today. 3 jobs",false);
    answer(&s,1,1,"91%",false);
    answer(&s,2,0,"2 of 3 hosts report online. Offline in this reading: TEST-B.",false);
    answer(&s,2,1,"TEST-C had the highest CPU usage at 76%",false);
    answer(&s,3,0,"23 peer connections",false);
    answer(&s,3,1,"4.5 MiB/s. The 95th percentile round-trip time was 86 ms",false);
    assert(wall(&t,&s,epoch) == AURORA_DRAWN);
    unsigned height = hash_region(960,22,108,208,36);
    unsigned map = hash_region(960,258,135,208,100);
    assert(height != original && !t.stale);
    capture(dir,"simulation",960*300*4);
    assert(aurora_snapshot_accept(&s,json,strlen(json)) && s.generation == 2);
    assert(wall(&t,&s,epoch+500) == AURORA_CACHED);
    assert(aurora_snapshot_accept(&s,json,load(kit,"checks/fixtures/02-stale.json")));
    assert(s.generation == 3 && s.fields[AU_HEIGHT].source == AURORA_IMPORTED);
    assert(s.observed_sec == epoch);
    assert(wall(&t,&s,epoch) == AURORA_DRAWN && !t.stale);
    assert(wall(&t,&s,epoch+60) == AURORA_CACHED);
    assert(map != hash_region(960,258,135,208,100));
    unsigned live = hash_region(960,732,9,216,32);
    capture(dir,"live",960*300*4);
    assert(wall(&t,&s,epoch+61) == AURORA_DRAWN && t.stale);
    assert(!strcmp(aurora_snapshot_status(&s,epoch+61).badge,"STALE SNAPSHOT"));
    assert(live != hash_region(960,732,9,216,32));
    assert(height == hash_region(960,22,108,208,36));
    assert(wall(&t,&s,epoch+90) == AURORA_CACHED);
    capture(dir,"stale",960*300*4);
    unsigned stale = hash_region(960,0,0,960,300);
    invalid_inputs(s);
    unsigned char saved[sizeof s];
    memcpy(saved,&s,sizeof s);
    assert(!aurora_snapshot_accept(&s,json,load(kit,"checks/fixtures/03-reject.json")));
    assert(!memcmp(saved,&s,sizeof s));
    assert(wall(&t,&s,epoch+61) == AURORA_CACHED);
    t = (aurora_texture){0};
    assert(wall(&t,&s,epoch+61) == AURORA_DRAWN);
    assert(stale == hash_region(960,0,0,960,300));
    answer(&s,0,0,"4,012,345",true);
    for (int i = 0; i < 4; ++i)
        for (int q = -1; q < 3; ++q) {
            if (q >= 0) assert(*aurora_guides[i].questions[q]);
            answer(&s,i,q,q < 0 ? aurora_guides[i].intro : ".",true);
        }
    char tiny[5];
    assert(!aurora_dialogue_answer(0,0,&s,epoch+61,tiny,sizeof tiny) && !tiny[0]);
    assert(!aurora_dialogue_answer(4,0,&s,epoch,tiny,sizeof tiny));
}

static void verify_position(aurora_player p)
{
    assert(aurora_walkable(p.x,p.z) && p.y == 0);
    for (int i = 2; i < AURORA_BOX_COUNT; ++i) {
        const aurora_box *b = &aurora_boxes[i];
        double dx = fmax(0,fabs(p.x-b->center.x)-b->size.x/2);
        double dz = fmax(0,fabs(p.z-b->center.z)-b->size.z/2);
        assert(hypot(dx,dz) >= AURORA_RADIUS-1e-9);
    }
}

static void walk(aurora_player *p, double x, double z)
{
    p->yaw = atan2(p->x-x,p->z-z);
    double distance = hypot(p->x-x,p->z-z);
    while (distance > 1e-9) {
        double step = fmin(distance,2.43/60);
        aurora_step(p,(aurora_input){.w=true},step/2.43);
        verify_position(*p);
        distance -= step;
    }
    assert(hypot(p->x-x,p->z-z) < 1e-7);
}

static void route(void)
{
    aurora_player p;
    assert(aurora_jump(&p,0) && p.z == 9.55 && !p.x && !p.yaw);
    walk(&p,0,9.43);
    assert(aurora_guide_nearest(p.x,p.z,p.yaw,2.5) == AURORA_PIP);
    walk(&p,-10.6,9.43);
    walk(&p,-10.6,-8);
    walk(&p,10.6,-8);
    walk(&p,10.6,9.43);
    walk(&p,0,9.43);
    for (int i = 1; i < 4; ++i) {
        walk(&p,0,aurora_guides[i].approach.z);
        assert(aurora_guide_nearest(p.x,p.z,p.yaw,2.5) == i);
    }
    walk(&p,0,-10.8);
    aurora_step(&p,(aurora_input){.w=true,.shift=true},1);
    verify_position(p);
    assert(fabs(p.z+10.9) < 1e-8);
    for (int i = 0; i < 4; ++i) {
        assert(aurora_jump(&p,i+1));
        verify_position(p);
        assert(aurora_guide_nearest(p.x,p.z,p.yaw,20) == i);
        assert(aurora_guide_nearest(p.x,p.z,p.yaw,1) == -1);
        assert(aurora_guide_nearest(p.x,p.z,p.yaw+3.14159,2.5) == i-1);
        aurora_pose pose = aurora_guide_pose(i,(aurora_vec3){p.x,AURORA_EYE,p.z},1);
        assert(fabs(pose.hover) <= .033 && fabs(pose.head_yaw) < .2 && pose.head_pitch > 0);
        aurora_step(&p,(aurora_input){.w=true,.shift=true},1);
        verify_position(p);
    }
    for (int i = 2; i < 50; ++i) {
        const aurora_box *b = &aurora_boxes[i];
        assert(b->name && !aurora_walkable(b->center.x,b->center.z));
    }
    aurora_jump(&p,0);
    aurora_step(&p,(aurora_input){.s=true,.shift=true},1);
    verify_position(p);
    assert(fabs(p.z-10.9) < 1e-8);
    aurora_step(&p,(aurora_input){.s=true,.a=true},1);
    assert(p.x < -1 && fabs(p.z-10.9) < 1e-8);
    aurora_step(&p,(aurora_input){.left=true,.mouse_dy=900},.1);
    assert(p.yaw > 0 && p.pitch == -1.5);
    /* Hit a seat and then a desk end from the aisle at sprint speed. */
    aurora_jump(&p,0);
    walk(&p,2.6,9.55);
    p.yaw = 0;
    aurora_step(&p,(aurora_input){.w=true,.shift=true},1);
    verify_position(p);
    assert(p.z > 7 && p.z < 7.2);
    aurora_jump(&p,0);
    walk(&p,0,5.35);
    aurora_step(&p,(aurora_input){.d=true,.shift=true},1);
    verify_position(p);
    assert(fabs(p.x-1.135) < 1e-8);
}

static void benchmark(const char *dir)
{
    aurora_snapshot s = aurora_snapshot_default_sim();
    for (int i = -1; i < AURORA_CHANNELS; ++i) {
        int w = i < 0 ? 960 : i ? 640 : 1920, h = i < 0 ? 300 : i ? 360 : 600;
        enum aurora_channel ch = i < 0 ? AURORA_CH_OVERVIEW : (enum aurora_channel)i;
        size_t n = (size_t)w*h*4;
        aurora_texture t = {0};
        assert(aurora_display_render(&t,ch,&s,0,pixels,n-1,w,h) == AURORA_INVALID);
        clock_t start = clock();
        for (int k = 0; k < 10; ++k) {
            t = (aurora_texture){0};
            assert(aurora_display_render(&t,ch,&s,0,pixels,n,w,h) == AURORA_DRAWN);
        }
        double ms = 100.*(clock()-start)/CLOCKS_PER_SEC;
        printf("channel %d %dx%d %zu bytes + %zu cache, %.3f CPU ms/redraw\n",
               ch,w,h,n,sizeof t,ms);
        assert(aurora_display_render(&t,ch,&s,0,pixels,n,w,h) == AURORA_CACHED);
        assert(hash_region(w,0,0,w,h));
        char name[32];
        snprintf(name,sizeof name,"channel-%d",i);
        capture(dir,name,n);
    }
}

int main(int argc, char **argv)
{
    assert(argc == 2 || argc == 3);
    const char *dir = argc == 3 ? argv[2] : NULL;
    fixtures(argv[1],dir);
    route();
    benchmark(dir);
    puts("Aurora core passed");
    return 0;
}
