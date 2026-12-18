/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zfootik/zfootik.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

typedef zfootik_vec vec;
static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double x)
{
    assert(isfinite(x) && fabs(x) < 1e6);
    uint64_t bits = (uint64_t)llround(x*1e8);
    for (int i = 0; i < 8; ++i) {
        digest = (digest ^ (uint8_t)bits)*UINT64_C(1099511628211);
        bits >>= 8;
    }
}

static vec diff(vec a, vec b)
{
    return (vec){a.x-b.x,a.y-b.y,a.z-b.z};
}

static double dot(vec a, vec b)
{
    return a.x*b.x+a.y*b.y+a.z*b.z;
}

static vec cross(vec a, vec b)
{
    return (vec){a.y*b.z-a.z*b.y,a.z*b.x-a.x*b.z,a.x*b.y-a.y*b.x};
}

static void close_vec(vec a, vec b)
{
    vec e = diff(a,b);
    assert(sqrt(dot(e,e)) < 1e-11);
    record(a.x);
    record(a.y);
    record(a.z);
}

static void check_bone(vec v, double size, zfootik_quat q)
{
    assert(fabs(sqrt(dot(v,v))-size) < 1e-11);
    assert(fabs(q.w*q.w+q.x*q.x+q.y*q.y+q.z*q.z-1) < 1e-12);
    close_vec((vec){size*(1-2*(q.y*q.y+q.z*q.z)),
                    size*2*(q.x*q.y+q.w*q.z),
                    size*2*(q.x*q.z-q.w*q.y)},v);
}

static void check_pose(zfootik_limb l, zfootik_pose p)
{
    check_bone(diff(p.joint,l.root),l.upper,p.upper);
    check_bone(diff(p.end,p.joint),l.lower,p.lower);
}

static void spatial(void)
{
    zfootik_limb l = {{1,-2,3},{-.3,-.5,2},{2,1,5},1.6,1.1,0};
    zfootik_pose p;
    for (int i = 0; i < 64; ++i) {
        l.target.x = 1+1.3*cos(i);
        l.target.z = 3+1.3*sin(i);
        assert(zfootik_solve(&l,1,&p,1) == ZFOOTIK_OK);
        assert(!p.fallback && !p.limited);
        check_pose(l,p);
        close_vec(p.end,l.target);
        vec a = diff(l.target,l.root), k = diff(p.joint,l.root);
        vec n = cross(a,diff(l.pole,l.root));
        assert(fabs(dot(n,k)) < 1e-11 && dot(n,cross(a,k)) > 0);
    }
}

static double extension(double d)
{
    zfootik_limb l = {{0},{d,0,0},{0,1,0},1,1,.25};
    zfootik_pose p;
    zfootik_status s = zfootik_solve(&l,1,&p,1);
    assert(s == (d > 2 ? ZFOOTIK_LIMIT : ZFOOTIK_OK));
    check_pose(l,p);
    return p.end.x;
}

static void smooth(void)
{
    double x = 1.75, h = 1e-7;
    double a = extension(x);
    assert(a == x && extension(2) == 1.875);
    double left = (a-extension(x-h))/h, right = (extension(x+h)-a)/h;
    assert(fabs(left-1) < 1e-8 && fabs(right-left) < 1e-6);
    for (int i = 0; i < 40; ++i) {
        double b = extension(x+ldexp(.01,i));
        assert(b >= a && b <= 2);
        a = b;
    }
}

static vec sole(zfootik_quat q)
{
    assert(q.y == 0);
    return (vec){-2*q.w*q.z,1-2*(q.x*q.x+q.z*q.z),2*q.w*q.x};
}

static void stairs(void)
{
    zfootik_limb l[] = {
        {{-1,2,0},{-1,.25,0},{-1,0,1},1,1,0},
        {{1,2,0},{1,-.1,1.2},{1,0,2},1,1,0}
    };
    zfootik_pose p[2];
    double drop = -1;
    assert(zfootik_drop(l[0],l[1],.4,&drop) == ZFOOTIK_LIMIT && drop == -1);
    assert(zfootik_drop(l[0],l[1],.7,&drop) == ZFOOTIK_OK);
    assert(fabs(drop-.5) < 1e-12);
    record(drop);
    l[0].root.y -= drop;
    l[1].root.y -= drop;
    assert(zfootik_solve(l,2,p,2) == ZFOOTIK_OK);
    for (int i = 0; i < 2; ++i) {
        check_pose(l[i],p[i]);
        close_vec(p[i].end,l[i].target);
    }
    double deg = acos(-1)/180, pitch = 30*deg, roll = 20*deg;
    vec slope = {0,cos(25*deg),sin(25*deg)};
    vec cliff = {sin(80*deg),cos(80*deg),0};
    zfootik_foot f = {0};
    assert(!zfootik_contact(&f,true,p[1].end,slope,pitch,roll));
    close_vec(sole(f.tilt),slope);
    assert(!zfootik_contact(&f,true,p[0].end,cliff,pitch,roll));
    assert(f.locked);
    close_vec(f.point,p[1].end);
    close_vec(sole(f.tilt),slope);
    assert(!zfootik_contact(&f,false,p[0].end,cliff,pitch,roll));
    assert(!f.locked);
    close_vec(f.point,p[0].end);
    close_vec(sole(f.tilt),(vec){sin(roll),cos(roll),0});
    assert(!zfootik_contact(&f,true,p[1].end,(vec){0,1,-6},pitch,roll));
    close_vec(sole(f.tilt),(vec){0,cos(pitch),-sin(pitch)});
}

static void limits(void)
{
    zfootik_limb l = {{0},{0,-1,0},{0,-2,0},1,1,0};
    zfootik_pose p;
    assert(!zfootik_solve(&l,1,&p,1) && p.fallback);
    check_pose(l,p);
    l.target.y = -4;
    assert(zfootik_solve(&l,1,&p,1) == ZFOOTIK_LIMIT && p.limited);
    close_vec(p.end,(vec){0,-2,0});
    check_pose(l,p);
    l.target.y = 0;
    assert(!zfootik_solve(&l,1,&p,1));
    check_pose(l,p);
    l.lower = 2;
    assert(zfootik_solve(&l,1,&p,1) == ZFOOTIK_LIMIT);
    check_pose(l,p);
    close_vec(p.end,(vec){1,0,0});
}

static void precision(void)
{
    zfootik_limb l = {{0},
        {.30512959489065317,.4269044603689437,.4315386571999913},
        {.3051295948906739,.42690446036895807,.4315386572000033},1,1,0};
    zfootik_pose p;
    assert(!zfootik_solve(&l,1,&p,1));
    check_pose(l,p);
    l.root = l.target = l.pole = (vec){1e16,1e16,0};
    assert(zfootik_solve(&l,1,&p,1) == ZFOOTIK_INVALID);
    l = (zfootik_limb){{0,.1,0},{.6,-3,0},{0,0,1},1,1,0};
    double drop;
    assert(!zfootik_drop(l,l,2,&drop));
    l.root.y -= drop;
    assert(!zfootik_solve(&l,1,&p,1));
    close_vec(p.end,l.target);
    check_pose(l,p);
    l.root.y = 1000;
    l.target.y = 997;
    assert(!zfootik_drop(l,l,2,&drop));
    l.root.y -= drop;
    assert(!zfootik_solve(&l,1,&p,1));
    close_vec(p.end,l.target);
    check_pose(l,p);
}

static void guards(void)
{
    zfootik_limb l = {{0},{1,0,0},{0,1,0},1,1,0};
    zfootik_limb batch[] = {l,l};
    zfootik_pose p[2] = {0};
    union { zfootik_limb in; zfootik_pose out; } u = {.in=l};
    assert(zfootik_solve(&u.in,1,&u.out,1) == ZFOOTIK_ALIAS);
    assert(zfootik_solve(NULL,1,p,1) == ZFOOTIK_INVALID);
    assert(zfootik_solve(&l,1,NULL,1) == ZFOOTIK_INVALID);
    assert(zfootik_solve(batch,2,p,1) == ZFOOTIK_CAPACITY);
    assert(zfootik_solve(batch,SIZE_MAX,p,SIZE_MAX) == ZFOOTIK_CAPACITY);
    batch[1].lower = 0;
    assert(zfootik_solve(batch,2,p,2) == ZFOOTIK_INVALID && p[0].end.x == 0);
    l.soft = NAN;
    assert(zfootik_solve(&l,1,p,1) == ZFOOTIK_INVALID);
    l.soft = 0;
    l.root.x = DBL_MAX;
    assert(zfootik_solve(&l,1,p,1) == ZFOOTIK_INVALID);
    assert(zfootik_drop(l,l,1,NULL) == ZFOOTIK_INVALID);
    zfootik_foot f = {0};
    assert(zfootik_contact(&f,true,(vec){0},(vec){0,NAN,0},1,1) == ZFOOTIK_INVALID);
}

static vec advance(vec start, double size, double pitch, double yaw)
{
    double h = size*sin(pitch);
    return (vec){start.x+h*cos(yaw),start.y-size*cos(pitch),start.z+h*sin(yaw)};
}

static bool within_metric(vec a, vec b)
{
    vec e = diff(a,b);
    return dot(e,e) < 1e-8;
}

/* Forward kinematics from independent world angles, including near extension. */
static void round_trip(void)
{
    for (int i = 0; i < 1024; ++i) {
        double yaw = .133*i, pitch = .8*sin(.17*i);
        double bend = .0001+2.9*(i%101)/100;
        vec hip = {i*.01,1,-2};
        vec knee = advance(hip,.48,pitch,yaw);
        vec foot = advance(knee,.41,pitch-bend,yaw);
        zfootik_limb l = {hip,foot,knee,.48,.41,0};
        zfootik_pose p;
        assert(zfootik_solve(&l,1,&p,1) == ZFOOTIK_OK && !p.fallback);
        assert(within_metric(p.joint,knee) && within_metric(p.end,foot));
        check_pose(l,p);
        if (i == 50) {
            /* Negative control: mirrored pole reaches the same foot, wrong knee. */
            l.pole = diff(foot,diff(knee,hip));
            assert(zfootik_solve(&l,1,&p,1) == ZFOOTIK_OK);
            assert(within_metric(p.end,foot) && !within_metric(p.joint,knee));
        }
    }
}

static void terrain(void)
{
    for (int i = 1; i <= 96; ++i) {
        double x = .005*i, z = .2*cos(i);
        double n = sqrt(1+x*x+z*z);
        zfootik_foot f = {0};
        assert(!zfootik_contact(&f,false,(vec){x,0,z},(vec){x,1,z},1,1));
        close_vec(sole(f.tilt),(vec){x/n,1/n,z/n});
        zfootik_limb legs[] = {
            {{0,1.1,0},f.point,{0,1,1},.55,.45,0},
            {{1,1.1,0},{1,.2,0},{1,1,1},.55,.45,0}
        };
        zfootik_pose p[2];
        double drop;
        assert(zfootik_solve(legs,2,p,2) == ZFOOTIK_LIMIT);
        assert(p[0].limited && !p[1].limited);
        vec axis = diff(f.point,legs[0].root);
        vec end = diff(p[0].end,legs[0].root);
        assert(fabs(dot(end,end)-1) < 1e-12 && dot(axis,end) > 0);
        close_vec(cross(axis,end),(vec){0});
        check_pose(legs[0],p[0]);
        assert(!zfootik_drop(legs[0],legs[1],.4,&drop));
        assert(fabs(drop-(1.1-sqrt(1-x*x-z*z))) < 1e-12);
        legs[0].root.y -= drop;
        legs[1].root.y -= drop;
        assert(!zfootik_solve(legs,2,p,2));
        for (int j = 0; j < 2; ++j) {
            check_pose(legs[j],p[j]);
            close_vec(p[j].end,legs[j].target);
        }
    }
}

static void blending(void)
{
    zfootik_foot a = {0}, f;
    vec up = {0,1,0}, slope = {0,3,4}, moved = {.5,0,0};
    assert(!zfootik_blend(&a,&f,(vec){0},up,1,1,1,.5));
    for (int i = 0; i < 8; ++i) {
        assert(!zfootik_blend(&a,&f,moved,slope,1,1,.5,.5));
        close_vec(f.point,(vec){.25,0,0});
        close_vec(sole(f.tilt),(vec){0,2/sqrt(5),1/sqrt(5)});
    }
    assert(!zfootik_blend(&a,&f,moved,slope,1,1,1,.5));
    close_vec(f.point,(vec){0});
    close_vec(sole(f.tilt),up);
    assert(!zfootik_blend(&a,&f,moved,slope,1,1,1,.49));
    close_vec(f.point,moved);
    close_vec(sole(f.tilt),(vec){0,.6,.8});
    assert(zfootik_blend(&a,&a,moved,up,1,1,1,1) == ZFOOTIK_ALIAS);
    assert(zfootik_blend(&a,&f,moved,up,1,1,NAN,1) == ZFOOTIK_INVALID);
    assert(zfootik_blend(&a,&f,moved,up,1,1,0,-1) == ZFOOTIK_INVALID);
    assert(zfootik_blend(&a,&f,moved,(vec){0},1,1,0,1) == ZFOOTIK_INVALID);
    assert(a.locked && f.locked);
    close_vec(a.point,moved);
    close_vec(f.point,moved);
    assert(!zfootik_blend(&a,&f,(vec){0},up,1,1,0,1));
    assert(!a.locked && !f.locked);
    close_vec(f.point,(vec){0});
}

#ifdef ZFOOTIK_BENCH
#include <time.h>

typedef struct {
    zfootik_foot anchors[2], feet[2];
    zfootik_limb legs[2];
    zfootik_pose poses[2];
    double phase;
} character;

static void stride(character *c)
{
    c->phase += .06;
    double step = sin(c->phase);
    for (int j = 0; j < 2; ++j) {
        double x = j ? .12 : -.12;
        double w = fmin(1,fmax(0,.5+4*step));
        vec point = {x,-.04*step,.18*step};
        assert(!zfootik_blend(&c->anchors[j],&c->feet[j],point,
                              (vec){.1,1,.2*step},.6,.6,w,.25));
        c->legs[j] = (zfootik_limb){{x,.98,0},c->feet[j].point,{x,.5,1},.5,.5,0};
        step = -step;
    }
    double drop;
    assert(!zfootik_drop(c->legs[0],c->legs[1],.2,&drop));
    c->legs[0].root.y -= drop;
    c->legs[1].root.y -= drop;
    assert(!zfootik_solve(c->legs,2,c->poses,2));
}

static void benchmark(void)
{
    enum { count = 1000, frames = 200 };
    static character crowd[count];
    for (int i = 0; i < count; ++i)
        crowd[i].phase = i*.017;
    clock_t start = clock();
    for (int frame = 0; frame < frames; ++frame)
        for (int i = 0; i < count; ++i)
            stride(&crowd[i]);
    clock_t stop = clock();
    assert(start != (clock_t)-1 && stop > start);
    for (int i = 0; i < count; ++i)
        record(crowd[i].poses[0].joint.z);
    printf("%d characters x %d frames: %.3f us/character, %zu bytes each, %zu total\n",
           count,frames,1e6*(stop-start)/CLOCKS_PER_SEC/count/frames,
           sizeof(character),sizeof crowd);
}
#endif

int main(void)
{
    spatial();
    smooth();
    stairs();
    limits();
    precision();
    guards();
    round_trip();
    terrain();
    blending();
#ifdef ZFOOTIK_BENCH
    benchmark();
#endif
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
