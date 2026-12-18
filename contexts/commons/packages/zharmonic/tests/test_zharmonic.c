/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zharmonic/zharmonic.h"
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

typedef zh_vec V;
static V cube[] = {
    {-1,-1,-1},{1,-1,-1},{1,1,-1},{-1,1,-1},
    {-1,-1,1},{1,-1,1},{1,1,1},{-1,1,1}
};
static zh_face faces[] = {
    {{0,2,1}},{{0,3,2}},{{4,5,6}},{{4,6,7}},
    {{0,1,5}},{{0,5,4}},{{1,2,6}},{{1,6,5}},
    {{2,3,7}},{{2,7,6}},{{3,0,4}},{{3,4,7}}
};
static const zh_cage cage = {cube,8,faces,12};
static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double x)
{
    uint64_t u = (uint64_t)llround(x*1e8);
    for (int i=0; i<8; ++i) {
        digest = (digest ^ (uint8_t)u)*UINT64_C(1099511628211);
        u >>= 8;
    }
}

static V diff(V a, V b) { return (V){a.x-b.x,a.y-b.y,a.z-b.z}; }
static double dot(V a, V b) { return a.x*b.x+a.y*b.y+a.z*b.z; }

static void close_to(V a, V b, double tol)
{
    V d = diff(a,b);
    assert(dot(d,d) < tol*tol);
}

static void mean_values(void)
{
    /* Corner zero meets two face diagonals and one right angle. */
    double center[8], arc = acos(1.0/3);
    double right = (acos(-1.0/3)-arc)/(2*arc);
    assert(zh_mvc(cage,(V){0},center,8));
    assert(fabs(center[0]-(2-right)/12) < 1e-13);
    V points[] = {{.21,-.27,.15},{.4,-.3,1-1e-12},{.4,-.3,1},
                  {1,.2,1},{-1,1,1},{.3,.3,1},{.3,.3,1-1e-12}};
    for (size_t k=0; k<sizeof points/sizeof *points; ++k) {
        double w[8], sum = 0;
        V p;
        assert(zh_mvc(cage,points[k],w,8));
        for (int i=0; i<8; ++i) {
            sum += w[i];
            record(w[i]);
        }
        assert(fabs(sum-1) < 1e-11);
        assert(zh_deform(cube,8,NULL,0,w,8,1,&p,1));
        close_to(p,points[k],1e-11);
        if (k == 3) assert(fabs(w[5]-.4)<1e-14 && fabs(w[6]-.6)<1e-14);
        if (k == 4) assert(w[7] == 1);
    }
}

static void near_plane(void)
{
    /* The projection misses the first bottom triangle and lies in the second. */
    const double limit[8] = {.25,0,.25,.5,0,0,0,0};
    const double heights[] = {1e-12,1e-15};
    for (int k=0; k<2; ++k) {
        double w[8], sum = 0;
        assert(zh_mvc(cage,(V){-.5,.5,-1+heights[k]},w,8));
        for (int i=0; i<8; ++i) {
            assert(isfinite(w[i]) && fabs(w[i]-limit[i]) < 1e-10);
            sum += w[i];
        }
        assert(fabs(sum-1) < 1e-13);
    }
}

static void sliver(void)
{
    V v[8], normals[12];
    for (int i=0; i<8; ++i) v[i] = cube[i];
    v[0] = (V){0};
    v[2] = (V){1,0,0};
    v[1] = (V){2,1e-16,0};
    zh_cage bad = {v,8,faces,12};
    double w[20];
    assert(!zh_mvc(bad,v[0],w,8));
    assert(!zh_green(bad,(V){0,0,.5},w,20));
    assert(!zh_normals(bad,cube,8,normals,12));
    assert(!zh_normals(cage,v,8,normals,12));
}

static V transform(V p, int mode)
{
    double x = p.x, y = p.y, z = p.z;
    if (mode & 1)
        p = (V){(-20*x+4*y+22*z)/30,(20*x-10*y+20*z)/30,(10*x+28*y+4*z)/30};
    if (mode & 2) p = (V){p.x*2.75,p.y*2.75,p.z*2.75};
    if (mode & 4) p = (V){p.x+3,p.y-7,p.z+.4};
    return p;
}

static void similarities(void)
{
    V points[4] = {{0,0,0},{-.44,.6,.81},{.91,-.88,.73},{.2,.2,1-1e-9}};
    double rows[80];
    for (int i=0; i<4; ++i) assert(zh_green(cage,points[i],rows+20*i,20));
    for (int i=0; i<80; ++i) record(rows[i]);
    for (int i=8; i<20; ++i)
        assert(fabs(rows[i]-(4*asinh(1/sqrt(2))-acos(-1)/3)/(4*acos(-1)))<1e-13);
    for (int mode=0; mode<8; ++mode) {
        V pose[8], normals[12], out[4];
        for (int i=0; i<8; ++i) pose[i] = transform(cube[i],mode);
        assert(zh_normals(cage,pose,8,normals,12));
        assert(zh_deform(pose,8,normals,12,rows,80,4,out,4));
        for (int i=0; i<4; ++i) close_to(out[i],transform(points[i],mode),1e-10);
    }
}

static double distortion(bool green)
{
    V pose[8], normals[12], out[4];
    double h = 1e-4, rows[80];
    V p[4] = {{h,0,0},{-h,0,0},{0,h,0},{0,-h,0}};
    for (int i=0; i<8; ++i) {
        pose[i] = cube[i];
        pose[i].x += .8*pose[i].y;
    }
    assert(zh_normals(cage,pose,8,normals,12));
    for (int i=0; i<4; ++i) {
        if (green) assert(zh_green(cage,p[i],rows+i*20,20));
        else assert(zh_mvc(cage,p[i],rows+i*8,8));
    }
    assert(zh_deform(pose,8,green ? normals : NULL,green ? 12 : 0,rows,80,4,out,4));
    V x = diff(out[0],out[1]), y = diff(out[2],out[3]);
    return fabs(dot(x,y))/sqrt(dot(x,x)*dot(y,y));
}

static void guards(void)
{
    V p = {0}, normals[12];
    double w[20];
    assert(!zh_mvc(cage,p,NULL,8));
    assert(!zh_green(cage,p,w,19));
    assert(!zh_mvc(cage,(V){NAN,0,0},w,8));
    assert(!zh_mvc(cage,p,&cube[0].x,8));
    assert(!zh_normals(cage,cube,8,cube,12));
    assert(!zh_normals(cage,cube,8,normals,11));
    faces[11].i[2] = 3;
    assert(!zh_mvc(cage,cube[0],w,8));
    assert(!zh_green(cage,p,w,20));
    assert(!zh_normals(cage,cube,8,normals,12));
    faces[11].i[2] = 8;
    assert(!zh_green(cage,p,w,20));
    faces[11].i[2] = 7;
    cube[1].x = INFINITY;
    assert(!zh_green(cage,p,w,20));
    cube[1].x = 1;
    assert(zh_mvc(cage,p,w,8));
    assert(!zh_deform(cube,8,NULL,0,w,7,1,&p,1));
    assert(!zh_deform(cube,8,NULL,0,w,8,1,&p,0));
    assert(!zh_deform(cube,8,NULL,0,w,8,1,cube+1,1));
    assert(!zh_deform(cube,8,NULL,1,w,9,1,&p,1));
    w[4] = NAN;
    assert(!zh_deform(cube,8,NULL,0,w,8,1,&p,1));
}

int main(void)
{
    mean_values();
    near_plane();
    sliver();
    similarities();
    double mvc = distortion(false), green = distortion(true);
    assert(fabs(mvc-.8/sqrt(1.64)) < 1e-10);
    assert(green < .8*mvc);
    record(green);
    guards();
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
