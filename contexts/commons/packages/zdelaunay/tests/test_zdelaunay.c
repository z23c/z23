/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zdelaunay/zdelaunay.h"
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static uint64_t digest = UINT64_C(14695981039346656037);

static double cross(zd_point a, zd_point b)
{
    return a.x*b.y-a.y*b.x;
}

static double distance2(zd_point a, zd_point b)
{
    double x = a.x-b.x, y = a.y-b.y;
    return x*x+y*y;
}

/* Gift wrapping skips intermediate points along straight sides. */
static double hull_area(const zd_mesh *m)
{
    int start = 0;
    for (int i = 1; i < m->count; ++i) {
        zd_point a = m->site[i], b = m->site[start];
        if (a.x < b.x || (a.x == b.x && a.y < b.y)) start = i;
    }
    int k = start, steps = 0;
    double sum = 0;
    do {
        int j = (k+1)%m->count;
        zd_point a = m->site[k];
        for (int i = 0; i < m->count; ++i) {
            zd_point b = m->site[j], c = m->site[i];
            int turn = zd_orient2d(a,b,c);
            if (turn < 0 || (!turn && distance2(a,c) > distance2(a,b))) j = i;
        }
        sum += cross(a,m->site[j]);
        k = j;
        assert(++steps <= m->count);
    } while (k != start);
    return sum/2;
}

static void walk(const zd_mesh *m, int i, zd_point a, zd_point b, zd_point c)
{
    zd_point q = {(2*a.x+b.x+c.x)/4,(2*a.y+b.y+c.y)/4};
    zd_hit h;
    assert(zd_locate(m,q,(i+19)%m->faces,&h));
    assert(h.face == i);
    double sum = 0;
    for (int j = 0; j < 3; ++j) {
        assert(h.weight[j] == (j ? 0.25 : 0.5));
        assert(h.numerator[j].n > 0);
        sum += h.weight[j];
    }
    assert(sum == 1 && h.denominator.n > 0);
}

static double cloud(const zd_point *p, int n)
{
    zd_mesh m;
    assert(zd_build(&m,p,n) && m.count == n);
    double sum = 0, rim = 0;
    int edges = 0, boundary = 0;
    for (int i = 0; i < m.faces; ++i) {
        zd_triangle f = m.face[i];
        zd_point a = m.site[f.v[0]], b = m.site[f.v[1]], c = m.site[f.v[2]];
        assert(zd_orient2d(a,b,c) > 0);
        sum += (cross(a,b)+cross(b,c)+cross(c,a))/2;
        for (int j = 0; j < n; ++j)
            assert(zd_incircle(a,b,c,p[j]) <= 0);
        for (int j = 0; j < 3; ++j) {
            edges += f.across[j] < i;
            boundary += f.across[j] < 0;
            digest = (digest ^ (uint8_t)f.v[j])*UINT64_C(1099511628211);
        }
        walk(&m,i,a,b,c);
    }
    assert(m.count-edges+m.faces == 1 && m.boundary == boundary);
    for (int i = 0; i < boundary; ++i) {
        zd_point a = p[m.hull[i]], b = p[m.hull[(i+1)%boundary]];
        for (int j = 0; j < n; ++j) assert(zd_orient2d(a,b,p[j]) >= 0);
        rim += cross(a,b)/2;
    }
    assert(sum > 0 && fabs(sum-rim) < 1e-10 && fabs(sum-hull_area(&m)) < 1e-10);
    return sum;
}

static void clouds(void)
{
    zd_point p[ZD_MAX];
    uint32_t state = 123;
    for (int i = 0; i < ZD_MAX; ++i) {
        state = state*1664525u+1013904223u;
        p[i] = (zd_point){(state>>16)/65536.,(state&65535)/65536.};
    }
    cloud(p,ZD_MAX);
    for (int i = 0; i < 100; ++i) p[i] = (zd_point){i%10,i/10};
    cloud(p,100);
    for (int i = 0; i < 45; ++i) p[i] = (zd_point){i,(i*i%47)*0x1p-48};
    cloud(p,45);
    zd_point chord[] = {{0,0},{2,0},{1,0},{0,1}};
    cloud(chord,4);
    const zd_point square[] = {{0,0},{4,0},{4,4},{0,4},{2,2}};
    assert(cloud(square,5) == 16.0);
}

static void cancellation(void)
{
    zd_point a = {1,1}, b = {2,2}, c = {0x1p-100,0};
    assert(zd_orient2d(c,a,b) == -1);
    assert(zd_orient2d(c,b,a) == 1);
    zd_point o = {0,0}, x = {1,0}, y = {0,1};
    assert(!zd_incircle(o,x,a,y));
    assert(zd_incircle(o,x,a,(zd_point){0x1p-100,1}) == 1);
    assert(zd_incircle(o,x,a,(zd_point){-0x1p-100,1}) == -1);
    zd_mesh m;
    zd_point thin[] = {c,a,b};
    assert(zd_build(&m,thin,3) && m.faces == 1);
    zd_point center;
    assert(zd_circumcenter(&m,0,&center));
    assert(center.x == 0x1p101 && center.y == -0x1p101);
    zd_point sites[] = {o,x,y}, lo = {-0x1p180,-0x1p180}, hi = {0x1p180,0x1p180};
    zd_polygon cell;
    assert(zd_build(&m,sites,3) && zd_clip_cell(&m,0,lo,hi,&cell));
    int corners = 0;
    for (int i = 0; i < cell.count; ++i)
        corners += cell.vertex[i].x == 0.5 && cell.vertex[i].y == 0.5;
    assert(corners == 1 && cell.count == 4);
}

static void dual(void)
{
    zd_point p[] = {{0,0},{2,0},{2,2},{0,2},{0,0}};
    zd_mesh m;
    assert(zd_build(&m,p,5) && m.count == 4 && m.faces == 2);
    for (int i = 0; i < m.faces; ++i) {
        zd_point c;
        assert(zd_circumcenter(&m,i,&c) && c.x == 1 && c.y == 1);
    }
    for (int i = 0; i < 4; ++i) {
        zd_polygon cell;
        assert(zd_clip_cell(&m,i,p[0],p[2],&cell));
        assert(cell.count == 4);
        double area = 0;
        for (int j = 0; j < cell.count; ++j) {
            zd_point v = cell.vertex[j];
            area += cross(v,cell.vertex[(j+1)%cell.count])/2;
            for (int k = 0; k < 4; ++k)
                assert(distance2(v,p[i]) <= distance2(v,p[k]));
        }
        assert(area == 1);
    }
    zd_hit h;
    assert(zd_locate(&m,(zd_point){1,1},0,&h));
    assert(h.weight[0]*h.weight[1]*h.weight[2] == 0);
    assert(!zd_locate(&m,(zd_point){3,3},0,&h));
}

static void errors(void)
{
    zd_point p[] = {{0,0},{1,0},{2,0},{0,1},{NAN,2}};
    zd_mesh m;
    assert(!zd_build(NULL,p,4) && !zd_build(&m,NULL,4));
    assert(!zd_build(&m,p,2) && !zd_build(&m,p,3));
    assert(!zd_build(&m,p,5) && !zd_build(&m,p,ZD_MAX+1));
    assert(zd_build(&m,p,4));
    assert(!zd_build(&m,m.site,4));
    assert(!zd_circumcenter(&m,0,m.site) && !zd_circumcenter(&m,0,NULL));
    zd_hit h;
    assert(!zd_locate(&m,p[4],0,&h) && !zd_locate(&m,p[0],0,NULL));
    assert(!zd_locate(&m,p[0],0,(void *)&m));
    zd_polygon cell;
    assert(!zd_clip_cell(&m,0,p[0],p[1],&cell));
    assert(!zd_clip_cell(&m,0,p[0],(zd_point){1,1},(void *)&m));
    zd_point center = {3,4};
    m.site[3] = (zd_point){3,0};
    assert(!zd_circumcenter(&m,0,&center));
    assert(center.x == 3 && center.y == 4);
    p[2] = p[1];
    assert(!zd_build(&m,p,3));
}

int main(void)
{
    clouds();
    cancellation();
    dual();
    errors();
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
