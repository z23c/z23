/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmpmsnow/zmpmsnow.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

enum { N = 40, CAP = N*N*N };
static zmp_node grid[CAP];
static zmp_particle p[512];
static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double x)
{
    assert(isfinite(x) && fabs(x) < 1e9);
    digest = (digest ^ (uint64_t)llround(1e5*x))*UINT64_C(1099511628211);
}

static int seed(bool snow)
{
    int n = 0;
    for (int i = -7; i <= 8; ++i)
        for (int j = -7; j <= 20; ++j) {
            if (snow && i*i+j*j > 49) continue;
            p[n] = zmp_rest();
            p[n].x[0] = (snow ? 7 : 19.25)+0.5*i;
            p[n].x[1] = (snow ? 20 : 5.75)+0.5*j;
            p[n].v[0] = snow ? -6 : 0;
            p[n].mass = p[n].volume = 0.25;
            ++n;
        }
    return n;
}

static void check_scene_end(bool snow, int n, double friction,
                            double lo, double hi, double height,
                            double jp, double energy)
{
    if (snow) {
        assert(lo >= 1 && hi-lo < 6 && jp/n < 0.97);
        record(hi-lo);
        record(jp/n);
        return;
    }
    double angle = atan2(2*height,hi-lo);
    assert(angle > 0.3 && angle < friction);
    assert(height < 8 && hi-lo > 20);
    assert(energy/n < 0.01);
    record(angle);
    record(energy/n);
}

static void scene(bool snow)
{
    zmp_config q = zmp_defaults(2,N,snow ? ZMP_SNOW : ZMP_SAND);
    q.dt = snow ? 0.002 : 0.003;
    q.mu = snow ? 400 : 1600;
    q.lambda = 1.5*q.mu;
    q.friction = 0.7;
    q.wall = snow ? ZMP_SLIP : ZMP_STICKY;
    if (snow) q.gravity[1] = 0;
    int n = seed(snow);
    int steps = snow ? 200 : 1200;
    for (int k = 1; k <= steps; ++k) {
        assert(zmp_step(&q,p,n,grid,CAP));
        double lo = N, hi = 0, height = 0, jp = 0, energy = 0;
        for (int i = 0; i < n; ++i) {
            lo = fmin(lo,p[i].x[0]);
            hi = fmax(hi,p[i].x[0]);
            height = fmax(height,p[i].x[1]-2);
            jp += p[i].jp;
            energy += p[i].v[0]*p[i].v[0]+p[i].v[1]*p[i].v[1];
        }
        if (snow) assert(energy <= 36.000001*n);
        if (k == steps)
            check_scene_end(snow,n,q.friction,lo,hi,height,jp,energy);
    }
}

typedef struct {
    double mass, linear[3], angular[3];
} totals;

static void accumulate(totals *t, double m, const double x[3],
                       const double v[3], const zmp_matrix c)
{
    t->mass += m;
    for (int i = 0; i < 3; ++i) {
        int j = (i+1)%3, k = (i+2)%3;
        t->linear[i] += m*v[i];
        double spin = c ? 0.25*(c[k][j]-c[j][k]) : 0;
        t->angular[i] += m*(x[j]*v[k]-x[k]*v[j]+spin);
    }
}

static void compare(totals a, totals b)
{
    assert(fabs(a.mass-b.mass) < 1e-12);
    for (int i = 0; i < 3; ++i) {
        assert(fabs(a.linear[i]-b.linear[i]) < 1e-12);
        assert(fabs(a.angular[i]-b.angular[i]) < 1e-12);
        record(b.angular[i]);
    }
}

static void rigid(int d, double omega)
{
    zmp_config q = zmp_defaults(d,N,ZMP_SNOW);
    q.gravity[1] = 0;
    totals initial = {0}, nodes = {0}, final = {0};
    for (int i = 0; i < 8; ++i) {
        p[i] = zmp_rest();
        p[i].x[0] = 10.1+(i%2);
        p[i].x[1] = 10.2+(i/2)%2;
        p[i].x[2] = d == 3 ? 10.3+i/4 : 0;
        p[i].c[0][1] = -omega;
        p[i].c[1][0] = omega;
        if (d == 3) {
            p[i].c[1][2] = -omega/2;
            p[i].c[2][1] = omega/2;
        }
        for (int j = 0; j < d; ++j) {
            p[i].v[j] = 0.2*(j+1);
            for (int k = 0; k < d; ++k)
                p[i].v[j] += p[i].c[j][k]*(p[i].x[k]-10);
        }
        accumulate(&initial,p[i].mass,p[i].x,p[i].v,p[i].c);
    }
    assert(zmp_step(&q,p,8,grid,CAP));
    for (int i = 0; i < (d == 3 ? CAP : N*N); ++i) {
        double x[] = {i%N,(i/N)%N,i/(N*N)};
        accumulate(&nodes,grid[i].mass,x,grid[i].v,NULL);
    }
    for (int i = 0; i < 8; ++i)
        accumulate(&final,p[i].mass,p[i].x,p[i].v,p[i].c);
    compare(initial,nodes);
    compare(initial,final);
}

static void plasticity(void)
{
    zmp_config q = zmp_defaults(3,N,ZMP_SNOW);
    zmp_particle a = zmp_rest();
    a.f[0][0] = 0.7;
    a.f[1][1] = 1.1;
    assert(zmp_project(&q,&a));
    assert(a.f[0][0] == 1-q.theta_c && a.f[1][1] == 1+q.theta_s);
    assert(a.f[2][2] == 1 && a.jp < 1);
    double hard = zmp_hardening(&q,a.jp);
    assert(hard > zmp_hardening(&q,1));
    record(hard);

    /* Rotated principal axes with singular values 0.6, 1.2, 1. */
    a = zmp_rest();
    a.f[0][0] = a.f[1][1] = 0.9;
    a.f[0][1] = a.f[1][0] = 0.3;
    assert(zmp_project(&q,&a));
    assert(fabs(a.f[0][0]-a.f[0][1]-(1-q.theta_c)) < 1e-14);
    assert(fabs(a.f[0][0]+a.f[0][1]-(1+q.theta_s)) < 1e-14);
    q.material = ZMP_SAND;
    a = zmp_rest();
    a.f[0][0] = 1.2;
    assert(zmp_project(&q,&a) && a.f[0][0] == 1);
    q.material = ZMP_MUD;
    a.f[0][0] = 1.2;
    assert(zmp_project(&q,&a) && a.f[0][0] > 1 && a.f[0][0] < 1.2);
}

static void wall(zmp_wall mode, double vx, double expected, double tangent)
{
    zmp_config q = zmp_defaults(2,N,ZMP_SNOW);
    q.wall = mode;
    q.gravity[1] = 0;
    *p = zmp_rest();
    p->x[0] = 1.25;
    p->x[1] = 10;
    p->v[0] = vx;
    p->v[1] = 1;
    assert(zmp_step(&q,p,1,grid,CAP));
    assert(p->v[0] == expected && p->v[1] == tangent);
}

static void guards(void)
{
    zmp_config q = zmp_defaults(2,N,ZMP_SNOW);
    *p = zmp_rest();
    p->x[0] = p->x[1] = 10;
    assert(!zmp_step(NULL,p,1,grid,CAP));
    assert(!zmp_step(&q,NULL,1,grid,CAP));
    assert(!zmp_step(&q,p,1,NULL,CAP));
    assert(!zmp_step(&q,p,SIZE_MAX,grid,CAP));
    assert(!zmp_step(&q,p,1,grid,SIZE_MAX));
    assert(!zmp_step(&q,p,1,grid,N*N-1));
    assert(!zmp_step(&q,p,1,(void *)p,CAP));
    assert(!zmp_project(&q,NULL));
    p->f[0][0] = NAN;
    assert(!zmp_step(&q,p,1,grid,CAP));
    p->f[0][0] = 1;
    p->v[0] = p->mass = DBL_MAX;
    assert(!zmp_step(&q,p,1,grid,CAP));
    q.dt = NAN;
    assert(!zmp_project(&q,p));
}

int main(void)
{
    guards();
    wall(ZMP_SLIP,1,0,1);
    wall(ZMP_STICKY,-1,0,0);
    wall(ZMP_SEPARATE,-1,0,1);
    wall(ZMP_SEPARATE,1,1,1);
    plasticity();
    rigid(2,0);
    rigid(2,0.4);
    rigid(3,0);
    rigid(3,0.4);
    scene(false);
    scene(true);
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
