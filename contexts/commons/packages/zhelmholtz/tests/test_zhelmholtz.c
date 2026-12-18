/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zhelmholtz/zhelmholtz.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static double dot(zh_vec a, zh_vec b)
{
    return a.x*b.x+a.y*b.y+a.z*b.z;
}

static zh_sample sample(zh_vec p, const zh_wall *w)
{
    zh_sample s;
    assert(zh_noise(p,1.37,132,w,&s));
    return s;
}

static void check_curl(zh_vec p, const zh_wall *w)
{
    double h = 0.000002;
    zh_sample xp = sample((zh_vec){p.x+h,p.y,p.z},w);
    zh_sample xm = sample((zh_vec){p.x-h,p.y,p.z},w);
    zh_sample yp = sample((zh_vec){p.x,p.y+h,p.z},w);
    zh_sample ym = sample((zh_vec){p.x,p.y-h,p.z},w);
    zh_sample zp = sample((zh_vec){p.x,p.y,p.z+h},w);
    zh_sample zm = sample((zh_vec){p.x,p.y,p.z-h},w);
    double div = (xp.velocity.x-xm.velocity.x + yp.velocity.y-ym.velocity.y +
                  zp.velocity.z-zm.velocity.z)/(2*h);
    assert(fabs(div) < 1e-6);
    zh_vec u = sample(p,w).velocity;
    double x = (yp.potential.z-ym.potential.z-zp.potential.y+zm.potential.y)/(2*h);
    double y = (zp.potential.x-zm.potential.x-xp.potential.z+xm.potential.z)/(2*h);
    double z = (xp.potential.y-xm.potential.y-yp.potential.x+ym.potential.x)/(2*h);
    assert(fabs(u.x-x) < 1e-6 && fabs(u.y-y) < 1e-6 && fabs(u.z-z) < 1e-6);
}

static double random_coord(uint32_t *state)
{
    *state = *state*1664525u+1013904223u;
    return 12.0*(*state/4294967296.0)-6.0;
}

static void slip(zh_wall w, zh_vec p, zh_vec n)
{
    zh_vec u = sample(p,&w).velocity;
    assert(fabs(dot(u,n)) < 1e-12 && dot(u,u) > 1e-4);
    check_curl(p,&w);
    zh_vec near = {p.x+1e-9*n.x,p.y+1e-9*n.y,p.z+1e-9*n.z};
    assert(fabs(dot(sample(near,&w).velocity,n)) < 1e-6);
    check_curl(near,&w);
    check_curl((zh_vec){p.x+.13*n.x,p.y+.13*n.y,p.z+.13*n.z},&w);
}

static void analytic(void)
{
    uint32_t state = 17;
    for (unsigned i = 0; i < 512; ++i) {
        double x = random_coord(&state);
        double y = random_coord(&state);
        double z = random_coord(&state);
        check_curl((zh_vec){x,y,z},NULL);
    }
    zh_vec n = {1./3,2./3,2./3};
    slip((zh_wall){.shape=ZH_SPHERE,.radius=1,.width=.5},n,n);
    slip((zh_wall){.shape=ZH_PLANE,.normal_or_halfsize={1,2,2},.width=.5},
         (zh_vec){.6,-.1,-.2},n);
    zh_wall box = {.shape=ZH_BOX,.normal_or_halfsize={1,2,3},.width=.5};
    zh_vec u = sample((zh_vec){1,.1,.3},&box).velocity;
    assert(dot(u,u) == 0);
    check_curl((zh_vec){1.2,2.15,3.1},&box);
}

enum { X=7, Y=6, Z=5, N=X*Y*Z };

static double pressure(size_t x, size_t y, size_t z)
{
    return (double)((x%X+3)*(y%Y+1)*(z%Z+2)%17)/8;
}

static zh_vec exact_gradient(size_t x, size_t y, size_t z)
{
    double p = pressure(x,y,z);
    return (zh_vec){pressure(x+1,y,z)-p,pressure(x,y+1,z)-p,pressure(x,y,z+1)-p};
}

static uint64_t projection(void)
{
    zh_grid g = {X,Y,Z};
    zh_vec v[N], u[N], a[N], ref[N], grad[N];
    double phi[N], inner = 0;
    for (size_t i = 0; i < N; ++i) {
        size_t x = i%X, y = i/X%Y, z = i/(X*Y);
        ref[i] = (zh_vec){y*.5-z*.25,z*.75+x*.25,x*.5-y*.125};
        grad[i] = exact_gradient(x,y,z);
        v[i] = (zh_vec){ref[i].x+grad[i].x,ref[i].y+grad[i].y,ref[i].z+grad[i].z};
    }
    assert(!zh_project(g,v,u,a,phi,1,1e-11));
    assert(zh_project(g,v,u,a,phi,500,1e-11));
    for (size_t i = 0; i < N; ++i) {
        zh_vec r = ref[i], b = grad[i];
        assert(fabs(u[i].x-r.x)+fabs(u[i].y-r.y)+fabs(u[i].z-r.z) < 1e-9);
        assert(fabs(a[i].x-b.x)+fabs(a[i].y-b.y)+fabs(a[i].z-b.z) < 1e-9);
        inner += dot(u[i],a[i]);
    }
    assert(fabs(inner) < 1e-8);
    zh_stats all, sol, irrot, repeat;
    assert(zh_measure(g,v,&all) && zh_measure(g,u,&sol) && zh_measure(g,a,&irrot));
    assert(sol.max_divergence < 1e-5);
    assert(fabs(2*(all.energy-sol.energy-irrot.energy)) < 1e-4);
    assert(zh_measure(g,v,&repeat) && repeat.digest == all.digest);
    assert(all.digest == UINT64_C(0x980812ed15418472));
    v[0].z += 1;
    assert(zh_measure(g,v,&repeat) && repeat.digest != all.digest);
    return all.digest;
}

static void guards(void)
{
    zh_sample s;
    zh_vec p = {0};
    zh_wall w = {.shape=ZH_PLANE,.width=1};
    assert(!zh_noise(p,0,0,NULL,&s));
    assert(!zh_noise(p,NAN,0,NULL,&s));
    assert(!zh_noise((zh_vec){NAN,0,0},1,0,NULL,&s));
    assert(!zh_noise((zh_vec){DBL_MAX,0,0},1,0,NULL,&s));
    assert(!zh_noise(p,1,0,NULL,NULL));
    assert(!zh_noise(p,1,0,&w,&s));
    w.shape = ZH_SPHERE;
    assert(!zh_noise(p,1,0,&w,&s));
    w.shape = ZH_BOX;
    assert(!zh_noise(p,1,0,&w,&s));
    w.shape = (zh_shape)37;
    assert(!zh_noise(p,1,0,&w,&s));
    zh_grid g = {2,1,1}, big = {SIZE_MAX,2,3};
    zh_vec v[3] = {0}, u[2], a[2];
    double phi[2];
    zh_stats stats;
    assert(!zh_project((zh_grid){0},v,u,a,phi,10,.01));
    assert(!zh_project(big,v,u,a,phi,10,.01));
    assert(!zh_project(g,NULL,u,a,phi,10,.01));
    assert(!zh_project(g,v,u,a,NULL,10,.01));
    assert(!zh_project(g,v,v+1,a,phi,10,.01));
    assert(!zh_project(g,v,u,u,phi,10,.01));
    assert(!zh_project(g,v,u,a,&v[1].y,10,.01));
    assert(!zh_project(g,v,u,a,phi,10,NAN));
    assert(!zh_measure(g,v,NULL) && !zh_measure(big,v,&stats));
    v[0].x = NAN;
    assert(!zh_measure(g,v,&stats) && !zh_project(g,v,u,a,phi,10,.01));
    v[0].x = DBL_MAX;
    assert(!zh_measure(g,v,&stats));
}

int main(void)
{
    analytic();
    guards();
    printf("%016" PRIx64 "\n",projection());
    return 0;
}
