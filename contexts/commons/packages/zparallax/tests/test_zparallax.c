/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zparallax/zparallax.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static uint64_t digest = UINT64_C(14695981039346656037);

static void check(double actual, double expected, double tolerance)
{
    assert(fabs(actual-expected) < tolerance);
    uint64_t value = (uint64_t)((actual+4)*1e9 + .5);
    for (unsigned i = 0; i < 8; ++i) {
        digest = (digest ^ (uint8_t)value) * UINT64_C(1099511628211);
        value >>= 8;
    }
}

static const zp_uv start = {.7,.4};
static const zp_vec view = {2,-1,4};
static const zp_trace trace = {.scale=.3, .layers=13, .refinements=1};

static void intersections(void)
{
    double data[] = {.37,.37,.37,.37};
    zp_map m = {data,2,2,4};
    zp_hit h;
    assert(zp_parallax(m,start,view,trace,&h) == ZP_HIT);
    check(start.u-h.uv.u,view.x/view.z*.63*trace.scale,1e-11);
    check(start.v-h.uv.v,view.y/view.z*.63*trace.scale,1e-11);
    const double a = .6, b = .2;
    data[0] = data[2] = b;
    data[1] = data[3] = a+b;
    double shift = trace.scale*view.x/view.z;
    double d = (1-b-a*start.u)/(1-a*shift);
    assert(zp_parallax(m,start,view,trace,&h) == ZP_HIT);
    check(h.depth,d,1e-8);
    check(h.uv.u,start.u-d*shift,1e-8);
    zp_trace binary = trace;
    binary.binary = true;
    binary.refinements = 42;
    data[0] = data[1] = data[2] = 0;
    data[3] = 1;
    assert(zp_parallax(m,start,view,binary,&h) == ZP_HIT);
    check(h.depth,1-h.uv.u*h.uv.v,1e-11);
    assert(zp_parallax(m,start,(zp_vec){DBL_MAX,0,DBL_MIN},trace,&h) == ZP_MISS);
    binary.curvature = 100;
    assert(zp_parallax(m,start,view,binary,&h) == ZP_MISS);
    binary.curvature = 1;
    assert(zp_parallax(m,start,view,binary,&h) == ZP_HIT);
    double t = (start.u-h.uv.u)/shift;
    check(h.depth,t-(shift*shift+.075*.075)*t*t,1e-11);
    data[3] = .01;
    assert(zp_parallax(m,start,view,binary,&h) == ZP_HIT);
    check(h.depth,1-.01*h.uv.u*h.uv.v,1e-11);
    data[3] = 0;
    assert(zp_parallax(m,start,view,binary,&h) == ZP_HIT && h.depth == 1);
}

static void shadows(void)
{
    double ridge[] = {0,0,1,0,0, 0,0,1,0,0};
    zp_map m = {ridge,5,2,10};
    zp_vec light = {1,0,1};
    zp_hit h = {{.25,.5},1};
    double v;
    assert(zp_shadow(m,h,light,1,0,96,&v) && v == 0);
    assert(zp_shadow(m,h,light,1,.5,96,&v) && v == 0);
    assert(zp_shadow(m,h,light,1,4,96,&v));
    check(v,.25,1e-12);
    h.uv.u = .75;
    assert(zp_shadow(m,h,light,1,.5,96,&v) && v == 1);
}

static double dot(zp_vec a, zp_vec b)
{
    return a.x*b.x+a.y*b.y+a.z*b.z;
}

static void frames(double sign)
{
    zp_frame f;
    zp_vec x = {2,2,1}, y = {-1,3,0}, n = {0,0,2};
    assert(zp_basis(x,y,(zp_uv){sign,0},(zp_uv){0,1},n,&f));
    assert(f.sign == sign);
    check(dot(f.t,f.t),1,1e-14);
    check(dot(f.b,f.b),1,1e-14);
    check(dot(f.n,f.n),1,1e-14);
    check(dot(f.t,f.b),0,1e-14);
    check(dot(f.t,f.n),0,1e-14);
    check(dot(f.b,f.n),0,1e-14);
    check(f.t.x*f.b.y-f.t.y*f.b.x,sign,1e-14);
    zp_vec world;
    assert(zp_perturb(f,(zp_vec){1,0,1},&world));
    check(world.x,.5*sign,1e-14);
    assert(!zp_basis(x,y,start,start,n,&f));
    assert(!zp_perturb(f,(zp_vec){0},&world));
}

static void frame_limits(void)
{
    zp_frame f;
    zp_vec x = {1,0,0}, y = {0,1,0}, n = {1,1,1};
    zp_uv u = {1,0}, v = {0,1};
    assert(zp_basis(x,y,(zp_uv){1e-7,0},(zp_uv){0,1e-7},(zp_vec){0,0,1},&f));
    assert(f.t.x == 1 && f.t.y == 0 && f.t.z == 0);
    assert(f.b.x == 0 && f.b.y == 1 && f.b.z == 0);
    assert(f.n.x == 0 && f.n.y == 0 && f.n.z == 1);
    assert(f.sign == 1);
    /* Large UV edges with a nonzero determinant but negligible angle. */
    assert(!zp_basis(x,y,(zp_uv){1e6,1e6},(zp_uv){1e6,1e6+5e-7},
                     (zp_vec){0,0,1},&f));
    assert(zp_basis((zp_vec){1,1,1+1e-10},y,u,v,n,&f));
    assert(fabs(dot(f.t,f.n)) < 1e-12);
    assert(fabs(dot(f.t,f.t)-1) < 1e-12);
    assert(!zp_basis((zp_vec){1,1,1+1e-13},y,u,v,n,&f));
    assert(!zp_basis(n,y,u,v,n,&f));
}

static void normals(void)
{
    double data[] = {0,.25,.5, .25,.5,.75, .5,.75,1};
    zp_map m = {data,3,3,9};
    zp_vec out[9];
    for (int k = 0; k < 2; ++k) {
        assert(zp_normals(m,2,k ? ZP_CENTRAL : ZP_SOBEL,out,9));
        for (size_t i = 0; i < 9; ++i) {
            check(out[i].x,-1/sqrt(3),1e-14);
            check(out[i].y,-1/sqrt(3),1e-14);
            check(out[i].z,1/sqrt(3),1e-14);
        }
    }
    data[0] = 1;
    assert(zp_normals(m,2,ZP_SOBEL,out,9));
    check(out[4].x,-.5/sqrt(1.5),1e-14);
    assert(!zp_normals(m,1,ZP_CENTRAL,out,8));
    assert(!zp_normals(m,1,ZP_SOBEL,(zp_vec *)(void *)(data+1),9));
    data[8] = NAN;
    assert(!zp_normals(m,1,ZP_CENTRAL,out,9));
}

static void guards(void)
{
    double data[4] = {0};
    zp_map m = {data,2,2,4};
    zp_hit h = {start,1};
    assert(!zp_shadow(m,h,view,1,0,2,data+1));
    assert(zp_parallax(m,start,view,trace,NULL) == ZP_INVALID);
    assert(zp_parallax(m,start,(zp_vec){NAN,0,1},trace,&h) == ZP_INVALID);
    data[1] = NAN;
    assert(zp_parallax(m,start,view,trace,&h) == ZP_INVALID);
    data[1] = 0;
    m.count = 3;
    assert(zp_parallax(m,start,view,trace,&h) == ZP_INVALID);
    m.count = m.width = SIZE_MAX;
    assert(zp_parallax(m,start,view,trace,&h) == ZP_INVALID);
    m.width = 2;
    m.data = NULL;
    assert(zp_parallax(m,start,view,trace,&h) == ZP_INVALID);
}

int main(void)
{
    intersections();
    shadows();
    frames(1);
    frames(-1);
    frame_limits();
    normals();
    guards();
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
