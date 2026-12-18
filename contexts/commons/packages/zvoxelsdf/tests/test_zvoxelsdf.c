/* Copyright 2026 Rhett Creighton.
 * Analytical geometry and storage boundary checks. */
#include "zvoxelsdf/zvoxelsdf.h"
#undef NDEBUG
#include <assert.h>
#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static uint32_t pages[512];
static zv_brick pool[256];
static const zv_vec center = {32,32,32};
static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double x)
{
    assert(isfinite(x) && fabs(x)<1e6);
    uint64_t q = (uint64_t)llround(x*1e6);
    for (unsigned i = 0; i < 8; ++i) {
        digest = (digest ^ (q & 255)) * UINT64_C(1099511628211);
        q >>= 8;
    }
}

static double sphere(zv_vec p, const void *ctx)
{
    (void)ctx;
    return zv_sphere(p,center,16);
}

static double box(zv_vec p, const void *ctx)
{
    (void)ctx;
    return zv_box(p,center,(zv_vec){12,9,8});
}

static double constant(zv_vec p, const void *ctx)
{
    (void)p;
    return *(const double *)ctx;
}

static zv_spec spec(zv_field field)
{
    return (zv_spec){8,8,8,pages,512,pool,256,field,NULL,1};
}

static void check_sample(const zv_grid *g, zv_vec p, double expected)
{
    double d = zv_sample(g,p);
    assert(fabs(d-expected)<1e-3);
    zv_vec n = zv_normal(g,p,0.5);
    assert(fabs(sqrt(n.x*n.x+n.y*n.y+n.z*n.z)-1)<1e-2);
    record(d);
    record(n.x);
    record(n.y);
    record(n.z);
}

static void geometry(void)
{
    zv_grid g;
    assert(zv_build(&g,spec(sphere)));
    assert(g.used > 0 && g.used < 256);
    assert(pages[0] == 0 && pages[4+8*(4+8*4)] == UINT32_MAX);
    for (int i = 1; i <= 29; ++i)
        check_sample(&g,(zv_vec){32.25+i,32,32},i+0.25-16);
    check_sample(&g,(zv_vec){44,41,32},-1);
    zv_vec n = zv_normal(&g,(zv_vec){44,41,32},1);
    assert(fabs(n.x-0.8)<0.01 && fabs(n.y-0.6)<0.01);
    double mean = 0;
    for (int i = 0; i < 8; ++i)
        mean += sqrt(225.0+31*(i%2)+(i/2%2)+(i/4))-16;
    assert(fabs(zv_sample(&g,(zv_vec){47.5,32.5,32.5})-mean/8)<1e-12);
    assert(zv_build(&g,spec(box)));
    check_sample(&g,(zv_vec){39.5,32.25,32.75},-4.5);
    check_sample(&g,(zv_vec){47.75,33.5,32.75},3.75);
    check_sample(&g,(zv_vec){47,45,32},5);
}

static void rays(void)
{
    zv_grid g;
    assert(zv_build(&g,spec(sphere)));
    zv_ray ray = {{-4,32,32},{2,0,0},0,72,1e-8,512};
    double t = zv_trace(&g,ray);
    assert(fabs(t-(36-sqrt(16*16)))<1e-3);
    record(t);
    ray.origin = (zv_vec){0,20,32};
    ray.direction = (zv_vec){4,3,0};
    double projection = (32*4+12*3)/5.0;
    double hit = projection-sqrt(projection*projection-(32*32+12*12-16*16));
    assert(fabs(zv_trace(&g,ray)-hit)<1e-3);
    ray.origin = (zv_vec){0,0,32};
    ray.direction = (zv_vec){DBL_MAX,DBL_MAX,0};
    double diagonal = zv_trace(&g,ray);
    assert(isfinite(diagonal) && diagonal > 29 && diagonal < 30);
    ray.direction = (zv_vec){DBL_TRUE_MIN,DBL_TRUE_MIN,0};
    assert(zv_trace(&g,ray) == diagonal);
    ray.origin = (zv_vec){62,32,32};
    ray.direction = (zv_vec){-1,0,0};
    assert(fabs(zv_trace(&g,ray)-14)<1e-3);
    ray.origin = (zv_vec){0,32,32};
    ray.direction.x = 1;
    assert(zv_shadow(&g,ray,8) == 0);
    ray.origin.y = 62;
    assert(isinf(zv_trace(&g,ray)));
    assert(zv_shadow(&g,ray,8) == 1);
    double last = 0;
    for (int i = 1; i <= 12; ++i) {
        ray.origin.y = 48+i*0.25;
        double light = zv_shadow(&g,ray,8);
        assert(light > last && light < 1 && light-last < 0.1);
        last = light;
        record(light);
    }
    zv_vec p = {48,32,32};
    double open = zv_ao(&g,p,(zv_vec){1,0,0},5,64);
    double closed = zv_ao(&g,p,(zv_vec){-1,0,0},5,64);
    assert(open > 0.99 && open <= 1 && closed >= 0 && closed < 0.1);
    record(open);
    record(closed);
    double d = 8.1;
    zv_spec s = spec(constant);
    s.context = &d;
    assert(zv_build(&g,s) && g.used == 0);
    ray.steps = 8;
    assert(isinf(zv_trace(&g,ray)));
    ray.origin.x = 63;
    ray.direction.x = -1;
    assert(isinf(zv_trace(&g,ray)));
}

static void blends(void)
{
    assert(zv_union(-1,2,0) == -1);
    assert(zv_intersection(-1,2,0) == 2);
    assert(zv_subtract(-1,-2,0) == 2);
    assert(zv_union(1,1,2) == 0.5);
    assert(zv_intersection(1,1,2) == 1.5);
    assert(zv_subtract(1,-1,2) == 1.5);
    for (int i = -100; i <= 100; ++i) {
        double a = i/32.0, b = 0.5-a;
        double v = zv_union(a,b,1);
        assert(v <= fmin(a,b));
        assert(fabs(zv_union(a,b,1e-12)-fmin(a,b))<1e-12);
        assert(zv_intersection(a,b,1) >= fmax(a,b));
        record(v);
    }
}

static void guards(void)
{
    zv_grid g;
    zv_spec s = spec(sphere);
    assert(!zv_build(NULL,s));
    s.pool = NULL;
    assert(!zv_build(&g,s));
    s.pool = pool;
    s.pages = (uint32_t *)(void *)&pool[1];
    assert(!zv_build(&g,s));
    s = spec(sphere);
    s.nx = SIZE_MAX;
    assert(!zv_build(&g,s));
    s = spec(sphere);
    s.capacity = SIZE_MAX;
    assert(!zv_build(&g,s));
    s.capacity = 1;
    assert(!zv_build(&g,s) && !g.spec.field);
    double bad = NAN;
    s = spec(constant);
    s.context = &bad;
    assert(!zv_build(&g,s));
    assert(isnan(zv_union(NAN,0,1)));
    assert(isnan(zv_sample(NULL,center)));
    assert(zv_build(&g,spec(sphere)));
    assert(isnan(zv_sample(&g,(zv_vec){NAN,0,0})));
    assert(isnan(zv_sample(&g,(zv_vec){64,0,0})));
    assert(isnan(zv_normal(&g,center,1).x));
    zv_ray ray = {{0,32,32},{1,0,0},0,63,1e-6,1};
    assert(isnan(zv_trace(&g,ray)));
    ray.direction.x = NAN;
    assert(isnan(zv_trace(&g,ray)));
    assert(isnan(zv_shadow(&g,ray,0)));
    assert(isnan(zv_ao(&g,center,center,1,0)));
}

int main(void)
{
    geometry();
    rays();
    blends();
    guards();
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
