/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zgiddgi/zgiddgi.h"
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

static const double pi = 3.141592653589793;
static const zgi_vec zero = {0}, up = {0,1,0};
static zgi_probe p[8];
static zgi_grid g;
static zgi_ray rays[64];
static uint64_t digest = UINT64_C(14695981039346656037);

static void record(double value)
{
    uint64_t v = (uint64_t)llround(value*1e6);
    for (int i = 0; i < 8; ++i) {
        digest = (digest ^ (uint8_t)v)*UINT64_C(1099511628211);
        v >>= 8;
    }
}

static void fill(double l, double d)
{
    for (int i = 0; i < 64; ++i)
        rays[i] = (zgi_ray){{l,l/2,l/4},d,false};
}

static void uniform(void)
{
    assert(zgi_init(&g,p,8,2,2,2,zero,1));
    fill(3,2);
    for (size_t i = 0; i < 8; ++i) assert(zgi_update(&g,i,rays,64,0.97));
    for (int y = 0; y <= 32; ++y) {
        for (int x = 0; x <= 32; ++x) {
            zgi_vec n, d, e;
            zgi_uv uv;
            assert(zgi_decode((zgi_uv){x/32.,y/32.},&n));
            assert(zgi_encode(n,&uv) && zgi_decode(uv,&d));
            assert(fabs(d.x-n.x)+fabs(d.y-n.y)+fabs(d.z-n.z) < 1e-12);
            assert(zgi_sample(&g,(zgi_vec){0.3,0.6,0.7},n,&e));
            assert(fabs(e.x-3*pi) < 1e-10 && fabs(e.y-1.5*pi) < 1e-10);
            assert(fabs(e.z-0.75*pi) < 1e-10);
            record(e.x);
        }
    }
}

static void cosine_hemisphere(void)
{
    assert(zgi_init(&g,p,8,1,1,1,zero,1));
    fill(0,2);
    zgi_vec n, e;
    /* Align the lobe with a texel center to avoid interpolation error. */
    assert(zgi_decode((zgi_uv){3.5/6,3.5/6},&n));
    for (int i = 0; i < 64; ++i) {
        zgi_vec d;
        assert(zgi_decode((zgi_uv){(i%8+0.5)/8,(i/8+0.5)/8},&d));
        rays[i].radiance.x = fmax(0,n.x*d.x+n.y*d.y+n.z*d.z);
    }
    assert(zgi_update(&g,0,rays,64,0));
    assert(zgi_sample(&g,zero,n,&e));
    /* Integral of cos² over the hemisphere, allowing for 64-ray quadrature. */
    assert(fabs(e.x-2*pi/3) < 0.05);
    record(e.x);
    assert(zgi_sample(&g,zero,(zgi_vec){-n.x,-n.y,-n.z},&e));
    assert(fabs(e.x) < 1e-12);
}

static double room(bool wall)
{
    assert(zgi_init(&g,p,8,2,1,1,zero,1));
    for (int side = 0; side < 2; ++side) {
        fill(side ? 0 : 10,2);
        for (int i = 0; i < 64; ++i) {
            zgi_vec d;
            assert(zgi_decode((zgi_uv){(i%8+0.5)/8,(i/8+0.5)/8},&d));
            double face = side ? 0.55 : 0.45;
            if (wall && (face-side)*d.x > 0)
                rays[i].distance = fmin(2,(face-side)/d.x);
        }
        assert(zgi_update(&g,side,rays,64,0));
    }
    zgi_vec e;
    assert(zgi_sample(&g,(zgi_vec){0.7,0,0},up,&e));
    record(e.x);
    return e.x;
}

static void leak(void)
{
    double open = room(false);
    zgi_vec e, point = {0.7,0,0};
    assert(fabs(open-3*pi) < 1e-10);
    assert(zgi_sample(&g,point,(zgi_vec){-1,0,0},&e));
    assert(fabs(e.x-10*pi) < 1e-10);
    double closed = room(true);
    assert(closed < 0.05*open);
    fill(10,0.4);
    assert(zgi_update(&g,0,rays,64,0));
    fill(10,0.5);
    assert(zgi_update(&g,0,rays,64,0.5));
    assert(zgi_sample(&g,point,up,&e));
    double bound = 0.0025/(0.0025+0.25*0.25);
    assert(fabs(e.x-10*pi*0.3*bound/(0.7+0.3*bound)) < 1e-10);
    record(e.x);
}

static void relocate(void)
{
    assert(zgi_init(&g,p,8,1,1,1,zero,1));
    fill(0,1);
    for (int i = 0; i < 64; ++i) rays[i].backface = true;
    assert(zgi_update(&g,0,rays,64,0));
    assert(p[0].state == ZGI_INSIDE);
    fill(4,1);
    for (int i = 0; i < 15; ++i) rays[i].backface = true;
    assert(zgi_update(&g,0,rays,64,0));
    assert(p[0].state == ZGI_INSIDE && !p[0].ready);
    zgi_vec e;
    assert(zgi_sample(&g,zero,up,&e));
    assert(e.x == 0 && e.y == 0 && e.z == 0);
    rays[15].backface = true;
    rays[0].distance = 0.2;
    assert(zgi_update(&g,0,rays,64,0));
    assert(p[0].state == ZGI_ACTIVE);
    zgi_vec v;
    assert(zgi_position(&g,0,&v));
    double radius = sqrt(v.x*v.x+v.y*v.y+v.z*v.z);
    assert(radius > 0.2 && radius < 0.23 && !p[0].ready);
    record(radius);
    fill(2,3);
    assert(zgi_update(&g,0,rays,64,0.9));
    assert(p[0].state == ZGI_ASLEEP && p[0].ready);
    fill(4,1);
    assert(zgi_update(&g,0,rays,64,0.75));
    assert(p[0].state == ZGI_ACTIVE);
    assert(fabs(p[0].irradiance[1][1].x-2.5*pi) < 1e-10);

    for (int i = 0; i < 16; ++i) rays[i].backface = true;
    assert(zgi_update(&g,0,rays,64,0));
    assert(p[0].state == ZGI_INSIDE && !p[0].ready);
    fill(1,1);
    assert(zgi_update(&g,0,rays,64,0.9));
    assert(p[0].state == ZGI_ACTIVE && p[0].ready);
    assert(fabs(p[0].irradiance[1][1].x-pi) < 1e-10);
}

static void same(zgi_vec a, zgi_vec b)
{
    assert(a.x == b.x && a.y == b.y && a.z == b.z);
    record(a.x);
}

static void border(void)
{
    fill(1,2);
    for (int i = 0; i < 64; ++i) rays[i].radiance.x = i;
    assert(zgi_update(&g,0,rays,64,0));
    zgi_vec (*a)[8] = p[0].irradiance;
    assert(a[1][1].x != a[6][6].x);
    for (int i = 1; i <= 6; ++i) {
        same(a[0][i],a[1][7-i]);
        same(a[7][i],a[6][7-i]);
        same(a[i][0],a[7-i][1]);
        same(a[i][7],a[7-i][6]);
    }
    same(a[0][0],a[6][6]);
    same(a[7][0],a[1][6]);
    same(a[0][7],a[6][1]);
    same(a[7][7],a[1][1]);
}

static void bounces(void)
{
    assert(zgi_init(&g,p,8,1,1,1,zero,1));
    zgi_vec r, e;
    for (int i = 0; i < 40; ++i) {
        assert(zgi_feedback(&g,zero,up,(zgi_vec){1,0,0},0.5,&r));
        fill(r.x,2);
        assert(zgi_update(&g,0,rays,64,0));
    }
    assert(zgi_sample(&g,zero,up,&e));
    assert(fabs(e.x-2*pi) < 1e-10);
    record(e.x);
}

static void guards(void)
{
    zgi_vec out;
    assert(!zgi_init(NULL,p,8,1,1,1,zero,1));
    assert(!zgi_init(&g,NULL,8,1,1,1,zero,1));
    assert(!zgi_init(&g,p,SIZE_MAX,SIZE_MAX,2,2,zero,1));
    assert(!zgi_init(&g,p,SIZE_MAX,SIZE_MAX,1,1,zero,1));
    assert(!zgi_init(&g,p,7,2,2,2,zero,1));
    assert(!zgi_init((zgi_grid *)(void *)p,p,8,1,1,1,zero,1));
    assert(!zgi_sample(&g,zero,up,&p[0].offset));
    assert(!zgi_sample(&g,zero,zero,&out));
    assert(!zgi_sample(&g,zero,up,NULL));
    assert(!zgi_sample(&g,(zgi_vec){NAN,0,0},up,&out));
    assert(!zgi_update(&g,0,NULL,64,0));
    assert(!zgi_update(&g,0,(const zgi_ray *)(const void *)p,64,0));
    assert(!zgi_update(&g,0,rays,63,0));
    assert(!zgi_update(&g,0,rays,64,NAN));
    rays[63].distance = INFINITY;
    assert(!zgi_update(&g,0,rays,64,0));
    rays[63].distance = 1;
    rays[63].radiance.y = NAN;
    assert(!zgi_update(&g,0,rays,64,0));
}

int main(void)
{
    uniform();
    cosine_hemisphere();
    leak();
    relocate();
    border();
    bounces();
    guards();
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
