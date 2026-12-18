/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zuvunwrap/zuvunwrap.h"
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>

enum { N = 128, M = 256 };
typedef struct {
    zuv_point p[N];
    zuv_triangle t[M];
    zuv_uv uv[N];
    zuv_metric metrics[M];
    zuv_vertex_work vertices[N];
    zuv_face_work faces[M];
    zuv_result result;
    size_t n, m;
} fixture;

static uint64_t digest = UINT64_C(14695981039346656037);

static void mix(double x)
{
    uint64_t value = (uint64_t)llround(x*1e7);
    for (int i = 0; i < 8; ++i) {
        digest = (digest ^ (uint8_t)value)*UINT64_C(1099511628211);
        value >>= 8;
    }
}

static void add(fixture *f, size_t a, size_t b, size_t c)
{
    assert(f->m < M);
    f->t[f->m++] = (zuv_triangle){{a,b,c}};
}

static zuv_status run(fixture *f, size_t a, size_t b)
{
    return zuv_unwrap(f->p,f->n,f->t,f->m,a,b,f->uv,f->vertices,N,
                      f->metrics,f->faces,M,&f->result);
}

static void check(const fixture *f, double bound)
{
    assert(f->result.flips == 0);
    for (size_t i = 0; i < f->n; ++i) {
        zuv_uv p = f->uv[i];
        assert(p.u >= 0 && p.u <= 1 && p.v >= 0 && p.v <= 1);
        mix(p.u);
        mix(p.v);
    }
    for (size_t i = 0; i < f->m; ++i) {
        zuv_metric d = f->metrics[i];
        assert(d.signed_area > 0 && fabs(d.ratio-1) < bound);
        assert(isfinite(d.stretch) && d.stretch > 0);
        mix(d.ratio);
        mix(d.signed_area);
        mix(d.stretch);
    }
}

static void grid(int folded)
{
    fixture f = {0};
    for (size_t j = 0; j <= 5; ++j) {
        for (size_t i = 0; i <= 5; ++i) {
            double x = i/5.0, y = j/5.0;
            size_t a = f.n++;
            f.p[a] = folded ? (zuv_point){fmin(x,0.6),y,fmax(0,x-0.6)}
                            : (zuv_point){3+0.6*x,2+y,-4+0.8*x};
            if (i && j) {
                add(&f,a-7,a-6,a);
                add(&f,a-7,a,a-1);
            }
        }
    }
    assert(run(&f,14,5) == ZUV_INVALID);
    if (folded) {
        assert(run(&f,SIZE_MAX,SIZE_MAX) == ZUV_OK);
        assert(f.result.a == 0 && f.result.b == 35);
        check(&f,1e-6);
    } else {
        assert(run(&f,0,5) == ZUV_OK);
        check(&f,1e-8);
        for (size_t i = 0; i < f.n; ++i) {
            assert(fabs(f.uv[i].u-(i%6)/5.0) < 1e-8);
            assert(fabs(f.uv[i].v-(i/6)/5.0) < 1e-8);
        }
        for (size_t i = 0; i < f.m; ++i)
            assert(fabs(f.metrics[i].stretch-1) < 1e-8);
    }
}

static void dome(void)
{
    enum { rings = 5, sides = 24 };
    fixture f = {.n=1, .p={{0,0,1}}};
    for (size_t r = 1; r <= rings; ++r) {
        double angle = 0.5*acos(-1.0)*r/rings;
        size_t start = f.n;
        for (size_t j = 0; j < sides; ++j) {
            double t = 2*acos(-1.0)*j/sides;
            f.p[f.n++] = (zuv_point){sin(angle)*cos(t),sin(angle)*sin(t),cos(angle)};
            size_t a = start+j, b = start+(j+1)%sides;
            if (r == 1) add(&f,0,a,b);
            else {
                add(&f,a-sides,a,b);
                add(&f,a-sides,b,b-sides);
            }
        }
    }
    assert(run(&f,SIZE_MAX,SIZE_MAX) == ZUV_OK);
    check(&f,0.5);
    /* Every other boundary point lies strictly left of each oriented edge.
       A simple boundary and positive face areas give a one-to-one disk. */
    for (size_t i = 0; i < sides; ++i) {
        const zuv_uv *ring = f.uv+f.n-sides;
        zuv_uv a = ring[i], b = ring[(i+1)%sides];
        for (size_t j = 0; j < sides; ++j) {
            if (j == i || j == (i+1)%sides) continue;
            assert((b.u-a.u)*(ring[j].v-a.v) > (b.v-a.v)*(ring[j].u-a.u));
        }
    }
}

static void guards(void)
{
    fixture f = {.n=3, .p={{0,0,0},{1,0,0},{0,1,0},{1,1,0},{2,1,0},{1,2,0}},
                 .uv={{0,0},{0,2},{1,0}}};
    add(&f,0,1,2);
    zuv_metric d;
    assert(zuv_measure(f.p,f.uv,&d) == ZUV_OK);
    assert(d.signed_area == -1 && d.ratio == 2);
    assert(fabs(d.stretch-sqrt(0.625)) < 1e-12);
    f.uv[1].v = 0;
    assert(zuv_measure(f.p,f.uv,&d) == ZUV_OK && isinf(d.ratio) && isinf(d.stretch));
    assert(run(&f,0,0) == ZUV_INVALID);
    assert(run(&f,3,1) == ZUV_INVALID);
    assert(run(&f,SIZE_MAX,1) == ZUV_INVALID);
    assert(zuv_unwrap(NULL,3,f.t,1,0,1,f.uv,f.vertices,N,f.metrics,f.faces,M,&f.result)
           == ZUV_INVALID);
    assert(zuv_unwrap(f.p,3,f.t,1,0,1,f.uv,f.vertices,2,f.metrics,f.faces,M,&f.result)
           == ZUV_INVALID);
    assert(zuv_unwrap(f.p,3,f.t,1,0,1,f.uv,f.vertices,N,f.metrics,f.faces,0,&f.result)
           == ZUV_INVALID);
    assert(zuv_unwrap(f.p,3,f.t,1,0,1,(void *)(f.p+1),f.vertices,N,f.metrics,f.faces,M,
                      &f.result) == ZUV_INVALID);
    f.p[2].y = NAN;
    assert(run(&f,0,1) == ZUV_GEOMETRY);
    f.p[2] = (zuv_point){2,0,0};
    assert(run(&f,0,1) == ZUV_GEOMETRY);
    f.p[2] = (zuv_point){0,1,0};
    add(&f,3,4,5);
    assert(run(&f,0,1) == ZUV_INVALID);
    f.n = 6;
    assert(run(&f,0,1) == ZUV_TOPOLOGY);
    f.n = 4;
    f.t[1] = (zuv_triangle){{0,1,3}};
    assert(run(&f,0,1) == ZUV_TOPOLOGY);
}

int main(void)
{
    grid(0);
    grid(1);
    dome();
    guards();
    printf("%016" PRIx64 "\n",digest);
    return 0;
}
