/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZM_INTERNAL_H
#define ZM_INTERNAL_H
#include "zmeshcut/zmeshcut.h"
#include <math.h>
#include <stdint.h>

static inline zm_vec sub(zm_vec a, zm_vec b)
{
    return (zm_vec){a.x-b.x,a.y-b.y,a.z-b.z};
}

static inline zm_vec scale(zm_vec a, double t)
{
    return (zm_vec){a.x*t,a.y*t,a.z*t};
}

static inline double dot(zm_vec a, zm_vec b)
{
    return a.x*b.x+a.y*b.y+a.z*b.z;
}

static inline zm_vec cross(zm_vec a, zm_vec b)
{
    return (zm_vec){a.y*b.z-a.z*b.y,a.z*b.x-a.x*b.z,a.x*b.y-a.y*b.x};
}

static inline bool same(zm_vec a, zm_vec b)
{
    return a.x==b.x && a.y==b.y && a.z==b.z;
}

static inline bool valid(zm_vec a)
{
    return isfinite(a.x) && isfinite(a.y) && isfinite(a.z);
}

static inline bool vertex_ok(zm_vertex a)
{
    return valid(a.p) && valid(a.normal) && isfinite(a.u) && isfinite(a.v);
}

typedef struct { const void *p; size_t n, width; } span;

static inline bool separate(const span *s, size_t count)
{
    for (size_t i=0;i<count;i++) {
        uintptr_t a=(uintptr_t)s[i].p;
        if (!a || s[i].n>PTRDIFF_MAX/s[i].width) return false;
        size_t bytes=s[i].n*s[i].width;
        if (bytes>UINTPTR_MAX-a) return false;
        for (size_t j=0;j<i;j++) {
            uintptr_t b=(uintptr_t)s[j].p;
            if (a<b+s[j].n*s[j].width && b<a+bytes) return false;
        }
    }
    return true;
}

typedef struct {
    zm_mesh *pos, *neg;
    zm_edge *edges;
    size_t len, limit;
    zm_vec n, u, v;
} cut;

zm_status zm_close(cut *c);
#endif
