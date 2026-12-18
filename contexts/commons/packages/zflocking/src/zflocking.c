/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <string.h>

unsigned zflocking_value(unsigned x)
{
    return x;
}

bool zf_valid(zf_vec a)
{
    return fabs(a.x)<=1e6 && fabs(a.y)<=1e6 && fabs(a.z)<=1e6;
}

bool zf_disjoint(const void *a, size_t n, const void *b, size_t m)
{
    if (!n || !m) return true;
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    if (n > UINTPTR_MAX-x || m > UINTPTR_MAX-y) return false;
    return x+n <= y || y+m <= x;
}

static bool positive(double x)
{
    return x >= 1e-6 && x <= 1e6;
}

static bool valid_agent(zf_agent a)
{
    return zf_valid(a.position) && zf_valid(a.velocity) && zf_valid(a.goal)
        && zf_valid(a.offset) && positive(a.radius);
}

bool zf_ready(zf_workspace *w, zf_agent *a, size_t n, zf_motion m)
{
    if (!w || n > ZF_MAX || (n && !a)) return false;
    if (!zf_disjoint(w,sizeof *w,a,n*sizeof *a)) return false;
    if (!positive(m.dt) || !positive(m.speed) || !positive(m.horizon)
        || !positive(m.response) || m.horizon < m.dt) return false;
    if (!(m.bias >= 0 && m.bias <= 1)) return false;
    for (size_t i=0; i<n; ++i)
        if (!valid_agent(a[i])) return false;
    return true;
}

bool zf_apply(zf_workspace *w, zf_agent *a, size_t n, double dt)
{
    for (size_t i=0; i<n; ++i) {
        zf_vec v = w->next[i].velocity;
        zf_vec p = add(a[i].position,mul(v,dt));
        if (!zf_valid(v) || !zf_valid(p)) return false;
        w->next[i] = a[i];
        w->next[i].position = p;
        w->next[i].velocity = v;
    }
    if (n) memcpy(a,w->next,n*sizeof *a);
    return true;
}

static unsigned bucket(int x, int y, int z)
{
    return ((unsigned)x*73856093u ^ (unsigned)y*19349663u ^
            (unsigned)z*83492791u) % ZF_BUCKETS;
}

static bool grid(zf_workspace *w, const zf_agent *a, size_t n, double range)
{
    for (int i=0; i<ZF_BUCKETS; ++i) w->head[i] = -1;
    for (size_t i=0; i<n; ++i) {
        zf_vec p = a[i].position;
        double xyz[] = {p.x,p.y,p.z};
        int *c = w->cell[i];
        for (int k=0; k<3; ++k) {
            double q = floor(xyz[k]/range);
            if (fabs(q) > 1e9) return false;
            c[k] = (int)q;
        }
        unsigned h = bucket(c[0],c[1],c[2]);
        w->link[i] = w->head[h];
        w->head[h] = (int)i;
    }
    return true;
}

typedef struct {
    zf_vec separation, alignment, cohesion;
    int count;
} neighborhood;

static void visit(neighborhood *s, const zf_agent *a, size_t i, size_t j, zf_flock f)
{
    zf_vec p = sub(a[j].position,a[i].position), v = a[i].velocity;
    double d = length(p);
    if (d > f.range || dot(v,p) < f.view_cos*length(v)*d) return;
    zf_vec dir = unit(p,(zf_vec){i<j ? 1 : -1,0,0});
    s->separation = sub(s->separation,mul(dir,1/fmax(d*d,1e-12)));
    s->alignment = add(s->alignment,sub(a[j].velocity,v));
    s->cohesion = add(s->cohesion,p);
    ++s->count;
}

static neighborhood nearby(const zf_workspace *w, const zf_agent *a, size_t i, zf_flock f)
{
    const int *c = w->cell[i];
    neighborhood s = {0};
    for (int x=c[0]-1; x<=c[0]+1; ++x)
    for (int y=c[1]-1; y<=c[1]+1; ++y)
    for (int z=c[2]-1; z<=c[2]+1; ++z) {
        for (int j=w->head[bucket(x,y,z)]; j>=0; j=w->link[j]) {
            const int *q = w->cell[j];
            if ((size_t)j != i && q[0]==x && q[1]==y && q[2]==z)
                visit(&s,a,i,(size_t)j,f);
        }
    }
    return s;
}

static double wall(double x, double low, double high, double margin)
{
    margin = fmin(margin,(high-low)*0.5);
    return fmax(0,low+margin-x)-fmax(0,x-high+margin);
}

static zf_vec accelerate(zf_agent a, neighborhood s, zf_flock f)
{
    zf_vec p = a.position;
    zf_vec inward = {wall(p.x,f.low.x,f.high.x,f.range),
                     wall(p.y,f.low.y,f.high.y,f.range),
                     wall(p.z,f.low.z,f.high.z,f.range)};
    zf_vec force = mul(inward,f.containment);
    if (s.count) {
        force = add(force,mul(s.separation,f.separation));
        force = add(force,mul(s.alignment,f.alignment/s.count));
        force = add(force,mul(s.cohesion,f.cohesion/s.count));
    }
    return limit(force,f.acceleration);
}

static bool valid_flock(zf_flock f)
{
    if (!positive(f.range) || !positive(f.acceleration) || !(fabs(f.view_cos)<=1))
        return false;
    if (!zf_valid(f.low) || !zf_valid(f.high)) return false;
    if (f.low.x>=f.high.x || f.low.y>=f.high.y || f.low.z>=f.high.z) return false;
    double gains[] = {f.separation,f.alignment,f.cohesion,f.containment};
    for (int i=0; i<4; ++i)
        if (!(gains[i]>=0 && gains[i]<=1e6)) return false;
    return true;
}

bool zf_boids(zf_workspace *w, zf_agent *a, size_t n, zf_motion m, zf_flock f)
{
    if (!zf_ready(w,a,n,m) || !valid_flock(f) || !grid(w,a,n,f.range)) return false;
    w->fallbacks = 0;
    for (size_t i=0; i<n; ++i) {
        zf_vec dv = mul(accelerate(a[i],nearby(w,a,i,f),f),m.dt);
        w->next[i].velocity = limit(add(a[i].velocity,dv),m.speed);
    }
    return zf_apply(w,a,n,m.dt);
}

uint64_t zf_digest(uint64_t seed, const zf_agent *a, size_t n)
{
    if (n > ZF_MAX || (n && !a)) return 0;
    seed = (seed ^ n)*UINT64_C(1099511628211);
    for (size_t i=0; i<n; ++i) {
        if (!valid_agent(a[i])) return 0;
        zf_vec p = a[i].position, v = a[i].velocity;
        double fields[] = {p.x,p.y,p.z,v.x,v.y,v.z};
        for (int j=0; j<6; ++j) {
            uint64_t x = (uint64_t)(int64_t)round(fields[j]*1e6);
            for (int k=0; k<8; ++k) {
                seed = (seed ^ (x & 255))*UINT64_C(1099511628211);
                x >>= 8;
            }
        }
    }
    return seed;
}
