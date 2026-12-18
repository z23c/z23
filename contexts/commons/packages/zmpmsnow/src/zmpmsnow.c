/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmpmsnow/zmpmsnow.h"
#include <stdint.h>
#include <string.h>
#include "material.h"

zmp_config zmp_defaults(int dim, int side, zmp_material material)
{
    return (zmp_config){.dim=dim, .side=side, .material=material,
        .wall=ZMP_SEPARATE, .dt=0.005, .gravity={0,-9.81,0},
        .mu=400, .lambda=600, .theta_c=0.025, .theta_s=0.0075,
        .xi=10, .friction=0.6, .cohesion=0.015};
}

zmp_particle zmp_rest(void)
{
    return (zmp_particle){.mass=1, .volume=1, .jp=1, .f={{1},{0,1},{0,0,1}}};
}

static bool positive(double x)
{
    return x > 0 && isfinite(x);
}

static bool parameters(const zmp_config *q)
{
    return positive(q->mu) && positive(q->dt) && q->theta_c < 1
        && q->friction < 1.5707963267948966;
}

static bool valid(const zmp_config *q)
{
    if (!q || (q->dim != 2 && q->dim != 3) || q->side < 7) return false;
    if ((unsigned)q->material > ZMP_MUD || (unsigned)q->wall > ZMP_SEPARATE)
        return false;
    const double values[] = {q->lambda,q->theta_c,q->theta_s,q->xi,
                             q->friction,q->cohesion};
    for (size_t i = 0; i < sizeof values / sizeof *values; ++i)
        if (!(values[i] >= 0 && isfinite(values[i]))) return false;
    for (int i = 0; i < q->dim; ++i)
        if (!isfinite(q->gravity[i])) return false;
    return parameters(q);
}

double zmp_hardening(const zmp_config *q, double jp)
{
    if (!valid(q) || !positive(jp)) return NAN;
    return q->material == ZMP_SNOW ? exp(q->xi*(1-jp)) : 1;
}

static bool disjoint(const void *a, size_t n, const void *b, size_t m)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    if (x > UINTPTR_MAX-n || y > UINTPTR_MAX-m) return false;
    return x+n <= y || y+m <= x;
}

static bool particle_ok(const zmp_config *q, const zmp_particle *p)
{
    if (!positive(p->mass) || !positive(p->volume) || !positive(p->jp)) return false;
    for (int i = 0; i < q->dim; ++i) {
        if (!isfinite(p->x[i]) || !isfinite(p->v[i])) return false;
        for (int j = 0; j < q->dim; ++j)
            if (!isfinite(p->f[i][j]) || !isfinite(p->c[i][j])) return false;
    }
    return true;
}

bool zmp_project(const zmp_config *q, zmp_particle *p)
{
    if (!p || !disjoint(q,sizeof *q,p,sizeof *p) || !valid(q)) return false;
    if (!particle_ok(q,p)) return false;
    zmp_particle next = *p;
    if (!project(q,&next) || !particle_ok(q,&next)) return false;
    *p = next;
    return true;
}

static bool inside(const zmp_config *q, const zmp_particle *p)
{
    for (int i = 0; i < q->dim; ++i)
        if (!(p->x[i] >= 1 && p->x[i] <= q->side-2)) return false;
    return true;
}

typedef struct {
    int base[3];
    double w[3][3];
} stencil;

static stencil weights(int d, const double x[3])
{
    stencil a = {0};
    for (int i = 0; i < d; ++i) {
        a.base[i] = (int)(x[i]-0.5);
        double t = x[i]-a.base[i]-1;
        a.w[i][0] = 0.5*(0.5-t)*(0.5-t);
        a.w[i][1] = 0.75-t*t;
        a.w[i][2] = 0.5*(0.5+t)*(0.5+t);
    }
    return a;
}

static void transfer(const zmp_config *q, zmp_particle *p, zmp_node *g,
                     const zmp_matrix affine)
{
    stencil a = weights(q->dim,p->x);
    int n = q->dim == 2 ? 9 : 27;
    for (int k = 0; k < n; ++k) {
        size_t index = 0, stride = 1;
        double w = 1, r[3];
        int digits = k;
        for (int i = 0; i < q->dim; ++i) {
            int b = digits % 3;
            digits /= 3;
            int pos = a.base[i]+b;
            index += stride*(size_t)pos;
            stride *= (size_t)q->side;
            w *= a.w[i][b];
            r[i] = pos-p->x[i];
        }
        zmp_node *node = &g[index];
        if (affine) node->mass += w*p->mass;
        for (int i = 0; i < q->dim; ++i) {
            if (affine) {
                double mv = p->mass*p->v[i];
                for (int j = 0; j < q->dim; ++j) mv += affine[i][j]*r[j];
                node->v[i] += w*mv;
            } else {
                double v = w*node->v[i];
                p->v[i] += v;
                for (int j = 0; j < q->dim; ++j) p->c[i][j] += 4*v*r[j];
            }
        }
    }
}

static bool scatter(const zmp_config *q, zmp_particle *p, zmp_node *g)
{
    zmp_matrix a = {0};
    if (!stress(q,p,a)) return false;
    for (int i = 0; i < q->dim; ++i)
        for (int j = 0; j < q->dim; ++j) {
            a[i][j] = p->mass*p->c[i][j] - 4*q->dt*p->volume*a[i][j];
            if (!isfinite(a[i][j])) return false;
        }
    transfer(q,p,g,a);
    return true;
}

static bool update(const zmp_config *q, zmp_node *node, size_t index)
{
    if (!positive(node->mass)) return false;
    bool stick = false;
    for (int i = 0; i < q->dim; ++i) {
        int x = (int)(index % (size_t)q->side);
        index /= (size_t)q->side;
        double v = node->v[i]/node->mass + q->dt*q->gravity[i];
        if (!isfinite(v)) return false;
        int normal = x <= 2 ? 1 : x >= q->side-3 ? -1 : 0;
        if (normal) {
            stick = q->wall == ZMP_STICKY;
            if (q->wall == ZMP_SLIP || normal*v < 0) v = 0;
        }
        node->v[i] = v;
    }
    if (stick) memset(node->v,0,sizeof node->v);
    return true;
}

static bool gather(const zmp_config *q, zmp_particle *p, zmp_node *g)
{
    zmp_particle a = *p;
    memset(a.v,0,sizeof a.v);
    memset(a.c,0,sizeof a.c);
    transfer(q,&a,g,NULL);
    for (int i = 0; i < q->dim; ++i) {
        a.x[i] += q->dt*a.v[i];
        for (int j = 0; j < q->dim; ++j)
            for (int k = 0; k < q->dim; ++k)
                a.f[i][j] += q->dt*a.c[i][k]*p->f[k][j];
    }
    if (!inside(q,&a) || !zmp_project(q,&a)) return false;
    *p = a;
    return true;
}

static bool arenas(const zmp_config *q, zmp_particle *p, size_t count,
              zmp_node *g, size_t capacity)
{
    if (!p || !g || !count || count > SIZE_MAX/sizeof *p) return false;
    if (capacity > SIZE_MAX/sizeof *g) return false;
    size_t np = count*sizeof *p, ng = capacity*sizeof *g;
    if (!disjoint(q,sizeof *q,p,np) || !disjoint(q,sizeof *q,g,ng)
        || !disjoint(p,np,g,ng) || !valid(q)) return false;
    return true;
}

bool zmp_step(const zmp_config *q, zmp_particle *p, size_t count,
              zmp_node *g, size_t capacity)
{
    if (!arenas(q,p,count,g,capacity)) return false;
    size_t n = 1;
    for (int i = 0; i < q->dim; ++i) {
        if (n > capacity/(size_t)q->side) return false;
        n *= (size_t)q->side;
    }
    for (size_t i = 0; i < count; ++i)
        if (!particle_ok(q,p+i) || !inside(q,p+i)) return false;
    memset(g,0,n*sizeof *g);
    for (size_t i = 0; i < count; ++i)
        if (!scatter(q,p+i,g)) return false;
    for (size_t i = 0; i < n; ++i)
        if (g[i].mass != 0 && !update(q,g+i,i)) return false;
    for (size_t i = 0; i < count; ++i)
        if (!gather(q,p+i,g)) return false;
    return true;
}
