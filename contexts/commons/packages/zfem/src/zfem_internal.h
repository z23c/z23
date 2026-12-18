// SPDX-License-Identifier: Apache-2.0
#ifndef ZFEM_INTERNAL_H
#define ZFEM_INTERNAL_H
#include "zfem/zfem.h"
#include <math.h>

typedef zfem_vec vec;
typedef zfem_mat mat;
typedef struct { double mu, lambda; } moduli;

static inline vec add(vec a, vec b)
{
    return (vec){a.x+b.x, a.y+b.y, a.z+b.z};
}

static inline vec scale(vec a, double s)
{
    return (vec){a.x*s, a.y*s, a.z*s};
}

static inline vec sub(vec a, vec b)
{
    return add(a, scale(b, -1));
}

static inline double dot(vec a, vec b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}

static inline vec cross(vec a, vec b)
{
    return (vec){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}

static inline bool valid(vec a)
{
    return isfinite(a.x) && isfinite(a.y) && isfinite(a.z);
}

static inline vec mul(mat a, vec b)
{
    return add(add(scale(a.col[0], b.x), scale(a.col[1], b.y)), scale(a.col[2], b.z));
}

bool fem_moduli(zfem_material m, moduli *out);
mat fem_gradient(const zfem_tet *t, const vec x[4]);
mat fem_cofactor(mat a);
double fem_norm2(mat a);
void fem_nodal(const zfem_tet *t, mat derivative, double factor, vec g[4]);
bool fem_project(const zfem_tet *t, const zfem_node *nodes, zfem_work *w,
                 zfem_pair *pair, moduli k, double dt);
#endif
