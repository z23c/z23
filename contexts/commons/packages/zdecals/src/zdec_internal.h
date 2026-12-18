/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZDEC_INTERNAL_H
#define ZDEC_INTERNAL_H
#include "zdecals/zdecals.h"
#include <math.h>

typedef struct { double c[3]; } zd_vec;
typedef struct { zd_vec axis[3]; double h[3]; } zd_box;

static inline zd_vec zd_from(zdec_vec v)
{
    return (zd_vec){{v.x, v.y, v.z}};
}

static inline bool zd_finite(zdec_vec v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

static inline zd_vec zd_sub(zd_vec a, zd_vec b)
{
    for (int i = 0; i < 3; ++i) a.c[i] -= b.c[i];
    return a;
}

static inline double zd_dot(zd_vec a, zd_vec b)
{
    return a.c[0]*b.c[0] + a.c[1]*b.c[1] + a.c[2]*b.c[2];
}

static inline bool zd_unit(zd_vec *v)
{
    double length = sqrt(zd_dot(*v, *v));
    if (!(length > 0)) return false;
    for (int i = 0; i < 3; ++i) v->c[i] /= length;
    return true;
}

static inline bool zd_ready(const zdec_pool *p)
{
    return p && p->slots && p->cursor < p->cap && p->count <= p->cap;
}

zd_box zd_basis(const zdec_decal *d);
zd_vec zd_local(const zdec_decal *d, const zd_box *b, zdec_vec point);
zdec_hit zd_sample(const zdec_decal *d, const zd_box *b, zd_vec local,
                   zd_vec normal, uint64_t age);
#endif
