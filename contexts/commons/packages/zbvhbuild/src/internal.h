/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZB_INTERNAL_H
#define ZB_INTERNAL_H
#include "zbvhbuild/zbvhbuild.h"
#include <math.h>

enum { ZB_STACK = 64 };

static inline bool valid_vec(zb_vec p)
{
    for (int i = 0; i < 3; ++i)
        if (!(fabs(p.x[i]) <= 1e50)) return false;
    return true;
}

static inline bool valid_tri(zb_tri t)
{
    return valid_vec(t.a) && valid_vec(t.b) && valid_vec(t.c);
}

static inline zb_vec sub(zb_vec a, zb_vec b)
{
    for (int i = 0; i < 3; ++i) a.x[i] -= b.x[i];
    return a;
}

static inline zb_vec cross(zb_vec a, zb_vec b)
{
    return (zb_vec){{a.x[1]*b.x[2] - a.x[2]*b.x[1],
                     a.x[2]*b.x[0] - a.x[0]*b.x[2],
                     a.x[0]*b.x[1] - a.x[1]*b.x[0]}};
}

static inline bool ready(const zb_tree *t)
{
    return t && t->used && t->nodes && t->ids && t->tris && t->size;
}
#endif
