/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include <float.h>
#include <math.h>

static const ze_mat eye = {{{1,0,0},{0,1,0},{0,0,1}}};

static inline ze_vec add(ze_vec a, ze_vec b)
{
    return (ze_vec){a.x+b.x, a.y+b.y, a.z+b.z};
}

static inline ze_vec scale(ze_vec a, double s)
{
    return (ze_vec){a.x*s, a.y*s, a.z*s};
}

static inline double dot(ze_vec a, ze_vec b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}

static inline ze_vec cross(ze_vec a, ze_vec b)
{
    return (ze_vec){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}

static inline ze_vec apply(ze_mat a, ze_vec b)
{
    return add(add(scale(a.c[0],b.x), scale(a.c[1],b.y)), scale(a.c[2],b.z));
}

static inline ze_mat transpose(ze_mat a)
{
    ze_vec x=a.c[0], y=a.c[1], z=a.c[2];
    return (ze_mat){{{x.x,y.x,z.x},{x.y,y.y,z.y},{x.z,y.z,z.z}}};
}

static inline ze_mat product(ze_mat a, ze_mat b)
{
    for (int i=0; i<3; ++i) b.c[i]=apply(a,b.c[i]);
    return b;
}

static inline ze_mat cof(ze_mat a)
{
    ze_vec x=a.c[0], y=a.c[1], z=a.c[2];
    return (ze_mat){{cross(y,z),cross(z,x),cross(x,y)}};
}

static inline double det(ze_mat a)
{
    return dot(a.c[0],cof(a).c[0]);
}


static inline bool valid(ze_vec v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

static inline bool finite_matrix(ze_mat a)
{
    return valid(a.c[0]) && valid(a.c[1]) && valid(a.c[2]);
}
