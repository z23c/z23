/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include <float.h>
#include <math.h>

static const zn_mat eye = {{{1,0,0},{0,1,0},{0,0,1}}};

static zn_vec add(zn_vec a, zn_vec b)
{
    return (zn_vec){a.x+b.x, a.y+b.y, a.z+b.z};
}

static zn_vec scale(zn_vec a, double s)
{
    return (zn_vec){a.x*s, a.y*s, a.z*s};
}

static double dot(zn_vec a, zn_vec b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}

static zn_vec cross(zn_vec a, zn_vec b)
{
    return (zn_vec){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}

static zn_vec apply(zn_mat a, zn_vec b)
{
    return add(add(scale(a.c[0],b.x), scale(a.c[1],b.y)), scale(a.c[2],b.z));
}

static zn_mat transpose(zn_mat a)
{
    zn_vec x=a.c[0], y=a.c[1], z=a.c[2];
    return (zn_mat){{{x.x,y.x,z.x},{x.y,y.y,z.y},{x.z,y.z,z.z}}};
}

static zn_mat product(zn_mat a, zn_mat b)
{
    for (int i=0; i<3; ++i) b.c[i]=apply(a,b.c[i]);
    return b;
}

static zn_mat cof(zn_mat a)
{
    zn_vec x=a.c[0], y=a.c[1], z=a.c[2];
    return (zn_mat){{cross(y,z),cross(z,x),cross(x,y)}};
}

static double det(zn_mat a)
{
    return dot(a.c[0],cof(a).c[0]);
}

static double norm2(zn_mat a)
{
    double s=0;
    for (int i=0; i<3; ++i) s+=dot(a.c[i],a.c[i]);
    return s;
}

static bool valid(zn_vec v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

static bool finite_matrix(zn_mat a)
{
    return valid(a.c[0]) && valid(a.c[1]) && valid(a.c[2]);
}
