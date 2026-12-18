// SPDX-License-Identifier: Apache-2.0
#ifndef ZGRM_INTERNAL_H
#define ZGRM_INTERNAL_H
#include <zgarment/zgarment.h>
#include <math.h>

typedef zgrm_vec vec;
static inline vec add(vec a, vec b)
{
    return (vec){a.x+b.x, a.y+b.y, a.z+b.z};
}
static inline vec sub(vec a, vec b)
{
    return (vec){a.x-b.x, a.y-b.y, a.z-b.z};
}
static inline vec scale(vec a, double s)
{
    return (vec){a.x*s, a.y*s, a.z*s};
}
static inline double dot(vec a, vec b)
{
    return a.x*b.x + a.y*b.y + a.z*b.z;
}
static inline vec cross(vec a, vec b)
{
    return (vec){a.y*b.z-a.z*b.y, a.z*b.x-a.x*b.z, a.x*b.y-a.y*b.x};
}
static inline double length(vec a)
{
    return sqrt(dot(a,a));
}
static inline vec mix(vec a, vec b, double t)
{
    return add(scale(a,1-t),scale(b,t));
}
void zgrm_solve(const zgrm_world *w, zgrm_work *s, double h);
bool zgrm_contacts(const zgrm_world *w, zgrm_work *s, unsigned step);
void zgrm_forces(const zgrm_world *w, zgrm_work *s, double t);
#endif
