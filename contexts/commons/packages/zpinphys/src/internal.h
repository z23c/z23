/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZP_INTERNAL_H
#define ZP_INTERNAL_H
#include "zpinphys/zpinphys.h"
#include <math.h>
typedef zp_vec vec;
typedef zp_body body;
static inline vec add(vec a, vec b) { return (vec){a.x+b.x,a.y+b.y,a.z+b.z}; }
static inline vec mul(vec a, double s) { return (vec){a.x*s,a.y*s,a.z*s}; }
static inline vec sub(vec a, vec b) { return add(a,mul(b,-1)); }
static inline double dot(vec a, vec b) { return a.x*b.x+a.y*b.y+a.z*b.z; }
static inline double norm(vec a) { return sqrt(dot(a,a)); }
static inline vec cross(vec a, vec b)
{
    return (vec){a.y*b.z-a.z*b.y,a.z*b.x-a.x*b.z,a.x*b.y-a.y*b.x};
}
static inline vec inverse(const body *b, vec l)
{
    return add(mul(l,1/b->transverse),
               mul(b->axis,dot(l,b->axis)*(1/b->axial-1/b->transverse)));
}
static inline vec omega(const body *b) { return inverse(b,b->angular_momentum); }
static inline void kick(body *b, vec arm, vec j)
{
    b->velocity=add(b->velocity,mul(j,1/b->mass));
    b->angular_momentum=add(b->angular_momentum,cross(arm,j));
}
#define BALL_RADIUS .108
#define WALL .61
vec zp_rotate(vec x, vec n, double angle);
bool zp_rock(body *b, const body *old, zp_solid p, double h);
bool zp_contacts(zp_deck *d, double h);
void zp_drift(body *b, double h);
double zp_floor(const body *b, double cm);
#endif
