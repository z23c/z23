/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZB_INTERNAL_H
#define ZB_INTERNAL_H
#include "zbowllane/zbowllane.h"
#include <math.h>
typedef zb_vec V;
typedef zb_mat M;
typedef struct {
    V p, v, momentum, w;
    M rotation, inverse;
    double mass;
} Body;
#define PI 3.14159265358979323846
#define IDENTITY ((M){{{1,0,0},{0,1,0},{0,0,1}}})
#define UP ((V){0,0,1})
static inline V add(V a,V b) { return (V){a.x+b.x,a.y+b.y,a.z+b.z}; }
static inline V mul(V a,double s) { return (V){a.x*s,a.y*s,a.z*s}; }
static inline V sub(V a,V b) { return add(a,mul(b,-1)); }
static inline double dot(V a,V b) { return a.x*b.x+a.y*b.y+a.z*b.z; }
static inline V cross(V a,V b)
{
    return (V){a.y*b.z-a.z*b.y,a.z*b.x-a.x*b.z,a.x*b.y-a.y*b.x};
}
static inline double norm(V a) { return sqrt(dot(a,a)); }
static inline V unit(V a) { return norm(a)>1e-14 ? mul(a,1/norm(a)) : (V){0}; }
static inline V row(M m,int i) { return (V){m.a[i][0],m.a[i][1],m.a[i][2]}; }
static inline V apply(M m,V a)
{
    return (V){dot(row(m,0),a),dot(row(m,1),a),dot(row(m,2),a)};
}
static inline V transpose(M m,V a)
{
    return add(add(mul(row(m,0),a.x),mul(row(m,1),a.y)),mul(row(m,2),a.z));
}
static inline V spin(const Body *b,V l)
{
    return apply(b->rotation,apply(b->inverse,transpose(b->rotation,l)));
}
static inline V speed(const Body *b,V r) { return add(b->v,cross(b->w,r)); }
static inline void push(Body *b,V r,V j)
{
    b->v=add(b->v,mul(j,1/b->mass));
    b->momentum=add(b->momentum,cross(r,j));
    b->w=spin(b,b->momentum);
}
static inline V response(const Body *b,V r,V n)
{
    return add(mul(n,1/b->mass),cross(spin(b,cross(r,n)),r));
}
bool zb_inverse(M m,M *out);
void zb_move(Body *b,double dt);
void zb_rack(Body *ball,const zb_ball *model,zb_result *out);
#endif
