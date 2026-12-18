/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcuephys/zcuephys.h"
#include <math.h>
static const double gravity = 9.80665;
static const double ZC_CONTACT_EPS = 1e-10;
static inline zc_vec add(zc_vec a, zc_vec b) { return (zc_vec){a.x+b.x,a.y+b.y}; }
static inline zc_vec mul(zc_vec a, double k) { return (zc_vec){a.x*k,a.y*k}; }
static inline zc_vec sub(zc_vec a, zc_vec b) { return add(a,mul(b,-1)); }
static inline double dot(zc_vec a, zc_vec b) { return a.x*b.x+a.y*b.y; }
static inline double norm(zc_vec a) { return hypot(a.x,a.y); }
static inline zc_vec left(zc_vec a) { return (zc_vec){-a.y,a.x}; }
static inline zc_vec slip(const zc_ball *b, double r)
{
    return add(b->v,(zc_vec){-r*b->wy,r*b->wx});
}
bool zc_valid(const zc_table *t);
