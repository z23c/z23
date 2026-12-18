#ifndef ZM_INTERNAL_H
#define ZM_INTERNAL_H
#include "zmultibody/zmultibody.h"
#include <math.h>
typedef zm_vec V;
typedef zm_quat Q;
typedef zm_matrix M;
typedef zm_body Body;
typedef zm_joint Joint;
typedef zm_world World;
typedef zm_row Row;

static inline V add(V a, V b) { return (V){a.x + b.x, a.y + b.y, a.z + b.z}; }
static inline V mul(V a, double b) { return (V){a.x * b, a.y * b, a.z * b}; }
static inline V sub(V a, V b) { return add(a, mul(b, -1)); }
static inline double dot(V a, V b) { return a.x * b.x + a.y * b.y + a.z * b.z; }
static inline V cross(V a, V b) {
    return (V){a.y * b.z - a.z * b.y, a.z * b.x - a.x * b.z, a.x * b.y - a.y * b.x};
}
static inline V apply(M m, V v) { return (V){dot(m.x, v), dot(m.y, v), dot(m.z, v)}; }
static inline Q conjq(Q a) { return (Q){a.w, mul(a.v, -1)}; }
static inline Q product(Q a, Q b) {
    return (Q){a.w * b.w - dot(a.v, b.v), add(add(mul(a.v, b.w), mul(b.v, a.w)), cross(a.v, b.v))};
}
static inline V rotate(Q q, V a) { return add(a, mul(cross(q.v, add(mul(a, q.w), cross(q.v, a))), 2)); }
static inline double clamp(double x, double l, double h) { return fmax(l, fmin(h, x)); }
bool zm_valid(const World *w);
void zm_partition(World *w);
void zm_sleep(World *w);
void zm_build(World *w, Joint *j, bool split);
#endif
