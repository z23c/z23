/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZLG_INTERNAL_H
#define ZLG_INTERNAL_H
#include <float.h>
#include <math.h>
#include <zlightgrid/zlightgrid.h>

static inline bool positive(double v) { return v >= 1e-30 && v <= 1e30; }
static inline bool valid_vec(zlg_vec v) {
    return fabs(v.x) <= 1e30 && fabs(v.y) <= 1e30 && fabs(v.z) <= 1e30;
}
static inline zlg_vec sub(zlg_vec a, zlg_vec b) {
    return (zlg_vec){a.x - b.x, a.y - b.y, a.z - b.z};
}
static inline zlg_vec add(zlg_vec a, zlg_vec b) {
    return (zlg_vec){a.x + b.x, a.y + b.y, a.z + b.z};
}
static inline zlg_vec mul(zlg_vec a, double k) { return (zlg_vec){a.x * k, a.y * k, a.z * k}; }
static inline double dot(zlg_vec a, zlg_vec b) { return a.x * b.x + a.y * b.y + a.z * b.z; }
static inline double length(zlg_vec a) { return hypot(hypot(a.x, a.y), a.z); }
static inline double clamp(double x, double lo, double hi) { return fmin(hi, fmax(x, lo)); }
bool zlg_valid_light(const zlg_light *light);
#endif
