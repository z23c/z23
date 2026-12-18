/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZRR_INTERNAL_H
#define ZRR_INTERNAL_H
#include <math.h>
#include <zrigretarget/zrigretarget.h>

static inline bool valid(zrr_vec a) { return isfinite(a.x) && isfinite(a.y) && isfinite(a.z); }
static inline zrr_vec add(zrr_vec a, zrr_vec b) {
    return (zrr_vec){a.x + b.x, a.y + b.y, a.z + b.z};
}
static inline zrr_vec sub(zrr_vec a, zrr_vec b) {
    return (zrr_vec){a.x - b.x, a.y - b.y, a.z - b.z};
}
static inline zrr_vec scale(zrr_vec a, double k) { return (zrr_vec){a.x * k, a.y * k, a.z * k}; }
static inline double dot(zrr_vec a, zrr_vec b) { return a.x * b.x + a.y * b.y + a.z * b.z; }
static inline zrr_vec cross(zrr_vec a, zrr_vec b) {
    return (zrr_vec){a.y * b.z - a.z * b.y, a.z * b.x - a.x * b.z, a.x * b.y - a.y * b.x};
}
static inline double length(zrr_vec a) { return hypot(hypot(a.x, a.y), a.z); }
static inline bool unit(zrr_quat q) {
    return fabs(q.x * q.x + q.y * q.y + q.z * q.z + q.w * q.w - 1) < 1e-8;
}
static inline bool overlap(const void *a, size_t n, const void *b, size_t m) {
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y - x < n : x - y < m;
}
#endif
