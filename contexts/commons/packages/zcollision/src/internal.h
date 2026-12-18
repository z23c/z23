/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCOL_INTERNAL_H
#define ZCOL_INTERNAL_H
#include "zcollision/zcollision.h"

#include <float.h>
#include <math.h>
#include <string.h>

static inline struct zcol_vec3 v3(float x, float y, float z) { return (struct zcol_vec3){x, y, z}; }
static inline struct zcol_vec3 vadd(struct zcol_vec3 a, struct zcol_vec3 b) { return v3(a.x + b.x, a.y + b.y, a.z + b.z); }
static inline struct zcol_vec3 vsub(struct zcol_vec3 a, struct zcol_vec3 b) { return v3(a.x - b.x, a.y - b.y, a.z - b.z); }
static inline struct zcol_vec3 vscale(struct zcol_vec3 a, float s) { return v3(a.x * s, a.y * s, a.z * s); }
static inline struct zcol_vec3 vneg(struct zcol_vec3 a) { return v3(-a.x, -a.y, -a.z); }
static inline float vdot(struct zcol_vec3 a, struct zcol_vec3 b) { return a.x * b.x + a.y * b.y + a.z * b.z; }
static inline struct zcol_vec3 vcross(struct zcol_vec3 a, struct zcol_vec3 b) {
    return v3(a.y * b.z - a.z * b.y, a.z * b.x - a.x * b.z, a.x * b.y - a.y * b.x);
}
static inline float vlen2(struct zcol_vec3 a) { return vdot(a, a); }
static inline int vfinite(struct zcol_vec3 a) { return isfinite(a.x) && isfinite(a.y) && isfinite(a.z); }
static inline int vunit(struct zcol_vec3 a, struct zcol_vec3* out) {
    float l2 = vlen2(a);
    if (!(l2 > 1e-20f) || !isfinite(l2)) return 0;
    *out = vscale(a, 1.f / sqrtf(l2));
    return 1;
}

/* Reject a double that cannot round to a finite float. Casting a value past
 * the overflow threshold is undefined, so the range test happens first.
 * Doubles in (FLT_MAX, FLT_MAX + 2^103) still round to FLT_MAX. */
static inline int narrow_f(double v, float* out) {
    double lim = (double)FLT_MAX + 0x1p103;
    if (!isfinite(v) || !(v < lim) || !(v > -lim)) return 0;
    *out = v > (double)FLT_MAX ? FLT_MAX : v < -(double)FLT_MAX ? -FLT_MAX : (float)v;
    return isfinite(*out) ? 1 : 0;
}

static inline float clampf(float v, float lo, float hi) {
    float x = v;
    if (x < lo) x = lo;
    if (x > hi) x = hi;
    return x;
}
static inline float vcomp(struct zcol_vec3 v, int i) { return i == 0 ? v.x : i == 1 ? v.y : v.z; }
static inline struct zcol_vec3 vsetc(struct zcol_vec3 v, int i, float s) {
    float* component = i == 0 ? &v.x : i == 1 ? &v.y : &v.z;
    *component = s;
    return v;
}
static inline void contact_zero(struct zcol_contact* out) {
    if (out) memset(out, 0, sizeof *out);
}
static inline void sweep_zero(struct zcol_sweep* out) {
    if (out) memset(out, 0, sizeof *out);
}
static inline int aabb_ok(struct zcol_aabb a) {
    return vfinite(a.min) && vfinite(a.max) && a.min.x < a.max.x && a.min.y < a.max.y && a.min.z < a.max.z;
}

/* Minimum move of A along one axis that clears B, kept in double so a
 * penetration past FLT_MAX does not reject a smaller finite axis. */
static inline int contact_fields(const struct zcol_contact* c) {
    return isfinite(c->depth) && vfinite(c->normal) && vfinite(c->point);
}

static inline int radius_ok(float r) { return isfinite(r) && r >= 0.f; }

static inline int obb_halves(const struct zcol_obb* o) {
    return vfinite(o->center) && vfinite(o->half_extents) && o->half_extents.x > 0.f &&
           o->half_extents.y > 0.f && o->half_extents.z > 0.f;
}

static inline int obb_frame(const struct zcol_obb* o) {
    int i;
    for (i = 0; i < 3; i++) {
        float l2;
        if (!vfinite(o->axes[i])) return 0;
        l2 = vlen2(o->axes[i]);
        if (l2 < 0.98f || l2 > 1.02f) return 0;
    }
    return fabsf(vdot(o->axes[0], o->axes[1])) <= 1e-3f &&
           fabsf(vdot(o->axes[0], o->axes[2])) <= 1e-3f && fabsf(vdot(o->axes[1], o->axes[2])) <= 1e-3f;
}

static inline int hull_finite(const struct zcol_hull* h) {
    uint32_t i;
    for (i = 0; i < h->count; i++) {
        if (!vfinite(h->verts[i])) return 0;
    }
    return 1;
}

static inline int hull_volume(const struct zcol_hull* h) {
    struct zcol_vec3 o = h->verts[0];
    uint32_t i, j, k;
    for (i = 1; i < h->count; i++) {
        double ax = (double)h->verts[i].x - (double)o.x;
        double ay = (double)h->verts[i].y - (double)o.y;
        double az = (double)h->verts[i].z - (double)o.z;
        for (j = i + 1; j < h->count; j++) {
            double bx = (double)h->verts[j].x - (double)o.x;
            double by = (double)h->verts[j].y - (double)o.y;
            double bz = (double)h->verts[j].z - (double)o.z;
            for (k = j + 1; k < h->count; k++) {
                double cx = (double)h->verts[k].x - (double)o.x;
                double cy = (double)h->verts[k].y - (double)o.y;
                double cz = (double)h->verts[k].z - (double)o.z;
                double l1 = sqrt(ax * ax + ay * ay + az * az);
                double l2 = sqrt(bx * bx + by * by + bz * bz);
                double l3 = sqrt(cx * cx + cy * cy + cz * cz);
                double det = ax * (by * cz - bz * cy) - ay * (bx * cz - bz * cx) + az * (bx * cy - by * cx);
                if (fabs(det) > 1e-9 * l1 * l2 * l3) return 1;
            }
        }
    }
    return 0;
}

static inline int hull_ok(const struct zcol_hull* h) {
    if (!h || !h->verts || h->count < 4) return 0;
    if (!hull_finite(h)) return 0;
    return hull_volume(h);
}

typedef struct zcol_vec3 Vec;
typedef struct zcol_obb Box;
static inline Vec offset(Vec p, Vec dir, float d) { return vadd(p, vscale(dir,d)); }
static inline Vec rotate(Vec p, Vec rotation) {
    float angle = sqrtf(vlen2(rotation));
    if (angle < 1e-7f) return vadd(p, vcross(rotation,p));
    Vec n = vscale(rotation,1/angle);
    Vec t = vcross(n,p);
    return offset(offset(p,t,sinf(angle)),vcross(n,t),1-cosf(angle));
}
void zcol_closest_seg(Vec, Vec, Vec, Vec, double[3], double[3], double *);
#endif
