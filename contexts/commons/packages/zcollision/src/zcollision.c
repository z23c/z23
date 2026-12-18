/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "internal.h"
static int axis_pen(float amin, float amax, float bmin, float bmax, double* pen, float* sign) {
    double push_pos = (double)bmax - (double)amin;
    double push_neg = (double)amax - (double)bmin;
    if (!(push_pos >= 0.0) || !(push_neg >= 0.0)) return 0;
    if (push_pos < push_neg) {
        *pen = push_pos;
        *sign = 1.f;
    } else {
        *pen = push_neg;
        *sign = push_neg < push_pos ? -1.f : 1.f;
    }
    return 1;
}

/* lo + 0.5*(hi-lo) stays finite when lo and hi are opposite ends of the
 * float range. 0.5*(lo+hi) overflows that sum. */
static int overlap_mid(float amin, float amax, float bmin, float bmax, float* mid) {
    double alo = (double)amin, ahi = (double)amax, blo = (double)bmin, bhi = (double)bmax;
    double lo = alo > blo ? alo : blo;
    double hi = ahi < bhi ? ahi : bhi;
    return narrow_f(lo + 0.5 * (hi - lo), mid);
}

static int aabb_fill(struct zcol_contact* out, int axis, float depth, float sign, struct zcol_aabb a,
                     struct zcol_aabb b) {
    float mx, my, mz;
    if (!overlap_mid(a.min.x, a.max.x, b.min.x, b.max.x, &mx)) return 0;
    if (!overlap_mid(a.min.y, a.max.y, b.min.y, b.max.y, &my)) return 0;
    if (!overlap_mid(a.min.z, a.max.z, b.min.z, b.max.z, &mz)) return 0;
    out->hit = true;
    out->depth = depth;
    out->normal = vsetc(v3(0.f, 0.f, 0.f), axis, sign);
    out->point = v3(mx, my, mz);
    out->point = vsetc(out->point, axis, vcomp(sign < 0.f ? b.min : b.max, axis));
    return 1;
}

bool zcol_aabb_test(struct zcol_aabb a, struct zcol_aabb b, struct zcol_contact* out) {
    double pen[3];
    float sgn[3];
    float depth;
    int axis = 0;
    contact_zero(out);
    if (!out || !aabb_ok(a) || !aabb_ok(b)) return false;
    for (int i = 0; i < 3; i++) {
        if (!axis_pen(vcomp(a.min, i), vcomp(a.max, i), vcomp(b.min, i), vcomp(b.max, i), &pen[i], &sgn[i]))
            return false;
        if (pen[i] < pen[axis]) axis = i;
    }
    if (!narrow_f(pen[axis], &depth) || !aabb_fill(out, axis, depth, sgn[axis], a, b) || !contact_fields(out)) {
        *out = (struct zcol_contact){0};
        return false;
    }
    return true;
}

static int sphere_store(struct zcol_contact* out, double nx, double ny, double nz, double depth, double px, double py,
                        double pz) {
    struct zcol_contact c = {0};
    if (!narrow_f(nx, &c.normal.x) || !narrow_f(ny, &c.normal.y) || !narrow_f(nz, &c.normal.z) ||
        !narrow_f(depth, &c.depth) || !narrow_f(px, &c.point.x) || !narrow_f(py, &c.point.y) ||
        !narrow_f(pz, &c.point.z))
        return 0;
    if (!contact_fields(&c)) return 0;
    c.hit = true;
    *out = c;
    return 1;
}

bool zcol_sphere_test(struct zcol_sphere a, struct zcol_sphere b, struct zcol_contact* out) {
    double dx, dy, dz, dist, rad;
    contact_zero(out);
    if (!out || !vfinite(a.center) || !vfinite(b.center)) return false;
    if (!radius_ok(a.radius) || !radius_ok(b.radius)) return false;
    dx = (double)a.center.x - (double)b.center.x;
    dy = (double)a.center.y - (double)b.center.y;
    dz = (double)a.center.z - (double)b.center.z;
    dist = hypot(dx, hypot(dy, dz));
    rad = (double)a.radius + (double)b.radius;
    if (dist > rad) return false;
    if (!(dist > 0.0)) {
        if (!narrow_f(rad, &out->depth)) return false;
        out->hit = true;
        out->normal = v3(1.f, 0.f, 0.f);
        out->point = b.center;
        return true;
    }
    double nx = dx / dist, ny = dy / dist, nz = dz / dist;
    double px = (double)b.center.x + nx * (double)b.radius;
    double py = (double)b.center.y + ny * (double)b.radius;
    double pz = (double)b.center.z + nz * (double)b.radius;
    if (!sphere_store(out, nx, ny, nz, rad - dist, px, py, pz)) {
        *out = (struct zcol_contact){0};
        return false;
    }
    return true;
}

static double clamp01d(double v) {
    if (v < 0.0) return 0.0;
    if (v > 1.0) return 1.0;
    return v;
}

static int seg_degenerate(double a, double e, double c, double f, double eps, double* s, double* t) {
    if (a <= eps && e <= eps) {
        *s = 0.0;
        *t = 0.0;
        return 1;
    }
    if (a <= eps) {
        *s = 0.0;
        *t = clamp01d(f / e);
        return 1;
    }
    if (e <= eps) {
        *t = 0.0;
        *s = clamp01d(-c / a);
        return 1;
    }
    return 0;
}

/* Squared separation without the constant |r|^2, so candidates compare. */
static void seg_keep(double a, double e, double b, double c, double f, double s, double t, int* have, double* best,
                     double* bs, double* bt) {
    double d = a * s * s + e * t * t - 2.0 * b * s * t + 2.0 * c * s - 2.0 * f * t;
    if (*have && !(d < *best)) return;
    *have = 1;
    *best = d;
    *bs = s;
    *bt = t;
}

/* Near-parallel: the closed-form s is unstable. Keep the closest of the
 * four endpoint projections and, when denom is positive, the clamped
 * analytical intersection. */
static void seg_near(double a, double e, double b, double c, double f, double denom, double* s, double* t) {
    double best = 0.0;
    int have = 0;
    seg_keep(a, e, b, c, f, 0.0, clamp01d(f / e), &have, &best, s, t);
    seg_keep(a, e, b, c, f, 1.0, clamp01d((b + f) / e), &have, &best, s, t);
    seg_keep(a, e, b, c, f, clamp01d(-c / a), 0.0, &have, &best, s, t);
    seg_keep(a, e, b, c, f, clamp01d((b - c) / a), 1.0, &have, &best, s, t);
    if (denom > 0.0) {
        double s0 = clamp01d((b * f - c * e) / denom);
        seg_keep(a, e, b, c, f, s0, clamp01d((b * s0 + f) / e), &have, &best, s, t);
    }
}

static void seg_general(double a, double e, double b, double c, double f, double denom, double denom_eps, double* s,
                        double* t) {
    /* denom is |d1 × d2|^2. a*e - b*b cancels two ~1e24 terms on a
     * million-unit crossing and shifts the interior parameter enough
     * that the residual points along the segment instead of the gap. */
    if (!(denom > denom_eps)) {
        seg_near(a, e, b, c, f, denom, s, t);
        return;
    }
    *s = clamp01d((b * f - c * e) / denom);
    *t = (b * (*s) + f) / e;
    if (*t < 0.0) {
        *t = 0.0;
        *s = clamp01d(-c / a);
    } else if (*t > 1.0) {
        *t = 1.0;
        *s = clamp01d((b - c) / a);
    }
}

/* Closest points in double. dist_sq is the squared separation of those
 * points. */
/* Closest points stay double so a later normal is diff/dist, not the
 * difference of two rounded floats. */
void zcol_closest_seg(struct zcol_vec3 p1, struct zcol_vec3 q1, struct zcol_vec3 p2, struct zcol_vec3 q2,
                        double pa[3], double pb[3], double* dist_sq) {
    double p1x = p1.x, p1y = p1.y, p1z = p1.z;
    double p2x = p2.x, p2y = p2.y, p2z = p2.z;
    double d1x = (double)q1.x - p1x;
    double d1y = (double)q1.y - p1y;
    double d1z = (double)q1.z - p1z;
    double d2x = (double)q2.x - p2x;
    double d2y = (double)q2.y - p2y;
    double d2z = (double)q2.z - p2z;
    double rx = p1x - p2x;
    double ry = p1y - p2y;
    double rz = p1z - p2z;
    double a = d1x * d1x + d1y * d1y + d1z * d1z;
    double e = d2x * d2x + d2y * d2y + d2z * d2z;
    double f = d2x * rx + d2y * ry + d2z * rz;
    double cx = d1y * d2z - d1z * d2y;
    double cy = d1z * d2x - d1x * d2z;
    double cz = d1x * d2y - d1y * d2x;
    double denom = cx * cx + cy * cy + cz * cz;
    double s, t, c, b, x1, y1, z1, x2, y2, z2, dx, dy, dz;
    /* 1e-30 keeps a 1e-5-scaled segment (length^2 ~ 1e-9) off the point path.
     * 1e-8 treated that segment as a point and missed a real intersection. */
    const double eps = 1e-30;
    const double denom_eps = 1e-12 * a * e;
    c = d1x * rx + d1y * ry + d1z * rz;
    b = d1x * d2x + d1y * d2y + d1z * d2z;
    if (!seg_degenerate(a, e, c, f, eps, &s, &t)) seg_general(a, e, b, c, f, denom, denom_eps, &s, &t);
    x1 = p1x + d1x * s;
    y1 = p1y + d1y * s;
    z1 = p1z + d1z * s;
    x2 = p2x + d2x * t;
    y2 = p2y + d2y * t;
    z2 = p2z + d2z * t;
    dx = x1 - x2;
    dy = y1 - y2;
    dz = z1 - z2;
    *dist_sq = dx * dx + dy * dy + dz * dz;
    pa[0] = x1;
    pa[1] = y1;
    pa[2] = z1;
    pb[0] = x2;
    pb[1] = y2;
    pb[2] = z2;
}

static int unit_perp(struct zcol_vec3 dir, struct zcol_vec3* out) {
    struct zcol_vec3 p = vcross(dir, v3(1.f, 0.f, 0.f));
    if (vlen2(p) < 1e-12f) p = vcross(dir, v3(0.f, 1.f, 0.f));
    return vunit(p, out);
}

/* Unit cross(dir_a, dir_b) when the segments are not collinear. */
static int axes_cross_normal(struct zcol_capsule a, struct zcol_capsule b, struct zcol_vec3* normal) {
    double ax = (double)a.b.x - (double)a.a.x, ay = (double)a.b.y - (double)a.a.y,
           az = (double)a.b.z - (double)a.a.z;
    double bx = (double)b.b.x - (double)b.a.x, by = (double)b.b.y - (double)b.a.y,
           bz = (double)b.b.z - (double)b.a.z;
    double cx = ay * bz - az * by, cy = az * bx - ax * bz, cz = ax * by - ay * bx;
    double c2 = cx * cx + cy * cy + cz * cz;
    double a2 = ax * ax + ay * ay + az * az, b2 = bx * bx + by * by + bz * bz;
    double lim = 1e-24 * a2 * b2, inv;
    if (!(c2 > lim) || !isfinite(c2)) return 0;
    inv = 1.0 / sqrt(c2);
    *normal = v3((float)(cx * inv), (float)(cy * inv), (float)(cz * inv));
    return 1;
}

static void capsule_overlap_normal(struct zcol_capsule a, struct zcol_capsule b, struct zcol_vec3* normal) {
    struct zcol_vec3 dir;
    if (axes_cross_normal(a, b, normal)) return;
    dir = vsub(a.b, a.a);
    if (vlen2(dir) <= 1e-20f) dir = vsub(b.b, b.a);
    if (!unit_perp(dir, normal)) *normal = v3(1.f, 0.f, 0.f);
}

static int capsule_finish(struct zcol_contact* out, double depth, struct zcol_vec3 normal, struct zcol_vec3 point) {
    struct zcol_contact c = {.normal = normal, .point = point};
    if (!narrow_f(depth, &c.depth) || !contact_fields(&c)) return 0;
    c.hit = true;
    *out = c;
    return 1;
}

bool zcol_capsule_test(struct zcol_capsule a, struct zcol_capsule b, struct zcol_contact* out) {
    double pa[3], pb[3];
    double dist_sq, r_sum, dist, depth, dx, dy, dz;
    struct zcol_vec3 on_b, normal, point;
    contact_zero(out);
    if (!out || !vfinite(a.a) || !vfinite(a.b) || !vfinite(b.a) || !vfinite(b.b)) return false;
    if (!radius_ok(a.radius) || !radius_ok(b.radius)) return false;
    zcol_closest_seg(a.a, a.b, b.a, b.b, pa, pb, &dist_sq);
    r_sum = (double)a.radius + (double)b.radius;
    if (!(dist_sq <= r_sum * r_sum)) return false;
    dist = sqrt(dist_sq);
    depth = r_sum - dist;
    on_b = v3((float)pb[0], (float)pb[1], (float)pb[2]);
    /* A radius-relative gap is a real separation, even on a very long
     * segment. Only a true intersection uses the axis fallback. */
    if (!(dist > 1e-9 * r_sum)) {
        capsule_overlap_normal(a, b, &normal);
        point = on_b;
    } else {
        dx = pa[0] - pb[0];
        dy = pa[1] - pb[1];
        dz = pa[2] - pb[2];
        normal = v3((float)(dx / dist), (float)(dy / dist), (float)(dz / dist));
        point = vadd(on_b, vscale(normal, b.radius));
    }
    if (!capsule_finish(out, depth, normal, point)) {
        *out = (struct zcol_contact){0};
        return false;
    }
    return true;
}
