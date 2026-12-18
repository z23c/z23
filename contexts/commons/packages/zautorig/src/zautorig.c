/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zautorig/zautorig.h"

#include <math.h>
#include <string.h>

#define BIT(j) (UINT32_C(1) << (j))
#define ARM_BITS (BIT(ZAR_L_CLAVICLE) | BIT(ZAR_L_SHOULDER) | BIT(ZAR_L_ELBOW) | \
                  BIT(ZAR_L_WRIST) | BIT(ZAR_L_HAND))
#define LEG_BITS (BIT(ZAR_L_HIP) | BIT(ZAR_L_KNEE) | BIT(ZAR_L_ANKLE) | BIT(ZAR_L_TOE))
#define SPINE_BITS (BIT(ZAR_PELVIS) | BIT(ZAR_SPINE_LO) | BIT(ZAR_SPINE_HI) | BIT(ZAR_NECK))

/* Proportions are fractions of body height. */
#define HIP_Y 0.505
#define NECK_Y 0.83

typedef struct box { double lo[3], hi[3]; } box;

/* Axis change then yaw, applied to every input vector. */
typedef struct turn { int z_up; double c, s; } turn;

/* Measured mesh frame plus the bone segment (joint -> tail) of every joint, in
 * body-local coordinates: x/z about the axis, y above the floor. */
typedef struct rig {
    double h, floor, cx, cz;
    double torso;                  /* torso half width */
    double a[ZAR_JOINT_COUNT][3];  /* joint rest position */
    double b[ZAR_JOINT_COUNT][3];  /* segment tail */
} rig;
static int coords_ok(const float *v, size_t count) {
    for (size_t i = 0; i < count; ++i)
        if (!(fabsf(v[i]) <= ZAR_COORD_MAX)) return 0;
    return 1;
}
static int overlaps(const void *a, size_t an, const void *b, size_t bn) {
    if (!a || !b || !an || !bn) return 0;
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y - x < an : x - y < bn;
}
static int aliases_input(const void *out, size_t len, const float *pos, const float *nrm,
                         size_t bytes, const zar_norm_opts *opts) {
    return overlaps(out, len, pos, bytes) || overlaps(out, len, nrm, bytes) ||
           overlaps(out, len, opts, sizeof *opts);
}
static void set3(double out[3], double x, double y, double z) { out[0] = x; out[1] = y; out[2] = z; }
static void rotate(const float *v, turn t, double out[3]) {
    double x = v[0];
    double y = t.z_up ? (double)v[2] : (double)v[1];
    double z = t.z_up ? -(double)v[1] : (double)v[2];
    set3(out, t.c * x + t.s * z, y, t.c * z - t.s * x);
}

/* Bounds of the turned mesh. Fails when there is no real height, either
 * absolutely or against the widest extent. */
static int bounds_of(const float *pos, size_t n, turn t, box *bx) {
    double p[3];
    *bx = (box){ { HUGE_VAL, HUGE_VAL, HUGE_VAL }, { -HUGE_VAL, -HUGE_VAL, -HUGE_VAL } };
    for (size_t i = 0; i < n; ++i) {
        rotate(pos + 3 * i, t, p);
        for (int k = 0; k < 3; ++k) {
            bx->lo[k] = fmin(bx->lo[k], p[k]);
            bx->hi[k] = fmax(bx->hi[k], p[k]);
        }
    }
    double h = bx->hi[1] - bx->lo[1];
    double wide = fmax(bx->hi[0] - bx->lo[0], bx->hi[2] - bx->lo[2]);
    return h > 1.0e-9 && h > wide * 1.0e-6 ? ZAR_OK : ZAR_E_DEGENERATE;
}
static int norm_check(const float *pos, const float *nrm, size_t n, const zar_norm_opts *o,
                      const float *out_pos, const float *out_nrm) {
    if (!pos || !o || !out_pos || !n || n > ZAR_MAX_VERTS || !nrm != !out_nrm) return ZAR_E_ARG;
    float t = o->target_height_m;
    if (!(t > 0.0f && t <= ZAR_HEIGHT_MAX_M) || !isfinite(o->yaw_deg)) return ZAR_E_ARG;
    if (!coords_ok(pos, 3 * n) || (nrm && !coords_ok(nrm, 3 * n))) return ZAR_E_NONFINITE;
    return ZAR_OK;
}
static void norm_normals(const float *nrm, size_t n, turn t, float *out) {
    for (size_t i = 0; i < n; ++i) {
        double p[3];
        rotate(nrm + 3 * i, t, p);
        double len = sqrt(p[0] * p[0] + p[1] * p[1] + p[2] * p[2]);
        for (size_t k = 0; k < 3; ++k) out[3 * i + k] = len > 0.0 ? (float)(p[k] / len) : 0.0f;
    }
}
static int norm_apply(const float *pos, const float *nrm, size_t n, const zar_norm_opts *o,
                      float *out_pos, float *out_nrm, zar_norm_info *info) {
    double rad = fmod((double)o->yaw_deg, 360.0) * (acos(-1.0) / 180.0), p[3];
    turn t = { o->z_up_to_y_up != 0, cos(rad), sin(rad) };
    box src;
    int rc = bounds_of(pos, n, t, &src);
    if (rc != ZAR_OK) return rc;
    double scale = o->target_height_m / (src.hi[1] - src.lo[1]);
    if ((float)scale == 0.0f) return ZAR_E_DEGENERATE;
    double pivot[3] = { 0.5 * (src.lo[0] + src.hi[0]), src.lo[1], 0.5 * (src.lo[2] + src.hi[2]) };
    for (size_t i = 0; i < n; ++i) {
        rotate(pos + 3 * i, t, p);
        for (size_t k = 0; k < 3; ++k) out_pos[3 * i + k] = (float)((p[k] - pivot[k]) * scale);
    }
    if (nrm) norm_normals(nrm, n, t, out_nrm);
    if (!info) return ZAR_OK;
    info->scale = (float)scale;
    for (int k = 0; k < 3; ++k) {
        info->min[k] = (float)((src.lo[k] - pivot[k]) * scale);
        info->max[k] = (float)((src.hi[k] - pivot[k]) * scale);
    }
    return ZAR_OK;
}
int zar_normalize_mesh(const float *pos, const float *nrm, size_t n, const zar_norm_opts *opts,
                       float *out_pos, float *out_nrm, zar_norm_info *info) {
    size_t bytes = n <= ZAR_MAX_VERTS ? 3 * n * sizeof(float) : 0;
    if (aliases_input(out_pos, bytes, pos, nrm, bytes, opts) ||
        aliases_input(out_nrm, bytes, pos, nrm, bytes, opts) ||
        aliases_input(info, sizeof *info, pos, nrm, bytes, opts) ||
        overlaps(info, sizeof *info, out_pos, bytes) ||
        overlaps(info, sizeof *info, out_nrm, bytes) ||
        overlaps(out_pos, bytes, out_nrm, bytes))
        return ZAR_E_ARG;
    int rc = norm_check(pos, nrm, n, opts, out_pos, out_nrm);
    if (rc == ZAR_OK) rc = norm_apply(pos, nrm, n, opts, out_pos, out_nrm, info);
    if (rc == ZAR_OK) return rc;
    if (out_pos) memset(out_pos, 0, bytes);
    if (out_nrm) memset(out_nrm, 0, bytes);
    if (info) memset(info, 0, sizeof *info);
    return rc;
}
static void local_point(const rig *r, const float *v, double out[3]) {
    set3(out, v[0] - r->cx, v[1] - r->floor, v[2] - r->cz);
}
static double clampd(double v, double lo, double hi) { return fmin(fmax(v, lo), hi); }

/* Half width of the contiguous body mass around the axis inside a height band.
 * A gap of one empty bin ends it, which leaves hanging arms out. */
static double band_half_width(const rig *r, const float *pos, size_t n,
                              double y0, double y1, double fallback) {
    unsigned char used[32] = { 0 };
    double bin = 0.02 * r->h, p[3];
    for (size_t i = 0; i < n; ++i) {
        local_point(r, pos + 3 * i, p);
        double slot = fabs(p[0]) / bin;
        if (p[1] >= y0 * r->h && p[1] <= y1 * r->h && slot < 32.0) used[(int)slot] = 1;
    }
    int end = 0;
    while (end < 32 && used[end]) ++end;
    return end ? end * bin : fallback * r->h;
}

/* Fingertip: centroid of the side's vertices farthest from the shoulder. With
 * no vertex clearly outside the torso, assume a relaxed A pose. */
static void arm_tip(const rig *r, const float *pos, size_t n, double side,
                    const double sh[3], double tip[3]) {
    double far = 0.0, sum[3] = { 0 }, p[3];
    size_t count = 0;
    for (int pass = 0; pass < 2; ++pass) {
        for (size_t i = 0; i < n; ++i) {
            local_point(r, pos + 3 * i, p);
            if (side * p[0] <= r->torso + 0.02 * r->h || p[1] < 0.35 * r->h) continue;
            double d = hypot(p[0] - sh[0], p[1] - sh[1]);
            if (pass == 0) far = fmax(far, d);
            if (pass == 0 || d < far - 0.03 * r->h) continue;
            for (int k = 0; k < 3; ++k) sum[k] += p[k];
            ++count;
        }
    }
    if (count && far > 0.15 * r->h) {
        for (int k = 0; k < 3; ++k) tip[k] = sum[k] / (double)count;
        return;
    }
    set3(tip, sh[0] + side * 0.18 * r->h, sh[1] - 0.38 * r->h, sh[2]);
}

/* Mean X and Z of one foot, taken from the lowest slice of the mesh. */
static void foot_center(const rig *r, const float *pos, size_t n, double side,
                        double fallback_x, double out[2]) {
    double sx = 0.0, sz = 0.0, p[3];
    size_t count = 0;
    for (size_t i = 0; i < n; ++i) {
        local_point(r, pos + 3 * i, p);
        if (p[1] > 0.06 * r->h || side * p[0] <= 0.0) continue;
        sx += p[0];
        sz += p[2];
        ++count;
    }
    out[0] = count ? sx / (double)count : side * fallback_x;
    out[1] = count ? sz / (double)count : 0.0;
}

/* Every segment in [first, last) ends where the next joint begins. */
static void link_chain(rig *r, int first, int last) {
    for (int j = first; j < last; ++j) memcpy(r->b[j], r->a[j + 1], sizeof r->b[j]);
}
static void fit_axis(rig *r) {
    static const double height[] = { 0.53, 0.60, 0.70, NECK_Y, 0.89, 0.87 };
    double h = r->h;
    for (int j = ZAR_PELVIS; j <= ZAR_JAW; ++j) set3(r->a[j], 0, height[j] * h, 0);
    r->a[ZAR_JAW][2] = 0.02 * h;
    link_chain(r, ZAR_PELVIS, ZAR_HEAD);
    set3(r->b[ZAR_HEAD], 0, 0.97 * h, 0);
    set3(r->b[ZAR_JAW], 0, 0.855 * h, 0.06 * h);
}
static void fit_arm(rig *r, const float *pos, size_t n, int base, double side) {
    static const double along[3] = { 0.43, 0.76, 0.87 };
    double h = r->h, sh[3], tip[3];
    set3(sh, side * 0.95 * r->torso, 0.81 * h, 0);
    arm_tip(r, pos, n, side, sh, tip);
    set3(r->a[base], side * 0.02 * h, 0.815 * h, 0);
    memcpy(r->a[base + 1], sh, sizeof sh);
    for (int j = 0; j < 3; ++j)
        for (int k = 0; k < 3; ++k) r->a[base + 2 + j][k] = sh[k] + along[j] * (tip[k] - sh[k]);
    link_chain(r, base, base + 4);
    memcpy(r->b[base + 4], tip, sizeof tip);
}
static void fit_leg(rig *r, const float *pos, size_t n, int base, double side, double hip_x) {
    double h = r->h, hx = side * hip_x, foot[2];
    foot_center(r, pos, n, side, hip_x, foot);
    double az = foot[1] - 0.03 * h; /* ankle sits behind the foot centre */
    set3(r->a[base], hx, HIP_Y * h, 0);
    set3(r->a[base + 1], 0.5 * (hx + foot[0]), 0.285 * h, 0.5 * az);
    set3(r->a[base + 2], foot[0], 0.045 * h, az);
    set3(r->a[base + 3], foot[0], 0.015 * h, az + 0.09 * h);
    link_chain(r, base, base + 3);
    set3(r->b[base + 3], foot[0], 0.015 * h, az + 0.13 * h);
}
static void fit_rig(rig *r, const float *pos, size_t n) {
    double torso = band_half_width(r, pos, n, 0.60, 0.70, 0.11);
    double hips = band_half_width(r, pos, n, 0.46, 0.52, 0.10);
    double hip_x = clampd(0.55 * hips, 0.04 * r->h, 0.08 * r->h);
    r->torso = clampd(torso, 0.08 * r->h, 0.14 * r->h);
    fit_axis(r);
    for (int s = 0; s < 2; ++s) {
        double side = s ? -1.0 : 1.0;
        fit_arm(r, pos, n, ZAR_L_CLAVICLE + s * ZAR_SIDE_JOINTS, side);
        fit_leg(r, pos, n, ZAR_L_HIP + s * ZAR_SIDE_JOINTS, side, hip_x);
    }
}
static double seg_dist(const double p[3], const double a[3], const double b[3]) {
    double ab[3], ap[3], dot = 0.0, len = 0.0, d2 = 0.0;
    for (int k = 0; k < 3; ++k) {
        ab[k] = b[k] - a[k];
        ap[k] = p[k] - a[k];
        dot += ab[k] * ap[k];
        len += ab[k] * ab[k];
    }
    double t = len > 0.0 ? clampd(dot / len, 0.0, 1.0) : 0.0;
    for (int k = 0; k < 3; ++k) d2 += (ap[k] - t * ab[k]) * (ap[k] - t * ab[k]);
    return sqrt(d2);
}
static double nearest(const rig *r, const double p[3], uint32_t mask) {
    double best = HUGE_VAL;
    for (int j = 0; j < ZAR_JOINT_COUNT; ++j)
        if (mask & BIT(j)) best = fmin(best, seg_dist(p, r->a[j], r->b[j]));
    return best;
}
static int is_arm(const rig *r, const double p[3], int off) {
    double out = fabs(p[0]), h = r->h;
    if (p[0] == 0.0 || p[1] < 0.30 * h) return 0;
    if (out > r->torso && p[1] > 0.76 * h) return 1;
    if (out <= 0.6 * r->torso) return 0;
    uint32_t body = SPINE_BITS | (LEG_BITS << off);
    uint32_t arm = (ARM_BITS & ~BIT(ZAR_L_CLAVICLE)) << off;
    return nearest(r, p, arm) < 0.6 * nearest(r, p, body);
}
static uint32_t leg_bones(const rig *r, const double p[3], int off) {
    if (p[0] == 0.0) return BIT(ZAR_PELVIS);
    /* below the ankle only the foot moves a vertex */
    if (p[1] < 0.04 * r->h) return (BIT(ZAR_L_ANKLE) | BIT(ZAR_L_TOE)) << off;
    uint32_t m = LEG_BITS << off;
    if (p[1] > (HIP_Y - 0.06) * r->h) m |= BIT(ZAR_PELVIS);
    return m;
}
static uint32_t torso_bones(const rig *r, const double p[3], int off) {
    uint32_t m = SPINE_BITS;
    if (p[0] == 0.0) return m;
    if (p[1] > 0.72 * r->h) m |= (BIT(ZAR_L_CLAVICLE) | BIT(ZAR_L_SHOULDER)) << off;
    if (p[1] < 0.57 * r->h) m |= BIT(ZAR_L_HIP) << off;
    return m;
}

/* The only bones this vertex may bind to. Limb bits are added for the vertex's
 * own side only, so cross-side weight is impossible. */
static uint32_t allowed_bones(const rig *r, const double p[3]) {
    int off = p[0] < 0.0 ? ZAR_SIDE_JOINTS : 0;
    double h = r->h, y = p[1];
    if (is_arm(r, p, off)) {
        uint32_t m = ARM_BITS << off;
        if (fabs(p[0]) < r->torso + 0.03 * h) m |= BIT(ZAR_SPINE_HI);
        return m;
    }
    if (y < HIP_Y * h) return leg_bones(r, p, off);
    if (y < (NECK_Y + 0.01) * h) return torso_bones(r, p, off);
    uint32_t m = BIT(ZAR_NECK) | BIT(ZAR_HEAD);
    if (y < 0.90 * h && p[2] > 0.02 * h) m |= BIT(ZAR_JAW);
    return m;
}

/* Insert into an ascending top-four list. */
static void keep_nearest(double d[4], int id[4], double dist, int joint) {
    int k = 3;
    if (!(dist < d[k])) return;
    for (; k > 0 && dist < d[k - 1]; --k) {
        d[k] = d[k - 1];
        id[k] = id[k - 1];
    }
    d[k] = dist;
    id[k] = joint;
}

/* The four nearest allowed bones, weighted by inverse distance^4 relative to
 * the nearest one so the values cannot overflow or all vanish. */
static void solve_vertex(const rig *r, const double p[3], zar_skin *out) {
    uint32_t mask = allowed_bones(r, p);
    double d[4] = { HUGE_VAL, HUGE_VAL, HUGE_VAL, HUGE_VAL };
    int id[4] = { 0 };
    for (int j = 0; j < ZAR_JOINT_COUNT; ++j)
        if (mask & BIT(j)) keep_nearest(d, id, seg_dist(p, r->a[j], r->b[j]), j);

    double w[4] = { 0 }, total = 0.0, eps = 1.0e-4 * r->h;
    for (int k = 0; k < 4 && d[k] < HUGE_VAL; ++k) {
        double q = (d[0] + eps) / (d[k] + eps);
        w[k] = q * q * q * q;
        total += w[k];
    }
    /* Every partial sum on this grid is exactly representable in binary32.
     * Round smaller weights down so the remainder stays largest even on ties. */
    float rest = 1.0f;
    for (int k = 3; k >= 0; --k) {
        float f = k ? (float)(floor(w[k] / total * 0x1p24) * 0x1p-24) : rest;
        out->bone_w[k] = f;
        out->bone_idx[k] = (uint8_t)(f > 0.0f ? id[k] : 0);
        rest -= f;
    }
}
static void emit(const rig *r, const float *pos, size_t n, zar_skeleton *skel, zar_skin *skin) {
    for (int j = 0; j < ZAR_JOINT_COUNT; ++j) {
        skel->joint[j][0] = (float)(r->a[j][0] + r->cx);
        skel->joint[j][1] = (float)(r->a[j][1] + r->floor);
        skel->joint[j][2] = (float)(r->a[j][2] + r->cz);
    }
    for (size_t i = 0; i < n; ++i) {
        double p[3];
        local_point(r, pos + 3 * i, p);
        solve_vertex(r, p, &skin[i]);
    }
}
static int rig_frame(const float *pos, size_t n, rig *r) {
    if (!coords_ok(pos, 3 * n)) return ZAR_E_NONFINITE;
    box bx;
    int rc = bounds_of(pos, n, (turn){ 0, 1.0, 0.0 }, &bx);
    if (rc != ZAR_OK) return rc;
    r->h = bx.hi[1] - bx.lo[1];
    r->floor = bx.lo[1];
    r->cx = 0.5 * (bx.lo[0] + bx.hi[0]);
    r->cz = 0.5 * (bx.lo[2] + bx.hi[2]);
    return ZAR_OK;
}

int zar_autorig_24(const float *pos, size_t n, zar_skeleton *skel, zar_skin *skin) {
    size_t m = n <= ZAR_MAX_VERTS ? n : 0, in = 3 * m * sizeof(float), out = m * sizeof *skin;
    if (overlaps(pos, in, skin, out) || overlaps(pos, in, skel, sizeof *skel) ||
        overlaps(skin, out, skel, sizeof *skel))
        return ZAR_E_ARG;
    rig r = { 0 };
    int rc = m && pos && skel && skin ? rig_frame(pos, n, &r) : ZAR_E_ARG;
    if (rc != ZAR_OK) {
        if (skel) memset(skel, 0, sizeof *skel);
        if (skin) memset(skin, 0, out);
        return rc;
    }
    fit_rig(&r, pos, n);
    emit(&r, pos, n, skel, skin);
    return ZAR_OK;
}
