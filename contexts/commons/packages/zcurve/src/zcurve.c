/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcurve/zcurve.h"

#include <float.h>
#include <math.h>
#include <string.h>

struct zcv_d3 {
    double x, y, z;
};

static bool zcv_finite_f(float v)
{
    return isfinite((double)v);
}

static bool zcv_t_ok(float t)
{
    return zcv_finite_f(t) && t >= 0.f && t <= 1.f;
}

static bool zcv_vec_ok(struct zcv_vec3 v)
{
    return zcv_finite_f(v.x) && zcv_finite_f(v.y) && zcv_finite_f(v.z);
}

static bool zcv_pts_ok(const struct zcv_vec3 p[4])
{
    if (!p)
        return false;
    for (int i = 0; i < 4; i++) {
        if (!zcv_vec_ok(p[i]))
            return false;
    }
    return true;
}

static struct zcv_d3 zcv_d3_from(struct zcv_vec3 v)
{
    return (struct zcv_d3){(double)v.x, (double)v.y, (double)v.z};
}

static struct zcv_vec3 zcv_d3_to(struct zcv_d3 v)
{
    return (struct zcv_vec3){(float)v.x, (float)v.y, (float)v.z};
}

static struct zcv_d3 zcv_d3_add(struct zcv_d3 a, struct zcv_d3 b)
{
    return (struct zcv_d3){a.x + b.x, a.y + b.y, a.z + b.z};
}

static struct zcv_d3 zcv_d3_sub(struct zcv_d3 a, struct zcv_d3 b)
{
    return (struct zcv_d3){a.x - b.x, a.y - b.y, a.z - b.z};
}

static struct zcv_d3 zcv_d3_mul(struct zcv_d3 a, double s)
{
    return (struct zcv_d3){a.x * s, a.y * s, a.z * s};
}

static struct zcv_d3 zcv_d3_cross(struct zcv_d3 a, struct zcv_d3 b)
{
    return (struct zcv_d3){
        a.y * b.z - a.z * b.y,
        a.z * b.x - a.x * b.z,
        a.x * b.y - a.y * b.x
    };
}

static double zcv_d3_len(struct zcv_d3 v)
{
    return sqrt(v.x * v.x + v.y * v.y + v.z * v.z);
}

static void zcv_pos_clear(struct zcv_vec3 *out_pos)
{
    if (out_pos)
        *out_pos = (struct zcv_vec3){0.f, 0.f, 0.f};
}

static bool zcv_d3_unit(struct zcv_d3 v, struct zcv_d3 *out)
{
    double len2 = v.x * v.x + v.y * v.y + v.z * v.z;
    if (!(len2 > 1e-24) || !isfinite(len2))
        return false;
    double inv = 1.0 / sqrt(len2);
    *out = zcv_d3_mul(v, inv);
    return zcv_vec_ok(zcv_d3_to(*out));
}

static struct zcv_d3 zcv_d3_blend(struct zcv_d3 a, struct zcv_d3 b,
                                 double wa, double wb, double den)
{
    double inv = 1.0 / den;
    return zcv_d3_add(zcv_d3_mul(a, wa * inv), zcv_d3_mul(b, wb * inv));
}

static bool zcv_bezier_poly(const struct zcv_vec3 p[4], double t,
                            struct zcv_d3 *pos, struct zcv_d3 *tan)
{
    struct zcv_d3 p0 = zcv_d3_from(p[0]);
    struct zcv_d3 p1 = zcv_d3_from(p[1]);
    struct zcv_d3 p2 = zcv_d3_from(p[2]);
    struct zcv_d3 p3 = zcv_d3_from(p[3]);
    double u = 1.0 - t;
    double uu = u * u;
    double tt = t * t;
    *pos = zcv_d3_add(
        zcv_d3_add(zcv_d3_mul(p0, uu * u), zcv_d3_mul(p1, 3.0 * uu * t)),
        zcv_d3_add(zcv_d3_mul(p2, 3.0 * u * tt), zcv_d3_mul(p3, tt * t)));
    *tan = zcv_d3_add(
        zcv_d3_mul(zcv_d3_sub(p1, p0), 3.0 * uu),
        zcv_d3_add(zcv_d3_mul(zcv_d3_sub(p2, p1), 6.0 * u * t),
                   zcv_d3_mul(zcv_d3_sub(p3, p2), 3.0 * tt)));
    return isfinite(pos->x) && isfinite(pos->y) && isfinite(pos->z) &&
           isfinite(tan->x) && isfinite(tan->y) && isfinite(tan->z);
}

bool zcv_bezier3_eval(const struct zcv_vec3 p[4], float t,
                      struct zcv_vec3 *out_pos, struct zcv_vec3 *out_tangent)
{
    struct zcv_d3 pos, tan;
    int ok;
    if (!out_pos || !out_tangent || !zcv_pts_ok(p) || !zcv_t_ok(t)) {
        zcv_pos_clear(out_pos);
        return false;
    }
    if (t == 0.f) {
        *out_pos = p[0];
        tan = zcv_d3_mul(zcv_d3_sub(zcv_d3_from(p[1]), zcv_d3_from(p[0])), 3.0);
    } else if (t == 1.f) {
        *out_pos = p[3];
        tan = zcv_d3_mul(zcv_d3_sub(zcv_d3_from(p[3]), zcv_d3_from(p[2])), 3.0);
    } else if (!zcv_bezier_poly(p, (double)t, &pos, &tan)) {
        zcv_pos_clear(out_pos);
        return false;
    } else {
        *out_pos = zcv_d3_to(pos);
    }
    if (!isfinite(tan.x) || !isfinite(tan.y) || !isfinite(tan.z)) {
        zcv_pos_clear(out_pos);
        return false;
    }
    *out_tangent = zcv_d3_to(tan);
    ok = zcv_vec_ok(*out_pos) && zcv_vec_ok(*out_tangent);
    if (!ok)
        zcv_pos_clear(out_pos);
    return ok;
}

static bool zcv_cr_knots(const struct zcv_vec3 p[4], double k[4])
{
    k[0] = 0.0;
    for (int i = 0; i < 3; i++) {
        struct zcv_d3 e = zcv_d3_sub(zcv_d3_from(p[i + 1]), zcv_d3_from(p[i]));
        double len2 = e.x * e.x + e.y * e.y + e.z * e.z;
        double step;
        if (!(len2 > 0.0) || !isfinite(len2))
            return false;
        step = sqrt(sqrt(len2));
        if (!(step > 0.0) || !isfinite(step))
            return false;
        k[i + 1] = k[i] + step;
    }
    return k[2] > k[1] && isfinite(k[3]);
}

static bool zcv_cr_sample(const struct zcv_vec3 p[4], const double k[4],
                          double s, struct zcv_d3 *pos, struct zcv_d3 *tan)
{
    struct zcv_d3 P[4], A1, A2, A3, B1, B2, dA1, dA2, dA3, dB1, dB2, dC;
    double u, du, den01, den12, den23, den02, den13;
    for (int i = 0; i < 4; i++)
        P[i] = zcv_d3_from(p[i]);
    den01 = k[1] - k[0];
    den12 = k[2] - k[1];
    den23 = k[3] - k[2];
    den02 = k[2] - k[0];
    den13 = k[3] - k[1];
    if (!(den01 > 0.0 && den12 > 0.0 && den23 > 0.0 && den02 > 0.0 && den13 > 0.0))
        return false;
    u = k[1] + s * den12;
    du = den12;
    A1 = zcv_d3_blend(P[0], P[1], k[1] - u, u - k[0], den01);
    A2 = zcv_d3_blend(P[1], P[2], k[2] - u, u - k[1], den12);
    A3 = zcv_d3_blend(P[2], P[3], k[3] - u, u - k[2], den23);
    dA1 = zcv_d3_mul(zcv_d3_sub(P[1], P[0]), 1.0 / den01);
    dA2 = zcv_d3_mul(zcv_d3_sub(P[2], P[1]), 1.0 / den12);
    dA3 = zcv_d3_mul(zcv_d3_sub(P[3], P[2]), 1.0 / den23);
    B1 = zcv_d3_blend(A1, A2, k[2] - u, u - k[0], den02);
    B2 = zcv_d3_blend(A2, A3, k[3] - u, u - k[1], den13);
    dB1 = zcv_d3_add(zcv_d3_mul(zcv_d3_sub(A2, A1), 1.0 / den02),
                     zcv_d3_add(zcv_d3_mul(dA1, (k[2] - u) / den02),
                                zcv_d3_mul(dA2, (u - k[0]) / den02)));
    dB2 = zcv_d3_add(zcv_d3_mul(zcv_d3_sub(A3, A2), 1.0 / den13),
                     zcv_d3_add(zcv_d3_mul(dA2, (k[3] - u) / den13),
                                zcv_d3_mul(dA3, (u - k[1]) / den13)));
    *pos = zcv_d3_blend(B1, B2, k[2] - u, u - k[1], den12);
    dC = zcv_d3_add(zcv_d3_mul(zcv_d3_sub(B2, B1), 1.0 / den12),
                    zcv_d3_add(zcv_d3_mul(dB1, (k[2] - u) / den12),
                               zcv_d3_mul(dB2, (u - k[1]) / den12)));
    *tan = zcv_d3_mul(dC, du);
    return isfinite(pos->x) && isfinite(tan->x) && isfinite(pos->y) &&
           isfinite(tan->y) && isfinite(pos->z) && isfinite(tan->z);
}

bool zcv_catmull_rom_eval(const struct zcv_vec3 p[4], float t,
                          struct zcv_vec3 *out_pos, struct zcv_vec3 *out_tangent)
{
    double k[4];
    struct zcv_d3 pos, tan = {0.0, 0.0, 0.0};
    int ok;
    if (!out_pos || !out_tangent || !zcv_pts_ok(p) || !zcv_t_ok(t)) {
        zcv_pos_clear(out_pos);
        return false;
    }
    if (!zcv_cr_knots(p, k)) {
        zcv_pos_clear(out_pos);
        return false;
    }
    if (t == 0.f)
        *out_pos = p[1];
    else if (t == 1.f)
        *out_pos = p[2];
    else if (!zcv_cr_sample(p, k, (double)t, &pos, &tan)) {
        zcv_pos_clear(out_pos);
        return false;
    } else {
        *out_pos = zcv_d3_to(pos);
    }
    if (t == 0.f || t == 1.f) {
        if (!zcv_cr_sample(p, k, (double)t, &pos, &tan)) {
            zcv_pos_clear(out_pos);
            return false;
        }
    }
    *out_tangent = zcv_d3_to(tan);
    ok = zcv_vec_ok(*out_pos) && zcv_vec_ok(*out_tangent);
    if (!ok)
        zcv_pos_clear(out_pos);
    return ok;
}

static bool zcv_lut_args(const struct zcv_vec3 p[4], struct zcv_arc_lut *lut,
                         uint32_t sample_count)
{
    if (!lut || !lut->cum_len || !zcv_pts_ok(p))
        return false;
    return sample_count >= 2u && sample_count <= 1024u;
}

static void zcv_lut_clear(struct zcv_arc_lut *lut, uint32_t n)
{
    float *cum;
    if (!lut)
        return;
    cum = lut->cum_len;
    if (cum && n >= 2u && n <= 1024u)
        memset(cum, 0, (size_t)n * sizeof(float));
    memset(lut, 0, sizeof(*lut));
}

static bool zcv_acc_ok(double acc, double step, double *out)
{
    double sum;
    if (!isfinite(step) || step > (double)FLT_MAX)
        return false;
    sum = acc + step;
    if (!isfinite(sum) || sum > (double)FLT_MAX)
        return false;
    *out = sum;
    return true;
}

bool zcv_bezier3_build_lut(const struct zcv_vec3 p[4], struct zcv_arc_lut *lut,
                           uint32_t sample_count)
{
    struct zcv_vec3 prev, cur, tan;
    double acc = 0.0;
    if (!zcv_lut_args(p, lut, sample_count)) {
        zcv_lut_clear(lut, sample_count);
        return false;
    }
    if (!zcv_bezier3_eval(p, 0.f, &prev, &tan)) {
        zcv_lut_clear(lut, sample_count);
        return false;
    }
    lut->sample_count = sample_count;
    lut->cum_len[0] = 0.f;
    for (uint32_t i = 1; i < sample_count; i++) {
        float t = (float)((double)i / (double)(sample_count - 1u));
        double dx, dy, dz, step;
        float stored;
        if (!zcv_bezier3_eval(p, t, &cur, &tan)) {
            zcv_lut_clear(lut, sample_count);
            return false;
        }
        dx = (double)cur.x - (double)prev.x;
        dy = (double)cur.y - (double)prev.y;
        dz = (double)cur.z - (double)prev.z;
        step = sqrt(dx * dx + dy * dy + dz * dz);
        if (!zcv_acc_ok(acc, step, &acc)) {
            zcv_lut_clear(lut, sample_count);
            return false;
        }
        stored = (float)acc;
        lut->cum_len[i] = stored;
        prev = cur;
    }
    lut->total_len = lut->cum_len[sample_count - 1u];
    if (!zcv_finite_f(lut->total_len)) {
        zcv_lut_clear(lut, sample_count);
        return false;
    }
    return true;
}

static bool zcv_dist_ok(float dist)
{
    return zcv_finite_f(dist) && dist >= 0.f;
}

static bool zcv_lut_span_ok(const struct zcv_arc_lut *lut, float dist)
{
    uint32_t n;
    if (!lut || !lut->cum_len || !zcv_dist_ok(dist))
        return false;
    n = lut->sample_count;
    if (n < 2u || n > 1024u || !zcv_finite_f(lut->total_len))
        return false;
    if (lut->total_len < 0.f || dist > lut->total_len)
        return false;
    return zcv_finite_f(lut->cum_len[0]) && zcv_finite_f(lut->cum_len[n - 1u]);
}

bool zcv_arc_lut_param(const struct zcv_arc_lut *lut, float dist, float *out_t)
{
    uint32_t lo, hi;
    float span, frac;
    double t;
    if (!out_t || !zcv_lut_span_ok(lut, dist))
        return false;
    if (lut->total_len == 0.f || dist == 0.f) {
        *out_t = 0.f;
        return true;
    }
    if (dist == lut->total_len) {
        *out_t = 1.f;
        return true;
    }
    lo = 0;
    hi = lut->sample_count - 1u;
    while (hi - lo > 1u) {
        uint32_t mid = lo + (hi - lo) / 2u;
        if (lut->cum_len[mid] <= dist)
            lo = mid;
        else
            hi = mid;
    }
    span = lut->cum_len[hi] - lut->cum_len[lo];
    frac = (span > 0.f) ? (dist - lut->cum_len[lo]) / span : 0.f;
    if (frac < 0.f)
        frac = 0.f;
    if (frac > 1.f)
        frac = 1.f;
    t = ((double)lo + (double)frac) / (double)(lut->sample_count - 1u);
    if (t < 0.0)
        t = 0.0;
    if (t > 1.0)
        t = 1.0;
    *out_t = (float)t;
    return zcv_t_ok(*out_t);
}

static struct zcv_d3 zcv_frame_alt(struct zcv_d3 T)
{
    if (fabs(T.y) < 0.9)
        return (struct zcv_d3){0.0, 1.0, 0.0};
    return (struct zcv_d3){1.0, 0.0, 0.0};
}

static bool zcv_frame_side(struct zcv_d3 T, struct zcv_d3 up, struct zcv_d3 *side)
{
    struct zcv_d3 U, c = {0.0, 0.0, 0.0};
    double d, clen;
    int fallback = 0;
    if (!zcv_d3_unit(up, &U)) {
        fallback = 1;
    } else {
        c = zcv_d3_cross(T, U);
        d = T.x * U.x + T.y * U.y + T.z * U.z;
        clen = zcv_d3_len(c);
        if (fabs(d) > 0.999 || !(clen >= 1e-6) || !isfinite(clen))
            fallback = 1;
    }
    if (fallback)
        c = zcv_d3_cross(T, zcv_frame_alt(T));
    return zcv_d3_unit(c, side);
}

static bool zcv_frame_reortho(struct zcv_d3 T, struct zcv_d3 side,
                              struct zcv_d3 *N, struct zcv_d3 *B)
{
    struct zcv_d3 n, b;
    if (!zcv_d3_unit(zcv_d3_cross(side, T), &n))
        return false;
    if (!zcv_d3_unit(zcv_d3_cross(T, n), &b))
        return false;
    if (!zcv_d3_unit(zcv_d3_cross(b, T), &n))
        return false;
    *N = n;
    *B = b;
    return true;
}

static bool zcv_frame_axes(struct zcv_d3 T, struct zcv_d3 up,
                           struct zcv_d3 *N, struct zcv_d3 *B)
{
    struct zcv_d3 side;
    if (!zcv_frame_side(T, up, &side))
        return false;
    return zcv_frame_reortho(T, side, N, B);
}

bool zcv_bezier3_frame(const struct zcv_vec3 p[4], float t,
                       struct zcv_vec3 up_hint, struct zcv_frame *out)
{
    struct zcv_vec3 pos, tan;
    struct zcv_d3 T, N, B;
    if (!out || !zcv_vec_ok(up_hint))
        return false;
    if (!zcv_bezier3_eval(p, t, &pos, &tan))
        return false;
    if (!zcv_d3_unit(zcv_d3_from(tan), &T))
        return false;
    if (!zcv_frame_axes(T, zcv_d3_from(up_hint), &N, &B))
        return false;
    out->pos = pos;
    out->tangent = zcv_d3_to(T);
    out->normal = zcv_d3_to(N);
    out->binormal = zcv_d3_to(B);
    return true;
}

static bool zcv_ease_kind_ok(enum zcv_ease kind)
{
    return kind >= ZCV_EASE_LINEAR && kind <= ZCV_EASE_SMOOTHSTEP;
}

static bool zcv_ease_poly(enum zcv_ease kind, double t, double *out)
{
    double u;
    switch (kind) {
    case ZCV_EASE_LINEAR:
        *out = t;
        break;
    case ZCV_EASE_IN_QUAD:
        *out = t * t;
        break;
    case ZCV_EASE_OUT_QUAD:
        u = 1.0 - t;
        *out = 1.0 - u * u;
        break;
    case ZCV_EASE_IN_OUT_QUAD:
        if (t < 0.5) {
            *out = 2.0 * t * t;
        } else {
            u = -2.0 * t + 2.0;
            *out = 1.0 - 0.5 * u * u;
        }
        break;
    case ZCV_EASE_IN_CUBIC:
        *out = t * t * t;
        break;
    case ZCV_EASE_OUT_CUBIC:
        u = 1.0 - t;
        *out = 1.0 - u * u * u;
        break;
    case ZCV_EASE_IN_OUT_CUBIC:
        if (t < 0.5) {
            *out = 4.0 * t * t * t;
        } else {
            u = -2.0 * t + 2.0;
            *out = 1.0 - 0.5 * u * u * u;
        }
        break;
    case ZCV_EASE_SMOOTHSTEP:
        *out = t * t * (3.0 - 2.0 * t);
        break;
    default:
        return false;
    }
    return isfinite(*out);
}

bool zcv_ease_eval(enum zcv_ease kind, float t, float *out_val)
{
    double y;
    if (!out_val || !zcv_t_ok(t)) {
        if (out_val)
            *out_val = 0.f;
        return false;
    }
    if (!zcv_ease_kind_ok(kind)) {
        *out_val = 0.f;
        return false;
    }
    if (t == 0.f) {
        *out_val = 0.f;
        return true;
    }
    if (t == 1.f) {
        *out_val = 1.f;
        return true;
    }
    if (!zcv_ease_poly(kind, (double)t, &y) || !zcv_finite_f((float)y)) {
        *out_val = 0.f;
        return false;
    }
    *out_val = (float)y;
    return true;
}
