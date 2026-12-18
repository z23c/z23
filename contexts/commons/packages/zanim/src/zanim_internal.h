/* SPDX-License-Identifier: Apache-2.0 */
#ifndef ZANIM_INTERNAL_H
#define ZANIM_INTERNAL_H
#include "zanim/zanim.h"

#include <math.h>
#include <string.h>

static inline int finf(float v)
{
    return isfinite(v) ? 1 : 0;
}

static inline int vec3_ok(zanim_vec3 v)
{
    if (!finf(v.x) || !finf(v.y) || !finf(v.z))
        return 0;
    return 1;
}

static inline int quat_ok(zanim_quat q)
{
    if (!finf(q.x) || !finf(q.y) || !finf(q.z) || !finf(q.w))
        return 0;
    return 1;
}

static inline int trs_ok(const zanim_trs *p)
{
    if (!vec3_ok(p->t) || !quat_ok(p->r) || !vec3_ok(p->s))
        return 0;
    return 1;
}

static inline zanim_vec3 vadd(zanim_vec3 a, zanim_vec3 b)
{
    zanim_vec3 r;
    r.x = a.x + b.x;
    r.y = a.y + b.y;
    r.z = a.z + b.z;
    return r;
}

static inline zanim_vec3 vsub(zanim_vec3 a, zanim_vec3 b)
{
    zanim_vec3 r;
    r.x = a.x - b.x;
    r.y = a.y - b.y;
    r.z = a.z - b.z;
    return r;
}

static inline zanim_vec3 vscale(zanim_vec3 a, float s)
{
    zanim_vec3 r;
    r.x = a.x * s;
    r.y = a.y * s;
    r.z = a.z * s;
    return r;
}

static inline float vdot(zanim_vec3 a, zanim_vec3 b)
{
    return a.x * b.x + a.y * b.y + a.z * b.z;
}

static inline zanim_vec3 vcross(zanim_vec3 a, zanim_vec3 b)
{
    zanim_vec3 r;
    r.x = a.y * b.z - a.z * b.y;
    r.y = a.z * b.x - a.x * b.z;
    r.z = a.x * b.y - a.y * b.x;
    return r;
}

static inline float vlen(zanim_vec3 v)
{
    float s = vdot(v, v);
    if (!(s > 0.f) || !finf(s))
        return 0.f;
    return sqrtf(s);
}

static inline zanim_vec3 vnorm(zanim_vec3 v, zanim_vec3 fallback)
{
    float len = vlen(v);
    if (!(len > 1e-8f))
        return fallback;
    return vscale(v, 1.f / len);
}

static inline zanim_vec3 vlerp(zanim_vec3 a, zanim_vec3 b, float u)
{
    zanim_vec3 r;
    r.x = a.x + (b.x - a.x) * u;
    r.y = a.y + (b.y - a.y) * u;
    r.z = a.z + (b.z - a.z) * u;
    return r;
}

static inline float qdot(zanim_quat a, zanim_quat b)
{
    return a.x * b.x + a.y * b.y + a.z * b.z + a.w * b.w;
}

static inline zanim_quat qident(void)
{
    zanim_quat id;
    id.x = 0.f;
    id.y = 0.f;
    id.z = 0.f;
    id.w = 1.f;
    return id;
}

/* Max-abs scale keeps huge and tiny finite quaternions off the squared-norm
 * overflow and underflow cliffs. A zero quaternion is identity. */
static inline zanim_quat qnorm(zanim_quat q)
{
    double x = (double)q.x;
    double y = (double)q.y;
    double z = (double)q.z;
    double w = (double)q.w;
    double m = fabs(x);
    double s;
    double inv;
    if (fabs(y) > m)
        m = fabs(y);
    if (fabs(z) > m)
        m = fabs(z);
    if (fabs(w) > m)
        m = fabs(w);
    if (!(m > 0.0) || !isfinite(m))
        return qident();
    x /= m;
    y /= m;
    z /= m;
    w /= m;
    s = x * x + y * y + z * z + w * w;
    if (!(s > 0.0) || !isfinite(s))
        return qident();
    inv = 1.0 / sqrt(s);
    q.x = (float)(x * inv);
    q.y = (float)(y * inv);
    q.z = (float)(z * inv);
    q.w = (float)(w * inv);
    if (!quat_ok(q))
        return qident();
    return q;
}

static inline zanim_quat qmul(zanim_quat a, zanim_quat b)
{
    zanim_quat r;
    r.x = a.w * b.x + a.x * b.w + a.y * b.z - a.z * b.y;
    r.y = a.w * b.y - a.x * b.z + a.y * b.w + a.z * b.x;
    r.z = a.w * b.z + a.x * b.y - a.y * b.x + a.z * b.w;
    r.w = a.w * b.w - a.x * b.x - a.y * b.y - a.z * b.z;
    return r;
}

static inline zanim_quat qneg(zanim_quat q)
{
    q.x = -q.x;
    q.y = -q.y;
    q.z = -q.z;
    q.w = -q.w;
    return q;
}

static inline zanim_quat qnlerp(zanim_quat a, zanim_quat b, float u)
{
    zanim_quat r;
    r.x = a.x + (b.x - a.x) * u;
    r.y = a.y + (b.y - a.y) * u;
    r.z = a.z + (b.z - a.z) * u;
    r.w = a.w + (b.w - a.w) * u;
    return qnorm(r);
}

static inline zanim_quat qslerp(zanim_quat a, zanim_quat b, float u)
{
    zanim_quat r;
    float d = qdot(a, b);
    float theta;
    float s;
    float w0;
    float w1;
    if (d < 0.f) {
        b = qneg(b);
        d = -d;
    }
    if (d > 0.9995f)
        return qnlerp(a, b, u);
    theta = acosf(d > 1.f ? 1.f : d);
    s = sinf(theta);
    if (!(s > 1e-6f))
        return qnorm(a);
    w0 = sinf((1.f - u) * theta) / s;
    w1 = sinf(u * theta) / s;
    r.x = a.x * w0 + b.x * w1;
    r.y = a.y * w0 + b.y * w1;
    r.z = a.z * w0 + b.z * w1;
    r.w = a.w * w0 + b.w * w1;
    return qnorm(r);
}

static inline zanim_trs lerp_trs(zanim_trs a, zanim_trs b, float u)
{
    zanim_trs o;
    o.t = vlerp(a.t, b.t, u);
    o.r = qslerp(qnorm(a.r), qnorm(b.r), u);
    o.s = vlerp(a.s, b.s, u);
    return o;
}

static inline zanim_vec3 quat_rot(zanim_quat q, zanim_vec3 v)
{
    zanim_vec3 u;
    zanim_vec3 t;
    zanim_vec3 c;
    zanim_vec3 r;
    q = qnorm(q);
    u.x = q.x;
    u.y = q.y;
    u.z = q.z;
    t = vscale(vcross(u, v), 2.f);
    c = vcross(u, t);
    r.x = v.x + q.w * t.x + c.x;
    r.y = v.y + q.w * t.y + c.y;
    r.z = v.z + q.w * t.z + c.z;
    return r;
}

static inline zanim_trs mul_trs(zanim_trs parent, zanim_trs child)
{
    zanim_trs o;
    zanim_vec3 scaled;
    parent.r = qnorm(parent.r);
    child.r = qnorm(child.r);
    scaled.x = parent.s.x * child.t.x;
    scaled.y = parent.s.y * child.t.y;
    scaled.z = parent.s.z * child.t.z;
    o.t = vadd(parent.t, quat_rot(parent.r, scaled));
    o.r = qnorm(qmul(parent.r, child.r));
    o.s.x = parent.s.x * child.s.x;
    o.s.y = parent.s.y * child.s.y;
    o.s.z = parent.s.z * child.s.z;
    return o;
}

static inline int rigid(zanim_trs p)
{
    return trs_ok(&p) && p.s.x == 1 && p.s.y == 1 && p.s.z == 1 &&
           (p.r.x || p.r.y || p.r.z || p.r.w);
}

static inline zanim_quat conjugate(zanim_quat q)
{
    return (zanim_quat){-q.x, -q.y, -q.z, q.w};
}
#endif
