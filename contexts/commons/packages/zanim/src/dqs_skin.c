/* SPDX-License-Identifier: Apache-2.0 */
#include "zanim_internal.h"

static zanim_quat accumulate(zanim_quat a, zanim_quat b, float w)
{
    return (zanim_quat){a.x + w*b.x, a.y + w*b.y, a.z + w*b.z, a.w + w*b.w};
}

static int unit_dq(zanim_dq q)
{
    if (!quat_ok(q.real) || !quat_ok(q.dual))
        return 0;
    double scale = hypot(hypot(q.dual.x, q.dual.y), hypot(q.dual.z, q.dual.w));
    return fabs(qdot(q.real, q.real) - 1) <= 1e-5 &&
           fabs(qdot(q.real, q.dual)) <= 1e-5 * (1 + scale);
}

int zanim_dq_from_trs(zanim_trs pose, zanim_dq *out)
{
    if (!out || !rigid(pose))
        return -1;
    zanim_vec3 t = vscale(pose.t, 0.5f);
    zanim_quat r = qnorm(pose.r);
    zanim_dq q = {r, qmul((zanim_quat){t.x, t.y, t.z, 0}, r)};
    if (!unit_dq(q))
        return -1;
    *out = q;
    return 0;
}

int zanim_dq_to_trs(zanim_dq dq, zanim_trs *out)
{
    if (!out || !unit_dq(dq))
        return -1;
    zanim_quat t = qmul(dq.dual, conjugate(dq.real));
    zanim_vec3 v = {2*t.x, 2*t.y, 2*t.z};
    if (!vec3_ok(v))
        return -1;
    *out = (zanim_trs){v, qnorm(dq.real), {1, 1, 1}};
    return 0;
}

static int blend4(const zanim_dq *q, const float *weights, zanim_trs *out)
{
    int first = 4;
    float total = 0;
    for (int i = 0; i < 4; ++i) {
        float w = weights[i];
        if (!(w >= 0 && w <= 1))
            return -1;
        if (w && !unit_dq(q[i]))
            return -1;
        if (w && first == 4)
            first = i;
        total += w;
    }
    if (!total)
        return -1;

    zanim_dq sum = {0};
    for (int i = first; i < 4; ++i) {
        if (!weights[i])
            continue;
        float w = weights[i] / total;
        if (qdot(q[first].real, q[i].real) < 0)
            w = -w;
        sum.real = accumulate(sum.real, q[i].real, w);
        sum.dual = accumulate(sum.dual, q[i].dual, w);
    }
    float len = sqrtf(qdot(sum.real, sum.real));
    if (!(len > 0))
        return -1;
    sum.real = qnorm(sum.real);
    sum.dual = accumulate((zanim_quat){0}, sum.dual, 1/len);
    /* Project away the dual component parallel to the real part. */
    sum.dual = accumulate(sum.dual, sum.real, -qdot(sum.real, sum.dual));
    return zanim_dq_to_trs(sum, out);
}

int zanim_skin4(const zanim_dq palette[4], const float weights[4],
                zanim_vec3 point, zanim_vec3 normal,
                zanim_vec3 *position_out, zanim_vec3 *normal_out)
{
    zanim_trs pose;
    if (!palette || !weights || !position_out || !normal_out ||
        !vec3_ok(point) || !vec3_ok(normal) || blend4(palette, weights, &pose))
        return -1;
    double len = hypot(hypot(normal.x, normal.y), normal.z);
    if (!len)
        return -1;
    zanim_vec3 n = {normal.x/len, normal.y/len, normal.z/len};
    zanim_vec3 p = vadd(quat_rot(pose.r, point), pose.t);
    if (!vec3_ok(p))
        return -1;
    *position_out = p;
    *normal_out = quat_rot(pose.r, n);
    return 0;
}
