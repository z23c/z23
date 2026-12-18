/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

bool zrb_overlap(const void *a, size_t an, const void *b, size_t bn)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x <= y ? y - x < an : x - y < bn;
}

zanim_quat zrb_normalize(quat q)
{
    double k = 1 / sqrt(q.w*q.w + q.x*q.x + q.y*q.y + q.z*q.z);
    return (zanim_quat){(float)(q.x*k), (float)(q.y*k),
                        (float)(q.z*k), (float)(q.w*k)};
}

quat zrb_mul(quat a, quat b)
{
    vec u = {a.x, a.y, a.z}, v = {b.x, b.y, b.z};
    vec r = add(cross(u, v), add(scale(u, b.w), scale(v, a.w)));
    return (quat){a.w*b.w - dot(u, v), r.x, r.y, r.z};
}

quat zrb_rotation(vec rotation_vector)
{
    double angle = length(rotation_vector);
    double k = angle > 1e-9 ? sin(angle/2) / angle : 0.5;
    vec v = scale(rotation_vector, k);
    return (quat){cos(angle/2), v.x, v.y, v.z};
}

/* Shortest world-space rotation vector taking b to a. */
vec zrb_error(quat a, quat b)
{
    quat d = zrb_mul(a, inverse(b));
    vec v = {d.x, d.y, d.z};
    double n = length(v);
    double k = n > 1e-9 ? 2 * atan2(n, fabs(d.w)) / n : 2;
    return scale(v, d.w < 0 ? -k : k);
}

quat zrb_arc(vec a, vec b)
{
    vec axis = cross(a, b);
    double d = dot(a, b);
    if (d < -0.999999999) {
        vec basis = fabs(a.x) < 0.8 ? (vec){1,0,0} : (vec){0,1,0};
        axis = unit(cross(a, basis));
        return (quat){0, axis.x, axis.y, axis.z};
    }
    return from_quat(zrb_normalize((quat){1 + d, axis.x, axis.y, axis.z}));
}

bool zrb_pelvis_frame(const vec *p, quat *out)
{
    vec x = unit(sub(p[ZRG_L_THIGH], p[ZRG_R_THIGH]));
    vec y = unit(sub(p[ZRG_SPINE], p[ZRG_PELVIS]));
    vec z = unit(cross(x, y));
    y = cross(z, x);
    zdq_matrix m = {{{x.x,y.x,z.x,0}, {x.y,y.y,z.y,0},
                     {x.z,y.z,z.z,0}, {0,0,0,1}}};
    zdq_pose rigid;
    if (!zdq_from_matrix(m, &rigid))
        return false;
    *out = rigid.real;
    return true;
}

static bool sample_one(zanim_trs pose, const zdq_pose *alignment, zanim_trs *out)
{
    quat q = from_quat(pose.r);
    double n = q.w*q.w + q.x*q.x + q.y*q.y + q.z*q.z;
    vec t = from_anim(pose.t);
    if (!bounded(t, 1e6) || !bounded(from_anim(pose.s), 1e6)
        || !(n > 0 && isfinite(n)))
        return false;
    if (alignment) {
        zdq_vec p;
        if (!zdq_point(*alignment, (zdq_vec){t.x,t.y,t.z}, &p))
            return false;
        t = (vec){p.x,p.y,p.z};
        if (!bounded(t, 1e6))
            return false;
        q = zrb_mul(alignment->real, q);
    }
    *out = (zanim_trs){to_anim(t), zrb_normalize(q), pose.s};
    return true;
}

bool zrb_sample(const zanim_trs *in, const zdq_pose *alignment, zanim_trs *out)
{
    for (unsigned i = 0; i < ZRG_NODE_COUNT; ++i)
        if (!sample_one(in[i], alignment, &out[i]))
            return false;
    return true;
}

bool zrb_output(const struct zragblend *s, zanim_trs *out)
{
    for (unsigned i = 0; i < ZRG_NODE_COUNT; ++i) {
        float weight = (float)s->weight;
        if (s->mode == ZRAGBLEND_PARTIAL_ACTIVE)
            weight = s->weights[i];
        if (weight == 0)
            out[i] = s->animation[i];
        else if (weight == 1)
            out[i] = s->physics[i];
        else if (zanim_blend_poses(&s->animation[i], &s->physics[i], 1, weight, &out[i]))
            return false;
    }
    return true;
}
