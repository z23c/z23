/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

zre_velocity zre_derivatives(zre_vec start, zre_vec end, const zre_segment *seg)
{
    zre_vec chord = zre_sub(end, start);
    return (zre_velocity){seg->tan_start,
                          zre_add(chord, zre_add(zre_sub(chord, seg->tan_start),
                                                 zre_sub(chord, seg->tan_end))),
                          seg->tan_end};
}

static zre_vec tangent_offset(const zre_segment *seg, double t)
{
    zre_vec offset = zre_blend(seg->tan_start, zre_scale(seg->tan_end, -1), t);
    return zre_scale(offset, t*(1-t));
}

bool zre_eval(const zre_network *net, zre_id id, double t,
              zre_vec *out_position, zre_vec *out_tangent)
{
    if (!out_position || !out_tangent || out_position == out_tangent || !(t >= 0 && t <= 1))
        return false;
    const zre_segment *seg = zre_find_segment(net, id);
    if (!seg)
        return false;
    const zre_node *a = zre_find_node(net, seg->start_node);
    const zre_node *b = zre_find_node(net, seg->end_node);
    if (!a || !b)
        return false;
    zre_vec start = a->pos_xyz, end = b->pos_xyz;
    zre_velocity v = zre_derivatives(start, end, seg);
    zre_vec position = zre_add(zre_blend(start, end, t*t*(3 - 2*t)), tangent_offset(seg, t));
    zre_vec tangent = t == 0 ? v.a : t == 1 ? v.c
        : zre_blend(zre_blend(v.a, v.b, t), zre_blend(v.b, v.c, t), t);
    if (!zre_finite(position) || !zre_finite(tangent))
        return false;
    *out_position = position;
    *out_tangent = tangent;
    return true;
}

static bool preserves_offset(zre_vec origin, zre_vec position, zre_vec expected)
{
    double size = zre_norm(expected);
    double error = zre_norm(zre_sub(zre_sub(position, origin), expected));
    return isfinite(size) && error <= 1e-8 * size;
}

bool zre_split_sample(const zre_network *net, const zre_segment *seg, double t,
                      zre_vec *position, zre_vec *tangent)
{
    if (!zre_eval(net, seg->seg_id, t, position, tangent))
        return false;
    zre_vec start = zre_find_node(net, seg->start_node)->pos_xyz;
    zre_vec end = zre_find_node(net, seg->end_node)->pos_xyz;
    zre_vec chord = zre_sub(end, start), offset = tangent_offset(seg, t);
    double u = 1 - t;
    /* Check both local offsets before absolute rounding distorts a child. */
    return preserves_offset(start, *position, zre_add(zre_scale(chord, t*t*(3-2*t)), offset)) &&
           preserves_offset(end, *position, zre_add(zre_scale(chord, -u*u*(1+2*t)), offset));
}
