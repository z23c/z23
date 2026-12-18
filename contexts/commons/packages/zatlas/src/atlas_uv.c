// SPDX-License-Identifier: Apache-2.0
// purpose: Clockwise chart mapping and its inverse in normalized coordinates.
#include "zatl_internal.h"

static bool axis_ok(uint32_t start, uint32_t length, uint32_t limit,
                    uint32_t gutter, bool inset)
{
    return length > (uint32_t)inset && start >= gutter &&
           (uint64_t)start + length + gutter <= limit;
}

bool zatl_make_transform(zatl_config c, const zatl_placement *p,
                         bool inset, zatl_transform *out)
{
    if (!p || !out || !zatl_valid_config(c) || p->page_index >= c.max_pages ||
        p->rotated_90 > (uint32_t)c.allow_rotation ||
        !axis_ok(p->x, p->w, c.atlas_w, c.gutter_px, inset) ||
        !axis_ok(p->y, p->h, c.atlas_h, c.gutter_px, inset))
        return false;
    double offset = inset ? 0.5 : 0.0;
    *out = (zatl_transform){
        (p->w - 2 * offset) / c.atlas_w, (p->h - 2 * offset) / c.atlas_h,
        (p->x + offset) / c.atlas_w, (p->y + offset) / c.atlas_h, p->rotated_90
    };
    return true;
}

zatl_uv zatl_forward(zatl_transform t, zatl_uv chart)
{
    double u = t.rotated_90 ? 1 - chart.v : chart.u;
    double v = t.rotated_90 ? chart.u : chart.v;
    return (zatl_uv){t.bias_u + u * t.scale_u, t.bias_v + v * t.scale_v};
}

zatl_uv zatl_inverse(zatl_transform t, zatl_uv atlas)
{
    double u = (atlas.u - t.bias_u) / t.scale_u;
    double v = (atlas.v - t.bias_v) / t.scale_v;
    return t.rotated_90 ? (zatl_uv){v, 1 - u} : (zatl_uv){u, v};
}
