/* SPDX-License-Identifier: Apache-2.0 */
#include "zlm_internal.h"

static bool contains(zlm_tile a, zlm_tile b)
{
    return a.width == b.width && a.height == b.height && a.x0 <= b.x0 && a.y0 <= b.y0 &&
           a.x1 >= b.x1 && a.y1 >= b.y1;
}
static bool sane(zlm_sum a) { return a.sample_count || !(a.rgb[0] | a.rgb[1] | a.rgb[2]); }
static bool fits(zlm_sum a, zlm_sum b)
{
    if (!sane(a) || !sane(b) || UINT32_MAX - a.sample_count < b.sample_count)
        return false;
    for (int i = 0; i < 3; i++)
        if (UINT64_MAX - a.rgb[i] < b.rgb[i])
            return false;
    return true;
}
bool zlm_merge(zlm_buffer dst, zlm_buffer src)
{
    zlm_tile a = dst.tile, b = src.tile;
    if (!zlm_ok(dst) || !zlm_ok(src) || !contains(a, b))
        return false;
    if (!zlm_disjoint(dst.data, zlm_size(a) * sizeof(zlm_sum), src.data,
                      zlm_size(b) * sizeof(zlm_sum)))
        return false;
    /* Validate every addition before committing the first one. */
    for (int pass = 0; pass < 2; pass++) {
        size_t i = 0;
        for (uint32_t y = b.y0; y < b.y1; y++) {
            zlm_sum *row = dst.data + (size_t)(y - a.y0) * (a.x1 - a.x0) + (b.x0 - a.x0);
            for (uint32_t x = b.x0; x < b.x1; x++, i++, row++) {
                zlm_sum s = src.data[i];
                if (!pass) {
                    if (!fits(*row, s))
                        return false;
                    continue;
                }
                row->sample_count += s.sample_count;
                for (int k = 0; k < 3; k++)
                    row->rgb[k] += s.rgb[k];
            }
        }
    }
    return true;
}
bool zlm_resolve(zlm_buffer b, zlm_pixel *out, size_t capacity)
{
    size_t n = zlm_size(b.tile);
    if (!zlm_ok(b) || !out || capacity < n ||
        !zlm_disjoint(b.data, n * sizeof(zlm_sum), out, n * sizeof *out))
        return false;
    for (size_t i = 0; i < n; i++)
        if (!sane(b.data[i]))
            return false;
    for (size_t i = 0; i < n; i++) {
        zlm_sum s = b.data[i];
        double d = s.sample_count ? ZLM_SCALE * s.sample_count : 1;
        out[i] = (zlm_pixel){{s.rgb[0] / d, s.rgb[1] / d, s.rgb[2] / d}, s.sample_count != 0};
    }
    return true;
}
