// SPDX-License-Identifier: Apache-2.0
// purpose: Validate inputs, fill successive pages and account for pixels.
#include "zatl_internal.h"

static bool power_of_two(uint32_t n)
{
    return n && !(n & (n - 1));
}

bool zatl_valid_config(zatl_config c)
{
    return power_of_two(c.atlas_w) && power_of_two(c.atlas_h) && c.max_pages &&
           c.gutter_px < c.atlas_w && c.gutter_px < c.atlas_h &&
           c.max_pages <= UINT64_MAX / c.atlas_w / c.atlas_h;
}

static bool fits(zatl_config c, zatl_rect r)
{
    uint64_t pad = 2ull * c.gutter_px;
    uint64_t w = r.w + pad, h = r.h + pad;
    return (w <= c.atlas_w && h <= c.atlas_h) ||
           (c.allow_rotation && h <= c.atlas_w && w <= c.atlas_h);
}

static zatl_status prepare(zatl_config c, const zatl_rect *input, size_t n,
                           zatl_placement *out)
{
    for (size_t i = 0; i < n; ++i) {
        zatl_rect r = input[i];
        if (!r.w || !r.h)
            return ZATL_INVALID;
        for (size_t j = 0; j < i; ++j)
            if (r.id == input[j].id)
                return ZATL_INVALID;
        if (!fits(c, r))
            return ZATL_NO_SPACE;
        out[i] = (zatl_placement){r.id, 0, 0, r.w, r.h, UINT32_MAX, 0};
    }
    zatl_sort(out, n);
    return ZATL_OK;
}

static zatl_status fill(zatl_config c, zatl_placement *out, size_t n,
                        zatl_list list, zatl_stats *stats)
{
    size_t remaining = n;
    while (remaining && stats->pages < c.max_pages) {
        list.items[0] = (zatl_space){0, 0, c.atlas_w, c.atlas_h};
        list.used = 1;
        for (size_t i = 0; i < n; ++i) {
            zatl_placement *p = &out[i];
            if (p->page_index != UINT32_MAX)
                continue;
            zatl_status status = zatl_place(&list, c, stats->pages, p);
            if (status == ZATL_SCRATCH_FULL)
                return status;
            if (status == ZATL_NO_SPACE)
                continue;
            --remaining;
            uint64_t area = (uint64_t)p->w * p->h, pad = 2ull * c.gutter_px;
            stats->chart_px += area;
            stats->gutter_px += (p->w + pad) * (p->h + pad) - area;
        }
        ++stats->pages;
    }
    return remaining ? ZATL_NO_SPACE : ZATL_OK;
}

zatl_status zatl_pack(zatl_config c, const zatl_rect *input, size_t count,
                      zatl_placement *out, size_t cap, zatl_space *scratch,
                      size_t scratch_cap, zatl_stats *stats)
{
    if (!zatl_valid_config(c) || !input || !out || !stats || !scratch ||
        !count || count > cap || !scratch_cap || cap > SIZE_MAX / sizeof(*out) ||
        scratch_cap > SIZE_MAX / sizeof(*scratch))
        return ZATL_INVALID;
    zatl_status status = prepare(c, input, count, out);
    if (status != ZATL_OK)
        return status;
    zatl_stats result = {0};
    status = fill(c, out, count, (zatl_list){scratch, 0, scratch_cap}, &result);
    if (status != ZATL_OK)
        return status;
    uint64_t total = (uint64_t)c.atlas_w * c.atlas_h * result.pages;
    result.wasted_px = total - result.chart_px;
    result.free_px = result.wasted_px - result.gutter_px;
    result.occupancy = (double)result.chart_px / (double)total;
    *stats = result;
    return ZATL_OK;
}

uint64_t zatl_digest(const zatl_placement *out, size_t count)
{
    if (!out || !count)
        return 0;
    uint64_t hash = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < count; ++i) {
        zatl_placement p = out[i];
        uint32_t fields[] = {p.id, p.x, p.y, p.w, p.h, p.page_index, p.rotated_90};
        for (size_t j = 0; j < sizeof fields / sizeof fields[0]; ++j)
            for (unsigned shift = 0; shift < 32; shift += 8) {
                hash ^= (fields[j] >> shift) & 255u;
                hash *= UINT64_C(1099511628211);
            }
    }
    return hash;
}
