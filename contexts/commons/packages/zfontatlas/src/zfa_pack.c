/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * Deterministic bottom-left skyline rectangle packer.
 */
#include "zfontatlas/zfontatlas.h"

#include <string.h>

static int sprites_ok(const zfa_sprite *in, uint32_t count, uint32_t pad)
{
    for (uint32_t i = 0; i < count; i++) {
        if (in[i].w == 0 || in[i].h == 0)
            return ZFA_ERR_RANGE;
        if (pad > UINT32_MAX - in[i].w || pad > UINT32_MAX - in[i].h)
            return ZFA_ERR_RANGE;
    }
    return ZFA_OK;
}

static int fit_at(const zfa_sky_node *nd, uint32_t nn, uint32_t aw, uint32_t ah,
                  uint32_t i, uint32_t rw, uint32_t rh, uint32_t *y_out)
{
    uint32_t y = 0;
    uint32_t end;
    uint32_t k;
    if (nd[i].x > aw || rw > aw - nd[i].x)
        return 0;
    end = nd[i].x + rw;
    k = i;
    while (k < nn) {
        if (nd[k].y > y)
            y = nd[k].y;
        if (y > ah || rh > ah - y)
            return 0;
        if (nd[k].x > UINT32_MAX - nd[k].w)
            return 0;
        if (nd[k].x + nd[k].w >= end) {
            *y_out = y;
            return 1;
        }
        k++;
    }
    return 0;
}

static int find_bl(const zfa_sky_node *nd, uint32_t nn, uint32_t aw, uint32_t ah,
                   uint32_t rw, uint32_t rh, uint32_t *bi, uint32_t *bx,
                   uint32_t *by)
{
    int found = 0;
    uint32_t best_y = 0;
    uint32_t best_x = 0;
    uint32_t best_i = 0;
    for (uint32_t i = 0; i < nn; i++) {
        uint32_t y = 0;
        uint32_t x;
        if (!fit_at(nd, nn, aw, ah, i, rw, rh, &y))
            continue;
        x = nd[i].x;
        if (!found || y < best_y || (y == best_y && x < best_x)) {
            found = 1;
            best_y = y;
            best_x = x;
            best_i = i;
        }
    }
    if (!found)
        return 0;
    *bi = best_i;
    *bx = best_x;
    *by = best_y;
    return 1;
}

static void cover_rest(zfa_sky_node *nd, uint32_t *nn, uint32_t i)
{
    uint32_t k = i + 1;
    while (k < *nn) {
        uint32_t right = nd[k - 1].x + nd[k - 1].w;
        uint32_t shrink;
        if (nd[k].x >= right)
            return;
        shrink = right - nd[k].x;
        if (shrink < nd[k].w) {
            nd[k].x += shrink;
            nd[k].w -= shrink;
            return;
        }
        memmove(&nd[k], &nd[k + 1], (*nn - k - 1) * sizeof *nd);
        *nn -= 1;
    }
}

static int insert_node(zfa_sky_node *nd, uint32_t *nn, uint32_t cap,
                       uint32_t i, uint32_t x, uint32_t y, uint32_t w)
{
    if (*nn >= cap || i > *nn)
        return 0;
    memmove(&nd[i + 1], &nd[i], (*nn - i) * sizeof *nd);
    nd[i].x = x;
    nd[i].y = y;
    nd[i].w = w;
    *nn += 1;
    cover_rest(nd, nn, i);
    return 1;
}

static void merge_nodes(zfa_sky_node *nd, uint32_t *nn)
{
    uint32_t i = 0;
    while (i + 1 < *nn) {
        uint32_t right = nd[i].x + nd[i].w;
        if (nd[i].y != nd[i + 1].y || right != nd[i + 1].x) {
            i++;
            continue;
        }
        nd[i].w += nd[i + 1].w;
        memmove(&nd[i + 1], &nd[i + 2], (*nn - i - 2) * sizeof *nd);
        *nn -= 1;
    }
}

static double occupancy(const zfa_rect *out, uint32_t n, uint32_t aw, uint32_t ah)
{
    uint64_t used = 0;
    for (uint32_t i = 0; i < n; i++)
        used += (uint64_t)out[i].w * (uint64_t)out[i].h;
    return (double)used / ((double)aw * (double)ah);
}

static int pack_args(uint32_t aw, uint32_t ah, uint32_t count, uint32_t node_cap,
                     const zfa_sprite *in, const zfa_rect *out,
                     const zfa_sky_node *nodes, const zfa_pack_info *info)
{
    if (!info)
        return ZFA_ERR_NULL;
    if (aw == 0 || ah == 0)
        return ZFA_ERR_RANGE;
    if (count == 0)
        return ZFA_OK;
    if (!in || !out || !nodes)
        return ZFA_ERR_NULL;
    if (count == UINT32_MAX || node_cap < count + 1u)
        return ZFA_ERR_OVERFLOW;
    return ZFA_OK;
}

static int place_one(zfa_sky_node *nodes, uint32_t *nn, uint32_t node_cap,
                     uint32_t aw, uint32_t ah, const zfa_sprite *sp, uint32_t pad,
                     zfa_rect *dst)
{
    uint32_t rw = sp->w + pad;
    uint32_t rh = sp->h + pad;
    uint32_t bi = 0;
    uint32_t bx = 0;
    uint32_t by = 0;
    if (!find_bl(nodes, *nn, aw, ah, rw, rh, &bi, &bx, &by))
        return ZFA_ERR_NOSPACE;
    if (by > UINT32_MAX - rh)
        return ZFA_ERR_RANGE;
    if (!insert_node(nodes, nn, node_cap, bi, bx, by + rh, rw))
        return ZFA_ERR_OVERFLOW;
    merge_nodes(nodes, nn);
    dst->id = sp->id;
    dst->x = bx;
    dst->y = by;
    dst->w = sp->w;
    dst->h = sp->h;
    return ZFA_OK;
}

int zfa_skyline_pack(uint32_t atlas_w, uint32_t atlas_h, uint32_t pad,
                     const zfa_sprite *in, uint32_t count,
                     zfa_rect *out, zfa_sky_node *nodes, uint32_t node_cap,
                     zfa_pack_info *info)
{
    uint32_t nn = 1;
    uint32_t placed = 0;
    int rc = pack_args(atlas_w, atlas_h, count, node_cap, in, out, nodes, info);
    if (rc)
        return rc;
    info->placed = 0;
    info->occupancy = 0.0;
    if (count == 0)
        return ZFA_OK;
    rc = sprites_ok(in, count, pad);
    if (rc)
        return rc;
    nodes[0].x = 0;
    nodes[0].y = 0;
    nodes[0].w = atlas_w;
    for (uint32_t i = 0; i < count; i++) {
        rc = place_one(nodes, &nn, node_cap, atlas_w, atlas_h, &in[i], pad,
                       &out[placed]);
        if (rc) {
            info->placed = placed;
            info->occupancy = occupancy(out, placed, atlas_w, atlas_h);
            return rc;
        }
        placed++;
    }
    info->placed = placed;
    info->occupancy = occupancy(out, placed, atlas_w, atlas_h);
    return ZFA_OK;
}
