/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmeshopt/zmeshopt.h"
#include "zmeshopt_internal.h"

#include <string.h>

static uint32_t fbits(float f)
{
    uint32_t u;
    memcpy(&u, &f, sizeof u);
    return u;
}

static int same_xyz(struct zmeshopt_vec3 a, struct zmeshopt_vec3 b)
{
    if (fbits(a.x) != fbits(b.x))
        return 0;
    if (fbits(a.y) != fbits(b.y))
        return 0;
    if (fbits(a.z) != fbits(b.z))
        return 0;
    return 1;
}

static uint32_t canonical(const struct zmeshopt_vec3 *pos, uint32_t v)
{
    uint32_t j;
    for (j = 0; j < v; ++j) {
        if (same_xyz(pos[j], pos[v]))
            return j;
    }
    return v;
}

static uint32_t kept_count(const struct zmeshopt_vec3 *pos, const uint32_t *idx,
                           uint32_t tris)
{
    uint32_t n = 0;
    uint32_t t;
    for (t = 0; t < tris; ++t) {
        uint32_t a = canonical(pos, idx[t * 3u]);
        uint32_t b = canonical(pos, idx[t * 3u + 1u]);
        uint32_t c = canonical(pos, idx[t * 3u + 2u]);
        if (a == b)
            continue;
        if (b == c)
            continue;
        if (a == c)
            continue;
        n += 3u;
    }
    return n;
}

static int weld_nulls(uint32_t vertex_count, uint32_t index_count,
                      const struct zmeshopt_vec3 *pos, const uint32_t *remap,
                      const uint32_t *out_indices, const uint32_t *out_n)
{
    if (out_n == 0)
        return ZMESHOPT_ERR_NULL;
    if (vertex_count != 0u) {
        if (pos == 0)
            return ZMESHOPT_ERR_NULL;
        if (remap == 0)
            return ZMESHOPT_ERR_NULL;
    }
    if (index_count != 0u) {
        if (out_indices == 0)
            return ZMESHOPT_ERR_NULL;
    }
    return ZMESHOPT_OK;
}

static int weld_alias(const struct zmeshopt_vec3 *pos, uint32_t vertex_count,
                      const uint32_t *indices, uint32_t index_count,
                      const uint32_t *remap, const uint32_t *out_indices,
                      uint32_t out_cap, const uint32_t *out_n)
{
    size_t ob = 0;
    size_t ib = 0;
    size_t pb = 0;
    size_t rb = 0;
    if (zmeshopt_span(index_count, sizeof *indices, &ib) != ZMESHOPT_OK)
        return ZMESHOPT_ERR_RANGE;
    if (zmeshopt_span(vertex_count, sizeof *pos, &pb) != ZMESHOPT_OK)
        return ZMESHOPT_ERR_RANGE;
    if (zmeshopt_span(vertex_count, sizeof *remap, &rb) != ZMESHOPT_OK)
        return ZMESHOPT_ERR_RANGE;
    if (zmeshopt_span(out_cap, sizeof *out_indices, &ob) != ZMESHOPT_OK)
        return ZMESHOPT_ERR_RANGE;
    if (zmeshopt_overlap(indices, ib, out_indices, ib))
        return ZMESHOPT_ERR_ALIAS;
    if (zmeshopt_overlap(remap, rb, indices, ib))
        return ZMESHOPT_ERR_ALIAS;
    if (zmeshopt_overlap(remap, rb, out_indices, ib))
        return ZMESHOPT_ERR_ALIAS;
    if (zmeshopt_overlap(pos, pb, remap, rb))
        return ZMESHOPT_ERR_ALIAS;
    if (zmeshopt_overlap(pos, pb, out_indices, ib))
        return ZMESHOPT_ERR_ALIAS;
    if (zmeshopt_overlap(out_n, sizeof *out_n, indices, ib))
        return ZMESHOPT_ERR_ALIAS;
    if (zmeshopt_overlap(out_n, sizeof *out_n, pos, pb))
        return ZMESHOPT_ERR_ALIAS;
    if (zmeshopt_overlap(out_n, sizeof *out_n, remap, rb))
        return ZMESHOPT_ERR_ALIAS;
    if (zmeshopt_overlap(out_n, sizeof *out_n, out_indices, ob))
        return ZMESHOPT_ERR_ALIAS;
    return ZMESHOPT_OK;
}

static int weld_args(const struct zmeshopt_vec3 *pos, uint32_t vertex_count,
                     const uint32_t *indices, uint32_t index_count,
                     const uint32_t *remap, const uint32_t *out_indices,
                     uint32_t out_cap, const uint32_t *out_index_count)
{
    int st = zmeshopt_check_indices(indices, index_count, vertex_count);
    if (st != ZMESHOPT_OK)
        return st;
    st = weld_nulls(vertex_count, index_count, pos, remap, out_indices,
                    out_index_count);
    if (st != ZMESHOPT_OK)
        return st;
    return weld_alias(pos, vertex_count, indices, index_count, remap,
                      out_indices, out_cap, out_index_count);
}

static void write_weld(const struct zmeshopt_vec3 *pos, uint32_t vertex_count,
                       const uint32_t *idx, uint32_t tris, uint32_t *remap,
                       uint32_t *out)
{
    uint32_t v;
    uint32_t t;
    uint32_t w = 0;
    for (v = 0; v < vertex_count; ++v)
        remap[v] = canonical(pos, v);
    for (t = 0; t < tris; ++t) {
        uint32_t a = remap[idx[t * 3u]];
        uint32_t b = remap[idx[t * 3u + 1u]];
        uint32_t c = remap[idx[t * 3u + 2u]];
        if (a == b)
            continue;
        if (b == c)
            continue;
        if (a == c)
            continue;
        out[w++] = a;
        out[w++] = b;
        out[w++] = c;
    }
}

int zmeshopt_weld(const struct zmeshopt_vec3 *positions, uint32_t vertex_count,
                  const uint32_t *indices, uint32_t index_count,
                  uint32_t *remap, uint32_t *out_indices, uint32_t out_cap,
                  uint32_t *out_index_count)
{
    uint32_t tris;
    uint32_t kept;
    int st = weld_args(positions, vertex_count, indices, index_count, remap,
                       out_indices, out_cap, out_index_count);
    if (st != ZMESHOPT_OK)
        return st;
    tris = index_count / 3u;
    kept = 0;
    if (tris != 0u)
        kept = kept_count(positions, indices, tris);
    if (kept > out_cap)
        return ZMESHOPT_ERR_CAPACITY;
    if (vertex_count != 0u)
        write_weld(positions, vertex_count, indices, tris, remap, out_indices);
    *out_index_count = kept;
    return ZMESHOPT_OK;
}
