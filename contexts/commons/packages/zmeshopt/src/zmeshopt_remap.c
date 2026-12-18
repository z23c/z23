/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmeshopt/zmeshopt.h"
#include "zmeshopt_internal.h"

static void undo_map(uint32_t *old_to_new, uint32_t *new_to_old, uint32_t n)
{
    uint32_t i;
    for (i = 0; i < n; ++i) {
        old_to_new[new_to_old[i]] = UINT32_MAX;
        new_to_old[i] = UINT32_MAX;
    }
}

static int remap_nulls(uint32_t index_count, uint32_t vertex_count,
                       const uint32_t *old_to_new, const uint32_t *new_to_old,
                       const uint32_t *out_indices, const uint32_t *out_unique)
{
    if (out_unique == 0)
        return ZMESHOPT_ERR_NULL;
    if (index_count != 0u) {
        if (out_indices == 0)
            return ZMESHOPT_ERR_NULL;
        if (new_to_old == 0)
            return ZMESHOPT_ERR_NULL;
    }
    if (vertex_count != 0u) {
        if (old_to_new == 0)
            return ZMESHOPT_ERR_NULL;
    }
    return ZMESHOPT_OK;
}

static int remap_alias(const uint32_t *indices, uint32_t index_count,
                       uint32_t vertex_count, const uint32_t *old_to_new,
                       const uint32_t *new_to_old, uint32_t new_cap,
                       const uint32_t *out_indices, const uint32_t *out_unique)
{
    const void *p[4];
    size_t n[4];
    uint32_t i;
    uint32_t j;
    if (zmeshopt_span(index_count, sizeof *indices, &n[0]) != ZMESHOPT_OK)
        return ZMESHOPT_ERR_RANGE;
    if (zmeshopt_span(vertex_count, sizeof *old_to_new, &n[1]) != ZMESHOPT_OK)
        return ZMESHOPT_ERR_RANGE;
    if (zmeshopt_span(new_cap, sizeof *new_to_old, &n[2]) != ZMESHOPT_OK)
        return ZMESHOPT_ERR_RANGE;
    n[3] = n[0];
    p[0] = indices;
    p[1] = old_to_new;
    p[2] = new_to_old;
    p[3] = out_indices;
    for (i = 0; i < 4u; ++i) {
        if (zmeshopt_overlap(out_unique, sizeof *out_unique, p[i], n[i]))
            return ZMESHOPT_ERR_ALIAS;
        for (j = i + 1u; j < 4u; ++j) {
            if (zmeshopt_overlap(p[i], n[i], p[j], n[j]))
                return ZMESHOPT_ERR_ALIAS;
        }
    }
    return ZMESHOPT_OK;
}

static int remap_args(const uint32_t *indices, uint32_t index_count,
                      uint32_t vertex_count, const uint32_t *old_to_new,
                      const uint32_t *new_to_old, uint32_t new_cap,
                      const uint32_t *out_indices, const uint32_t *out_unique)
{
    int st = zmeshopt_check_indices(indices, index_count, vertex_count);
    if (st != ZMESHOPT_OK)
        return st;
    st = remap_nulls(index_count, vertex_count, old_to_new, new_to_old,
                     out_indices, out_unique);
    if (st != ZMESHOPT_OK)
        return st;
    return remap_alias(indices, index_count, vertex_count, old_to_new,
                       new_to_old, new_cap, out_indices, out_unique);
}

int zmeshopt_fetch_remap(const uint32_t *indices, uint32_t index_count,
                         uint32_t vertex_count, uint32_t *old_to_new,
                         uint32_t *new_to_old, uint32_t new_cap,
                         uint32_t *out_indices, uint32_t *out_unique)
{
    uint32_t n = 0;
    uint32_t i;
    int st = remap_args(indices, index_count, vertex_count, old_to_new,
                        new_to_old, new_cap, out_indices, out_unique);
    if (st != ZMESHOPT_OK)
        return st;
    for (i = 0; i < vertex_count; ++i)
        old_to_new[i] = UINT32_MAX;
    for (i = 0; i < index_count; ++i) {
        uint32_t v = indices[i];
        if (old_to_new[v] != UINT32_MAX)
            continue;
        if (n == new_cap) {
            undo_map(old_to_new, new_to_old, n);
            return ZMESHOPT_ERR_CAPACITY;
        }
        old_to_new[v] = n;
        new_to_old[n] = v;
        ++n;
    }
    for (i = 0; i < index_count; ++i)
        out_indices[i] = old_to_new[indices[i]];
    *out_unique = n;
    return ZMESHOPT_OK;
}

static int gather_args(const struct zmeshopt_vec3 *src, uint32_t src_count,
                       const uint32_t *new_to_old, uint32_t unique,
                       const struct zmeshopt_vec3 *dst)
{
    size_t sb = 0;
    size_t db = 0;
    size_t mb = 0;
    if (unique == 0u)
        return ZMESHOPT_OK;
    if (src == 0 || new_to_old == 0 || dst == 0)
        return ZMESHOPT_ERR_NULL;
    if (zmeshopt_span(src_count, sizeof *src, &sb) != ZMESHOPT_OK)
        return ZMESHOPT_ERR_RANGE;
    if (zmeshopt_span(unique, sizeof *dst, &db) != ZMESHOPT_OK)
        return ZMESHOPT_ERR_RANGE;
    if (zmeshopt_span(unique, sizeof *new_to_old, &mb) != ZMESHOPT_OK)
        return ZMESHOPT_ERR_RANGE;
    if (zmeshopt_overlap(src, sb, dst, db))
        return ZMESHOPT_ERR_ALIAS;
    if (zmeshopt_overlap(new_to_old, mb, dst, db))
        return ZMESHOPT_ERR_ALIAS;
    if (zmeshopt_overlap(new_to_old, mb, src, sb))
        return ZMESHOPT_ERR_ALIAS;
    return ZMESHOPT_OK;
}

int zmeshopt_gather_vec3(const struct zmeshopt_vec3 *src, uint32_t src_count,
                         const uint32_t *new_to_old, uint32_t unique,
                         struct zmeshopt_vec3 *dst)
{
    uint32_t i;
    int st = gather_args(src, src_count, new_to_old, unique, dst);
    if (st != ZMESHOPT_OK)
        return st;
    for (i = 0; i < unique; ++i) {
        if (new_to_old[i] >= src_count)
            return ZMESHOPT_ERR_RANGE;
    }
    for (i = 0; i < unique; ++i)
        dst[i] = src[new_to_old[i]];
    return ZMESHOPT_OK;
}
