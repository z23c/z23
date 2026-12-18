/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Result admission and canonical merge. Float addition is not associative, so
 * admission only stages a unit's payload in its own slot; zbk_resolve() adds
 * the slots in unit-index order.
 */
#include "zbk_internal.h"

#include <math.h>
#include <string.h>

struct span {
    const void *p;
    size_t n;
};

static bool any_overlap(const struct span *s, size_t n)
{
    for (size_t i = 0; i < n; ++i)
        for (size_t k = i + 1; k < n; ++k)
            if (zbk_overlap(s[i].p, s[i].n, s[k].p, s[k].n))
                return true;
    return false;
}

static bool storage_present(const struct zbk_storage *s)
{
    return s->rgb && s->counts && s->admitted;
}

static bool storage_fits(const struct zbk_storage *s, size_t units,
                         size_t elements)
{
    return s->admitted_cap >= units && s->count_cap >= elements &&
           s->rgb_cap / 3 >= elements;
}

enum zbk_status zbk_bake_init(struct zbk_bake *bake, const struct zbk_job *job,
                              const struct zbk_unit *units, size_t unit_count,
                              const struct zbk_storage *store)
{
    if (!bake || !job || !units || !store || !storage_present(store) ||
        unit_count == 0 || unit_count > ZBK_MAX_UNITS)
        return ZBK_ERR_ARG;
    size_t elements = 0;
    if (!zbk_plan_verify(job, units, unit_count, &elements))
        return ZBK_ERR_ARG;
    if (!storage_fits(store, unit_count, elements))
        return ZBK_ERR_CAPACITY;
    const struct span spans[] = {
        {bake, sizeof *bake},
        {job, sizeof *job},
        {units, unit_count * sizeof *units},
        {store->rgb, elements * 3 * sizeof *store->rgb},
        {store->counts, elements * sizeof *store->counts},
        {store->admitted, unit_count},
    };
    if (any_overlap(spans, sizeof spans / sizeof spans[0]))
        return ZBK_ERR_ALIAS;
    const struct zbk_storage copy = *store;
    bake->job = *job;
    bake->units = units;
    bake->unit_count = unit_count;
    bake->store = copy;
    bake->admitted_count = 0;
    memset(copy.admitted, 0, unit_count);
    return ZBK_OK;
}

static bool contract_matches(const struct zbk_job *j, const struct zbk_result *r)
{
    return memcmp(j->world_root, r->world_root, ZBK_HASH_LEN) == 0 &&
           memcmp(j->light_cfg_hash, r->light_cfg_hash, ZBK_HASH_LEN) == 0 &&
           j->integrator_ver == r->integrator_ver;
}

static size_t find_unit(const struct zbk_bake *b, const uint8_t *id)
{
    size_t i = 0;
    while (i < b->unit_count &&
           memcmp(b->units[i].unit_id, id, ZBK_HASH_LEN) != 0)
        ++i;
    return i;
}

static bool payload_aliases(const struct zbk_bake *b, const struct zbk_result *r,
                            const struct zbk_unit *u)
{
    const struct zbk_unit *last = &b->units[b->unit_count - 1];
    size_t total = last->offset + last->elements;
    const struct span own[] = {
        {b, sizeof *b},
        {b->units, b->unit_count * sizeof *b->units},
        {b->store.rgb, total * 3 * sizeof *b->store.rgb},
        {b->store.counts, total * sizeof *b->store.counts},
        {b->store.admitted, b->unit_count},
    };
    for (size_t i = 0; i < sizeof own / sizeof own[0]; ++i) {
        if (zbk_overlap(own[i].p, own[i].n, r->rgb_sum,
                        (size_t)u->elements * 3 * sizeof(float)) ||
            zbk_overlap(own[i].p, own[i].n, r->sample_counts,
                        (size_t)u->elements * sizeof(uint32_t)))
            return true;
    }
    return false;
}

/* Negative zero is accepted as zero; resolve starts at +0.0 so it cannot leak
 * into the output bits. */
static bool texel_ok(const float *rgb, uint32_t count, uint32_t max)
{
    if (count > max)
        return false;
    for (int c = 0; c < 3; ++c) {
        if (!isfinite(rgb[c]) || rgb[c] < 0.0f)
            return false;
        if (count == 0 && rgb[c] != 0.0f)
            return false;
    }
    return true;
}

static enum zbk_status check_result(const struct zbk_bake *b,
                                    const struct zbk_result *r, size_t *index)
{
    if (!contract_matches(&b->job, r))
        return ZBK_ERR_MISMATCH;
    size_t i = find_unit(b, r->unit_id);
    if (i == b->unit_count)
        return ZBK_ERR_UNKNOWN;
    const struct zbk_unit *u = &b->units[i];
    if (r->sample_start != u->sample_start ||
        r->sample_count != u->sample_count || r->elements != u->elements)
        return ZBK_ERR_RANGE;
    if (b->store.admitted[i])
        return ZBK_ERR_DUPLICATE;
    if (payload_aliases(b, r, u))
        return ZBK_ERR_ALIAS;
    for (size_t e = 0; e < u->elements; ++e)
        if (!texel_ok(&r->rgb_sum[e * 3], r->sample_counts[e], u->sample_count))
            return ZBK_ERR_VALUE;
    *index = i;
    return ZBK_OK;
}

enum zbk_status zbk_admit(struct zbk_bake *bake, const struct zbk_result *r)
{
    if (!bake || !r || !r->rgb_sum || !r->sample_counts || !bake->units)
        return ZBK_ERR_ARG;
    size_t i = 0;
    enum zbk_status status = check_result(bake, r, &i);
    if (status != ZBK_OK)
        return status;
    const struct zbk_unit *u = &bake->units[i];
    memcpy(&bake->store.rgb[u->offset * 3], r->rgb_sum,
           (size_t)u->elements * 3 * sizeof(float));
    memcpy(&bake->store.counts[u->offset], r->sample_counts,
           (size_t)u->elements * sizeof(uint32_t));
    bake->store.admitted[i] = 1;
    ++bake->admitted_count;
    return ZBK_OK;
}

static size_t target_of(const struct zbk_job *j, const struct zbk_unit *u,
                        uint32_t e)
{
    if (u->kind == ZBK_KIND_PROBE_RANGE)
        return (size_t)j->atlas_w * j->atlas_h + u->tile_x + e;
    size_t x = (size_t)u->tile_x * j->tile_size + e % u->width;
    size_t y = (size_t)u->tile_y * j->tile_size + e / u->width;
    return y * j->atlas_w + x;
}

/* All sample chunks of one tile are adjacent in the plan: units [first, end).
 * Sum each element over them in index order. */
static void merge_tile(const struct zbk_bake *b, size_t first, size_t end,
                       const struct zbk_output *out)
{
    const struct zbk_unit *u = &b->units[first];
    for (uint32_t e = 0; e < u->elements; ++e) {
        double sum[3] = {0.0, 0.0, 0.0};
        uint32_t count = 0;
        for (size_t i = first; i < end; ++i) {
            if (!b->store.admitted[i])
                continue;
            size_t at = b->units[i].offset + e;
            for (int c = 0; c < 3; ++c)
                sum[c] += (double)b->store.rgb[at * 3 + c];
            count += b->store.counts[at]; /* <= total_samples */
        }
        size_t t = target_of(&b->job, u, e);
        for (int c = 0; c < 3; ++c)
            out->rgb[t * 3 + c] = count ? (float)(sum[c] / count) : 0.0f;
        out->counts[t] = count;
    }
}

static bool same_tile(const struct zbk_unit *a, const struct zbk_unit *b)
{
    return a->kind == b->kind && a->tile_x == b->tile_x &&
           a->tile_y == b->tile_y;
}

static enum zbk_status check_output(const struct zbk_bake *b,
                                    const struct zbk_output *out)
{
    size_t n = zbk_target_count(&b->job);
    if (out->count_cap < n || out->rgb_cap / 3 < n)
        return ZBK_ERR_CAPACITY;
    const struct zbk_unit *last = &b->units[b->unit_count - 1];
    size_t total = last->offset + last->elements;
    const struct span spans[] = {
        {out->rgb, n * 3 * sizeof *out->rgb},
        {out->counts, n * sizeof *out->counts},
        {out, sizeof *out},
        {b, sizeof *b},
        {b->units, b->unit_count * sizeof *b->units},
        {b->store.rgb, total * 3 * sizeof *b->store.rgb},
        {b->store.counts, total * sizeof *b->store.counts},
        {b->store.admitted, b->unit_count},
    };
    return any_overlap(spans, sizeof spans / sizeof spans[0]) ? ZBK_ERR_ALIAS
                                                              : ZBK_OK;
}

enum zbk_status zbk_resolve(const struct zbk_bake *bake,
                            const struct zbk_output *out)
{
    if (!bake || !out || !out->rgb || !out->counts || !bake->units)
        return ZBK_ERR_ARG;
    enum zbk_status status = check_output(bake, out);
    if (status != ZBK_OK)
        return status;
    for (size_t first = 0; first < bake->unit_count;) {
        size_t end = first + 1;
        while (end < bake->unit_count &&
               same_tile(&bake->units[first], &bake->units[end]))
            ++end;
        merge_tile(bake, first, end, out);
        first = end;
    }
    return ZBK_OK;
}
