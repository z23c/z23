/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "ztb_internal.h"

#include <math.h>
#include <string.h>

static ztb_status output_aliases(const ztb_bake *b, const ztb_output *out,
                                 const void *extra, size_t extra_size)
{
    size_t n = ztb_output_elements(&b->job);
    size_t rgb_bytes = n * 3 * sizeof *out->rgb_sum;
    size_t mean_bytes = n * 3 * sizeof *out->rgb_mean;
    size_t count_bytes = n * sizeof *out->sample_counts;
    const ztb_span spans[] = {{out, sizeof *out}, {out->rgb_sum, rgb_bytes},
                              {out->rgb_mean, mean_bytes},
                              {out->sample_counts, count_bytes}, {extra, extra_size}};
    return ztb_any_overlap(spans, sizeof spans / sizeof spans[0]) ||
           ztb_state_aliases(b, out, sizeof *out) ||
           ztb_state_aliases(b, out->rgb_sum, rgb_bytes) ||
           ztb_state_aliases(b, out->rgb_mean, mean_bytes) ||
           ztb_state_aliases(b, out->sample_counts, count_bytes) ||
           ztb_state_aliases(b, extra, extra_size);
}

static ztb_status output_ok(const ztb_bake *b, const ztb_output *out,
                            const void *extra, size_t extra_size)
{
    if (!out || !out->rgb_sum || !out->rgb_mean || !out->sample_counts)
        return ZTB_ERR_ARG;
    size_t n = ztb_output_elements(&b->job);
    if (out->rgb_sum_cap / 3 < n || out->rgb_mean_cap / 3 < n ||
        out->sample_count_cap < n)
        return ZTB_ERR_CAPACITY;
    return output_aliases(b, out, extra, extra_size) ? ZTB_ERR_ALIAS : ZTB_OK;
}

static size_t output_index(const ztb_bake *b, const ztb_unit *u, size_t e)
{
    size_t atlas_width = (size_t)b->job.tiles_x * b->job.tile_width;
    size_t atlas_elements = atlas_width * b->job.tiles_y * b->job.tile_height;
    if (u->kind == ZTB_PROBE) return atlas_elements + u->tx;
    size_t x = (size_t)u->tx * b->job.tile_width + e % b->job.tile_width;
    size_t y = (size_t)u->ty * b->job.tile_height + e / b->job.tile_width;
    return y * atlas_width + x;
}

static ztb_status add_unit(const ztb_bake *b, const ztb_unit *u,
                           const ztb_output *out)
{
    for (size_t e = 0; e < u->element_count; ++e) {
        size_t at = u->offset + e, to = output_index(b, u, e);
        if (UINT64_MAX - out->sample_counts[to] < b->store.counts[at])
            return ZTB_ERR_OVERFLOW;
        for (unsigned c = 0; c < 3; ++c) {
            size_t channel = to * 3 + c;
            double sum = out->rgb_sum[channel] + b->store.rgb[at * 3 + c];
            if (!isfinite(sum)) return ZTB_ERR_OVERFLOW;
            out->rgb_sum[channel] = sum;
        }
        out->sample_counts[to] += b->store.counts[at];
    }
    return ZTB_OK;
}

ztb_status ztb_merge(const ztb_bake *bake, const ztb_output *output)
{
    if (!ztb_ready(bake)) return ZTB_ERR_STATE;
    ztb_status status = output_ok(bake, output, NULL, 0);
    if (status != ZTB_OK) return status;
    size_t n = ztb_output_elements(&bake->job);
    memset(output->rgb_sum, 0, n * 3 * sizeof *output->rgb_sum);
    memset(output->rgb_mean, 0, n * 3 * sizeof *output->rgb_mean);
    memset(output->sample_counts, 0, n * sizeof *output->sample_counts);
    for (size_t i = 0; i < bake->unit_count; ++i) {
        if (!bake->store.admitted[i]) continue;
        status = add_unit(bake, &bake->units[i], output);
        if (status != ZTB_OK) return status;
    }
    for (size_t i = 0; i < n * 3; ++i) {
        uint64_t count = output->sample_counts[i / 3];
        if (count) output->rgb_mean[i] = output->rgb_sum[i] / count;
    }
    return ZTB_OK;
}

ztb_status ztb_digest(const ztb_bake *bake, const ztb_output *output,
                      uint64_t *digest)
{
    if (!ztb_ready(bake) || !digest) return ZTB_ERR_ARG;
    ztb_status status = output_ok(bake, output, digest, sizeof *digest);
    if (status != ZTB_OK) return status;
    status = ztb_merge(bake, output);
    if (status != ZTB_OK) return status;
    ztb_progress_info p;
    status = ztb_progress(bake, &p);
    if (status != ZTB_OK) return status;
    uint64_t hash = ztb_hash_bytes(UINT64_C(14695981039346656037),
                                   "ztilebake-v1", sizeof "ztilebake-v1" - 1);
    hash = ztb_hash_job(hash, &bake->job);
    hash = ztb_hash_u64(hash, p.dirty_count);
    hash = ztb_hash_u64(hash, p.admitted_count);
    hash = ztb_hash_bytes(hash, bake->store.admitted, bake->unit_count);
    hash = ztb_hash_bytes(hash, bake->store.dirty, bake->target_count);
    size_t n = ztb_output_elements(&bake->job);
    for (size_t i = 0; i < n; ++i) {
        for (unsigned c = 0; c < 3; ++c) {
            hash = ztb_hash_double(hash, output->rgb_sum[i * 3 + c]);
            hash = ztb_hash_double(hash, output->rgb_mean[i * 3 + c]);
        }
        hash = ztb_hash_u64(hash, output->sample_counts[i]);
    }
    *digest = hash;
    return ZTB_OK;
}
