/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Deterministic work-unit partitioner.
 *
 * unit_id = SHA3-256(world_root || light_cfg_hash || integrator_ver || kind ||
 *                    tile_x || tile_y || sample_start || sample_count ||
 *                    atlas_w || atlas_h || tile_size)
 * with every integer little-endian u32. The last three fields keep two jobs
 * that tile the same scene differently from sharing an id. A probe unit
 * covers probes [tile_x, tile_x + tile_y) and hashes zeros for the last three.
 */
#include "zbk_internal.h"

#include <string.h>

struct plan_walk {
    const struct zbk_job *job;
    struct zbk_unit *units; /* NULL: do not write */
    const struct zbk_unit *expect; /* non-NULL: compare */
    size_t expect_count;
    size_t count, offset;
};

static bool lightmap_ok(const struct zbk_job *j)
{
    if (j->atlas_w == 0 && j->atlas_h == 0)
        return true;
    return j->atlas_w > 0 && j->atlas_h > 0 && j->atlas_w <= ZBK_MAX_DIM &&
           j->atlas_h <= ZBK_MAX_DIM && j->tile_size > 0 &&
           j->tile_size <= ZBK_MAX_DIM;
}

static bool probes_ok(const struct zbk_job *j)
{
    return j->probe_count == 0 ||
           (j->probe_count <= ZBK_MAX_PROBES && j->probes_per_unit > 0);
}

static bool job_ok(const struct zbk_job *j)
{
    bool has_work = j->atlas_w > 0 || j->probe_count > 0;
    bool samples = j->total_samples > 0 && j->spp_per_chunk > 0 &&
                   j->total_samples <= ZBK_MAX_SAMPLES;
    return has_work && samples && lightmap_ok(j) && probes_ok(j);
}

size_t zbk_target_count(const struct zbk_job *job)
{
    return (size_t)job->atlas_w * job->atlas_h + job->probe_count;
}

static void unit_id(const struct zbk_job *j, struct zbk_unit *u)
{
    bool tile = u->kind == ZBK_KIND_LIGHTMAP_TILE;
    const uint32_t fields[] = {j->integrator_ver, u->kind,
                               u->tile_x,         u->tile_y,
                               u->sample_start,   u->sample_count,
                               tile ? j->atlas_w : 0,
                               tile ? j->atlas_h : 0,
                               tile ? j->tile_size : 0};
    struct zbk_sha3 s;
    zbk_sha3_init(&s);
    zbk_sha3_update(&s, j->world_root, ZBK_HASH_LEN);
    zbk_sha3_update(&s, j->light_cfg_hash, ZBK_HASH_LEN);
    for (size_t i = 0; i < sizeof fields / sizeof fields[0]; ++i)
        zbk_sha3_u32(&s, fields[i]);
    zbk_sha3_final(&s, u->unit_id);
}

static bool same_unit(const struct zbk_unit *a, const struct zbk_unit *b)
{
    return memcmp(a->unit_id, b->unit_id, ZBK_HASH_LEN) == 0 &&
           a->kind == b->kind && a->tile_x == b->tile_x &&
           a->tile_y == b->tile_y && a->width == b->width &&
           a->height == b->height && a->sample_start == b->sample_start &&
           a->sample_count == b->sample_count && a->elements == b->elements &&
           a->offset == b->offset;
}

/* Writes or compares the next unit, depending on the walk mode. */
static bool emit_one(struct plan_walk *w, struct zbk_unit u)
{
    const size_t need = u.elements; /* may exceed the limit when 32-bit */
    if (w->count >= ZBK_MAX_UNITS || need > SIZE_MAX / 16 ||
        w->offset > SIZE_MAX / 16 - need)
        return false;
    u.offset = w->offset;
    if (w->units || w->expect)
        unit_id(w->job, &u);
    if (w->expect && (w->count >= w->expect_count ||
                      !same_unit(&u, &w->expect[w->count])))
        return false;
    if (w->units)
        w->units[w->count] = u;
    ++w->count;
    w->offset += u.elements;
    return true;
}

/* Emits every sample chunk of one tile or probe range. */
static bool emit_chunks(struct plan_walk *w, struct zbk_unit shape)
{
    const struct zbk_job *j = w->job;
    shape.elements = shape.width * shape.height;
    for (uint32_t at = 0; at < j->total_samples;) {
        uint32_t left = j->total_samples - at;
        shape.sample_start = at;
        shape.sample_count = left < j->spp_per_chunk ? left : j->spp_per_chunk;
        if (!emit_one(w, shape))
            return false;
        at += shape.sample_count;
    }
    return true;
}

static uint32_t clip(uint32_t at, uint32_t step, uint32_t end)
{
    return end - at < step ? end - at : step;
}

static bool walk_tiles(struct plan_walk *w)
{
    const struct zbk_job *j = w->job;
    for (uint32_t y = 0, ty = 0; y < j->atlas_h; y += j->tile_size, ++ty) {
        for (uint32_t x = 0, tx = 0; x < j->atlas_w; x += j->tile_size, ++tx) {
            struct zbk_unit u = {.kind = ZBK_KIND_LIGHTMAP_TILE,
                                 .tile_x = tx,
                                 .tile_y = ty,
                                 .width = clip(x, j->tile_size, j->atlas_w),
                                 .height = clip(y, j->tile_size, j->atlas_h)};
            if (!emit_chunks(w, u))
                return false;
        }
    }
    return true;
}

static bool walk_probes(struct plan_walk *w)
{
    const struct zbk_job *j = w->job;
    for (uint32_t p = 0; p < j->probe_count;) {
        uint32_t n = clip(p, j->probes_per_unit, j->probe_count);
        struct zbk_unit u = {.kind = ZBK_KIND_PROBE_RANGE,
                             .tile_x = p,
                             .tile_y = n,
                             .width = n,
                             .height = 1};
        if (!emit_chunks(w, u))
            return false;
        p += n;
    }
    return true;
}

enum zbk_status zbk_plan(const struct zbk_job *job, struct zbk_unit *units,
                         size_t cap, size_t *count, size_t *elements)
{
    if (!job || !units || !count || !elements || !job_ok(job))
        return ZBK_ERR_ARG;
    struct plan_walk dry = {.job = job};
    if (!walk_tiles(&dry) || !walk_probes(&dry) || dry.count > cap)
        return ZBK_ERR_CAPACITY;
    if (zbk_overlap(job, sizeof *job, units, dry.count * sizeof *units))
        return ZBK_ERR_ALIAS;
    struct plan_walk real = {.job = job, .units = units};
    if (!walk_tiles(&real) || !walk_probes(&real))
        return ZBK_ERR_CAPACITY;
    *count = real.count;
    *elements = real.offset;
    return ZBK_OK;
}

bool zbk_plan_verify(const struct zbk_job *job, const struct zbk_unit *units,
                     size_t n, size_t *elements)
{
    if (!job_ok(job))
        return false;
    struct plan_walk w = {.job = job, .expect = units, .expect_count = n};
    if (!walk_tiles(&w) || !walk_probes(&w) || w.count != n)
        return false;
    *elements = w.offset;
    return true;
}
