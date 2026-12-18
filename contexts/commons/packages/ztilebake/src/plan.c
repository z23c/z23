/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "ztb_internal.h"

#include <string.h>

static bool shape_ok(const ztb_job *j, ztb_measure *m)
{
    bool lightmap = j->tiles_x || j->tiles_y || j->tile_width || j->tile_height;
    if (lightmap && (!j->tiles_x || !j->tiles_y || !j->tile_width || !j->tile_height))
        return false;
    if (!lightmap && !j->probe_count) return false;
    uint64_t tiles = (uint64_t)j->tiles_x * j->tiles_y;
    uint64_t elements = (uint64_t)j->tile_width * j->tile_height;
    if (tiles > ZTB_MAX_TARGETS || elements > ZTB_MAX_ELEMENTS) return false;
    if (j->probe_count > ZTB_MAX_TARGETS - (size_t)tiles) return false;
    m->lightmap_tiles = (uint32_t)tiles;
    m->tile_elements = (uint32_t)elements;
    m->targets = (size_t)tiles + j->probe_count;
    m->output_elements = (size_t)(tiles * elements + j->probe_count);
    return m->output_elements <= ZTB_MAX_ELEMENTS;
}

ztb_status ztb_measure_job(const ztb_job *job, ztb_measure *measure)
{
    if (!job || !measure) return ZTB_ERR_ARG;
    ztb_measure m = {0};
    if (!shape_ok(job, &m) || !job->total_samples || !job->samples_per_chunk)
        return ZTB_ERR_ARG;
    m.chunks = job->total_samples / job->samples_per_chunk +
               (job->total_samples % job->samples_per_chunk != 0);
    if (m.chunks > ZTB_MAX_UNITS / m.targets) return ZTB_ERR_CAPACITY;
    m.units = (size_t)m.chunks * m.targets;
    if (m.output_elements > SIZE_MAX / m.chunks) return ZTB_ERR_OVERFLOW;
    m.staged_elements = m.output_elements * (size_t)m.chunks;
    if (m.staged_elements > ZTB_MAX_ELEMENTS) return ZTB_ERR_CAPACITY;
    *measure = m;
    return ZTB_OK;
}

size_t ztb_output_elements(const ztb_job *job)
{
    ztb_measure m;
    return ztb_measure_job(job, &m) == ZTB_OK ? m.output_elements : 0;
}

static ztb_unit make_unit(const ztb_job *j, const ztb_measure *m,
                          size_t target, uint64_t start, size_t offset)
{
    ztb_unit u = {0};
    u.key = (ztb_key){j->world_root_hash, j->light_config_hash,
                      j->integrator_version, (uint32_t)target, start, 0};
    uint64_t left = j->total_samples - start;
    u.key.sample_count = left < j->samples_per_chunk ? left : j->samples_per_chunk;
    u.kind = target < m->lightmap_tiles ? ZTB_LIGHTMAP : ZTB_PROBE;
    u.tx = u.kind == ZTB_LIGHTMAP ? (uint32_t)(target % j->tiles_x)
                                  : (uint32_t)(target - m->lightmap_tiles);
    u.ty = u.kind == ZTB_LIGHTMAP ? (uint32_t)(target / j->tiles_x) : 0;
    u.element_count = u.kind == ZTB_LIGHTMAP ? m->tile_elements : 1;
    u.offset = offset;
    return u;
}

static bool same_unit(const ztb_unit *a, const ztb_unit *b)
{
    return ztb_key_equal(&a->key, &b->key) && a->kind == b->kind &&
           a->tx == b->tx && a->ty == b->ty &&
           a->element_count == b->element_count && a->offset == b->offset;
}

bool ztb_plan_matches(const ztb_bake *bake)
{
    ztb_measure m;
    if (ztb_measure_job(&bake->job, &m) != ZTB_OK ||
        bake->unit_count != m.units || bake->staged_elements != m.staged_elements)
        return false;
    size_t index = 0, offset = 0;
    for (size_t target = 0; target < m.targets; ++target) {
        for (uint64_t start = 0; start < bake->job.total_samples;) {
            ztb_unit u = make_unit(&bake->job, &m, target, start, offset);
            if (!same_unit(&u, &bake->units[index])) return false;
            start += u.key.sample_count;
            offset += u.element_count;
            ++index;
        }
    }
    return index == bake->unit_count && offset == bake->staged_elements;
}

ztb_status ztb_plan(const ztb_job *job, ztb_unit *units, size_t capacity,
                    size_t *unit_count, size_t *staged_elements)
{
    if (!job || !unit_count || !staged_elements) return ZTB_ERR_ARG;
    ztb_measure m;
    ztb_status status = ztb_measure_job(job, &m);
    if (status != ZTB_OK) return status;
    if (!units && capacity) return ZTB_ERR_ARG;
    if (units && capacity < m.units) return ZTB_ERR_CAPACITY;
    size_t bytes = m.units * sizeof *units;
    const ztb_span spans[] = {{job, sizeof *job}, {units, units ? bytes : 0},
                              {unit_count, sizeof *unit_count},
                              {staged_elements, sizeof *staged_elements}};
    if (ztb_any_overlap(spans, sizeof spans / sizeof spans[0])) return ZTB_ERR_ALIAS;
    if (!units) {
        *unit_count = m.units;
        *staged_elements = m.staged_elements;
        return ZTB_OK;
    }
    size_t index = 0, offset = 0;
    for (size_t target = 0; target < m.targets; ++target) {
        for (uint64_t start = 0; start < job->total_samples;) {
            ztb_unit u = make_unit(job, &m, target, start, offset);
            units[index++] = u;
            start += u.key.sample_count;
            offset += u.element_count;
        }
    }
    *unit_count = index;
    *staged_elements = offset;
    return ZTB_OK;
}
