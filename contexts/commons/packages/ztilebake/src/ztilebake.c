/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "ztb_internal.h"

#include <string.h>

bool ztb_key_equal(const ztb_key *a, const ztb_key *b)
{
    return a->world_root_hash == b->world_root_hash &&
           a->light_config_hash == b->light_config_hash &&
           a->integrator_version == b->integrator_version &&
           a->tile_id == b->tile_id && a->sample_start == b->sample_start &&
           a->sample_count == b->sample_count;
}

bool ztb_overlap(const void *a, size_t an, const void *b, size_t bn)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return an && bn && (x < y ? y - x < an : x - y < bn);
}

bool ztb_any_overlap(const ztb_span *spans, size_t count)
{
    for (size_t i = 0; i < count; ++i)
        for (size_t j = i + 1; j < count; ++j)
            if (ztb_overlap(spans[i].data, spans[i].bytes,
                            spans[j].data, spans[j].bytes))
                return true;
    return false;
}

bool ztb_state_aliases(const ztb_bake *b, const void *data, size_t size)
{
    const ztb_span spans[] = {
        {b, sizeof *b}, {b->units, b->unit_count * sizeof *b->units},
        {b->store.rgb, b->staged_elements * 3 * sizeof *b->store.rgb},
        {b->store.counts, b->staged_elements * sizeof *b->store.counts},
        {b->store.admitted, b->unit_count}, {b->store.dirty, b->target_count},
        {data, size}
    };
    return ztb_any_overlap(spans, sizeof spans / sizeof spans[0]);
}

static bool ready_capacities(const ztb_bake *b, const ztb_measure *m)
{
    return b->store.rgb_cap / 3 >= m->staged_elements &&
           b->store.count_cap >= m->staged_elements &&
           b->store.admitted_cap >= m->units && b->store.dirty_cap >= m->targets;
}

bool ztb_ready(const ztb_bake *b)
{
    if (!b || b->state_tag != ZTB_STATE_TAG || !b->units || !b->store.rgb ||
        !b->store.counts || !b->store.admitted || !b->store.dirty)
        return false;
    ztb_measure m;
    if (ztb_measure_job(&b->job, &m) != ZTB_OK || b->unit_count != m.units ||
        b->staged_elements != m.staged_elements || b->target_count != m.targets ||
        b->admitted_count > b->unit_count)
        return false;
    return ready_capacities(b, &m);
}

static bool storage_ok(const ztb_storage *s, const ztb_measure *m)
{
    return s && s->rgb && s->counts && s->admitted && s->dirty &&
           s->rgb_cap / 3 >= m->staged_elements &&
           s->count_cap >= m->staged_elements && s->admitted_cap >= m->units &&
           s->dirty_cap >= m->targets;
}

ztb_status ztb_init(ztb_bake *bake, const ztb_job *job, ztb_unit *units,
                    size_t unit_count, const ztb_storage *storage)
{
    if (!bake || !job || !units || !storage) return ZTB_ERR_ARG;
    if (!storage->rgb || !storage->counts || !storage->admitted || !storage->dirty)
        return ZTB_ERR_ARG;
    ztb_measure m;
    ztb_status status = ztb_measure_job(job, &m);
    if (status != ZTB_OK) return status;
    if (unit_count != m.units) return ZTB_ERR_ARG;
    if (!storage_ok(storage, &m)) return ZTB_ERR_CAPACITY;
    const ztb_span spans[] = {
        {bake, sizeof *bake}, {job, sizeof *job}, {storage, sizeof *storage},
        {units, m.units * sizeof *units},
        {storage->rgb, m.staged_elements * 3 * sizeof *storage->rgb},
        {storage->counts, m.staged_elements * sizeof *storage->counts},
        {storage->admitted, m.units}, {storage->dirty, m.targets}
    };
    if (ztb_any_overlap(spans, sizeof spans / sizeof spans[0])) return ZTB_ERR_ALIAS;
    ztb_bake next = {.job = *job, .units = units, .unit_count = m.units,
                     .staged_elements = m.staged_elements, .target_count = m.targets,
                     .store = *storage, .state_tag = ZTB_STATE_TAG};
    if (!ztb_plan_matches(&next)) return ZTB_ERR_STATE;
    memset(storage->rgb, 0, m.staged_elements * 3 * sizeof *storage->rgb);
    memset(storage->counts, 0, m.staged_elements * sizeof *storage->counts);
    memset(storage->admitted, 0, m.units);
    memset(storage->dirty, 1, m.targets);
    *bake = next;
    return ZTB_OK;
}

ztb_status ztb_progress(const ztb_bake *bake, ztb_progress_info *progress)
{
    if (!ztb_ready(bake) || !progress) return ZTB_ERR_ARG;
    if (ztb_state_aliases(bake, progress, sizeof *progress)) return ZTB_ERR_ALIAS;
    ztb_progress_info p = {.target_count = bake->target_count,
                      .unit_count = bake->unit_count,
                      .admitted_count = bake->admitted_count};
    for (size_t i = 0; i < bake->target_count; ++i) p.dirty_count += bake->store.dirty[i] != 0;
    p.complete = p.admitted_count == p.unit_count;
    *progress = p;
    return ZTB_OK;
}

uint64_t ztb_hash_bytes(uint64_t hash, const void *data, size_t size)
{
    const uint8_t *bytes = data;
    for (size_t i = 0; i < size; ++i)
        hash = (hash ^ bytes[i]) * UINT64_C(1099511628211);
    return hash;
}

uint64_t ztb_hash_u64(uint64_t hash, uint64_t value)
{
    for (unsigned i = 0; i < 8; ++i) {
        hash = (hash ^ (uint8_t)value) * UINT64_C(1099511628211);
        value >>= 8;
    }
    return hash;
}

uint64_t ztb_hash_double(uint64_t hash, double value)
{
    uint64_t bits;
    static_assert(sizeof bits == sizeof value, "64-bit double required");
    memcpy(&bits, &value, sizeof bits);
    return ztb_hash_u64(hash, bits);
}

uint64_t ztb_hash_job(uint64_t hash, const ztb_job *j)
{
    const uint64_t fields[] = {
        j->world_root_hash, j->light_config_hash, j->integrator_version,
        j->tiles_x, j->tiles_y, j->tile_width, j->tile_height, j->probe_count,
        j->total_samples, j->samples_per_chunk
    };
    for (size_t i = 0; i < sizeof fields / sizeof fields[0]; ++i)
        hash = ztb_hash_u64(hash, fields[i]);
    return hash;
}
