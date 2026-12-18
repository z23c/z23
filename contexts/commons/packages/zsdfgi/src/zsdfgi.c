/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zsdf_private.h"

static size_t level_probes(const zsdf_radiance_level *l)
{
    if (!l->probes || !zsdf_lattice_valid(l->origin, l->spacing, l->side)) return 0;
    size_t cells = zsdf_volume(l->side, l->side, l->side);
    if (!cells || cells > SIZE_MAX / sizeof(zsdf_probe) / 6 || cells > l->count / 6)
        return 0;
    return cells * 6;
}

static bool radiance_level_ok(const void *p)
{
    return level_probes(p) != 0;
}

static bool cache_valid(const zsdf_radiance_cache *cache)
{
    return cache && zsdf_levels_ok(cache->levels, cache->count,
                                   sizeof *cache->levels, radiance_level_ok);
}

bool zsdf_radiance_reset(zsdf_radiance_cache *cache, const zsdf_bounds *dirty)
{
    if (!cache_valid(cache) || (dirty && !zsdf_bounds_valid(*dirty))) return false;
    for (size_t i = 0; i < cache->count; ++i) {
        zsdf_radiance_level *l = &cache->levels[i];
        size_t n = level_probes(l);
        for (size_t j = 0; j < n; ++j) {
            zsdf_probe *p = &l->probes[j];
            if (!dirty || (p->history.valid && zsdf_inside(*dirty, p->position)))
                *p = (zsdf_probe){0};
        }
    }
    return true;
}

static zsdf_probe *probe_at(const zsdf_radiance_level *l, zsdf_vec3 p, zsdf_vec3 n)
{
    zsdf_vec3 q = zsdf_coords(p, l->origin, l->spacing);
    zsdf_bounds limits = {{0}, {(float)(l->side - 1), (float)(l->side - 1),
                                (float)(l->side - 1)}};
    if (!zsdf_inside(limits, q)) return nullptr;
    size_t cell = zsdf_index((uint32_t)(q.x + 0.5f), (uint32_t)(q.y + 0.5f),
                             (uint32_t)(q.z + 0.5f), l->side, l->side);
    unsigned axis = zsdf_axis(n);
    return &l->probes[6 * cell + 2 * axis + (zsdf_component(n, axis) < 0)];
}

static bool probe_matches(const zsdf_probe *probe, zsdf_vec3 p, zsdf_vec3 n, float h)
{
    if (!probe->history.valid || zsdf_dot(probe->normal, n) < 0.85f) return false;
    zsdf_vec3 delta = zsdf_coords(p, probe->position, h);
    return fabsf(zsdf_dot(n, delta)) <= 0.2f && zsdf_dot(delta, delta) <= 0.75f;
}

bool zsdf_radiance_store(zsdf_radiance_cache *cache, zsdf_vec3 p, zsdf_vec3 n,
                         zsdf_vec3 sample, float keep, float sigma)
{
    if (!cache_valid(cache) || !zsdf_finite(p) || !zsdf_finite(n) ||
        !zsdf_finite(sample) || !isfinite(keep) || !isfinite(sigma)) return false;
    n = zsdf_unit(n);
    if (zsdf_dot(n, n) == 0) return false;
    bool stored = false;
    for (size_t i = 0; i < cache->count; ++i) {
        const zsdf_radiance_level *l = &cache->levels[i];
        zsdf_probe *probe = probe_at(l, p, n);
        if (!probe) continue;
        if (!probe_matches(probe, p, n, l->spacing))
            *probe = (zsdf_probe){.position = p, .normal = n};
        (void)zsdf_temporal(&probe->history, sample, keep, sigma);
        stored = true;
    }
    return stored;
}

bool zsdf_radiance_sample(const zsdf_radiance_cache *cache, zsdf_vec3 p, zsdf_vec3 n,
                          zsdf_vec3 *radiance)
{
    if (!cache_valid(cache) || !radiance || !zsdf_finite(p) || !zsdf_finite(n))
        return false;
    n = zsdf_unit(n);
    float finest = INFINITY;
    for (size_t i = 0; i < cache->count; ++i) {
        const zsdf_radiance_level *l = &cache->levels[i];
        if (l->spacing >= finest) continue;
        const zsdf_probe *probe = probe_at(l, p, n);
        if (probe && probe_matches(probe, p, n, l->spacing)) {
            *radiance = probe->history.mean;
            finest = l->spacing;
        }
    }
    return isfinite(finest);
}
