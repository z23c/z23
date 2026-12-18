/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zbakeorch/zbakeorch.h"

#include <string.h>

_Static_assert(sizeof(double) == sizeof(uint64_t), "64-bit double required");

bool zbakeorch_key_is_valid(const struct zbakeorch_work_key *key)
{
    if (!key || key->sample_count == 0u ||
        key->sample_start > UINT64_MAX - key->sample_count)
        return false;
    if (key->target_kind == ZBAKEORCH_IRRADIANCE_PROBE)
        return key->tile_y == 0u;
    return key->target_kind == ZBAKEORCH_LIGHTMAP_TILE;
}

bool zbakeorch_unit_is_valid(const struct zbakeorch_work_unit *unit)
{
    if (!unit || !zbakeorch_key_is_valid(&unit->key) ||
        unit->texel_width == 0u || unit->texel_height == 0u)
        return false;
    if (unit->key.target_kind == ZBAKEORCH_IRRADIANCE_PROBE)
        return unit->texel_width == 1u && unit->texel_height == 1u;
    return true;
}

bool zbakeorch_same_target(const struct zbakeorch_work_key *a,
                           const struct zbakeorch_work_key *b)
{
    return a && b && a->world_root_hash == b->world_root_hash &&
           a->lighting_cfg_hash == b->lighting_cfg_hash &&
           a->integrator_version == b->integrator_version &&
           a->target_kind == b->target_kind && a->tile_x == b->tile_x &&
           a->tile_y == b->tile_y;
}

static bool sample_cfg_is_valid(uint64_t total, uint64_t chunk)
{
    return total != 0u && chunk != 0u;
}

static bool count_product(uint64_t a, uint64_t b, size_t *out)
{
    if (a != 0u && b > UINT64_MAX / a)
        return false;
    uint64_t product = a * b;
    if (product > (uint64_t)(SIZE_MAX / sizeof(struct zbakeorch_work_unit)))
        return false;
    *out = (size_t)product;
    return true;
}

static uint64_t range_count(uint64_t total, uint64_t chunk)
{
    return 1u + (total - 1u) / chunk;
}

size_t zbakeorch_lightmap_unit_count(const struct zbakeorch_lightmap_cfg *cfg)
{
    if (!cfg || cfg->width == 0u || cfg->height == 0u ||
        cfg->tile_width == 0u || cfg->tile_height == 0u ||
        !sample_cfg_is_valid(cfg->total_samples, cfg->samples_per_unit))
        return 0u;
    uint64_t columns = 1u + (cfg->width - 1u) / cfg->tile_width;
    uint64_t rows = 1u + (cfg->height - 1u) / cfg->tile_height;
    size_t tiles = 0u;
    size_t total = 0u;
    if (!count_product(columns, rows, &tiles) ||
        !count_product((uint64_t)tiles,
                       range_count(cfg->total_samples, cfg->samples_per_unit),
                       &total))
        return 0u;
    return total;
}

size_t zbakeorch_probe_unit_count(const struct zbakeorch_probe_cfg *cfg)
{
    if (!cfg || cfg->probe_count == 0u ||
        !sample_cfg_is_valid(cfg->total_samples, cfg->samples_per_unit))
        return 0u;
    size_t count = 0u;
    if (!count_product(cfg->probe_count,
                       range_count(cfg->total_samples, cfg->samples_per_unit),
                       &count))
        return 0u;
    return count;
}

static bool regions_overlap(const void *a, size_t a_size,
                            const void *b, size_t b_size)
{
    uintptr_t ap = (uintptr_t)a;
    uintptr_t bp = (uintptr_t)b;
    if (a_size - 1u > UINTPTR_MAX - ap || b_size - 1u > UINTPTR_MAX - bp)
        return true;
    return ap <= bp + b_size - 1u && bp <= ap + a_size - 1u;
}

static bool output_is_usable(const struct zbakeorch_work_unit *units,
                             size_t cap, size_t needed, const size_t *out_count)
{
    if (!units || !out_count || cap < needed || needed == 0u)
        return false;
    return !regions_overlap(units, needed * sizeof(*units),
                            out_count, sizeof(*out_count));
}

static void set_unit(struct zbakeorch_work_unit *unit,
                     const struct zbakeorch_scope *scope, uint32_t kind,
                     uint32_t x, uint32_t y, uint64_t start, uint64_t count,
                     uint32_t width, uint32_t height)
{
    unit->key = (struct zbakeorch_work_key){
        scope->world_root_hash, scope->lighting_cfg_hash,
        scope->integrator_version, kind, x, y, start, count
    };
    unit->texel_width = width;
    unit->texel_height = height;
}

static void fill_lightmap(const struct zbakeorch_lightmap_cfg *cfg,
                          struct zbakeorch_work_unit *units)
{
    size_t at = 0u;
    uint32_t rows = 1u + (cfg->height - 1u) / cfg->tile_height;
    uint32_t columns = 1u + (cfg->width - 1u) / cfg->tile_width;
    for (uint32_t row = 0u; row < rows; ++row) {
        uint32_t y = row * cfg->tile_height;
        uint32_t height = cfg->tile_height;
        if (height > cfg->height - y)
            height = cfg->height - y;
        for (uint32_t column = 0u; column < columns; ++column) {
            uint32_t x = column * cfg->tile_width;
            uint32_t width = cfg->tile_width;
            if (width > cfg->width - x)
                width = cfg->width - x;
            for (uint64_t start = 0u; start < cfg->total_samples;) {
                uint64_t count = cfg->samples_per_unit;
                if (count > cfg->total_samples - start)
                    count = cfg->total_samples - start;
                set_unit(&units[at++], &cfg->scope, ZBAKEORCH_LIGHTMAP_TILE,
                         x, y, start, count, width, height);
                start += count;
            }
        }
    }
}

bool zbakeorch_partition_lightmap(const struct zbakeorch_lightmap_cfg *cfg,
                                  struct zbakeorch_work_unit *units, size_t cap,
                                  size_t *out_count)
{
    size_t needed = zbakeorch_lightmap_unit_count(cfg);
    if (!output_is_usable(units, cap, needed, out_count))
        return false;
    struct zbakeorch_lightmap_cfg copy = *cfg;
    fill_lightmap(&copy, units);
    *out_count = needed;
    return true;
}

bool zbakeorch_partition_probes(const struct zbakeorch_probe_cfg *cfg,
                                struct zbakeorch_work_unit *units, size_t cap,
                                size_t *out_count)
{
    size_t needed = zbakeorch_probe_unit_count(cfg);
    if (!output_is_usable(units, cap, needed, out_count))
        return false;
    struct zbakeorch_probe_cfg copy = *cfg;
    size_t at = 0u;
    for (uint32_t probe = 0u; probe < copy.probe_count; ++probe) {
        for (uint64_t start = 0u; start < copy.total_samples;) {
            uint64_t count = copy.samples_per_unit;
            if (count > copy.total_samples - start)
                count = copy.total_samples - start;
            set_unit(&units[at++], &copy.scope, ZBAKEORCH_IRRADIANCE_PROBE,
                     probe, 0u, start, count, 1u, 1u);
            start += count;
        }
    }
    *out_count = needed;
    return true;
}

static uint64_t digest_word(uint64_t hash, uint64_t word)
{
    for (unsigned i = 0u; i < 8u; ++i) {
        hash = (hash ^ (word & UINT64_C(0xff))) * UINT64_C(1099511628211);
        word >>= 8;
    }
    return hash;
}

uint64_t zbakeorch_work_key_digest(const struct zbakeorch_work_key *key)
{
    if (!key)
        return 0u;
    uint64_t hash = UINT64_C(14695981039346656037);
    hash = digest_word(hash, key->world_root_hash);
    hash = digest_word(hash, key->lighting_cfg_hash);
    hash = digest_word(hash, key->integrator_version);
    hash = digest_word(hash, key->target_kind);
    hash = digest_word(hash, key->tile_x);
    hash = digest_word(hash, key->tile_y);
    hash = digest_word(hash, key->sample_start);
    return digest_word(hash, key->sample_count);
}

static uint64_t digest_double(uint64_t hash, double value)
{
    uint64_t bits = 0u;
    if (value == 0.0)
        value = 0.0;
    memcpy(&bits, &value, sizeof(bits));
    return digest_word(hash, bits);
}

uint64_t zbakeorch_merge_digest(const struct zbakeorch_merge_result *result)
{
    if (!result)
        return 0u;
    uint64_t hash = UINT64_C(14695981039346656037);
    hash = digest_word(hash, result->sample_count);
    for (size_t c = 0u; c < 3u; ++c)
        hash = digest_double(hash, result->sum[c]);
    for (size_t c = 0u; c < 3u; ++c)
        hash = digest_double(hash, result->compensation[c]);
    return hash;
}
