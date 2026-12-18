/* SPDX-License-Identifier: Apache-2.0 */
#include "zbiome/zbiome.h"

#include <math.h>
#include <string.h>

static bool unit(double x)
{
    return x >= 0 && x <= 1;
}

static double clamp(double x)
{
    return fmin(1, fmax(0, x));
}

static double smooth(double x)
{
    return x * x * (3 - 2 * x);
}

static double mix(double a, double b, double t)
{
    return a + (b - a) * t;
}

/* SplitMix64 finalizer applied to lattice coordinates modulo 2^64. */
static double lattice(uint64_t seed, uint64_t x, uint64_t z)
{
    uint64_t h = seed + x * UINT64_C(0x9e3779b97f4a7c15) + z * UINT64_C(0xd1b54a32d192ed03);
    h = (h ^ (h >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    h = (h ^ (h >> 27)) * UINT64_C(0x94d049bb133111eb);
    return (double)((h ^ (h >> 31)) >> 11) * 0x1p-52 - 1;
}

static double noise(uint64_t seed, double x, double z)
{
    double ix = floor(x), iz = floor(z);
    uint64_t i = (uint64_t)(int64_t)ix, j = (uint64_t)(int64_t)iz;
    double u = smooth(x - ix), v = smooth(z - iz);
    double a = mix(lattice(seed, i, j), lattice(seed, i + 1, j), u);
    double b = mix(lattice(seed, i, j + 1), lattice(seed, i + 1, j + 1), u);
    return mix(a, b, v);
}

static double field(uint64_t seed, double x, double z)
{
    double sum = 0;
    for (unsigned i = 0; i < 5; ++i) {
        sum += noise(seed + i, x, z) * (16 >> i);
        x *= 2;
        z *= 2;
    }
    return sum / 31;
}

static bool configured(const struct zbio_world_cfg *c)
{
    return c && isfinite(c->scale_m) && c->scale_m > 0 && fabs(c->sea_level) <= 1 &&
           isfinite(c->temp_lapse_rate) && c->temp_lapse_rate >= 0 && unit(c->river_threshold);
}

static bool coordinate(double x, double scale)
{
    return fabs(x) <= 0x1p48 * scale;
}

bool zbio_eval_climate(const struct zbio_world_cfg *cfg, double world_x, double world_z,
                       struct zbio_climate *out)
{
    if (!out)
        return false;
    memset(out, 0, sizeof *out);
    if (!configured(cfg) || !coordinate(world_x, cfg->scale_m) || !coordinate(world_z, cfg->scale_m))
        return false;

    double x = world_x / cfg->scale_m, z = world_z / cfg->scale_m;
    double elevation = fmax(-1, fmin(1, 1.35 * field(cfg->seed, x, z)));
    double lapse = cfg->temp_lapse_rate * fmax(0, elevation - cfg->sea_level);
    out->elevation = (float)elevation;
    out->temperature = (float)clamp(0.55 + field(cfg->seed + 5, x, z) - lapse);
    out->moisture = (float)clamp(0.5 + field(cfg->seed + 10, x, z));
    out->river_factor = (float)clamp(1 - 3 * fabs(field(cfg->seed + 15, x, z)));
    return true;
}

struct habitat {
    double cold, hot, dry, wet;
    double rgb[3], trees;
};

/* Open edges extend past the climate domain. */
static const struct habitat habitats[ZBIO_COUNT] = {
    [ZBIO_OCEAN]            = {0, 0, 0, 0, {0.04, 0.19, 0.40}, 0},
    [ZBIO_BEACH]            = {0, 0, 0, 0, {0.91, 0.83, 0.57}, 0},
    [ZBIO_DESERT]           = {0.7, 2, -1, 0.3, {0.87, 0.67, 0.32}, 0.01},
    [ZBIO_SAVANNA]          = {0.7, 2, 0.3, 0.65, {0.69, 0.68, 0.24}, 0.18},
    [ZBIO_GRASSLAND]        = {0.4, 0.7, -1, 0.5, {0.42, 0.65, 0.22}, 0.06},
    [ZBIO_TEMPERATE_FOREST] = {0.4, 0.7, 0.5, 2, {0.15, 0.44, 0.18}, 0.75},
    [ZBIO_RAINFOREST]       = {0.7, 2, 0.65, 2, {0.06, 0.35, 0.11}, 0.98},
    [ZBIO_TAIGA]            = {0.2, 0.4, -1, 2, {0.18, 0.36, 0.29}, 0.62},
    [ZBIO_TUNDRA]           = {-1, 0.2, -1, 2, {0.63, 0.69, 0.59}, 0.02},
    [ZBIO_ALPINE]           = {0, 0, 0, 0, {0.77, 0.79, 0.81}, 0},
    [ZBIO_RIVER]            = {0, 0, 0, 0, {0.12, 0.46, 0.65}, 0}
};

/* Intersect signed margins. Each mask clips the remaining inland domain. */
static void margins(const struct zbio_climate *c, double sea, double threshold, double *score)
{
    double height = c->elevation - sea;
    score[ZBIO_OCEAN] = -height;
    score[ZBIO_BEACH] = fmin(height, 0.05 - height);
    double inland = height - 0.05;
    double peak = c->elevation - 0.75;
    score[ZBIO_ALPINE] = fmin(inland, peak);
    inland = fmin(inland, -peak);
    double river = c->river_factor - threshold;
    score[ZBIO_RIVER] = fmin(inland, river);
    inland = fmin(inland, -river);
    for (int i = ZBIO_DESERT; i <= ZBIO_TUNDRA; ++i) {
        const struct habitat *h = &habitats[i];
        double t = fmin(c->temperature - h->cold, h->hot - c->temperature);
        double m = fmin(c->moisture - h->dry, h->wet - c->moisture);
        score[i] = fmin(inland, fmin(t, m));
    }
}

static void blend(const double *score, struct zbio_sample *out)
{
    int first = 0, second = 1;
    if (score[1] > score[0]) {
        first = 1;
        second = 0;
    }
    for (int i = 2; i < ZBIO_COUNT; ++i) {
        if (score[i] > score[first]) {
            second = first;
            first = i;
        } else if (score[i] > score[second]) {
            second = i;
        }
    }
    out->primary = first;
    out->secondary = second;
    double w = smooth(clamp(0.5 + (score[first] - score[second]) * 5));
    out->primary_weight = (float)w;
    out->secondary_weight = 1.0f - out->primary_weight;
    const struct habitat *a = &habitats[first], *b = &habitats[second];
    for (int i = 0; i < 3; ++i)
        out->surface_rgb[i] = (float)mix(b->rgb[i], a->rgb[i], w);
    out->tree_density = (float)mix(b->trees, a->trees, w);
}

bool zbio_classify(const struct zbio_climate *clim, float sea_level, float river_threshold,
                   struct zbio_sample *out)
{
    if (!out)
        return false;
    memset(out, 0, sizeof *out);
    if (!clim || !(fabs(clim->elevation) <= 1) || !unit(clim->temperature) ||
        !unit(clim->moisture) || !unit(clim->river_factor) ||
        !(fabs(sea_level) <= 1) || !unit(river_threshold))
        return false;
    double score[ZBIO_COUNT];
    margins(clim, sea_level, river_threshold, score);
    blend(score, out);
    return true;
}

static bool axis(double origin, double step, uint32_t count, double scale)
{
    if (!coordinate(origin, scale) || count == 1)
        return coordinate(origin, scale);
    return step <= (0x1p49 * scale) / (count - 1) &&
           coordinate(origin + (count - 1) * step, scale);
}

bool zbio_sample_region(const struct zbio_world_cfg *cfg, double origin_x, double origin_z,
                        double step_m, uint32_t width, uint32_t height,
                        enum zbio_kind *out_grid, uint32_t biome_histogram[ZBIO_COUNT])
{
    uint64_t cells = (uint64_t)width * height;
    if (biome_histogram)
        memset(biome_histogram, 0, ZBIO_COUNT * sizeof *biome_histogram);
    if (!out_grid || !cells || cells > 65536)
        return false;
    if (!biome_histogram || !configured(cfg) || !isfinite(step_m) || step_m <= 0 ||
        !axis(origin_x, step_m, width, cfg->scale_m) ||
        !axis(origin_z, step_m, height, cfg->scale_m)) {
        memset(out_grid, 0, cells * sizeof *out_grid);
        return false;
    }
    for (uint32_t i = 0; i < cells; ++i) {
        struct zbio_climate climate;
        struct zbio_sample sample;
        zbio_eval_climate(cfg, origin_x + (i % width) * step_m,
                          origin_z + (i / width) * step_m, &climate);
        zbio_classify(&climate, cfg->sea_level, cfg->river_threshold, &sample);
        out_grid[i] = sample.primary;
        ++biome_histogram[sample.primary];
    }
    return true;
}

uint64_t zbio_digest(const struct zbio_point *points, size_t count)
{
    static_assert(sizeof(double) == sizeof(uint64_t));
    if (!points || !count)
        return 0;
    uint64_t h = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < count; ++i) {
        double coords[] = {points[i].x, points[i].z};
        for (unsigned j = 0; j < 2; ++j) {
            if (!isfinite(coords[j]))
                return 0;
            uint64_t bits;
            memcpy(&bits, &coords[j], sizeof bits);
            h = (h ^ bits) * UINT64_C(1099511628211);
        }
    }
    return h;
}
