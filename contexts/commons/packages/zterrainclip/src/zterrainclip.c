/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "ztc_internal.h"

#include <float.h>
#include <string.h>

struct rect { int64_t x0, z0, x1, z1; };
struct patch { struct rect regions[4]; unsigned count; };

static bool config_valid(struct zterrainclip_config c)
{
    unsigned n = c.grid_size;
    if (n < 7 || n > ZTERRAINCLIP_MAX_GRID || (n & (n + 1u)) ||
        c.level_count == 0 || c.level_count > ZTERRAINCLIP_MAX_LEVELS)
        return false;
    double limit = ldexp(FLT_MAX / 4.0, 1 - (int)c.level_count) / n;
    return c.base_spacing >= FLT_MIN && c.base_spacing <= limit;
}

static size_t cell_count(struct zterrainclip_config c)
{
    return (size_t)c.grid_size * c.grid_size * c.level_count;
}

enum zcontract_err zterrainclip_storage(struct zterrainclip_config config, size_t *samples)
{
    if (!samples || !config_valid(config)) return ZCONTRACT_INVALID_ARG;
    size_t limit = SIZE_MAX / sizeof(struct zterrainclip_sample);
    if (limit / config.level_count / config.grid_size < config.grid_size)
        return ZCONTRACT_OVERFLOW;
    *samples = cell_count(config);
    return ZCONTRACT_OK;
}

bool ztc_ready(const struct zterrainclip *clip)
{
    return clip && clip->resident && clip->height && config_valid(clip->config);
}

bool ztc_overlap(const void *a, size_t a_size, const void *b, size_t b_size)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return a_size && b_size && (x <= y ? y - x < a_size : x - y < b_size);
}

bool ztc_output(const struct zterrainclip *clip, const void *out, size_t size)
{
    return out && !ztc_overlap(out, size, clip, sizeof *clip) &&
           !ztc_overlap(out, size, clip->resident, cell_count(clip->config) * sizeof *clip->resident);
}

static bool finite_camera(struct zcontract_vec3d camera)
{
    return isfinite(camera.x) && isfinite(camera.y) && isfinite(camera.z);
}

static enum zcontract_err locate(struct zterrainclip *next)
{
    struct zterrainclip_config c = next->config;
    if (!finite_camera(next->camera)) return ZCONTRACT_INVALID_ARG;
    double x = next->camera.x / c.base_spacing;
    double z = next->camera.z / c.base_spacing;
    if (!(fabs(x) < 0x1p48 && fabs(z) < 0x1p48)) return ZCONTRACT_OUT_OF_RANGE;
    int64_t margin = c.grid_size / 2u - 1u;
    for (unsigned l = 0; l < c.level_count; ++l) {
        struct zterrainclip_level *level = &next->levels[l];
        level->origin_x = 2 * (int64_t)floor(ldexp(x, -(int)l - 1)) - margin;
        level->origin_z = 2 * (int64_t)floor(ldexp(z, -(int)l - 1)) - margin;
        level->spacing = ldexp(c.base_spacing, (int)l);
    }
    return ZCONTRACT_OK;
}

/* Global lattice indices make the physical slots independent of update history. */
size_t ztc_slot(unsigned n, int64_t x, int64_t z)
{
    unsigned col = (unsigned)((x % n + n) % n);
    unsigned row = (unsigned)((z % n + n) % n);
    return (size_t)row * n + col;
}

static struct rect footprint(struct zterrainclip_level l, unsigned n)
{
    return (struct rect){l.origin_x, l.origin_z, l.origin_x + n, l.origin_z + n};
}

static int64_t larger(int64_t a, int64_t b) { return a > b ? a : b; }
static int64_t smaller(int64_t a, int64_t b) { return a < b ? a : b; }

static void add_region(struct patch *patch, struct rect r)
{
    if (r.x0 < r.x1 && r.z0 < r.z1) patch->regions[patch->count++] = r;
}

static struct patch uncovered(struct rect r, struct rect old)
{
    struct rect overlap = {larger(r.x0, old.x0), larger(r.z0, old.z0),
                           smaller(r.x1, old.x1), smaller(r.z1, old.z1)};
    if (overlap.x0 >= overlap.x1 || overlap.z0 >= overlap.z1)
        return (struct patch){{r}, 1};

    struct patch p = {0};
    add_region(&p, (struct rect){r.x0, r.z0, r.x1, overlap.z0});
    add_region(&p, (struct rect){r.x0, overlap.z1, r.x1, r.z1});
    add_region(&p, (struct rect){r.x0, overlap.z0, overlap.x0, overlap.z1});
    add_region(&p, (struct rect){overlap.x1, overlap.z0, r.x1, overlap.z1});
    return p;
}

struct zcontract_vec3d ztc_normal(double x, double y, double z)
{
    double scale = fmax(y, fmax(fabs(x), fabs(z)));
    x /= scale;
    z /= scale;
    y = fmax(y / scale, FLT_MIN);
    double length = sqrt(x * x + y * y + z * z);
    return (struct zcontract_vec3d){x / length, y / length, z / length};
}

static double read_height(const struct zterrainclip *c, double s, int64_t x, int64_t z)
{
    return c->height((double)x * s, (double)z * s, c->context);
}

static bool height_valid(double h)
{
    return fabs(h) <= FLT_MAX / 4.0;
}

static bool stage_cell(const struct zterrainclip *c, struct zterrainclip_level *level,
                       int64_t x, int64_t z, struct zterrainclip_sample *cell)
{
    double s = level->spacing;
    double h = read_height(c, s, x, z);
    double left = read_height(c, s, x - 1, z), right = read_height(c, s, x + 1, z);
    double near = read_height(c, s, x, z - 1), far = read_height(c, s, x, z + 1);
    if (!height_valid(h) || !height_valid(left) || !height_valid(right) ||
        !height_valid(near) || !height_valid(far))
        return false;
    memset(cell, 0, sizeof *cell);
    cell->height = h;
    cell->normal = ztc_normal(left - right, 2 * s, near - far);
    level->min_height = fmin(level->min_height, h);
    level->max_height = fmax(level->max_height, h);
    return true;
}

static bool stage_region(const struct zterrainclip *c, struct zterrainclip_level *level,
                         struct rect r, struct zterrainclip_sample *stage, size_t *used)
{
    for (int64_t z = r.z0; z < r.z1; ++z)
        for (int64_t x = r.x0; x < r.x1; ++x)
            if (!stage_cell(c, level, x, z, &stage[(*used)++])) return false;
    return true;
}

static void apply_region(struct zterrainclip_sample *resident, unsigned n, struct rect r,
                         const struct zterrainclip_sample *stage, size_t *used)
{
    for (int64_t z = r.z0; z < r.z1; ++z)
        for (int64_t x = r.x0; x < r.x1; ++x)
            memcpy(&resident[ztc_slot(n, x, z)], &stage[(*used)++], sizeof *stage);
}

static struct patch plan_level(struct zterrainclip_level *level, struct rect old, unsigned n,
                               struct zterrainclip_updates *updates)
{
    struct rect r = footprint(*level, n);
    struct patch p = uncovered(r, old);
    if (p.count && p.regions[0].x1 - p.regions[0].x0 == n &&
        p.regions[0].z1 - p.regions[0].z0 == n) {
        ++updates->full_rebuilds;
        level->min_height = INFINITY;
        level->max_height = -INFINITY;
    } else if (p.count) {
        ++updates->ring_shifts;
    }
    return p;
}

static enum zcontract_err populate(struct zterrainclip *next, const struct zterrainclip *old,
                                    struct zterrainclip_sample *stage,
                                    struct zterrainclip_updates *updates)
{
    unsigned n = next->config.grid_size;
    struct patch patches[ZTERRAINCLIP_MAX_LEVELS];
    struct zterrainclip_updates result = {0};
    for (unsigned l = 0; l < next->config.level_count; ++l) {
        struct rect before = old ? footprint(old->levels[l], n) : (struct rect){0};
        patches[l] = plan_level(&next->levels[l], before, n, &result);
        for (unsigned p = 0; p < patches[l].count; ++p)
            if (!stage_region(next, &next->levels[l], patches[l].regions[p], stage,
                              &result.samples_updated))
                return ZCONTRACT_OUT_OF_RANGE;
    }
    size_t used = 0;
    for (unsigned l = 0; l < next->config.level_count; ++l)
        for (unsigned p = 0; p < patches[l].count; ++p)
            apply_region(next->resident + (size_t)l * n * n, n, patches[l].regions[p], stage, &used);
    *updates = result;
    return ZCONTRACT_OK;
}

static bool valid_buffers(const struct zterrainclip *clip, const struct zterrainclip *next,
                          const struct zterrainclip_sample *scratch, size_t bytes,
                          const struct zterrainclip_updates *updates)
{
    return ztc_output(next, scratch, bytes) && ztc_output(next, updates, sizeof *updates) &&
           !ztc_overlap(clip, sizeof *clip, next->resident, bytes) &&
           !ztc_overlap(clip, sizeof *clip, scratch, bytes) &&
           !ztc_overlap(clip, sizeof *clip, updates, sizeof *updates) &&
           !ztc_overlap(scratch, bytes, updates, sizeof *updates);
}

static enum zcontract_err commit_update(struct zterrainclip *clip, struct zterrainclip *next,
                                        const struct zterrainclip *old,
                                        struct zterrainclip_sample *scratch,
                                        struct zterrainclip_updates *updates)
{
    enum zcontract_err err = locate(next);
    if (err == ZCONTRACT_OK) err = populate(next, old, scratch, updates);
    if (err == ZCONTRACT_OK) *clip = *next;
    return err;
}

enum zcontract_err zterrainclip_init(
    struct zterrainclip *clip, struct zterrainclip_config config,
    struct zcontract_vec3d camera, zterrainclip_height_fn height, void *context,
    struct zterrainclip_sample *resident, size_t resident_count,
    struct zterrainclip_sample *scratch, size_t scratch_count,
    struct zterrainclip_updates *updates)
{
    if (!clip || !height || !resident || !scratch || !updates)
        return ZCONTRACT_INVALID_ARG;
    size_t cells;
    enum zcontract_err err = zterrainclip_storage(config, &cells);
    if (err != ZCONTRACT_OK) return err;
    if (resident_count < cells || scratch_count < cells) return ZCONTRACT_CAPACITY;
    struct zterrainclip next = {
        .config = config, .camera = camera, .resident = resident, .height = height, .context = context,
    };
    if (!valid_buffers(clip, &next, scratch, cells * sizeof *scratch, updates))
        return ZCONTRACT_INVALID_ARG;
    return commit_update(clip, &next, NULL, scratch, updates);
}

enum zcontract_err zterrainclip_update(
    struct zterrainclip *clip, struct zcontract_vec3d camera,
    struct zterrainclip_sample *scratch, size_t scratch_count, struct zterrainclip_updates *updates)
{
    if (!ztc_ready(clip) || !scratch || !updates) return ZCONTRACT_INVALID_ARG;
    size_t cells = cell_count(clip->config);
    if (scratch_count < cells) return ZCONTRACT_CAPACITY;
    struct zterrainclip next = *clip;
    if (!valid_buffers(clip, &next, scratch, cells * sizeof *scratch, updates))
        return ZCONTRACT_INVALID_ARG;
    next.camera = camera;
    return commit_update(clip, &next, clip, scratch, updates);
}
