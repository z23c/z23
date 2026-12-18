/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zscatter/zscatter.h"

#include <math.h>
#include <string.h>

struct rect { double x0, z0, x1, z1; };
struct cells { int64_t x0, z0, x1, z1; };
struct point { double x, z; int64_t col, row; uint64_t key; };

struct layer_grid {
    struct rect box;
    struct cells cells;
    size_t offset, width;
};

struct scatter {
    const zsc_tile *tile;
    enum zcontract_err error;
    struct layer_grid grids[ZSC_MAX_LAYERS];
    uint8_t occupied[ZSC_MAX_CELLS / 8];
};

static bool range(double lo, double hi)
{
    return isfinite(lo) && isfinite(hi) && lo <= hi;
}

static bool valid_spacing(const zsc_layer *l)
{
    return isfinite(l->min_spacing_m) && l->min_spacing_m > 0 &&
           isfinite(l->exclusion_radius_m) && l->exclusion_radius_m >= 0 &&
           l->exclusion_radius_m <= 2 * l->min_spacing_m;
}

static bool valid_layer(const zsc_layer *l)
{
    return valid_spacing(l) && range(l->min_altitude, l->max_altitude) &&
           range(l->min_slope_deg, l->max_slope_deg) &&
           l->min_slope_deg >= 0 && l->max_slope_deg <= 90 &&
           range(l->min_moisture, l->max_moisture) &&
           l->min_moisture >= 0 && l->max_moisture <= 1 &&
           range(l->scale_min, l->scale_max) && l->scale_min > 0 &&
           range(0, l->normal_blend) && l->normal_blend <= 1;
}

static struct rect tile_rect(const zsc_tile *t)
{
    const double x = t->tile_x, z = t->tile_z, size = t->tile_size_m;
    return (struct rect){x * size, z * size, (x + 1) * size, (z + 1) * size};
}

static bool supported_axis(double lo, double hi, double step)
{
    /* Keep cell indices exactly representable with room for fractional jitter
     * and local lookups. Also bound products used by neighbor cell centers. */
    const double extent = fmax(fabs(lo), fabs(hi)) + 4 * step;
    return isfinite(extent) && extent / step < 0x1p40;
}

static bool valid_tile(const zsc_tile *t)
{
    if (!t || !t->layers || !t->surface || !t->layer_count ||
        t->layer_count > ZSC_MAX_LAYERS || !isfinite(t->tile_size_m) ||
        t->tile_size_m <= 0) return false;
    for (size_t i = 0; i < t->layer_count; ++i) {
        if (!valid_layer(&t->layers[i])) return false;
        for (size_t j = 0; j < i; ++j)
            if (t->layers[i].species_id == t->layers[j].species_id) return false;
    }
    return true;
}

static uint64_t mix(uint64_t value)
{
    value = (value ^ (value >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    value = (value ^ (value >> 27)) * UINT64_C(0x94d049bb133111eb);
    return value ^ (value >> 31);
}

static double unit(uint64_t value)
{
    return (double)(value >> 32) * 0x1p-32;
}

static struct point candidate(uint64_t seed, const zsc_layer *l, int64_t x, int64_t z)
{
    const uint64_t key = mix(mix(mix(seed ^ l->species_id) ^ (uint64_t)x) ^
                             (uint64_t)z);
    const double step = l->min_spacing_m;
    return (struct point){
        ((double)x + unit(mix(key ^ UINT64_C(0xf83d4cf14387a219)))) * step,
        ((double)z + unit(mix(key ^ UINT64_C(0x3947275ea9c41e95)))) * step,
        x, z, key
    };
}

static int64_t cell(double coordinate, double step)
{
    return (int64_t)floor(coordinate / step);
}

static struct cells covering(struct rect box, double step)
{
    /* Include adjoining cells for rounding at a cell boundary. */
    return (struct cells){cell(box.x0, step) - 1, cell(box.z0, step) - 1,
                          cell(box.x1, step) + 1, cell(box.z1, step) + 1};
}

static struct rect expanded(struct rect box, double radius)
{
    /* Round outwards so blockers on rounded bounds still enter the halo. */
    return (struct rect){nextafter(box.x0 - radius, -INFINITY),
                         nextafter(box.z0 - radius, -INFINITY),
                         nextafter(box.x1 + radius, INFINITY),
                         nextafter(box.z1 + radius, INFINITY)};
}

static bool plan_grids(struct scatter *s, struct rect tile)
{
    if (!(tile.x0 < tile.x1 && tile.z0 < tile.z1)) return false;
    struct rect halo = tile;
    size_t used = 0;
    /* Each earlier grid covers every later grid it can block, plus its
     * radius. A layer with no reservations only needs its own tile. */
    for (size_t i = s->tile->layer_count; i-- > 0;) {
        const zsc_layer *l = &s->tile->layers[i];
        struct rect box = tile;
        if (i + 1 < s->tile->layer_count && l->exclusion_radius_m > 0) {
            halo = expanded(halo, l->exclusion_radius_m);
            box = halo;
        }
        const double step = l->min_spacing_m;
        if (!supported_axis(box.x0, box.x1, step) ||
            !supported_axis(box.z0, box.z1, step)) return false;
        const struct cells scan = covering(box, step);
        const int64_t width = scan.x1 - scan.x0 + 1;
        const int64_t height = scan.z1 - scan.z0 + 1;
        if (width > (int64_t)(ZSC_MAX_CELLS - used) / height) return false;
        s->grids[i] = (struct layer_grid){box, scan, used, (size_t)width};
        used += (size_t)(width * height);
    }
    return true;
}

static bool close_to(struct point p, struct point q, double radius)
{
    double dx = p.x - q.x, dz = p.z - q.z;
    if (fabs(dx) >= radius || fabs(dz) >= radius) return false;
    if (radius < 0x1p-500 || radius > 0x1p500) {
        /* Keep the squares representable at extreme world scales. */
        int exponent;
        radius = frexp(radius, &exponent);
        dx = scalbn(dx, -exponent);
        dz = scalbn(dz, -exponent);
    }
    return fma(dx, dx, dz * dz) < radius * radius;
}

static bool precedes(struct point a, struct point b)
{
    if (a.key != b.key) return a.key < b.key;
    if (a.row != b.row) return a.row < b.row;
    return a.col < b.col;
}

static bool valid_sample(const zsc_surface *s)
{
    return isfinite(s->height_y) && range(0, s->slope_deg) && s->slope_deg <= 90 &&
           range(0, s->moisture) && s->moisture <= 1 && range(0, s->water_depth) &&
           s->biome_id < 64 && range(-1, s->normal.x) && s->normal.x <= 1 &&
           range(0, s->normal.y) && s->normal.y <= 1 &&
           range(-1, s->normal.z) && s->normal.z <= 1;
}

static bool admits(const zsc_layer *l, const zsc_surface *s)
{
    return s->height_y >= l->min_altitude && s->height_y <= l->max_altitude &&
           s->slope_deg >= l->min_slope_deg && s->slope_deg <= l->max_slope_deg &&
           s->moisture >= l->min_moisture && s->moisture <= l->max_moisture &&
           (!l->biome_mask || (l->biome_mask & (UINT64_C(1) << s->biome_id))) &&
           !s->exclusion_mask && (l->aquatic || s->water_depth == 0);
}

static bool eligible(struct scatter *s, const zsc_layer *l, struct point p,
                     zsc_surface *sample)
{
    *sample = (zsc_surface){0};
    if (!s->tile->surface(p.x, p.z, sample, s->tile->surface_ctx)) {
        s->error = ZCONTRACT_DENIED;
        return false;
    }
    if (!valid_sample(sample)) {
        s->error = ZCONTRACT_CORRUPT;
        return false;
    }
    return admits(l, sample);
}

static bool local_winner(struct scatter *s, const zsc_layer *l, struct point p)
{
    /* A lower-ranked eligible neighbor suppresses the point even if a
     * third point suppresses that neighbor. The decision stays local. */
    for (int64_t z = p.row - 2; z <= p.row + 2; ++z) {
        for (int64_t x = p.col - 2; x <= p.col + 2; ++x) {
            struct point q = candidate(s->tile->world_seed, l, x, z);
            if (!precedes(q, p) || !close_to(p, q, l->min_spacing_m)) continue;
            zsc_surface neighbor;
            if (eligible(s, l, q, &neighbor) || s->error) return false;
        }
    }
    return true;
}

static size_t grid_bit(const struct layer_grid *grid, int64_t x, int64_t z)
{
    return grid->offset + (size_t)(z - grid->cells.z0) * grid->width +
           (size_t)(x - grid->cells.x0);
}

static bool blocked_by(const struct scatter *s, size_t upper, struct point p)
{
    const zsc_layer *l = &s->tile->layers[upper];
    const double r = l->exclusion_radius_m;
    if (r == 0) return false;
    const struct rect search = {p.x - r, p.z - r, p.x + r, p.z + r};
    const struct cells scan = covering(search, l->min_spacing_m);
    const struct layer_grid *grid = &s->grids[upper];
    const struct cells b = grid->cells;
    const int64_t x0 = scan.x0 > b.x0 ? scan.x0 : b.x0;
    const int64_t x1 = scan.x1 < b.x1 ? scan.x1 : b.x1;
    const int64_t z0 = scan.z0 > b.z0 ? scan.z0 : b.z0;
    const int64_t z1 = scan.z1 < b.z1 ? scan.z1 : b.z1;
    for (int64_t z = z0; z <= z1; ++z) {
        for (int64_t x = x0; x <= x1; ++x) {
            const size_t bit = grid_bit(grid, x, z);
            if (!(s->occupied[bit / 8] & (1u << (bit % 8)))) continue;
            if (close_to(p, candidate(s->tile->world_seed, l, x, z), r)) return true;
        }
    }
    return false;
}

static bool placed(struct scatter *s, size_t index, struct point p, zsc_surface *sample)
{
    const zsc_layer *l = &s->tile->layers[index];
    if (!eligible(s, l, p, sample) || !local_winner(s, l, p)) return false;
    for (size_t upper = 0; upper < index; ++upper)
        if (blocked_by(s, upper, p)) return false;
    return true;
}

static struct zcontract_vec3d normalize(struct zcontract_vec3d v)
{
    const double m = fmax(fmax(fabs(v.x), fabs(v.z)), v.y);
    if (!m) return (struct zcontract_vec3d){0, 1, 0};
    const double x = v.x / m, y = v.y / m, z = v.z / m;
    const double length = sqrt(fma(x, x, fma(y, y, z * z)));
    return (struct zcontract_vec3d){x / length, y / length, z / length};
}

static void instance(zsc_instance *out, const zsc_layer *l, struct point p,
                     const zsc_surface *sample)
{
    const struct zcontract_vec3d n = normalize(sample->normal);
    const double blend = l->normal_blend;
    const struct zcontract_vec3d up = normalize((struct zcontract_vec3d){
        blend * n.x, fma(blend, n.y, 1 - blend), blend * n.z
    });
    memset(out, 0, sizeof *out);
    out->pos_xyz.x = p.x;
    out->pos_xyz.y = sample->height_y;
    out->pos_xyz.z = p.z;
    out->up.x = up.x;
    out->up.y = up.y;
    out->up.z = up.z;
    out->yaw_rad = 0x1.921fb54442d18p+2 * unit(mix(p.key ^ UINT64_C(0x7cd508586ae50459)));
    out->scale = fma(unit(mix(p.key ^ UINT64_C(0xbb0e419d8713fce5))),
                     l->scale_max - l->scale_min, l->scale_min);
    out->instance_id = p.key;
    out->species_id = l->species_id;
}

static bool owns(struct rect box, struct point p)
{
    return p.x >= box.x0 && p.x < box.x1 && p.z >= box.z0 && p.z < box.z1;
}

static bool scatter_layer(struct scatter *s, size_t index, struct rect box,
                          size_t capacity, zsc_instance *scratch, zsc_counts *counts)
{
    const zsc_layer *l = &s->tile->layers[index];
    const struct layer_grid *grid = &s->grids[index];
    const struct cells scan = grid->cells;
    for (int64_t z = scan.z0; z <= scan.z1; ++z) {
        for (int64_t x = scan.x0; x <= scan.x1; ++x) {
            const struct point p = candidate(s->tile->world_seed, l, x, z);
            zsc_surface sample;
            if (!owns(grid->box, p)) continue;
            if (!placed(s, index, p, &sample)) {
                if (s->error) return false;
                continue;
            }
            const size_t bit = grid_bit(grid, x, z);
            s->occupied[bit / 8] |= (uint8_t)(1u << (bit % 8));
            if (!owns(box, p)) continue;
            ++counts->total;
            if (counts->written < capacity)
                instance(&scratch[counts->written++], l, p, &sample);
        }
    }
    return true;
}

static enum zcontract_err validate_buffers(const zsc_instance *out,
                                           const zsc_instance *scratch, size_t capacity)
{
    if (!out || !scratch || out == scratch) return ZCONTRACT_INVALID_ARG;
    if (capacity > SIZE_MAX / sizeof *out) return ZCONTRACT_OUT_OF_RANGE;
    const size_t bytes = capacity * sizeof *out;
    const uintptr_t a = (uintptr_t)out, b = (uintptr_t)scratch;
    if (bytes > UINTPTR_MAX - a || bytes > UINTPTR_MAX - b) return ZCONTRACT_OUT_OF_RANGE;
    if ((a < b ? b - a : a - b) < bytes) return ZCONTRACT_INVALID_ARG;
    return ZCONTRACT_OK;
}

enum zcontract_err zsc_scatter_tile(const zsc_tile *tile, zsc_instance *out,
                                   size_t capacity, zsc_instance *scratch,
                                   zsc_counts *counts)
{
    if (!counts || !valid_tile(tile)) return ZCONTRACT_INVALID_ARG;
    const enum zcontract_err buffers = validate_buffers(out, scratch, capacity);
    if (buffers != ZCONTRACT_OK) return buffers;
    const struct rect box = tile_rect(tile);
    struct scatter state = {.tile = tile};
    if (!plan_grids(&state, box)) return ZCONTRACT_OUT_OF_RANGE;
    zsc_counts staged = {0};
    for (size_t i = 0; i < tile->layer_count; ++i)
        if (!scatter_layer(&state, i, box, capacity, scratch, &staged)) return state.error;

    memcpy(out, scratch, staged.written * sizeof *out);
    *counts = staged;
    return staged.written < staged.total ? ZCONTRACT_CAPACITY : ZCONTRACT_OK;
}
