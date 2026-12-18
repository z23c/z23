// SPDX-License-Identifier: Apache-2.0
#include "patch_internal.h"

#include <float.h>
#include <math.h>

static double smooth(double t)
{
    return t * t * (3.0 - 2.0 * t);
}

static double blend(double a, double b, double t)
{
    if (t == 0.0)
        return a;
    if (t == 1.0)
        return b;
    if (signbit(a) == signbit(b))
        return a + t * (b - a);
    return (1.0 - t) * a + t * b;
}

static double road_fraction(double dx, double dz, double ox, double oz)
{
    const double scale = fmax(fabs(dx), fabs(dz));
    const double nx = dx / scale;
    const double nz = dz / scale;
    const double half = fmax(fabs(ox), fabs(oz)) > DBL_MAX / 2.0 ? 0.5 : 1.0;
    const double along = (ox * half) * nx + (oz * half) * nz;
    const double fraction = ((along / (nx * nx + nz * nz)) / scale) / half;
    return fmin(1.0, fmax(0.0, fraction));
}

static double road_distance(struct zcontract_vec3d a, struct zcontract_vec3d b,
                            double x, double z, double *goal)
{
    double dx = b.x - a.x, dz = b.z - a.z;
    double ox = x - a.x, oz = z - a.z;
    double ya = a.y, yb = b.y;
    double t = road_fraction(dx, dz, ox, oz);
    // Measure from the closer end to preserve small offsets on long roads.
    if (t > 0.5) {
        dx = -dx;
        dz = -dz;
        ox = x - b.x;
        oz = z - b.z;
        ya = b.y;
        yb = a.y;
        t = road_fraction(dx, dz, ox, oz);
    }
    *goal = blend(ya, yb, t);
    return hypot(fma(-dx, t, ox), fma(-dz, t, oz));
}

static double distance_to_stamp(const ztp_stamp *stamp, double x, double z, double *goal)
{
    if (stamp->kind == ZTP_ROAD_GRADE)
        return road_distance(stamp->p0, stamp->p1, x, z, goal);
    *goal = stamp->p0.y;
    return hypot(x - stamp->p0.x, z - stamp->p0.z);
}

static double falloff(double distance, double core, double skirt)
{
    if (distance <= core)
        return 1.0;
    const double t = (distance - core) / skirt;
    return t < 1.0 ? smooth(1.0 - t) : 0.0;
}

static double crater(const ztp_stamp *stamp, double distance)
{
    double rim = stamp->radius_m;
    double skirt = stamp->skirt_m;
    if (skirt == 0.0) {
        distance /= rim;
        rim = 0.75;
        skirt = 0.25;
    }
    const double depth = fabs(stamp->delta_y);
    if (distance == 0.0)
        return -depth;
    if (distance < rim)
        return depth * blend(-1.0, 0.2, smooth(distance / rim));
    return depth * (0.2 * falloff(distance, rim, skirt));
}

static void apply(const ztp_stamp *stamp, double x, double z, double *height, uint32_t *mat)
{
    double goal;
    const double d = distance_to_stamp(stamp, x, z, &goal);
    if (stamp->kind == ZTP_CRATER) {
        const double delta = crater(stamp, d);
        if (delta != 0.0)
            *height += delta;
        return;
    }
    const double core = stamp->skirt_m > 0.0 ? stamp->radius_m : 0.0;
    const double skirt = stamp->skirt_m > 0.0 ? stamp->skirt_m : stamp->radius_m;
    const double weight = falloff(d, core, skirt);
    if (weight == 0.0)
        return;
    switch (stamp->kind) {
    case ZTP_FLATTEN_PAD:
    case ZTP_ROAD_GRADE:
        *height = blend(*height, goal, weight);
        break;
    case ZTP_RAISE_MOUND:
        if (stamp->delta_y != 0.0)
            *height += stamp->delta_y * weight;
        break;
    case ZTP_PAINT_MATERIAL:
        *mat = stamp->material;
        break;
    default:
        break;
    }
}

static bool evaluate(const ztp_layer *layer, double x, double z, double *height, uint32_t *mat)
{
    if (!isfinite(*height))
        return false;
    for (size_t i = 0; i < layer->count; ++i) {
        const ztp_entry *entry = &layer->entries[i];
        if (x < entry->min_x || x > entry->max_x || z < entry->min_z || z > entry->max_z)
            continue;
        apply(&entry->stamp, x, z, height, mat);
        if (!isfinite(*height))
            return false;
    }
    return true;
}

bool ztp_eval_height(const ztp_layer *layer, double base_h, double x, double z,
                     double *out_h, uint32_t *out_mat)
{
    if (!ztp_layer_valid(layer) || !out_h || !out_mat || !isfinite(x) || !isfinite(z))
        return false;
    uint32_t mat = 0;
    if (!evaluate(layer, x, z, &base_h, &mat))
        return false;
    *out_h = base_h;
    *out_mat = mat;
    return true;
}

static bool extent_valid(const ztp_tile *tile)
{
    return isfinite(tile->x0) && isfinite(tile->z0)
           && isfinite(tile->step_m) && tile->step_m > 0.0
           && isfinite(tile->x0 + (double)(tile->width - 1) * tile->step_m)
           && isfinite(tile->z0 + (double)(tile->height - 1) * tile->step_m);
}

static bool tile_valid(const ztp_tile *tile)
{
    return tile && tile->base_h && tile->base_mat && tile->out_h && tile->out_mat
           && tile->width && tile->height && tile->height <= tile->capacity / tile->width
           && tile->width * tile->height <= SIZE_MAX / sizeof(double)
           && tile->width * tile->height <= SIZE_MAX / sizeof(uint32_t)
           && extent_valid(tile);
}

static bool bake(const ztp_layer *layer, const ztp_tile *tile, bool write)
{
    for (size_t row = 0; row < tile->height; ++row) {
        const double z = tile->z0 + (double)row * tile->step_m;
        for (size_t col = 0; col < tile->width; ++col) {
            const size_t i = row * tile->width + col;
            const double x = tile->x0 + (double)col * tile->step_m;
            double height = tile->base_h[i];
            uint32_t mat = tile->base_mat[i];
            if (!evaluate(layer, x, z, &height, &mat))
                return false;
            if (write) {
                tile->out_h[i] = height;
                tile->out_mat[i] = mat;
            }
        }
    }
    return true;
}

bool ztp_bake_tile(const ztp_layer *layer, const ztp_tile *tile)
{
    return ztp_layer_valid(layer) && tile_valid(tile)
           && bake(layer, tile, false) && bake(layer, tile, true);
}
