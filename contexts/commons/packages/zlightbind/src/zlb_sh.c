// Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
#include "internal.h"

static void basis(zlb_vec3 direction, float y[ZLB_SH_COUNT])
{
    float x = direction.v[0], h = direction.v[1], z = direction.v[2];
    y[0] = 0.282094792f;
    y[1] = 0.488602512f * x;
    y[2] = 0.488602512f * h;
    y[3] = 0.488602512f * z;
    y[4] = 1.092548431f * x * h;
    y[5] = 1.092548431f * h * z;
    y[6] = 0.315391565f * (3 * z * z - 1);
    y[7] = 1.092548431f * x * z;
    y[8] = 0.546274215f * (x * x - h * h);
}

static bool sh_valid(const zlb_sh *sh)
{
    if (!sh || !zlb_rgb_valid(sh->coefficient[0]))
        return false;
    for (size_t i = 1; i < ZLB_SH_COUNT; i++)
        if (!zlb_vec_valid(sh->coefficient[i]))
            return false;
    return true;
}

static void project(zlb_sh *sh, zlb_vec3 direction, zlb_rgb radiance, float weight)
{
    float y[ZLB_SH_COUNT];
    basis(direction, y);
    for (size_t i = 0; i < ZLB_SH_COUNT; i++)
        sh->coefficient[i] = zlb_add(sh->coefficient[i], zlb_scale(radiance, y[i] * weight));
}

bool zlb_sh_project(zlb_sh *sh, zlb_vec3 direction, zlb_rgb radiance, float solid_angle)
{
    if (!sh_valid(sh) || !zlb_vec_valid(direction) || !zlb_unit(&direction) ||
        !zlb_rgb_valid(radiance) || !zlb_between(solid_angle, 0, 4 * ZLB_PI))
        return false;
    zlb_sh next = *sh;
    project(&next, direction, radiance, solid_angle);
    if (!sh_valid(&next))
        return false;
    *sh = next;
    return true;
}

static bool rotation_valid(const zlb_vec3 c[3])
{
    for (size_t i = 0; i < 3; i++) {
        if (!zlb_vec_between(c[i], -1, 1) || fabsf(zlb_dot(c[i], c[i]) - 1) > 1e-5f)
            return false;
        for (size_t j = 0; j < i; j++)
            if (fabsf(zlb_dot(c[i], c[j])) > 1e-5f)
                return false;
    }
    zlb_vec3 a = c[0], b = c[1];
    zlb_vec3 cross = {{a.v[1] * b.v[2] - a.v[2] * b.v[1],
                       a.v[2] * b.v[0] - a.v[0] * b.v[2],
                       a.v[0] * b.v[1] - a.v[1] * b.v[0]}};
    return zlb_dot(cross, c[2]) > 0;
}

static void rotate_sample(const zlb_sh *sh, const zlb_vec3 c[3], zlb_vec3 p,
                          float weight, zlb_sh *out)
{
    float y[ZLB_SH_COUNT];
    basis(p, y);
    zlb_rgb radiance = ZLB_ZERO;
    for (size_t i = 1; i < ZLB_SH_COUNT; i++)
        radiance = zlb_add(radiance, zlb_scale(sh->coefficient[i], y[i]));
    zlb_vec3 rotated = zlb_add(zlb_scale(c[0], p.v[0]), zlb_scale(c[1], p.v[1]));
    rotated = zlb_add(rotated, zlb_scale(c[2], p.v[2]));
    project(out, rotated, radiance, weight * 4 * ZLB_PI);
}

bool zlb_sh_rotate(const zlb_sh *sh, const zlb_vec3 columns[3], zlb_sh *out)
{
    if (!out)
        return false;
    if (!sh_valid(sh) || !columns || !rotation_valid(columns)) {
        *out = (zlb_sh){0};
        return false;
    }
    // The 14-point spherical rule integrates products through degree four exactly.
    zlb_sh rotated = {0};
    for (size_t i = 0; i < 6; i++) {
        zlb_vec3 p = ZLB_ZERO;
        p.v[i / 2] = (i % 2) ? 1 : -1;
        rotate_sample(sh, columns, p, 1.0f / 15, &rotated);
    }
    for (unsigned i = 0; i < 8; i++) {
        zlb_vec3 p = {{(i & 1) ? 1 : -1, (i & 2) ? 1 : -1, (i & 4) ? 1 : -1}};
        rotate_sample(sh, columns, zlb_scale(p, 0.577350269f), 0.075f, &rotated);
    }
    rotated.coefficient[0] = sh->coefficient[0];
    bool valid = sh_valid(&rotated);
    *out = valid ? rotated : (zlb_sh){0};
    return valid;
}

static float irradiance_channel(const zlb_sh *sh, const float y[ZLB_SH_COUNT], size_t c)
{
    const float kernel[2] = {2 * ZLB_PI / 3, ZLB_PI / 4};
    const float band_bound[2] = {0.488602512f, 0.630783131f};
    float dc = ZLB_PI * y[0] * sh->coefficient[0].v[c];
    float directional = 0, bound = 0;
    size_t i = 1;
    for (size_t band = 0; band < 2; band++) {
        float squared = 0;
        size_t end = band == 0 ? 4 : ZLB_SH_COUNT;
        for (; i < end; i++) {
            float coefficient = sh->coefficient[i].v[c] * kernel[band];
            directional += y[i] * coefficient;
            squared += coefficient * coefficient;
        }
        bound += band_bound[band] * sqrtf(squared);
    }
    // Window both directional bands together, preserving spherical mean energy.
    float scale = bound > dc ? dc / bound : 1;
    return fmaxf(dc + scale * directional, 0);
}

static zlb_rgb irradiance(const zlb_sh *sh, zlb_vec3 normal)
{
    float y[ZLB_SH_COUNT];
    basis(normal, y);
    return (zlb_rgb){{irradiance_channel(sh, y, 0), irradiance_channel(sh, y, 1),
                      irradiance_channel(sh, y, 2)}};
}

bool zlb_sh_irradiance(const zlb_sh *sh, zlb_vec3 normal, zlb_rgb *out)
{
    if (!out)
        return false;
    *out = ZLB_ZERO;
    if (!sh_valid(sh) || !zlb_vec_valid(normal) || !zlb_unit(&normal))
        return false;
    *out = irradiance(sh, normal);
    return true;
}

static bool grid_valid(const zlb_grid *grid)
{
    if (!grid->count)
        return grid->size[0] == 0 && grid->size[1] == 0 && grid->size[2] == 0;
    if (!grid->probes || !zlb_vec_valid(grid->origin) ||
        !zlb_vec_between(grid->spacing, 1e-6f, ZLB_LIMIT))
        return false;
    size_t size = 1;
    for (size_t i = 0; i < 3; i++) {
        if (!grid->size[i] || grid->size[i] > ZLB_MAX_GRID_AXIS)
            return false;
        size *= grid->size[i];
    }
    return size == grid->count;
}

typedef struct {
    size_t lower[3];
    size_t upper[3];
    float fraction[3];
} grid_cell;

static grid_cell locate(const zlb_grid *grid, zlb_vec3 point)
{
    grid_cell cell;
    for (size_t i = 0; i < 3; i++) {
        size_t last = grid->size[i] - 1;
        float position = (point.v[i] - grid->origin.v[i]) / grid->spacing.v[i];
        position = zlb_clamp(position, 0, (float)last);
        cell.lower[i] = (size_t)position;
        cell.upper[i] = cell.lower[i] + (cell.lower[i] < last);
        cell.fraction[i] = position - (float)cell.lower[i];
    }
    return cell;
}

static float corner(const zlb_grid *grid, const grid_cell *cell, unsigned bits,
                    size_t *index, zlb_vec3 *center)
{
    size_t coordinate[3];
    float weight = 1;
    for (unsigned i = 0; i < 3; i++) {
        bool upper = (bits & (1u << i)) != 0;
        coordinate[i] = upper ? cell->upper[i] : cell->lower[i];
        center->v[i] = grid->origin.v[i] + grid->spacing.v[i] * (float)coordinate[i];
        weight *= upper ? cell->fraction[i] : 1 - cell->fraction[i];
    }
    *index = coordinate[0] + grid->size[0] * (coordinate[1] + grid->size[1] * coordinate[2]);
    return weight;
}

static float visibility(const zlb_probe *probe, zlb_vec3 center, zlb_vec3 point)
{
    zlb_vec3 offset = zlb_sub(point, center);
    float squared = zlb_dot(offset, offset);
    float mean = probe->mean_distance;
    if (squared <= mean * mean)
        return 1;
    float delta = sqrtf(squared) - mean;
    float variance = probe->distance_variance;
    if (variance == 0)
        return 0;
    float probability = variance / (variance + delta * delta);
    return probability * probability * probability;
}

static bool gather(const zlb_world *world, const zlb_surface *surface, const grid_cell *cell,
                   unsigned bits, zlb_sh *sh, zlb_rgb *bounce)
{
    const zlb_grid *grid = &world->grid;
    size_t index;
    zlb_vec3 center;
    float weight = corner(grid, cell, bits, &index, &center);
    const zlb_probe *probe = &grid->probes[index];
    if (weight == 0 || probe->region != surface->region)
        return true;
    if (grid->visible && !grid->visible(grid->user, center, surface->position))
        return true;
    if (!zlb_between(probe->mean_distance, 0, ZLB_LIMIT) ||
        !zlb_between(probe->distance_variance, 0, ZLB_LIMIT * ZLB_LIMIT))
        return false;
    weight *= visibility(probe, center, surface->position);
    if (weight == 0)
        return true;
    if (!sh_valid(&probe->radiance))
        return false;
    zlb_rgb contribution;
    float unused;
    if (!zlb_aperture_sample(world->apertures, probe->aperture_target, &contribution, &unused))
        return false;
    *bounce = zlb_add(*bounce, zlb_scale(contribution, weight));
    for (size_t i = 0; i < ZLB_SH_COUNT; i++)
        sh->coefficient[i] = zlb_add(sh->coefficient[i], zlb_scale(probe->radiance.coefficient[i], weight));
    return true;
}

bool zlb_grid_sample(const zlb_world *world, const zlb_surface *surface, zlb_rgb *out)
{
    const zlb_grid *grid = &world->grid;
    if (!grid_valid(grid))
        return false;
    *out = ZLB_ZERO;
    if (!grid->count || surface->lightmap_mix == 1)
        return true;
    grid_cell cell = locate(grid, surface->position);
    zlb_sh sh = {0};
    zlb_rgb bounce = ZLB_ZERO;
    for (unsigned i = 0; i < 8; i++)
        if (!gather(world, surface, &cell, i, &sh, &bounce))
            return false;
    *out = zlb_add(irradiance(&sh, surface->normal), bounce);
    return true;
}
