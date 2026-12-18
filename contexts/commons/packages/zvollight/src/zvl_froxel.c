/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zvl_internal.h"

static bool camera_valid(const zvl_grid *g)
{
    return zvl_position(g->origin) && zvl_unit(g->right) && zvl_unit(g->up)
        && zvl_unit(g->forward)
        && fabs(zvl_dot(g->right, g->up)) <= 1e-9
        && fabs(zvl_dot(g->right, g->forward)) <= 1e-9
        && fabs(zvl_dot(g->up, g->forward)) <= 1e-9
        && isfinite(g->tan_half_x) && g->tan_half_x > 0
        && isfinite(g->tan_half_y) && g->tan_half_y > 0
        && g->near_z > 0 && g->far_z > g->near_z && isfinite(g->far_z);
}

static zvl_vec3 cross(zvl_vec3 a, zvl_vec3 b)
{
    return (zvl_vec3){a.y * b.z - a.z * b.y, a.z * b.x - a.x * b.z,
                      a.x * b.y - a.y * b.x};
}

bool zvl_prepare(const zvl_grid *g, zvl_projection *p)
{
    const size_t limit = SIZE_MAX / sizeof(zvl_rgba);
    if (!g || !g->nx || !g->ny || !g->nz || g->nx > limit / g->ny) {
        return false;
    }
    size_t area = (size_t)g->nx * g->ny;
    if (g->nz >= limit / area || !camera_valid(g)) {
        return false;
    }
    zvl_vec3 x = cross(g->up, g->forward);
    double inverse_det = 1.0 / zvl_dot(g->right, x);
    *p = (zvl_projection){
        g, zvl_scale(x, inverse_det),
        zvl_scale(cross(g->forward, g->right), inverse_det),
        zvl_scale(cross(g->right, g->up), inverse_det),
        log((double)g->far_z / g->near_z), area * g->nz, area * ((size_t)g->nz + 1)
    };
    return true;
}

bool zvl_grid_sizes(const zvl_grid *g, size_t *cells, size_t *integrated)
{
    zvl_projection p;
    if (!cells || !integrated || cells == integrated || !zvl_prepare(g, &p)) {
        return false;
    }
    *cells = p.cells;
    *integrated = p.planes;
    return true;
}

double zvl_depth(const zvl_projection *p, double z)
{
    const zvl_grid *g = p->grid;
    if (z == g->nz) {
        return g->far_z;
    }
    return g->near_z * exp(p->log_depth_ratio * (z / g->nz));
}

double zvl_slice(const zvl_projection *p, double depth)
{
    const zvl_grid *g = p->grid;
    return g->nz * (log(depth / g->near_z) / p->log_depth_ratio);
}

zvl_vec3 zvl_unproject(const zvl_projection *p, zvl_vec3 f)
{
    const zvl_grid *g = p->grid;
    double z = zvl_depth(p, f.z);
    double x = (2.0 * (f.x / g->nx) - 1.0) * g->tan_half_x * z;
    double y = (2.0 * (f.y / g->ny) - 1.0) * g->tan_half_y * z;
    return (zvl_vec3){
        g->origin.x + z * g->forward.x + x * g->right.x + y * g->up.x,
        g->origin.y + z * g->forward.y + x * g->right.y + y * g->up.y,
        g->origin.z + z * g->forward.z + x * g->right.z + y * g->up.z
    };
}

static bool inside(const zvl_grid *g, zvl_vec3 f)
{
    return f.x >= 0 && f.x <= g->nx && f.y >= 0 && f.y <= g->ny
        && f.z >= 0 && f.z <= g->nz;
}

bool zvl_project(const zvl_projection *p, zvl_vec3 world, zvl_vec3 *froxel)
{
    const zvl_grid *g = p->grid;
    zvl_vec3 relative = zvl_sub(world, g->origin);
    const double tolerance = 32 * DBL_EPSILON;
    double depth = zvl_dot(p->project_z, relative);
    if (!(depth >= g->near_z * (1 - tolerance) && depth <= g->far_z * (1 + tolerance))) {
        return false;
    }
    double x = zvl_dot(p->project_x, relative) / (depth * g->tan_half_x);
    double y = zvl_dot(p->project_y, relative) / (depth * g->tan_half_y);
    if (!(fabs(x) <= 1 + tolerance && fabs(y) <= 1 + tolerance)) {
        return false;
    }
    *froxel = (zvl_vec3){
        (0.5 + 0.5 * zvl_clamp(x, -1, 1)) * g->nx,
        (0.5 + 0.5 * zvl_clamp(y, -1, 1)) * g->ny,
        zvl_clamp(zvl_slice(p, depth), 0, g->nz)
    };
    return true;
}

bool zvl_froxel_to_world(const zvl_grid *g, zvl_vec3 froxel, zvl_vec3 *world)
{
    zvl_projection p;
    if (!world || !zvl_prepare(g, &p) || !inside(g, froxel)) {
        return false;
    }
    *world = zvl_unproject(&p, froxel);
    return true;
}

bool zvl_world_to_froxel(const zvl_grid *g, zvl_vec3 world, zvl_vec3 *froxel)
{
    zvl_projection p;
    return froxel && zvl_finite_vec(world) && zvl_prepare(g, &p)
        && zvl_project(&p, world, froxel);
}

static double radical_inverse(uint64_t i, unsigned base)
{
    double value = 0, scale = 1.0 / base;
    for (; i; i /= base) {
        value += (double)(i % base) * scale;
        scale /= base;
    }
    return value;
}

zvl_vec3 zvl_jitter(uint32_t frame)
{
    uint64_t i = (uint64_t)frame + 1;
    return (zvl_vec3){radical_inverse(i, 2), radical_inverse(i, 3),
                      radical_inverse(i, 5)};
}

static void add_medium(zvl_wide_rgba *sum, zvl_medium m, double weight)
{
    double extinction = m.density * weight;
    sum->a += extinction;
    for (size_t c = 0; c < 3; ++c) {
        sum->rgb[c] += extinction * m.albedo[c];
    }
}

void zvl_material(const zvl_scene *scene, zvl_vec3 world, zvl_wide_rgba *medium)
{
    const zvl_height_fog *fog = &scene->height_fog;
    double height = fmax(0, world.y - fog->base_height);
    *medium = (zvl_wide_rgba){0};
    add_medium(medium, fog->medium, exp(-height * fog->falloff));
    for (size_t i = 0; i < scene->volume_count; ++i) {
        const zvl_fog_volume *v = &scene->volumes[i];
        zvl_vec3 r = zvl_scale(zvl_sub(world, v->center), 1.0 / v->radius);
        double weight = fmax(0, 1.0 - zvl_dot(r, r));
        add_medium(medium, v->medium, weight * weight);
    }
}
