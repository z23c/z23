/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zvl_internal.h"

static void expand_bounds(zvl_rgba v, zvl_rgba *lo, zvl_rgba *hi)
{
    for (size_t c = 0; c < 3; ++c) {
        lo->rgb[c] = fminf(lo->rgb[c], v.rgb[c]);
        hi->rgb[c] = fmaxf(hi->rgb[c], v.rgb[c]);
    }
    lo->a = fminf(lo->a, v.a);
    hi->a = fmaxf(hi->a, v.a);
}

static zvl_rgba clamp_history(const zvl_grid *g, const zvl_rgba *raw,
                              size_t x, size_t y, size_t z, zvl_rgba h)
{
    size_t i = zvl_index(g, x, y, z);
    size_t stride = (size_t)g->nx * g->ny;
    zvl_rgba lo = raw[i], hi = lo;
    if (x > 0) expand_bounds(raw[i - 1], &lo, &hi);
    if (x + 1 < g->nx) expand_bounds(raw[i + 1], &lo, &hi);
    if (y > 0) expand_bounds(raw[i - g->nx], &lo, &hi);
    if (y + 1 < g->ny) expand_bounds(raw[i + g->nx], &lo, &hi);
    if (z > 0) expand_bounds(raw[i - stride], &lo, &hi);
    if (z + 1 < g->nz) expand_bounds(raw[i + stride], &lo, &hi);
    for (size_t c = 0; c < 3; ++c) {
        h.rgb[c] = (float)zvl_clamp(h.rgb[c], lo.rgb[c], hi.rgb[c]);
    }
    h.a = (float)zvl_clamp(h.a, lo.a, hi.a);
    return h;
}

bool zvl_reproject(const zvl_projection *current, const zvl_projection *previous,
                   const zvl_rgba *raw, const zvl_rgba *history, float alpha,
                   zvl_rgba *filtered)
{
    const zvl_grid *g = current->grid;
    for (size_t z = 0; z < g->nz; ++z) {
        for (size_t y = 0; y < g->ny; ++y) {
            for (size_t x = 0; x < g->nx; ++x) {
                size_t i = zvl_index(g, x, y, z);
                filtered[i] = raw[i];
                zvl_vec3 f = {(double)x + 0.5, (double)y + 0.5, (double)z + 0.5};
                zvl_vec3 world = zvl_unproject(current, f);
                if (!zvl_project(previous, world, &f)) {
                    continue;
                }
                zvl_rgba h;
                f = zvl_sub(f, (zvl_vec3){0.5, 0.5, 0.5});
                if (!zvl_trilinear(previous->grid, previous->grid->nz,
                                   history, f, FLT_MAX, &h)) {
                    return false;
                }
                h = clamp_history(g, raw, x, y, z, h);
                for (size_t c = 0; c < 3; ++c) {
                    filtered[i].rgb[c] = (float)zvl_mix(h.rgb[c], raw[i].rgb[c], alpha);
                }
                filtered[i].a = (float)zvl_mix(h.a, raw[i].a, alpha);
            }
        }
    }
    return true;
}

static void integrate_segment(zvl_wide_rgba *accum, zvl_rgba slice, double distance)
{
    double tau = slice.a * distance;
    double weight = distance;
    if (tau > DBL_EPSILON) {
        weight = -expm1(-tau) / slice.a;
    }
    weight *= accum->a;
    for (size_t c = 0; c < 3; ++c) {
        accum->rgb[c] += weight * slice.rgb[c];
    }
    accum->a *= exp(-tau);
}

bool zvl_integrate_segment(zvl_rgba *accum, zvl_rgba slice, double distance)
{
    if (!accum || !zvl_rgba_valid(*accum, 1) || !zvl_rgba_valid(slice, FLT_MAX)
        || !isfinite(distance) || distance < 0) {
        return false;
    }
    zvl_wide_rgba sum = {{accum->rgb[0], accum->rgb[1], accum->rgb[2]}, accum->a};
    integrate_segment(&sum, slice, distance);
    return zvl_pack(sum, accum);
}

static double ray_length_scale(const zvl_grid *g, size_t x, size_t y)
{
    double rx = (2.0 * (((double)x + 0.5) / g->nx) - 1.0) * g->tan_half_x;
    double ry = (2.0 * (((double)y + 0.5) / g->ny) - 1.0) * g->tan_half_y;
    return sqrt(1.0 + rx * rx + ry * ry);
}

bool zvl_integrate(const zvl_projection *p, const zvl_rgba *cells,
                   zvl_rgba *integrated)
{
    const zvl_grid *g = p->grid;
    size_t stride = (size_t)g->nx * g->ny;
    double slice_growth = expm1(p->log_depth_ratio / g->nz);
    for (size_t y = 0; y < g->ny; ++y) {
        for (size_t x = 0; x < g->nx; ++x) {
            size_t i = zvl_index(g, x, y, 0);
            double scale = ray_length_scale(g, x, y) * slice_growth;
            zvl_wide_rgba sum = {.a = 1};
            integrated[i] = (zvl_rgba){.a = 1};
            for (size_t z = 0; z < g->nz; ++z, i += stride) {
                integrate_segment(&sum, cells[i], zvl_depth(p, (double)z) * scale);
                if (!zvl_pack(sum, &integrated[i + stride])) {
                    return false;
                }
            }
        }
    }
    return true;
}
