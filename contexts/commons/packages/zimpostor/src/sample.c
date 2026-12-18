/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zimpostor_internal.h"

typedef struct { int x, y; double u, v; } footprint;

static footprint pixel_footprint(unsigned side, double u, double v)
{
    double x = zimp_clamp((u + 1)*0.5*side - 0.5, -1, side);
    double y = zimp_clamp((v + 1)*0.5*side - 0.5, -1, side);
    int ix = (int)floor(x), iy = (int)floor(y);
    return (footprint){ix, iy, x - ix, y - iy};
}

/* Transparent border and alpha-weighted bilinear filtering. Relight each
 * texel before filtering so opposing normals do not cancel at silhouettes. */
static zimp_shaded filter(const zimp_texel *tile, unsigned side, footprint f,
                          const zimp_vec *light)
{
    double wx[] = {1 - f.u, f.u}, wy[] = {1 - f.v, f.v};
    zimp_shaded result = {0};
    for (int j = 0; j < 2; ++j) {
        for (int i = 0; i < 2; ++i) {
            unsigned x = (unsigned)(f.x + i), y = (unsigned)(f.y + j);
            if (x >= side || y >= side)
                continue;
            const zimp_texel *p = &tile[y*side + x];
            double alpha = (p->alpha/255.0)*wx[i]*wy[j];
            result.alpha += alpha;
            result.depth += alpha*(2.0*p->depth/65535 - 1);
            if (light && alpha > 0) {
                zimp_vec n;
                zimp_oct oct = {2.0*p->normal_oct[0]/255 - 1, 2.0*p->normal_oct[1]/255 - 1};
                zimp_oct_to_dir(FULL_OCTAHEDRON, oct, &n);
                double energy = alpha*fmax(0, zimp_dot(n, *light));
                for (unsigned c = 0; c < 3; ++c)
                    result.radiance[c] += energy*(p->albedo[c]/255.0);
            }
        }
    }
    return result;
}

static zimp_shaded sample_frame(const zimp_texel *tile, unsigned side, zimp_basis b,
                                zimp_vec point, zimp_vec view, const zimp_vec *light)
{
    double u = zimp_dot(point, b.right), v = zimp_dot(point, b.up);
    double base = zimp_dot(point, b.forward);
    double cos_view = zimp_dot(view, b.forward);
    zimp_shaded initial = filter(tile, side, pixel_footprint(side, u, v), nullptr);

    /* Solve the ray/height intersection with one depth lookup. Fade the
     * displacement to zero at grazing angles and through transparent edges. */
    double alignment = zimp_clamp(4*cos_view, 0, 1);
    double shift = (initial.depth - base*initial.alpha)*alignment/fmax(cos_view, 0.25);
    shift = zimp_clamp(shift, -1, 1);
    double su = u + shift*zimp_dot(view, b.right), sv = v + shift*zimp_dot(view, b.up);
    zimp_shaded result = filter(tile, side, pixel_footprint(side, su, sv), light);
    double depth = (result.depth - base*result.alpha)*alignment/fmax(cos_view, 0.25);
    result.depth = zimp_clamp(depth, -result.alpha, result.alpha);
    return result;
}

static bool sample_storage_valid(const zimp_texel *texels, size_t capacity,
                                  const zimp_sample *sample, const zimp_shaded *out)
{
    if (capacity > SIZE_MAX / sizeof *texels)
        return false;
    size_t bytes = capacity*sizeof *texels;
    return !zimp_overlap(sample, sizeof *sample, out, sizeof *out) &&
           !zimp_overlap(texels, bytes, out, sizeof *out) &&
           !zimp_overlap(texels, bytes, sample, sizeof *sample);
}

static bool point_valid(zimp_vec p)
{
    return zimp_finite(p) && fabs(p.x) <= 2 && fabs(p.y) <= 2 && fabs(p.z) <= 2;
}

enum zcontract_err zimp_sample_shade(zimp_atlas_layout layout, const zimp_texel *texels,
                                     size_t capacity, const zimp_sample *sample,
                                     zimp_shaded *out)
{
    size_t total = zimp_texel_count(layout);
    if (!total || !texels || !sample || !out)
        return ZCONTRACT_INVALID_ARG;
    if (capacity < total)
        return ZCONTRACT_CAPACITY;
    if (!sample_storage_valid(texels, capacity, sample, out))
        return ZCONTRACT_INVALID_ARG;

    zimp_vec view, light, p = sample->point;
    zimp_views frames;
    if (!point_valid(p) ||
        zimp_select_views(layout.views, sample->view, &frames) != ZCONTRACT_OK ||
        !zimp_unit(sample->view, &view) || !zimp_unit(sample->light, &light))
        return ZCONTRACT_INVALID_ARG;
    p = zimp_add_scaled(p, view, -zimp_dot(p, view));

    zimp_shaded result = {0};
    size_t side = layout.tile_side;
    for (unsigned i = 0; i < 3; ++i) {
        unsigned frame = frames.frame[i];
        double w = frames.weight[i];
        if (w == 0)
            continue;
        zimp_shaded s = sample_frame(texels + frame*side*side, layout.tile_side,
                                     zimp_frame_basis(layout.views, frame), p, view, &light);
        result.alpha += w*s.alpha;
        result.depth += w*s.depth;
        for (unsigned c = 0; c < 3; ++c)
            result.radiance[c] += w*s.radiance[c];
    }
    result.alpha = zimp_clamp(result.alpha, 0, 1);
    *out = result;
    return ZCONTRACT_OK;
}
