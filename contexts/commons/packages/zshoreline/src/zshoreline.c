/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "coast_internal.h"

#include <float.h>
#include <math.h>

static bool valid_terrain(const zsh_terrain *t)
{
    return t->width >= 3 && t->height >= 3 && t->width <= SIZE_MAX / t->height &&
           isfinite(t->cell_size_m) && t->cell_size_m > 0 &&
           isfinite(t->sea_level_m) && isfinite(t->origin_m.x) && isfinite(t->origin_m.z);
}

static bool valid_extent(const zsh_terrain *t)
{
    double x = (double)(t->width - 1) * t->cell_size_m;
    double z = (double)(t->height - 1) * t->cell_size_m;
    return isfinite(hypot(x, z)) && isfinite(t->origin_m.x + x) &&
           isfinite(t->origin_m.z + z) && t->origin_m.x + x > t->origin_m.x &&
           t->origin_m.z + z > t->origin_m.z;
}

static bool valid_heights(const zsh_terrain *t, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        double elevation = t->heights_m[i] - t->sea_level_m;
        if (!isfinite(t->heights_m[i]) || !(fabs(elevation) <= DBL_MAX / 8))
            return false;
    }
    return true;
}

static bool cut_quad(const zsh_terrain *t, size_t i)
{
    double low = fmin(t->heights_m[i], t->heights_m[i - 1]);
    double high = fmax(t->heights_m[i], t->heights_m[i - 1]);
    double a = t->heights_m[i - t->width], b = t->heights_m[i - t->width - 1];
    return fmin(low, fmin(a, b)) <= t->sea_level_m &&
           fmax(high, fmax(a, b)) >= t->sea_level_m;
}

static void seed_coast(const zsh_terrain *t, zsh_cell *cells, size_t *prefix)
{
    double far = hypot((double)t->width, (double)t->height);
    for (size_t z = 0; z < t->height; ++z) {
        size_t row_count = 0;
        for (size_t x = 0; x < t->width; ++x) {
            size_t i = z * t->width + x;
            bool cut = x > 0 && z > 0 && cut_quad(t, i);
            row_count += cut;
            prefix[i] = row_count + (z > 0 ? prefix[i - t->width] : 0);
            /* A cut quad's lower-right vertex is at most a diagonal away. */
            cells[i].signed_dist_m = cut ? 1.4142135623730951 : far;
        }
    }
}

static void chamfer_pass(zsh_cell *cells, size_t w, size_t h, bool reverse)
{
    const double diagonal = 1.4142135623730951;
    for (size_t row = 0; row < h; ++row) {
        for (size_t col = 0; col < w; ++col) {
            size_t z = reverse ? h - 1 - row : row;
            size_t x = reverse ? w - 1 - col : col;
            size_t i = z * w + x;
            size_t prev = reverse ? i + w : i - w;
            double d = cells[i].signed_dist_m;
            if (col > 0) d = fmin(d, 1 + cells[reverse ? i + 1 : i - 1].signed_dist_m);
            if (row > 0) {
                d = fmin(d, 1 + cells[prev].signed_dist_m);
                if (x > 0) d = fmin(d, diagonal + cells[prev - 1].signed_dist_m);
                if (x + 1 < w) d = fmin(d, diagonal + cells[prev + 1].signed_dist_m);
            }
            cells[i].signed_dist_m = d;
        }
    }
}

static void refine_grid(const zsh_coast *c, zsh_cell *cells)
{
    const zsh_terrain *t = &c->terrain;
    for (size_t z = 0; z < t->height; ++z) {
        for (size_t x = 0; x < t->width; ++x) {
            size_t i = z * t->width + x;
            zsh_xz grid = {x, z};
            cells[i] = zsh_distance_at(c, grid, zsh_bed_at(t, grid), cells[i].signed_dist_m);
        }
    }
}

enum zcontract_err zsh_build_coast(const zsh_terrain *t,
                                  zsh_cell *cells, size_t cell_count,
                                  size_t *index, size_t index_count, zsh_coast *out)
{
    if (!t || !cells || !index || !out || !t->heights_m) return ZCONTRACT_INVALID_ARG;
    if (!valid_terrain(t) || !valid_extent(t)) return ZCONTRACT_INVALID_ARG;
    size_t count = t->width * t->height;
    if (count > SIZE_MAX / sizeof(*cells) || t->count < count ||
        cell_count < count || index_count < count) return ZCONTRACT_CAPACITY;
    if (!valid_heights(t, count)) return ZCONTRACT_INVALID_ARG;

    zsh_coast coast = {*t, index};
    seed_coast(t, cells, index);
    chamfer_pass(cells, t->width, t->height, false);
    chamfer_pass(cells, t->width, t->height, true);
    refine_grid(&coast, cells);
    *out = coast;
    return ZCONTRACT_OK;
}
