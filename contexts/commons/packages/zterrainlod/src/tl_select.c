// SPDX-License-Identifier: Apache-2.0
#include "ztl_internal.h"

double ztl_screen_error(double error, double focal, double distance)
{
    if (!isfinite(error) || error < 0 || !isfinite(focal) || focal <= 0 ||
        !isfinite(distance) || distance < 0) return NAN;
    if (!error) return 0;
    return distance ? (double)((long double)error * focal / distance) : INFINITY;
}

// Split no later than the projected error threshold. The minimum radius
// leaves an entire child diagonal between successive transition bands.
double ztl_radius(const ztl_grid *g, const ztl_view *v, unsigned lod)
{
    double projected = ztl_screen_error(v->error_per_step, v->focal_pixels,
                                        v->tolerance_pixels);
    return ldexp(fmax(projected, 4 * g->spacing * v->patch_cells), (int)lod);
}

bool ztl_camera(const ztl_grid *g, const ztl_view *v)
{
    if (!ztl_valid(g) || !v || v->max_lod > 20 || v->patch_cells < 2 ||
        (v->patch_cells & (v->patch_cells - 1)) ||
        v->patch_cells != (g->cells >> v->max_lod)) return false;
    return isfinite(v->x) && isfinite(v->z) &&
           isfinite(v->clearance) && v->clearance >= 0 &&
           isfinite(v->far_distance) && v->far_distance > 0 &&
           isfinite(ztl_screen_error(v->error_per_step, v->focal_pixels,
                                     v->tolerance_pixels)) &&
           v->tolerance_pixels > 0 && isfinite(ztl_radius(g, v, v->max_lod));
}

typedef struct {
    const ztl_grid *g;
    const ztl_view *v;
    ztl_patch *out;
    size_t used, capacity;
} selection;

static double gap(double x, double start, double end)
{
    return fmax(0, fmax(start - x, x - end));
}

static double distance_to(const selection *s, unsigned x, unsigned z, unsigned lod)
{
    unsigned span = s->v->patch_cells << lod;
    double h = s->g->spacing;
    double dx = gap(s->v->x, x * h, (x + span) * h);
    double dz = gap(s->v->z, z * h, (z + span) * h);
    return hypot(hypot(dx, dz), s->v->clearance);
}

// Probe the parent-sized tile across an edge. Nested radii guarantee that
// its own parent must split, so no neighbor lookup table is required.
static bool coarse(const selection *s, unsigned x, unsigned z, unsigned lod)
{
    unsigned span = s->v->patch_cells << lod;
    double d = distance_to(s, x / span * span, z / span * span, lod);
    return d <= s->v->far_distance && d >= ztl_radius(s->g, s->v, lod);
}

static unsigned edges(const selection *s, unsigned x, unsigned z, unsigned lod)
{
    if (lod == s->v->max_lod) return 0;
    unsigned span = s->v->patch_cells << lod, mask = 0;
    if (x && coarse(s, x - 1, z, lod + 1)) mask |= ZTL_LEFT;
    if (z && coarse(s, x, z - 1, lod + 1)) mask |= ZTL_TOP;
    if (x + span < s->g->cells && coarse(s, x + span, z, lod + 1))
        mask |= ZTL_RIGHT;
    if (z + span < s->g->cells && coarse(s, x, z + span, lod + 1))
        mask |= ZTL_BOTTOM;
    return mask;
}

static bool visit(selection *s, unsigned x, unsigned z, unsigned lod)
{
    double d = distance_to(s, x, z, lod);
    if (d > s->v->far_distance) return true;
    if (lod && d < ztl_radius(s->g, s->v, lod)) {
        unsigned half = s->v->patch_cells << (lod - 1);
        for (unsigned i = 0; i < 4; ++i)
            if (!visit(s, x + (i % 2) * half, z + (i / 2) * half, lod - 1))
                return false;
        return true;
    }
    if (s->used == s->capacity) return false;
    s->out[s->used++] = (ztl_patch){x, z, lod, edges(s, x, z, lod)};
    return true;
}

bool ztl_select(const ztl_grid *g, const ztl_view *v,
                ztl_patch *out, size_t capacity, size_t *count)
{
    if (!ztl_camera(g, v) || !capacity || capacity > SIZE_MAX / sizeof *out)
        return false;
    size_t bytes = capacity * sizeof *out;
    if (!ztl_output(g, out, bytes) || !ztl_output(g, count, sizeof *count) ||
        !ztl_separate(out, bytes, count, sizeof *count) ||
        !ztl_separate(v, sizeof *v, count, sizeof *count) ||
        !ztl_separate(v, sizeof *v, out, bytes)) return false;
    selection s = {g, v, out, 0, capacity};
    if (!visit(&s, 0, 0, v->max_lod)) return false;
    *count = s.used;
    return true;
}
