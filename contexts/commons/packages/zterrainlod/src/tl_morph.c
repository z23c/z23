// SPDX-License-Identifier: Apache-2.0
#include "ztl_internal.h"

double ztl_alpha(double d, double start, double end)
{
    if (!isfinite(d) || !isfinite(start) || !isfinite(end) ||
        d < 0 || start < 0 || end <= start) return NAN;
    if (d <= start) return 0;
    if (d >= end) return 1;
    double u = (d - start) / (end - start);
    return u * u * (3 - 2 * u);
}

static bool stitched(unsigned pos, unsigned n, unsigned mask, unsigned low, unsigned high)
{
    return (pos == 0 && (mask & low)) || (pos == n && (mask & high));
}

size_t ztl_index(unsigned n, unsigned mask, unsigned i, unsigned j)
{
    if (n < 2 || n > 1048576 || (n & (n - 1)) || mask > 15 ||
        i > n || j > n || n + 1 > SIZE_MAX / (n + 1)) return SIZE_MAX;
    if (stitched(i, n, mask, ZTL_LEFT, ZTL_RIGHT))
        j -= j % 2;
    if (stitched(j, n, mask, ZTL_TOP, ZTL_BOTTOM))
        i -= i % 2;
    return (size_t)j * (n + 1) + i;
}

static bool aligned_patch(const ztl_grid *g, const ztl_view *v, const ztl_patch *p)
{
    if (!p || p->lod > v->max_lod || p->stitch > 15) return false;
    unsigned span = v->patch_cells << p->lod;
    return p->x < g->cells && p->z < g->cells && !(p->x % span) && !(p->z % span);
}

double ztl_vertex(const ztl_grid *g, const ztl_view *v,
                  const ztl_patch *p, unsigned i, unsigned j)
{
    if (!ztl_camera(g, v) || !aligned_patch(g, v, p) ||
        i > v->patch_cells || j > v->patch_cells) return NAN;
    unsigned step = 1u << p->lod;
    unsigned x = p->x + i * step, z = p->z + j * step;
    double h = ztl_at(g, x, z);
    if (!isfinite(h)) return NAN;
    unsigned dx = (i % 2) * step, dz = (j % 2) * step;
    if ((!dx && !dz) || p->lod == v->max_lod) return h;
    double a = ztl_at(g, x - dx, z - dz), b = ztl_at(g, x + dx, z + dz);
    if (!isfinite(a) || !isfinite(b)) return NAN;
    double d = hypot(hypot(v->x - x * g->spacing, v->z - z * g->spacing),
                     v->clearance);
    double end = ztl_radius(g, v, p->lod + 1);
    // Finish one fine cell early so changing the edge indices preserves
    // the entire incident triangle strip, including its interior row.
    double t = ztl_alpha(d, .75 * end, .875 * end);
    if (ztl_index(v->patch_cells, p->stitch, i, j) !=
        (size_t)j * (v->patch_cells + 1) + i) t = 1;
    double mid = .5 * a + .5 * b;
    if (t == 1) return mid;
    return t == 0 ? h : (1 - t) * h + t * mid;
}
