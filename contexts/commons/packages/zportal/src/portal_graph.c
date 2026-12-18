/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Room and portal registration with intrusive, caller-owned adjacency.
 */
#include "zprt_internal.h"

bool zprt_finite3(zprt_vec3 v)
{
    return isfinite(v.x) && isfinite(v.y) && isfinite(v.z);
}

bool zprt_finite_box(const zprt_aabb *b)
{
    return zprt_finite3(b->min) && zprt_finite3(b->max);
}

bool zprt_box_ordered(const zprt_aabb *b)
{
    return b->min.x <= b->max.x && b->min.y <= b->max.y &&
           b->min.z <= b->max.z;
}

bool zprt_overlaps(const void *a, size_t an, const void *b, size_t bn)
{
    uintptr_t x = (uintptr_t)a, y = (uintptr_t)b;
    return x < y + bn && y < x + an;
}

zprt_status zprt_graph_init(zprt_graph *g, zprt_cell *cells, uint32_t cell_cap,
                            zprt_portal *portals, uint32_t portal_cap)
{
    if (!g || !cells || !portals)
        return ZPRT_ERR_ARG;
    if (cell_cap == 0 || cell_cap > ZPRT_MAX_ITEMS || portal_cap == 0 ||
        portal_cap > ZPRT_MAX_ITEMS)
        return ZPRT_ERR_ARG;
    size_t cn = (size_t)cell_cap * sizeof *cells;
    size_t pn = (size_t)portal_cap * sizeof *portals;
    if (zprt_overlaps(cells, cn, portals, pn) ||
        zprt_overlaps(g, sizeof *g, cells, cn) ||
        zprt_overlaps(g, sizeof *g, portals, pn))
        return ZPRT_ERR_ALIAS;
    *g = (zprt_graph){.cells = cells, .portals = portals,
                      .cell_cap = cell_cap, .portal_cap = portal_cap};
    return ZPRT_OK;
}

zprt_status zprt_add_cell(zprt_graph *g, const zprt_aabb *bounds,
                          uint32_t *id_out)
{
    if (!g || !bounds || !id_out)
        return ZPRT_ERR_ARG;
    if (!zprt_finite_box(bounds))
        return ZPRT_ERR_NONFINITE;
    if (!zprt_box_ordered(bounds))
        return ZPRT_ERR_GEOMETRY;
    if (g->cell_count >= g->cell_cap)
        return ZPRT_ERR_FULL;
    *id_out = g->cell_count;
    g->cells[g->cell_count++] =
        (zprt_cell){.bounds = *bounds, .first_portal = ZPRT_NONE};
    return ZPRT_OK;
}

static zprt_status check_desc(const zprt_graph *g, const zprt_portal_desc *d)
{
    if (d->cell_a >= g->cell_count || d->cell_b >= g->cell_count ||
        d->cell_a == d->cell_b)
        return ZPRT_ERR_INDEX;
    if (d->vert_count < ZPRT_MIN_VERTS || d->vert_count > ZPRT_MAX_VERTS)
        return ZPRT_ERR_GEOMETRY;
    if (!isfinite(d->max_view_dist))
        return ZPRT_ERR_NONFINITE;
    if (d->max_view_dist < 0.0f)
        return ZPRT_ERR_GEOMETRY;
    for (uint32_t i = 0; i < d->vert_count; i++)
        if (!zprt_finite3(d->verts[i]))
            return ZPRT_ERR_NONFINITE;
    return ZPRT_OK;
}

static void grow_box(zprt_aabb *b, zprt_vec3 v)
{
    b->min = (zprt_vec3){fminf(b->min.x, v.x), fminf(b->min.y, v.y),
                         fminf(b->min.z, v.z)};
    b->max = (zprt_vec3){fmaxf(b->max.x, v.x), fmaxf(b->max.y, v.y),
                         fmaxf(b->max.z, v.z)};
}

/* Newell normal, then reject degenerate or non-planar polygons. */
static bool fit_plane(zprt_portal *p)
{
    const zprt_vec3 *v = p->desc.verts;
    uint32_t n = p->desc.vert_count;
    double nx = 0, ny = 0, nz = 0, cx = 0, cy = 0, cz = 0;
    p->bounds = (zprt_aabb){v[0], v[0]};
    for (uint32_t i = 0; i < n; i++) {
        zprt_vec3 a = v[i], b = v[(i + 1) % n];
        nx += ((double)a.y - b.y) * ((double)a.z + b.z);
        ny += ((double)a.z - b.z) * ((double)a.x + b.x);
        nz += ((double)a.x - b.x) * ((double)a.y + b.y);
        cx += a.x, cy += a.y, cz += a.z;
        grow_box(&p->bounds, a);
    }
    double len = sqrt(nx * nx + ny * ny + nz * nz);
    if (!(len > 1e-8) || !isfinite(len))
        return false;
    nx /= len, ny /= len, nz /= len;
    double off = (nx * cx + ny * cy + nz * cz) / n;
    for (uint32_t i = 0; i < n; i++)
        if (fabs(nx * v[i].x + ny * v[i].y + nz * v[i].z - off) > 1e-3)
            return false;
    p->normal = (zprt_vec3){(float)nx, (float)ny, (float)nz};
    p->offset = (float)off;
    return true;
}

static double center_side(const zprt_portal *p, const zprt_aabb *b)
{
    return p->normal.x * 0.5 * ((double)b->min.x + b->max.x) +
           p->normal.y * 0.5 * ((double)b->min.y + b->max.y) +
           p->normal.z * 0.5 * ((double)b->min.z + b->max.z) - p->offset;
}

static bool orient(const zprt_graph *g, zprt_portal *p)
{
    double a = center_side(p, &g->cells[p->desc.cell_a].bounds);
    double b = center_side(p, &g->cells[p->desc.cell_b].bounds);
    if (a < -1e-4 && b > 1e-4)
        return true;
    if (!(a > 1e-4 && b < -1e-4))
        return false;
    p->normal = (zprt_vec3){-p->normal.x, -p->normal.y, -p->normal.z};
    p->offset = -p->offset;
    return true;
}

zprt_status zprt_add_portal(zprt_graph *g, const zprt_portal_desc *desc,
                            uint32_t *id_out)
{
    if (!g || !desc || !id_out)
        return ZPRT_ERR_ARG;
    zprt_status st = check_desc(g, desc);
    if (st != ZPRT_OK)
        return st;
    if (g->portal_count >= g->portal_cap)
        return ZPRT_ERR_FULL;
    zprt_portal p = {.desc = *desc};
    if (!fit_plane(&p) || !orient(g, &p))
        return ZPRT_ERR_GEOMETRY;
    zprt_cell *a = &g->cells[desc->cell_a], *b = &g->cells[desc->cell_b];
    uint32_t id = g->portal_count;
    p.next_a = a->first_portal;
    p.next_b = b->first_portal;
    g->portals[id] = p;
    a->first_portal = id;
    b->first_portal = id;
    g->portal_count++;
    *id_out = id;
    return ZPRT_OK;
}

zprt_status zprt_set_portal_open(zprt_graph *g, uint32_t id, bool open)
{
    if (!g)
        return ZPRT_ERR_ARG;
    if (id >= g->portal_count)
        return ZPRT_ERR_INDEX;
    g->portals[id].desc.open = open;
    return ZPRT_OK;
}

zprt_status zprt_locate_cell(const zprt_graph *g, zprt_vec3 point,
                             uint32_t *id_out)
{
    if (!g || !id_out)
        return ZPRT_ERR_ARG;
    if (!zprt_finite3(point))
        return ZPRT_ERR_NONFINITE;
    for (uint32_t i = 0; i < g->cell_count; i++)
        if (zprt_box_distance(&g->cells[i].bounds, point) <= 0.0) {
            *id_out = i;
            return ZPRT_OK;
        }
    return ZPRT_ERR_INDEX;
}
