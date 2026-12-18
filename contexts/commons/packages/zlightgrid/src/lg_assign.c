/* SPDX-License-Identifier: Apache-2.0 */
#include "zlg_internal.h"

static double gap(double p, double lo, double hi) { return fmax(0, fmax(lo - p, p - hi)); }
static double support(double a, double lo, double hi) { return a * (a >= 0 ? hi : lo); }
// Upper bound the cone's axial projection and lower bound its radial distance.
static bool cone(const zlg_light *l, const zlg_cell *c, double distance, double pad) {
    zlg_vec a = mul(l->axis, 1 / length(l->axis));
    zlg_vec lo = sub(c->lo, l->position), hi = sub(c->hi, l->position);
    double projection =
        support(a.x, lo.x, hi.x) + support(a.y, lo.y, hi.y) + support(a.z, lo.z, hi.z);
    return projection + pad >= l->outer_cos * distance;
}
static bool intersects(const zlg_light *l, const zlg_cell *c, zlg_vec p, double range, double pad) {
    if (p.z + range < c->lo.z || p.z - range > c->hi.z)
        return false;
    double x = gap(p.x, c->lo.x, c->hi.x);
    if (x > range)
        return false;
    double y = gap(p.y, c->lo.y, c->hi.y), z = gap(p.z, c->lo.z, c->hi.z);
    double square = x * x + y * y + z * z;
    if (square > range * range)
        return false;
    return l->type != ZLG_SPOT || cone(l, c, sqrt(square), pad);
}
static void visit(zlg_grid *g, const zlg_light *l, uint32_t id, bool fill) {
    zlg_vec p = l->position;
    double range = l->range;
    if (l->type == ZLG_TUBE) {
        p = mul(add(p, l->end), 0.5);
        range += 0.5 * length(sub(l->end, l->position));
    }
    double pad = 64 * DBL_EPSILON * (range + length(p));
    range += pad;
    size_t plane = (size_t)g->view.nx * g->view.ny;
    for (size_t base = 0; base < g->count; base += plane) {
        if (g->cells[base].lo.z > p.z + range)
            break;
        if (g->cells[base].hi.z < p.z - range)
            continue;
        for (size_t j = base; j < base + plane; j++) {
            zlg_cell *c = &g->cells[j];
            if (!intersects(l, c, p, range, pad))
                continue;
            if (fill)
                g->indices[c->offset + c->count] = id;
            c->count++;
        }
    }
}
static bool spans(zlg_grid *g, size_t cap) {
    if (cap > SIZE_MAX / sizeof *g->indices)
        cap = SIZE_MAX / sizeof *g->indices;
    size_t used = 0;
    for (size_t i = 0; i < g->count; i++) {
        zlg_cell *c = g->cells + i;
        if (c->count > cap - used)
            return false;
        c->offset = used;
        used += c->count;
        c->count = 0;
    }
    g->used = used;
    return true;
}
bool zlg_assign(zlg_grid *g, const zlg_light *lights, size_t n, uint32_t *indices, size_t cap) {
    if (!g)
        return false;
    g->ready = false;
    g->indices = NULL;
    g->used = 0;
    if (!g->count || n > g->max_lights || (n && !lights) || (cap && !indices))
        return false;
    for (size_t i = 0; i < n; i++)
        if (!zlg_valid_light(lights + i))
            return false;
    for (size_t i = 0; i < g->count; i++)
        g->cells[i].count = 0;
    for (size_t i = 0; i < n; i++)
        visit(g, lights + i, i, false);
    if (!spans(g, cap))
        return false;
    g->indices = indices;
    for (size_t i = 0; i < n; i++)
        visit(g, lights + i, i, true);
    g->ready = true;
    return true;
}
