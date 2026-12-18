// SPDX-License-Identifier: Apache-2.0
#include <zterrain/zterrain.h>
#include <math.h>

size_t ztr_node_count(size_t n)
{
    if (n < 3 || n > 4097 || ((n - 1) & (n - 2)))
        return 0;
    return ((n - 1) * (n - 1) - 1) / 3;
}

static ztr_bounds build(ztr_tree t, size_t id, size_t x, size_t z, size_t span)
{
    ztr_bounds b = {INFINITY, -INFINITY};
    size_t half = span / 2;
    if (span == 2) {
        for (size_t j = z; j <= z + 2; ++j)
            for (size_t i = x; i <= x + 2; ++i) {
                double h = t.grid.height[j * t.grid.n + i];
                b.low = fmin(b.low, h);
                b.high = fmax(b.high, h);
            }
    } else {
        for (size_t k = 0; k < 4; ++k) {
            ztr_bounds c = build(t, 4 * id + 1 + k, x + k % 2 * half, z + k / 2 * half, half);
            b.low = fmin(b.low, c.low);
            b.high = fmax(b.high, c.high);
        }
    }
    t.nodes[id] = b;
    return b;
}

bool ztr_build(ztr_tree *tree, ztr_grid g, ztr_bounds *nodes, size_t capacity)
{
    if (!tree || !nodes || !ztr_finite(g) || capacity < ztr_node_count(g.n))
        return false;
    *tree = (ztr_tree){g, nodes, ztr_node_count(g.n)};
    build(*tree, 0, 0, 0, g.n - 1);
    return true;
}

static bool finite_vec(ztr_vec v) { return isfinite(v.x) && isfinite(v.y) && isfinite(v.z); }

static bool valid_camera(ztr_camera c)
{
    if (!finite_vec(c.eye) || !(c.range > 0 && isfinite(c.range)) ||
        !(c.detail >= 2 && c.detail <= 1e6) || c.plane_count > 6 || (c.plane_count && !c.planes))
        return false;
    for (size_t i = 0; i < c.plane_count; ++i)
        if (!finite_vec(c.planes[i].normal) || !isfinite(c.planes[i].offset))
            return false;
    return true;
}

static double gap(double x, double low, double high) { return fmax(0, fmax(low - x, x - high)); }

static bool outside(ztr_camera c, ztr_vec lo, ztr_vec hi)
{
    for (size_t i = 0; i < c.plane_count; ++i) {
        ztr_vec n = c.planes[i].normal;
        double top = n.x * (n.x < 0 ? lo.x : hi.x) + n.y * (n.y < 0 ? lo.y : hi.y) +
                     n.z * (n.z < 0 ? lo.z : hi.z);
        if (top + c.planes[i].offset < 0)
            return true;
    }
    return false;
}

typedef struct {
    const ztr_tree *tree;
    ztr_camera camera;
    ztr_patch *out;
    size_t capacity, used;
} selection;

static bool visit(selection *s, size_t id, size_t x, size_t z, size_t span)
{
    double cell = s->tree->grid.cell;
    ztr_camera c = s->camera;
    ztr_bounds b = s->tree->nodes[id];
    ztr_vec lo = {x * cell, b.low, z * cell}, hi = {(x + span) * cell, b.high, (z + span) * cell};
    double d = hypot(gap(c.eye.x, lo.x, hi.x), gap(c.eye.z, lo.z, hi.z));
    if (hypot(d, gap(c.eye.y, b.low, b.high)) > c.range || outside(c, lo, hi))
        return true;
    if (span > 2 && d < span * cell * c.detail) {
        size_t h = span / 2;
        for (size_t k = 0; k < 4; ++k)
            if (!visit(s, 4 * id + 1 + k, x + k % 2 * h, z + k / 2 * h, h))
                return false;
    } else {
        if (s->used == s->capacity)
            return false;
        s->out[s->used++] = (ztr_patch){x, z, span, b};
    }
    return true;
}

bool ztr_select(const ztr_tree *t, ztr_camera c, ztr_patch *out, size_t capacity, size_t *written)
{
    if (!written)
        return false;
    *written = 0;
    if (!t || !t->nodes || !ztr_valid(t->grid) || t->count < ztr_node_count(t->grid.n) ||
        !valid_camera(c) || !out)
        return false;
    selection s = {t, c, out, capacity, 0};
    if (!visit(&s, 0, 0, 0, t->grid.n - 1))
        return false;
    *written = s.used;
    return true;
}

static bool aligned(ztr_grid g, size_t x, size_t z, size_t step)
{
    return ztr_valid(g) && step && step <= (g.n - 1) / 2 && !(step & (step - 1)) && x < g.n &&
           z < g.n && !(x % step) && !(z % step);
}

double ztr_morph_factor(ztr_grid g, ztr_camera c, size_t span, size_t x, size_t z)
{
    if (span % 2 || !aligned(g, x, z, span / 2) || !valid_camera(c))
        return NAN;
    if (span == g.n - 1)
        return 0;
    double d = hypot(x * g.cell - c.eye.x, z * g.cell - c.eye.z);
    double u = fmin(1, fmax(0, 8 * d / (2 * span * g.cell * c.detail) - 7));
    return u * u * (3 - 2 * u);
}

bool ztr_cdlod_morph_vertex(ztr_grid g, size_t x, size_t z, size_t step, double m, ztr_vec *vertex)
{
    if (!vertex || !aligned(g, x, z, step) || !(m >= 0 && m <= 1))
        return false;
    size_t i = z * g.n + x;
    // All cells use the low-low to high-high diagonal, including odd/odd centres.
    size_t delta = ((x / step) % 2 + (z / step) % 2 * g.n) * step;
    double target = 0.5 * (g.height[i - delta] + g.height[i + delta]);
    double y = (1 - m) * g.height[i] + m * target;
    if (!isfinite(y))
        return false;
    *vertex = (ztr_vec){x * g.cell, y, z * g.cell};
    return true;
}
