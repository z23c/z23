// SPDX-License-Identifier: Apache-2.0
#include "ztl_internal.h"

typedef struct {
    double a, b, c, d;
} cell;

static bool load_cell(const ztl_grid *g, unsigned x, unsigned z, cell *q)
{
    *q = (cell){ztl_at(g, x, z), ztl_at(g, x + 1, z),
                ztl_at(g, x, z + 1), ztl_at(g, x + 1, z + 1)};
    return fabs(q->a) <= 1e100 && fabs(q->b) <= 1e100 && fabs(q->c) <= 1e100 && fabs(q->d) <= 1e100;
}

static bool locate(const ztl_grid *g, double *x, double *z, cell *q)
{
    if (!ztl_valid(g) || !isfinite(*x) || !isfinite(*z) ||
        *x < 0 || *z < 0 || *x > g->cells * g->spacing ||
        *z > g->cells * g->spacing) return false;
    *x /= g->spacing;
    *z /= g->spacing;
    unsigned i = (unsigned)fmin(*x, g->cells - 1);
    unsigned j = (unsigned)fmin(*z, g->cells - 1);
    *x -= i;
    *z -= j;
    return load_cell(g, i, j, q);
}

double ztl_bilinear(const ztl_grid *g, double x, double z)
{
    cell q;
    if (!locate(g, &x, &z, &q)) return NAN;
    return (1 - z) * ((1 - x) * q.a + x * q.b) +
           z * ((1 - x) * q.c + x * q.d);
}

typedef struct { cell q; long double dx, dz; } plane;

static plane triangle(cell q, bool upper)
{
    long double a = q.a, d = q.d;
    return upper ? (plane){q, q.b - a, d - q.b}
                 : (plane){q, d - q.c, q.c - a};
}

static long double elevation(cell q, long double x, long double z)
{
    if (x >= z) return (1 - x) * q.a + (x - z) * q.b + z * q.d;
    return (1 - z) * q.a + (z - x) * q.c + x * q.d;
}

static ztl_vec normal(plane p, double spacing)
{
    long double length = hypotl(hypotl(p.dx, p.dz), spacing);
    return (ztl_vec){-p.dx / length, spacing / length, -p.dz / length};
}

bool ztl_sample(const ztl_grid *g, double x, double z, ztl_surface *out)
{
    cell q;
    if (!locate(g, &x, &z, &q) || !ztl_output(g, out, sizeof *out)) return false;
    plane p = triangle(q, x >= z);
    double y = (double)elevation(q, x, z);
    if (!isfinite(y)) return false;
    *out = (ztl_surface){y, normal(p, g->spacing)};
    return true;
}

typedef struct {
    long double start, rate;
    int index, step;
} axis;

static bool clip(axis a, unsigned n, long double *lo, long double *hi)
{
    if (!a.rate) return a.start >= 0 && a.start <= n;
    long double first = -a.start / a.rate, last = (n - a.start) / a.rate;
    *lo = fmaxl(*lo, fminl(first, last));
    *hi = fminl(*hi, fmaxl(first, last));
    return *lo <= *hi;
}

static void enter(axis *a, long double t, int n)
{
    long double pos = fmal(t, a->rate, a->start);
    a->step = (a->rate > 0) - (a->rate < 0);
    a->index = (int)fminl(n - 1, fmaxl(0, floorl(pos)));
}

static long double crossing(axis a)
{
    if (!a.step) return INFINITY;
    return (a.index + (a.step > 0) - a.start) / a.rate;
}

typedef struct {
    axis x, z;
    long double y, dy;
    double spacing;
} ray;

static long double local(axis a, long double t)
{
    return fminl(1, fmaxl(0, fmal(t, a.rate, a.start - a.index)));
}

// Within a triangle the signed vertical separation is affine, including
// coplanar and grazing rays. Test the closed interval in traversal order.
static bool intersect(const ray *r, plane p, long double lo, long double hi,
                      ztl_hit *out)
{
    long double a = fmal(lo, r->dy, r->y) -
        elevation(p.q, local(r->x, lo), local(r->z, lo));
    long double b = fmal(hi, r->dy, r->y) -
        elevation(p.q, local(r->x, hi), local(r->z, hi));
    if ((a > 0 && b > 0) || (a < 0 && b < 0)) return false;
    long double t = a == 0 ? lo : lo + (hi - lo) * (a / (a - b));
    *out = (ztl_hit){(double)t, normal(p, r->spacing)};
    return true;
}

static bool traverse(const ray *r, cell q, long double lo, long double hi,
                     ztl_hit *out)
{
    long double a = local(r->x, lo) - local(r->z, lo);
    long double b = local(r->x, hi) - local(r->z, hi);
    if ((a > 0 && b < 0) || (a < 0 && b > 0)) {
        long double mid = lo + (hi - lo) * (a / (a - b));
        if (intersect(r, triangle(q, a > 0), lo, mid, out)) return true;
        lo = mid;
    }
    return intersect(r, triangle(q, b == 0 ? a >= 0 : b > 0), lo, hi, out);
}

static bool finite_vec(ztl_vec v)
{
    return fabs(v.x) <= 1e100 && fabs(v.y) <= 1e100 && fabs(v.z) <= 1e100;
}

static ztl_result walk(const ztl_grid *g, ray r, long double lo, long double hi,
                       ztl_hit *out)
{
    enter(&r.x, lo, (int)g->cells);
    enter(&r.z, lo, (int)g->cells);
    while ((unsigned)r.x.index < g->cells && (unsigned)r.z.index < g->cells) {
        cell q;
        if (!load_cell(g, r.x.index, r.z.index, &q)) return ZTL_INVALID;
        long double tx = crossing(r.x), tz = crossing(r.z);
        long double end = fminl(hi, fminl(tx, tz));
        if (end >= lo && traverse(&r, q, lo, end, out)) return ZTL_HIT;
        if (end >= hi) break;
        if (tx <= tz) r.x.index += r.x.step;
        if (tz <= tx) r.z.index += r.z.step;
        lo = fmaxl(lo, end);
    }
    return ZTL_MISS;
}

ztl_result ztl_ray(const ztl_grid *g, ztl_vec o, ztl_vec d, double limit,
                   ztl_hit *out)
{
    if (!ztl_valid(g) || !ztl_output(g, out, sizeof *out) ||
        !finite_vec(o) || !finite_vec(d) || !(limit >= 0 && limit <= 1e100) ||
        (!d.x && !d.y && !d.z)) return ZTL_INVALID;
    long double h = g->spacing, lo = 0, hi = limit;
    if (fabsl(o.x / h) > 1e9L || fabsl(o.z / h) > 1e9L) return ZTL_INVALID;
    ray r = {{o.x / h, d.x / h, 0, 0}, {o.z / h, d.z / h, 0, 0}, o.y, d.y, g->spacing};
    if (!clip(r.x, g->cells, &lo, &hi) || !clip(r.z, g->cells, &lo, &hi))
        return ZTL_MISS;
    return walk(g, r, lo, hi, out);
}
