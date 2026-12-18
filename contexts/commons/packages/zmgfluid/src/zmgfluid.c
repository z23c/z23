/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zmgfluid/zmgfluid.h"
#include <float.h>
#include <math.h>
#include <string.h>

typedef struct {
    zmg_grid g;
    size_t count;
    double *p, *b, *r;
} level;

static size_t volume(zmg_grid g)
{
    return g.n * g.n * (g.dim == 3 ? g.n : 1);
}

size_t zmg_workspace(zmg_grid g)
{
    if (g.dim != 2 && g.dim != 3) return 0;
    if (g.boundary != ZMG_DIRICHLET && g.boundary != ZMG_NEUMANN) return 0;
    if (g.n < 3 || ((g.n - 1) & (g.n - 2))) return 0;
    if (!(g.dx >= sqrt(DBL_MIN) && g.dx <= sqrt(DBL_MAX) / g.n)) return 0;
    size_t cap = PTRDIFF_MAX / sizeof(double) / 5;
    for (size_t d = 0; d < g.dim; ++d) cap /= g.n;
    return cap ? 5 * volume(g) : 0;
}

size_t zmg_faces(zmg_grid g)
{
    if (!zmg_workspace(g)) return 0;
    return g.dim * (g.n + 1) * (volume(g) / g.n);
}

static bool valid(zmg_buffer a, size_t n, zmg_buffer b, size_t m)
{
    if (!n || !a.data || !b.data || a.count < n || b.count < m) return false;
    uintptr_t x = (uintptr_t)a.data, y = (uintptr_t)b.data;
    if (x > UINTPTR_MAX - n * sizeof(double) || y > UINTPTR_MAX - m * sizeof(double))
        return false;
    if (x < y + m * sizeof(double) && y < x + n * sizeof(double)) return false;
    for (size_t i = 0; i < m; ++i)
        if (!isfinite(b.data[i])) return false;
    return true;
}

static level make_level(zmg_grid g, double *w)
{
    size_t n = volume(g);
    return (level){g, n, w, w + n, w + 2*n};
}

static bool fixed(zmg_grid g, size_t i)
{
    if (g.boundary == ZMG_NEUMANN) return false;
    for (size_t d = 0; d < g.dim; ++d, i /= g.n)
        if (!(i % g.n) || i % g.n == g.n - 1) return true;
    return false;
}

static bool center(double *x, size_t n, bool check)
{
    double sum = 0, error = 0, peak = 0;
    for (size_t i = 0; i < n; ++i) {
        double y = x[i] - error, next = sum + y;
        error = (next - sum) - y;
        sum = next;
        peak = fmax(peak, fabs(x[i]));
    }
    double mean = sum / n;
    if (!isfinite(mean) || (check && fabs(mean) > 64 * DBL_EPSILON * peak))
        return false;
    for (size_t i = 0; i < n; ++i) x[i] -= mean;
    return true;
}

static double stencil(level a, size_t i, unsigned *degree)
{
    double delta = 0;
    *degree = 0;
    size_t s = 1;
    for (size_t d = 0; d < a.g.dim; ++d, s *= a.g.n) {
        size_t j = i / s % a.g.n;
        if (j) {
            delta += a.p[i-s] - a.p[i];
            ++*degree;
        }
        if (j + 1 < a.g.n) {
            delta += a.p[i+s] - a.p[i];
            ++*degree;
        }
    }
    return delta;
}

static bool smooth(level a, unsigned sweeps)
{
    double h2 = a.g.dx * a.g.dx;
    for (unsigned pass = 0; pass < 2*sweeps; ++pass) {
        for (size_t i = pass % 2; i < a.count; i += 2) {
            if (fixed(a.g, i)) continue;
            unsigned degree;
            double delta = stencil(a, i, &degree);
            a.p[i] += (delta + h2 * a.b[i]) / degree;
            if (!isfinite(a.p[i])) return false;
        }
    }
    return a.g.boundary == ZMG_DIRICHLET || center(a.p, a.count, false);
}

static bool residual(level a)
{
    double h2 = a.g.dx * a.g.dx;
    for (size_t i = 0; i < a.count; ++i) {
        unsigned degree;
        a.r[i] = fixed(a.g, i) ? 0 : a.b[i] + stencil(a, i, &degree) / h2;
        if (!isfinite(a.r[i])) return false;
    }
    return true;
}

/* Each odd coordinate splits a fine point between two coarse neighbors.
   Scattering with the same weights implements the scaled transpose. */
static void transfer(level fine, level coarse, bool down)
{
    for (size_t i = 0; i < fine.count; ++i) {
        if (fixed(fine.g, i)) continue;
        size_t index[8] = {0}, count = 1, base = 0, stride = 1, j = i;
        for (size_t d = 0; d < fine.g.dim; ++d) {
            size_t t = j % fine.g.n;
            base += (t / 2) * stride;
            if (t % 2) {
                for (size_t k = 0; k < count; ++k) index[count+k] = index[k] + stride;
                count *= 2;
            }
            stride *= coarse.g.n;
            j /= fine.g.n;
        }
        for (size_t k = 0; k < count; ++k) {
            size_t c = base + index[k];
            if (down) coarse.b[c] += fine.r[i] / (count << fine.g.dim);
            else fine.p[i] += coarse.p[c] / count;
        }
    }
}

static bool cycle(level a)
{
    if (a.g.n == 3) return smooth(a, a.g.boundary == ZMG_DIRICHLET ? 1 : 32);
    if (!smooth(a, 3) || !residual(a)) return false;
    zmg_grid g = a.g;
    g.n = g.n / 2 + 1;
    g.dx *= 2;
    level c = make_level(g, a.r + a.count);
    memset(c.p, 0, 2 * c.count * sizeof(double));
    transfer(a, c, true);
    if (g.boundary == ZMG_NEUMANN && !center(c.b, c.count, false)) return false;
    if (!cycle(c)) return false;
    transfer(a, c, false);
    return smooth(a, 3);
}

static uint64_t digest(level a)
{
    uint64_t hash = UINT64_C(14695981039346656037);
    static_assert(sizeof(double) == sizeof(uint64_t));
    for (size_t i = 0; i < a.count; ++i) {
        uint64_t bits;
        memcpy(&bits, a.p + i, sizeof bits);
        for (unsigned j = 0; j < 8; ++j) {
            hash = (hash ^ (uint8_t)bits) * UINT64_C(1099511628211);
            bits >>= 8;
        }
    }
    return hash;
}

static bool measure(level a, zmg_result *r)
{
    if (!residual(a)) return false;
    r->linf = 0;
    for (size_t i = 0; i < a.count; ++i)
        r->linf = fmax(r->linf, fabs(a.r[i]));
    double sum = 0;
    if (r->linf > 0) {
        for (size_t i = 0; i < a.count; ++i) {
            double t = a.r[i] / r->linf;
            sum += t*t;
        }
    }
    r->l2 = r->linf * sqrt(sum);
    return isfinite(r->l2);
}

static zmg_result run(level a, unsigned limit, double tol, bool check_mean)
{
    zmg_result r = {.status = ZMG_RANGE};
    memset(a.p, 0, a.count * sizeof(double));
    if (a.g.boundary == ZMG_NEUMANN && !center(a.b, a.count, check_mean))
        return (zmg_result){.status = ZMG_INCOMPATIBLE};
    for (;;) {
        if (!measure(a, &r)) return r;
        if (r.linf <= tol || r.cycles == limit) break;
        if (!cycle(a)) return r;
        ++r.cycles;
    }
    r.digest = digest(a);
    r.status = r.linf <= tol ? ZMG_OK : ZMG_LIMIT;
    return r;
}

zmg_result zmg_solve(zmg_grid g, zmg_buffer work, zmg_buffer rhs,
                     unsigned cycles, double tolerance)
{
    if (!valid(work, zmg_workspace(g), rhs, volume(g)) ||
        !isfinite(tolerance) || tolerance < 0)
        return (zmg_result){.status = ZMG_INVALID};
    level a = make_level(g, work.data);
    memcpy(a.b, rhs.data, a.count * sizeof(double));
    return run(a, cycles, tolerance, true);
}

static size_t face(zmg_grid g, size_t i, size_t d, size_t s)
{
    return d * (volume(g) / g.n) * (g.n + 1) + i + (i / s / g.n) * s;
}

static double divergence(zmg_grid g, const double *u, size_t i, bool walls)
{
    if (fixed(g, i)) return 0;
    double sum = 0;
    size_t s = 1;
    for (size_t d = 0; d < g.dim; ++d, s *= g.n) {
        size_t j = i / s % g.n, f = face(g, i, d, s);
        double lo = walls && !j ? 0 : u[f];
        double hi = walls && j+1 == g.n ? 0 : u[f+s];
        sum += hi - lo;
    }
    return sum / g.dx;
}

zmg_status zmg_divergence(zmg_grid g, zmg_buffer velocity, zmg_buffer out)
{
    size_t m = zmg_faces(g);
    if (!m || !valid(out, volume(g), velocity, m)) return ZMG_INVALID;
    for (size_t i = 0; i < volume(g); ++i) {
        out.data[i] = divergence(g, velocity.data, i, false);
        if (!isfinite(out.data[i])) return ZMG_RANGE;
    }
    return ZMG_OK;
}

static bool subtract(level a, double *u, bool write)
{
    zmg_grid g = a.g;
    bool walls = g.boundary == ZMG_NEUMANN;
    size_t s = 1;
    for (size_t d = 0; d < g.dim; ++d, s *= g.n) {
        for (size_t i = 0; i < a.count; ++i) {
            size_t j = i / s % g.n, f = face(g, i, d, s);
            if (j) {
                double v = u[f] - (a.p[i] - a.p[i-s]) / g.dx;
                if (!isfinite(v)) return false;
                if (write) u[f] = v;
            } else if (walls && write) u[f] = 0;
            if (walls && write && j+1 == g.n) u[f+s] = 0;
        }
    }
    return true;
}

zmg_result zmg_project(zmg_grid g, zmg_buffer work, zmg_buffer velocity,
                       unsigned cycles, double tolerance)
{
    if (!valid(work, zmg_workspace(g), velocity, zmg_faces(g)) ||
        !isfinite(tolerance) || tolerance < 0)
        return (zmg_result){.status = ZMG_INVALID};
    level a = make_level(g, work.data);
    for (size_t i = 0; i < a.count; ++i) {
        a.b[i] = -divergence(g, velocity.data, i, g.boundary == ZMG_NEUMANN);
        if (!isfinite(a.b[i])) return (zmg_result){.status = ZMG_RANGE};
    }
    zmg_result r = run(a, cycles, tolerance, false);
    if (r.status == ZMG_OK) {
        if (!subtract(a, velocity.data, false)) r.status = ZMG_RANGE;
        else subtract(a, velocity.data, true);
    }
    return r;
}
