/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static void disc(Patch *m, Vec p, Vec u, Vec v, double x, double y, double depth)
{
    contact(m, offset(p, u, x), depth);
    contact(m, offset(p, u, -x), depth);
    contact(m, offset(p, v, y), depth);
    contact(m, offset(p, v, -y), depth);
}

static void plane(const Body *a, const Fixture *b, Patch *m)
{
    Vec n = b->normal;
    m->normal = n;
    Vec p = coin_support(a, mul(n, -1));
    double depth = dot(n, sub(b->center, p));
    if (depth < -SKIN) return;
    double c = dot(n, a->axis);
    double tilt = length(cross(n, a->axis));
    if (tilt < 1e-7) {
        Vec u = orthogonal(n);
        disc(m, offset(a->center, n, -H), u, cross(n, u), R, R, depth);
    } else if (tilt < .1) {
        Vec center = offset(a->center, a->axis, -copysign(H, c));
        Vec v = unit(cross(n, a->axis));
        contact(m, p, depth);
        contact(m, sub(mul(center, 2), p), depth - 2 * R * tilt);
        contact(m, offset(center, v, R), depth - R * tilt);
        contact(m, offset(center, v, -R), depth - R * tilt);
    } else {
        contact(m, p, depth);
        contact(m, offset(p, a->axis, copysign(2 * H, c)), depth - 2 * H * fabs(c));
    }
}

static void parallel(const Body *a, const Body *b, Vec d, Patch *m)
{
    Vec axis = a->axis, radial = reject(d, axis);
    double z = dot(d, axis), r = length(radial);
    double cap = 2 * H - fabs(z), side = 2 * R - r;
    if (fmin(cap, side) < -SKIN) return;
    Vec mid = mul(add(a->center, b->center), .5);
    if (cap <= side) {
        Vec u = r > 1e-10 ? unit(radial) : orthogonal(axis);
        m->normal = mul(axis, copysign(1, z));
        disc(m, mid, u, cross(axis, u), side * .5, sqrt(fmax(0, R * R - r * r * .25)), cap);
    } else {
        m->normal = unit(radial);
        contact(m, offset(mid, axis, .5 * cap), side);
        contact(m, offset(mid, axis, -.5 * cap), side);
    }
}

/* Intersect a circular cap with a rectangular shelf. Each extremum
   lies on a chord through the nearest point on the rectangle. */
static void shelf(const Body *a, Vec d, Vec e, double depth, Patch *m)
{
    Vec n = mul(up, copysign(1, d.z));
    m->normal = n;
    Vec p = offset(a->center, n, -H);
    double x = clip(d.x, e.x) - d.x, y = clip(d.y, e.y) - d.y;
    double rx = sqrt(fmax(0, R * R - y * y)), ry = sqrt(fmax(0, R * R - x * x));
    for (int i = -1; i <= 1; i += 2) {
        double u = clip(d.x + i * rx, e.x) - d.x;
        double v = clip(d.y + i * ry, e.y) - d.y;
        contact(m, add(p, (Vec){u, y, 0}), depth);
        contact(m, add(p, (Vec){x, v, 0}), depth);
    }
}

static void upright(const Body *a, Vec d, Vec e, Patch *m)
{
    double cap = H + e.z - fabs(d.z);
    Vec r = {d.x - clip(d.x, e.x), d.y - clip(d.y, e.y), 0};
    double side = R - length(r);
    if (fmin(cap, side) < -SKIN) return;
    if (side == R) {
        double x = e.x - fabs(d.x), y = e.y - fabs(d.y);
        side += fmin(x, y);
        r = x < y ? (Vec){copysign(1, d.x), 0, 0} : (Vec){0, copysign(1, d.y), 0};
    }
    if (cap <= side)
        shelf(a, d, e, cap, m);
    else {
        m->normal = unit(r);
        Vec p = offset(a->center, m->normal, -R);
        contact(m, offset(p, up, fmax(-H, -e.z - d.z)), side);
        contact(m, offset(p, up, fmin(H, e.z - d.z)), side);
    }
}

/* Clip two chords of the tilted cap against the horizontal box face.
   The cap plane supplies the individual contact heights. */
static void cap_chord(Patch *m, Vec c, Vec axis, Vec dir, double x, double extent, double surface)
{
    double slope = -dot(axis, dir) / axis.z;
    Vec line = offset(dir, up, slope);
    double reach = R / length(line);
    for (int i = -1; i <= 1; i += 2) {
        double t = clip(x + i * reach, extent) - x;
        if (fabs(t) > reach + 1e-12) continue;
        Vec p = offset(c, line, t);
        contact(m, p, (surface - p.z) * m->normal.z);
    }
}

static bool tilted_box(const Body *a, const Fixture *b, Patch *m)
{
    if (!coin_skew(a, NULL, b, m)) return false;
    if (!m->count || fabs(m->normal.z) < .999 || fabs(a->axis.z) < .999) return true;
    Vec c = offset(a->center, a->axis, -copysign(H, m->normal.z * a->axis.z));
    Vec d = sub(c, b->center), e = b->extent;
    double surface = b->center.z + copysign(e.z, m->normal.z);
    Patch extra = {.normal = m->normal};
    if (fabs(d.y) <= e.y) cap_chord(&extra, c, a->axis, (Vec){1, 0, 0}, d.x, e.x, surface);
    if (fabs(d.x) <= e.x) cap_chord(&extra, c, a->axis, (Vec){0, 1, 0}, d.y, e.y, surface);
    for (int i = 0; i < extra.count; i++) {
        Point p = extra.point[i];
        if (length(sub(p.position, m->point[0].position)) > 1e-6) contact(m, p.position, p.depth);
    }
    return true;
}
static bool collide(World *w, Patch *m)
{
    Body *a = &w->coin[m->a];
    if (m->b >= 0) {
        Body *b = &w->coin[m->b];
        Vec d = sub(a->center, b->center);
        if (dot(d, d) > .025 * .025) return true;
        if (length(cross(a->axis, b->axis)) < 1e-7)
            parallel(a, b, d, m);
        else
            return coin_skew(a, b, NULL, m);
    } else {
        Fixture *b = &w->fixture[-1 - m->b];
        Vec d = sub(a->center, b->center), e = b->extent;
        if (!e.x)
            plane(a, b, m);
        else if (fabs(d.x) > e.x + .013 || fabs(d.y) > e.y + .013 || fabs(d.z) > e.z + .013)
            return true;
        else if (length(cross(a->axis, up)) < 1e-7)
            upright(a, d, e, m);
        else
            return tilted_box(a, b, m);
    }
    return true;
}

/* Reuse the closest unused point of the previous patch, projected
   into the new tangent plane and scaled to this substep. */
static void restore(Patch *m, const Patch *old, double scale)
{
    if (dot(m->normal, old->normal) < .98) return;
    bool taken[4] = {0};
    for (int i = 0; i < m->count; i++) {
        Point *p = &m->point[i];
        double best = .003;
        int match = -1;
        for (int j = 0; j < old->count; j++) {
            double d = length(sub(p->position, old->point[j].position));
            if (!taken[j] && d < best) {
                best = d;
                match = j;
            }
        }
        if (match < 0) continue;
        taken[match] = true;
        Point q = old->point[match];
        p->impulse = q.impulse * scale;
        p->tangent = mul(reject(q.tangent, m->normal), scale);
    }
}

typedef struct {
    int heads[1024], next[ZCOIN_LIMIT], first[ZCOIN_LIMIT], total, target;
    double scale;
} Grid;

static bool pair(World *w, Grid *g, int i, int j)
{
    Patch m = {.a = i, .b = j};
    if (!collide(w, &m)) return false;
    if (!m.count) return true;
    if (g->total == ZCOIN_PAIRS) return false;
    for (int k = g->first[i]; k < w->pairs; k++) {
        Patch *old = &w->cache[w->bank][k];
        if (old->a != i) break;
        if (old->b == j) {
            restore(&m, old, g->scale);
            break;
        }
    }
    w->cache[g->target][g->total++] = m;
    return true;
}

static unsigned cell(int x, int y, int z)
{
    return ((unsigned)x * 73856093u ^ (unsigned)y * 19349663u ^ (unsigned)z * 83492791u) & 1023u;
}

static bool neighbors(World *w, Grid *g, int i)
{
    Vec p = w->coin[i].center;
    int x = (int)floor(p.x * 40), y = (int)floor(p.y * 40), z = (int)floor(p.z * 40);
    bool seen[ZCOIN_LIMIT] = {0};
    for (int k = 0; k < 27; k++) {
        unsigned slot = cell(x + k % 3 - 1, y + k / 3 % 3 - 1, z + k / 9 - 1);
        for (int j = g->heads[slot] - 1; j >= 0; j = g->next[j] - 1) {
            if (!seen[j] && !pair(w, g, i, j)) return false;
            seen[j] = true;
        }
    }
    unsigned slot = cell(x, y, z);
    g->next[i] = g->heads[slot];
    g->heads[slot] = i + 1;
    return true;
}

bool coin_detect(World *w, double dt, int target)
{
    Grid g = {.target = target, .scale = w->interval > 0 ? fmin(2, dt / w->interval) : 0};
    for (int k = w->pairs - 1; k >= 0; k--)
        g.first[w->cache[w->bank][k].a] = k;
    for (int i = 0; i < w->count; i++) {
        for (int j = 0; j < w->fixtures; j++)
            if (!pair(w, &g, i, -1 - j)) return false;
        if (!neighbors(w, &g, i)) return false;
    }
    w->pairs = g.total;
    w->bank = target;
    w->interval = dt;
    return true;
}
