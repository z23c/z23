/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcrowdsim/zcrowdsim.h"
#include <float.h>
#include <math.h>
#include <stdint.h>

typedef zcrowdsim_vec Vec;
typedef zcrowdsim_agent Agent;
typedef zcrowdsim_wall Wall;
typedef zcrowdsim_config Config;
typedef zcrowdsim_plane Plane;
typedef zcrowdsim_workspace Work;
typedef zcrowdsim_stats Stats;

static Vec add(Vec a, Vec b) { return (Vec){a.x+b.x, a.y+b.y}; }
static Vec sub(Vec a, Vec b) { return (Vec){a.x-b.x, a.y-b.y}; }
static Vec mul(Vec a, double s) { return (Vec){a.x*s, a.y*s}; }
static Vec left(Vec a) { return (Vec){-a.y, a.x}; }
static double dot(Vec a, Vec b) { return a.x*b.x + a.y*b.y; }
static double length(Vec a) { return hypot(a.x, a.y); }

static Vec unit(Vec v)
{
    if (fmax(fabs(v.x), fabs(v.y)) < DBL_MIN) v = mul(v, 0x1p64);
    double d = length(v);
    return (Vec){v.x/d, v.y/d};
}

static Vec limit(Vec v, double speed)
{
    if (length(v) <= speed) return v;
    Vec u = unit(v);
    Vec result = mul(u, speed);
    if (length(result) > speed) result = mul(u, nextafter(speed*(1 - 8*DBL_EPSILON), 0));
    return result;
}

/* Project relative velocity onto the cutoff circle or a tangent ray. */
static Plane pair(const Agent *a, const Agent *b, Config c, double side)
{
    Vec p = sub(b->position, a->position);
    Vec v = sub(a->velocity, b->velocity);
    double d = length(p), r = a->radius + b->radius;
    bool overlap = d < r*(1 - 16*DBL_EPSILON);
    double t = !overlap ? c.horizon : c.dt;
    Vec w = sub(v, mul(p, 1/t));
    double h = length(w);
    Vec n;
    double shift;
    if (overlap || dot(w, p) < -r*h) {
        if (h > 0) n = unit(w);
        else if (d > 0) n = mul(unit(p), -1);
        else n = (Vec){side, 0};
        shift = r/t - h;
    } else {
        double leg = sqrt(fmax(0, d-r)*(d+r));
        if (dot(left(p), w) <= 8*DBL_EPSILON*d*h) leg = -leg;
        n = unit(sub(mul(left(p), leg), mul(p, r)));
        shift = -dot(v, n);
    }
    return (Plane){n, dot(a->velocity, n) + 0.5*shift};
}

/* Nearest displacement from the origin to a finite segment. */
static Vec nearest(Vec p, Vec delta)
{
    double sq = dot(delta, delta);
    if (sq == 0) return p;
    double t = fmin(1, fmax(0, -dot(p, delta)/sq));
    return add(p, mul(delta, t));
}

static Plane barrier(const Agent *a, Wall wall, Config c)
{
    Vec edge = sub(wall.b, wall.a);
    Vec p = nearest(sub(a->position, wall.a), mul(edge, -1));
    double d = length(p);
    Vec n = d > 0 ? unit(p) : unit(left(edge));
    return (Plane){n, (a->radius-d)/(d < a->radius ? c.dt : c.horizon)};
}

static double violation(Plane line, Vec v)
{
    return line.offset - dot(line.normal, v);
}

/* Intersect the active chord with every earlier half-plane. */
static bool lp1(const Plane *lines, size_t i, double speed, Vec goal,
                bool directional, Vec *out)
{
    Plane a = lines[i];
    if (fabs(a.offset) > speed) return false;
    Vec base = mul(a.normal, a.offset), axis = left(a.normal);
    double hi = sqrt((speed-a.offset)*(speed+a.offset)), lo = -hi;
    for (size_t j = 0; j < i; ++j) {
        double k = dot(lines[j].normal, axis);
        double rhs = violation(lines[j], base);
        if (fabs(k) <= 8*DBL_EPSILON) {
            if (rhs > 0) return false;
        } else if (k > 0) lo = fmax(lo, rhs/k);
        else hi = fmin(hi, rhs/k);
        if (lo > hi) return false;
    }
    double t = dot(axis, goal);
    if (directional) t = t > 0 ? hi : lo;
    *out = add(base, mul(axis, fmax(lo, fmin(hi, t))));
    return true;
}

static size_t lp2(const Plane *lines, size_t count, double speed, Vec goal,
                  bool directional, Vec *out)
{
    *out = directional ? mul(goal, speed) : limit(goal, speed);
    for (size_t i = 0; i < count; ++i) {
        if (violation(lines[i], *out) > 0 &&
            !lp1(lines, i, speed, goal, directional, out)) return i;
    }
    return count;
}

/* Minimize the worst deficit. Where i dominates j, deficit(i) >= deficit(j)
   implies (n_j - n_i) dot v >= b_j - b_i. Maximize n_i dot v there. */
static Vec lp3(const Plane *lines, size_t count, size_t first, double speed,
               Vec v, Plane *scratch)
{
    double worst = 0;
    for (size_t i = first; i < count; ++i) {
        Plane a = lines[i];
        if (violation(a, v) <= worst) continue;
        size_t used = 0;
        for (size_t j = 0; j < i; ++j) {
            Vec n = sub(lines[j].normal, a.normal);
            double d = length(n);
            if (d > 0)
                scratch[used++] = (Plane){unit(n), (lines[j].offset-a.offset)/d};
        }
        Vec candidate;
        if (lp2(scratch, used, speed, a.normal, true, &candidate) == used)
            v = candidate;
        worst = violation(a, v);
    }
    return v;
}

static Vec solve(const Agent *agents, size_t count, size_t i,
                 const Wall *walls, size_t nw, Config c, Work w, Stats *stats)
{
    const Agent *a = agents+i;
    size_t used = nw;
    for (size_t j = 0; j < nw; ++j)
        w.planes[j] = barrier(a, walls[j], c);
    for (size_t j = 0; j < count; ++j) {
        if (i == j) continue;
        if (length(sub(a->position, agents[j].position)) <= c.neighbor_radius)
            w.planes[used++] = pair(a, agents+j, c, i < j ? -1 : 1);
    }
    Vec v;
    size_t first = lp2(w.planes, used, a->max_speed, a->preferred, false, &v);
    if (first < used) {
        ++stats->fallbacks;
        v = lp3(w.planes, used, first, a->max_speed, v, w.planes+used);
    }
    return limit(v, a->max_speed);
}

static bool valid_vec(Vec v)
{
    return fabs(v.x) <= 1e12 && fabs(v.y) <= 1e12;
}

static bool valid_agent(Agent a)
{
    return valid_vec(a.position) && valid_vec(a.velocity) && valid_vec(a.preferred)
        && a.radius >= 1e-9 && a.radius <= 1e12
        && a.max_speed >= 0 && a.max_speed <= 1e12;
}

typedef struct { const void *ptr; size_t count, width; } Span;

static bool disjoint(const Span *s, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        if (!s[i].count) continue;
        uintptr_t p = (uintptr_t)s[i].ptr;
        if (!p || s[i].count > (UINTPTR_MAX-p)/s[i].width) return false;
        uintptr_t end = p + s[i].count*s[i].width;
        for (size_t j = 0; j < i; ++j) {
            uintptr_t q = (uintptr_t)s[j].ptr;
            if (s[j].count && p < q+s[j].count*s[j].width && q < end)
                return false;
        }
    }
    return true;
}

static bool ready(Agent *a, size_t n, const Wall *walls, size_t nw,
                  Work w, Stats *stats, size_t steps)
{
    Span ranges[] = {{a,n,sizeof *a}, {walls,nw,sizeof *walls},
                     {w.next,w.next_capacity,sizeof *w.next},
                     {w.planes,w.plane_capacity,sizeof *w.planes},
                     {stats,1,sizeof *stats}};
    if (!n || !steps || steps > SIZE_MAX/n || !disjoint(ranges, 5)) return false;
    if (w.next_capacity < n || w.plane_capacity/2 < n-1+nw) return false;
    for (size_t i = 0; i < n; ++i)
        if (!valid_agent(a[i])) return false;
    for (size_t j = 0; j < nw; ++j)
        if (!valid_vec(walls[j].a) || !valid_vec(walls[j].b) ||
            length(sub(walls[j].b, walls[j].a)) < 1e-9) return false;
    return true;
}

static void measure(const Agent *a, size_t n, const Vec *v, double dt, Stats *s)
{
    s->stalled = 0;
    for (size_t i = 0; i < n; ++i) {
        if (length(v[i]) < 1e-8 && length(a[i].preferred) > 1e-8) ++s->stalled;
        for (size_t j = 0; j < i; ++j) {
            Vec delta = mul(sub(v[i], v[j]), dt);
            Vec p = sub(a[i].position, a[j].position);
            double d = length(nearest(p, delta));
            s->min_distance = fmin(s->min_distance, d);
            s->min_clearance = fmin(s->min_clearance, d-a[i].radius-a[j].radius);
        }
    }
}

bool zcrowdsim_run(Agent *a, size_t n, const Wall *walls, size_t nw,
                   Config c, size_t steps, Work w, Stats *s)
{
    if (!(c.dt >= 1e-9 && c.dt <= c.horizon && c.horizon <= 1e12 &&
          c.neighbor_radius >= 0 && c.neighbor_radius <= 1e12)) return false;
    if (!ready(a, n, walls, nw, w, s, steps)) return false;
    *s = (Stats){.min_distance = DBL_MAX, .min_clearance = DBL_MAX};
    while (s->completed < steps) {
        for (size_t i = 0; i < n; ++i) {
            w.next[i] = solve(a, n, i, walls, nw, c, w, s);
            if (!valid_vec(add(a[i].position, mul(w.next[i], c.dt)))) return false;
        }
        measure(a, n, w.next, c.dt, s);
        for (size_t i = 0; i < n; ++i) {
            a[i].velocity = w.next[i];
            a[i].position = add(a[i].position, mul(w.next[i], c.dt));
        }
        ++s->completed;
    }
    return true;
}
