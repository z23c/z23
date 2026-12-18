/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

/* Unit mass. Apply the world-space inverse inertia without forming a matrix. */
static Vec inverse(Vec axis, Vec torque)
{
    const double axial = 2 / (R * R), transverse = 12 / (3 * R * R + 4 * H * H);
    return offset(mul(torque, transverse), axis, (axial - transverse) * dot(axis, torque));
}

static double response(const Body *a, Vec p, Vec n)
{
    Vec arm = cross(sub(p, a->center), n);
    return 1 + dot(arm, inverse(a->axis, arm));
}

static double effective(World *w, Patch *m, Vec p, Vec n)
{
    double k = response(&w->coin[m->a], p, n);
    if (m->b >= 0) k += response(&w->coin[m->b], p, n);
    return 1 / k;
}

static Vec speed(World *w, int i, Vec p, bool split)
{
    if (i < 0) return split ? (Vec){0} : w->fixture[-1 - i].velocity;
    Body *a = &w->coin[i];
    Vec v = split ? w->drift[i] : a->velocity;
    Vec spin = split ? w->turn[i] : a->spin;
    return add(v, cross(spin, sub(p, a->center)));
}

static Vec relative(World *w, Patch *m, Vec p, bool split)
{
    return sub(speed(w, m->a, p, split), speed(w, m->b, p, split));
}

static void kick(World *w, int i, Vec p, Vec j, bool split)
{
    Body *a = &w->coin[i];
    Vec *v = split ? &w->drift[i] : &a->velocity;
    Vec *spin = split ? &w->turn[i] : &a->spin;
    *v = add(*v, j);
    *spin = add(*spin, inverse(a->axis, cross(sub(p, a->center), j)));
}

static void apply(World *w, Patch *m, Vec p, Vec j, bool split)
{
    kick(w, m->a, p, j, split);
    if (m->b >= 0) kick(w, m->b, p, mul(j, -1), split);
}

static void friction(World *w, Patch *m, Point *p)
{
    Vec slip = reject(relative(w, m, p->position, false), m->normal);
    double s = length(slip);
    Vec trial = p->tangent;
    if (s > 1e-14) {
        double mass = effective(w, m, p->position, mul(slip, 1 / s));
        trial = offset(trial, slip, -mass);
    }
    double size = length(trial);
    if (size > w->mu_static * p->impulse) trial = mul(trial, w->mu_kinetic * p->impulse / size);
    apply(w, m, p->position, sub(trial, p->tangent), false);
    p->tangent = trial;
}

static void constrain(World *w, Patch *m, Point *p, double dt)
{
    Vec n = m->normal, x = p->position;
    double vn = dot(relative(w, m, x, false), n);
    double next = fmax(0, p->impulse - p->mass * vn);
    apply(w, m, x, mul(n, next - p->impulse), false);
    p->impulse = next;
    friction(w, m, p);
    if (p->depth <= .000002) return;
    double target = fmin(.25, .3 * (p->depth - .000002) / dt);
    double drift = dot(relative(w, m, x, true), n);
    double correction = fmax(0, p->correction + p->mass * (target - drift));
    apply(w, m, x, mul(n, correction - p->correction), true);
    p->correction = correction;
}

static int root(World *w, int i)
{
    while (i != w->parent[i]) {
        w->parent[i] = w->parent[w->parent[i]];
        i = w->parent[i];
    }
    return i;
}

static bool moving(const Body *a) { return length(a->velocity) + R * length(a->spin) > .0003; }

/* Contact islands share the shortest quiet time. Losing support, a new
   impact or motion of any attached fixture wakes the connected component. */
static void islands(World *w, Patch *patch)
{
    bool touching[ZCOIN_LIMIT] = {0};
    for (int i = 0; i < w->count; i++) {
        w->parent[i] = i;
        w->idle[i] = REST;
        w->drift[i] = w->turn[i] = (Vec){0};
    }
    for (int k = 0; k < w->pairs; k++) {
        int a = patch[k].a, b = patch[k].b;
        touching[a] = true;
        if (b >= 0) {
            touching[b] = true;
            w->parent[root(w, a)] = root(w, b);
        } else if (length(w->fixture[-1 - b].velocity) > 0)
            w->coin[a].quiet = 0;
    }
    for (int i = 0; i < w->count; i++) {
        Body *a = &w->coin[i];
        int r = root(w, i);
        if (!touching[i] || moving(a)) a->quiet = 0;
        w->idle[r] = fmin(w->idle[r], a->quiet);
    }
}

static void rotate(Body *a, Vec turn, double dt)
{
    Vec n = a->axis, omega = add(a->spin, turn);
    Vec momentum = offset(a->spin, n, (6 * R * R / (3 * R * R + 4 * H * H) - 1) * dot(a->spin, n));
    Vec half = offset(n, cross(omega, n), .5 * dt);
    a->axis = unit(offset(n, cross(add(momentum, turn), half), dt));
    a->spin =
        offset(momentum, a->axis, ((3 * R * R + 4 * H * H) / (6 * R * R) - 1) * dot(momentum, a->axis));
}

static void advance(World *w, double dt)
{
    for (int i = 0; i < w->count; i++) {
        Body *a = &w->coin[i];
        if (a->quiet >= REST) continue;
        a->center = offset(a->center, add(a->velocity, w->drift[i]), dt);
        rotate(a, w->turn[i], dt);
        if (moving(a) || length(w->drift[i]) > .0003) w->idle[root(w, i)] = 0;
    }
    for (int i = 0; i < w->count; i++) {
        Body *a = &w->coin[i];
        a->quiet = fmin(REST, w->idle[root(w, i)] + dt);
        if (a->quiet >= REST) a->spin = a->velocity = (Vec){0};
    }
    for (int i = 0; i < w->fixtures; i++) {
        Fixture *b = &w->fixture[i];
        b->center = offset(b->center, b->velocity, dt);
    }
}

/* A uniform change of pressure acts at the patch centroid. Resolve this
   mode first so load travels down a stack without spurious rocking. */
static void distribute(World *w, Patch *patch)
{
    int active[ZCOIN_PAIRS], count = 0;
    Vec center[ZCOIN_PAIRS];
    double mass[ZCOIN_PAIRS];
    for (int i = 0; i < w->pairs; i++) {
        Patch *m = &patch[i];
        if (m->count != 4 || w->coin[m->a].quiet >= REST) continue;
        Vec c = {0};
        for (int j = 0; j < 4; j++)
            c = add(c, m->point[j].position);
        c = mul(c, .25);
        if (length(reject(sub(c, w->coin[m->a].center), m->normal)) > 1e-6) continue;
        center[count] = c;
        mass[count] = effective(w, m, c, m->normal);
        active[count++] = i;
    }
    for (int pass = 0; pass < 96; pass++) {
        double error = 0;
        for (int i = 0; i < count; i++) {
            Patch *m = &patch[active[i]];
            double v = dot(relative(w, m, center[i], false), m->normal);
            double change = -.25 * 1.55 * mass[i] * v;
            for (int j = 0; j < 4; j++)
                change = fmax(change, -m->point[j].impulse);
            for (int j = 0; j < 4; j++)
                m->point[j].impulse += change;
            apply(w, m, center[i], mul(m->normal, 4 * change), false);
            error = fmax(error, fabs(change));
        }
        if (error < 1e-12) break;
    }
}
void coin_solve(World *w, double dt)
{
    Patch *patch = w->cache[w->bank];
    islands(w, patch);
    for (int i = 0; i < w->count; i++) {
        Body *a = &w->coin[i];
        a->quiet = w->idle[root(w, i)];
        if (a->quiet < REST) a->velocity.z -= 9.81 * dt;
    }
    for (int k = 0; k < w->pairs; k++) {
        Patch *m = &patch[k];
        if (w->coin[m->a].quiet >= REST) continue;
        for (int j = 0; j < m->count; j++) {
            Point *p = &m->point[j];
            p->mass = effective(w, m, p->position, m->normal);
            apply(w, m, p->position, offset(p->tangent, m->normal, p->impulse), false);
        }
    }
    distribute(w, patch);
    for (int pass = 0; pass < 12; pass++) {
        for (int k = 0; k < w->pairs; k++) {
            Patch *m = &patch[k];
            if (w->coin[m->a].quiet >= REST) continue;
            for (int j = 0; j < m->count; j++)
                constrain(w, m, &m->point[j], dt);
        }
    }
    advance(w, dt);
}
