/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <stdint.h>
#include <string.h>

static bool bounded(Vec v, double limit)
{
    return fabs(v.x) <= limit && fabs(v.y) <= limit && fabs(v.z) <= limit;
}

static bool valid_body(const Body *a)
{
    return bounded(a->center, 10000) && bounded(a->velocity, 100) && bounded(a->spin, 10000) &&
           fabs(dot(a->axis, a->axis) - 1) < 1e-12 && a->quiet >= 0 && a->quiet <= REST;
}

static bool valid_fixture(const Fixture *b)
{
    Vec e = b->extent;
    if (!bounded(b->center, 10000) || !bounded(b->velocity, 100) || !bounded(b->acceleration, 100) ||
        !bounded(e, 1000) || !bounded(b->normal, 1))
        return false;
    if (!e.x && !e.y && !e.z) return fabs(dot(b->normal, b->normal) - 1) < 1e-12;
    return e.x > 0 && e.y > 0 && e.z > 0;
}

static bool separate(const World *w, const void *p, size_t size)
{
    uintptr_t a = (uintptr_t)w, b = (uintptr_t)p;
    return a < b ? b - a >= sizeof(*w) : a - b >= size;
}

bool zcoin_init(World *w, double s, double k)
{
    if (!w || !(0 <= k && k <= s && s <= 2)) return false;
    memset(w, 0, sizeof(*w));
    w->mu_static = s;
    w->mu_kinetic = k;
    return true;
}

bool zcoin_add(World *w, const Body *a)
{
    if (!w || !a || !separate(w, a, sizeof(*a)) || !valid_body(a)) return false;
    if ((unsigned)w->count >= ZCOIN_LIMIT) return false;
    w->coin[w->count] = *a;
    w->coin[w->count++].quiet = 0;
    return true;
}

bool zcoin_attach(World *w, const Fixture *b)
{
    if (!w || !b || !separate(w, b, sizeof(*b)) || !valid_fixture(b)) return false;
    if ((unsigned)w->count > ZCOIN_LIMIT || (unsigned)w->fixtures >= ZCOIN_FIXTURES) return false;
    w->fixture[w->fixtures++] = *b;
    for (int i = 0; i < w->count; i++)
        w->coin[i].quiet = 0;
    return true;
}

static bool valid_patch(const World *w, const Patch *m)
{
    if ((unsigned)m->a >= (unsigned)w->count || m->b >= m->a || m->b < -w->fixtures || m->count < 1 ||
        m->count > 4 || fabs(dot(m->normal, m->normal) - 1) > 1e-8)
        return false;
    if (!bounded(m->normal, 1.01)) return false;
    for (int i = 0; i < m->count; i++) {
        const Point *p = &m->point[i];
        if (!bounded(p->position, 30000) || !bounded(p->tangent, 1000) ||
            !(p->impulse >= 0 && p->impulse <= 1000))
            return false;
    }
    return true;
}

static bool valid(const World *w)
{
    if ((unsigned)w->count > ZCOIN_LIMIT || (unsigned)w->fixtures > ZCOIN_FIXTURES ||
        (unsigned)w->pairs > ZCOIN_PAIRS || (unsigned)w->bank > 2)
        return false;
    if (!(0 <= w->mu_kinetic && w->mu_kinetic <= w->mu_static && w->mu_static <= 2)) return false;
    if (!(w->interval >= 0 && w->interval <= .02)) return false;
    for (int i = 0; i < w->pairs; i++)
        if (!valid_patch(w, &w->cache[w->bank][i])) return false;
    for (int i = 0; i < w->fixtures; i++)
        if (!valid_fixture(&w->fixture[i])) return false;
    return true;
}

/* Bound relative travel by the thin dimension, including rim rotation.
   Re-evaluate after each solve so a transferred impulse changes the step. */
static double interval(const World *w, double remaining)
{
    double fastest = .0;
    for (int i = 0; i < w->count; i++) {
        const Body *a = &w->coin[i];
        if (!valid_body(a)) return 0;
        fastest = fmax(fastest, length(a->velocity) + .013 * length(a->spin));
    }
    for (int i = 0; i < w->fixtures; i++)
        fastest = fmax(fastest,
                       length(w->fixture[i].velocity) + remaining * length(w->fixture[i].acceleration));
    int n = (int)ceil(remaining * fmax(240, (fastest + .05) / (.45 * H)));
    return remaining / fmax(n, 1);
}

static bool simulate(World *w, double seconds, int original)
{
    for (int i = 0; seconds > 1e-12; i++) {
        double dt = interval(w, seconds);
        if (i >= 512 || dt <= 0 || seconds > 512 * dt) return false;
        int target = (w->bank + 1) % 3;
        if (target == original) target = (target + 1) % 3;
        if (!coin_detect(w, dt, target)) return false;
        for (int j = 0; j < w->fixtures; j++) {
            Fixture *b = &w->fixture[j];
            b->velocity = offset(b->velocity, b->acceleration, dt);
        }
        coin_solve(w, dt);
        seconds -= dt;
        for (int j = 0; j < w->count; j++)
            if (!valid_body(&w->coin[j])) return false;
        for (int j = 0; j < w->fixtures; j++)
            if (!valid_fixture(&w->fixture[j])) return false;
    }
    return true;
}

bool zcoin_step(World *w, double seconds)
{
    if (!w || !(seconds >= 1e-7 && seconds <= .02) || !valid(w)) return false;
    Body coins[ZCOIN_LIMIT];
    Fixture fixtures[ZCOIN_FIXTURES];
    size_t bodies = sizeof(Body) * w->count, boxes = sizeof(Fixture) * w->fixtures;
    memcpy(coins, w->coin, bodies);
    memcpy(fixtures, w->fixture, boxes);
    int bank = w->bank, pairs = w->pairs;
    double previous = w->interval;
    if (simulate(w, seconds, bank)) return true;
    memcpy(w->coin, coins, bodies);
    memcpy(w->fixture, fixtures, boxes);
    w->bank = bank;
    w->pairs = pairs;
    w->interval = previous;
    return false;
}
