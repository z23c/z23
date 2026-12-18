#include "internal.h"
#include <stdint.h>

static bool bounded(double x) { return fabs(x) <= 1e12; }
static bool vector(V a) { return bounded(a.x) && bounded(a.y) && bounded(a.z); }
static bool unit(Q q) { return fabs(q.w * q.w + dot(q.v, q.v) - 1) < 1e-10; }
static bool tensor(M m) {
    if (!vector(m.x) || !vector(m.y) || !vector(m.z))
        return false;
    if (fabs(m.x.y - m.y.x) + fabs(m.x.z - m.z.x) + fabs(m.y.z - m.z.y) > 1e-10)
        return false;
    return m.x.x > 0 && m.x.x * m.y.y > m.x.y * m.y.x && dot(m.x, cross(m.y, m.z)) > 1e-20;
}
static bool body_ok(const Body *b) {
    if (!vector(b->position) || !vector(b->velocity) || !vector(b->spin) || !unit(b->rotation))
        return false;
    M m = b->inverse_inertia;
    if (b->inverse_mass == 0)
        return dot(m.x, m.x) + dot(m.y, m.y) + dot(m.z, m.z) == 0 &&
               dot(b->velocity, b->velocity) + dot(b->spin, b->spin) == 0;
    return b->inverse_mass > 0 && bounded(b->inverse_mass) && tensor(m);
}
static bool params(const Joint *j) {
    return bounded(j->lower) && bounded(j->upper) && j->lower <= j->upper && j->capacity >= 0 &&
           bounded(j->capacity) && bounded(j->target) && j->friction >= 0 && bounded(j->friction) &&
           j->swing >= 0 && bounded(j->swing);
}
static bool joint_ok(const World *w, const Joint *j) {
    if (j->a >= w->n || j->b >= w->n || j->a == j->b || (unsigned)j->kind > ZM_CONTACT)
        return false;
    if (!vector(j->anchor_a) || !vector(j->anchor_b) || !params(j))
        return false;
    for (unsigned i = 0; i < 8; i++)
        if (!bounded(j->cache[i]))
            return false;
    if (j->kind == ZM_CONTACT)
        return fabs(dot(j->normal, j->normal) - 1) < 1e-10;
    if (j->kind == ZM_BALL)
        return true;
    return unit(j->frame_a) && unit(j->frame_b);
}
static bool overlap(uintptr_t a, size_t n, uintptr_t b, size_t m) { return a < b + m && b < a + n; }
static bool storage(const World *w) {
    if (!w->bodies || !w->n || (w->m && !w->joints))
        return false;
    if (w->n > PTRDIFF_MAX / sizeof(Body) || w->m > PTRDIFF_MAX / sizeof(Joint))
        return false;
    size_t n = w->n * sizeof(Body), m = w->m * sizeof(Joint);
    uintptr_t a = (uintptr_t)w->bodies, b = (uintptr_t)w->joints, c = (uintptr_t)w;
    if (a > UINTPTR_MAX - n || b > UINTPTR_MAX - m || a % alignof(Body) || b % alignof(Joint))
        return false;
    return !overlap(a, n, c, sizeof *w) &&
           (!m || (!overlap(a, n, b, m) && !overlap(b, m, c, sizeof *w)));
}
static bool settings(const World *w) {
    return w->dt >= 1e-12 && w->dt <= 1e6 && w->iterations && w->iterations <= 10000 &&
           w->projection <= 10000 && w->beta >= 0 && w->beta <= 1 && w->cfm >= 0 && bounded(w->cfm) &&
           w->sleep_speed >= 0 && bounded(w->sleep_speed) && vector(w->gravity);
}
bool zm_valid(const World *w) {
    if (!w || !storage(w) || !settings(w))
        return false;
    for (size_t i = 0; i < w->n; i++)
        if (!body_ok(w->bodies + i))
            return false;
    for (size_t i = 0; i < w->m; i++)
        if (!joint_ok(w, w->joints + i))
            return false;
    return true;
}

static size_t root(Body *b, size_t i) {
    while (b[i].island != i) {
        b[i].island = b[b[i].island].island;
        i = b[i].island;
    }
    return i;
}
static bool moving(const World *w, const Body *b) {
    return dot(b->velocity, b->velocity) + dot(b->spin, b->spin) > w->sleep_speed * w->sleep_speed;
}
static void connect_bodies(World *w) {
    Body *b = w->bodies;
    w->islands = 0;
    for (size_t i = 0; i < w->n; i++)
        b[i].island = b[i].inverse_mass ? i : SIZE_MAX;
    for (size_t i = 0; i < w->m; i++) {
        Joint *j = w->joints + i;
        if (!b[j->a].inverse_mass || !b[j->b].inverse_mass)
            continue;
        size_t a = root(b, j->a), c = root(b, j->b);
        b[a].island = c;
    }
}
static void wake_motors(World *w) {
    Body *b = w->bodies;
    for (size_t i = 0; i < w->m; i++) {
        Joint *j = w->joints + i;
        if (j->capacity > 0 && j->target != 0) {
            size_t r = b[j->a].inverse_mass ? b[j->a].island : b[j->b].island;
            if (r != SIZE_MAX) {
                b[r].asleep = false;
                b[r].quiet = 0;
            }
        }
    }
}
void zm_partition(World *w) {
    Body *b = w->bodies;
    connect_bodies(w);
    for (size_t i = 0; i < w->n; i++) {
        if (!b[i].inverse_mass)
            continue;
        size_t r = root(b, i);
        b[i].island = r;
        if (i == r)
            w->islands++;
        if (!b[i].asleep || moving(w, b + i) || !w->sleep_steps)
            b[r].asleep = false;
    }
    wake_motors(w);
    for (size_t i = 0; i < w->n; i++)
        if (b[i].inverse_mass)
            b[i].asleep = b[b[i].island].asleep;
}
void zm_sleep(World *w) {
    Body *b = w->bodies;
    if (!w->sleep_steps)
        return;
    for (size_t i = 0; i < w->n; i++) {
        if (!b[i].inverse_mass)
            continue;
        if (moving(w, b + i))
            b[i].quiet = 0;
        else if (b[i].quiet < w->sleep_steps)
            b[i].quiet++;
    }
    for (size_t i = 0; i < w->n; i++) {
        if (!b[i].inverse_mass)
            continue;
        Body *r = b + b[i].island;
        if (b[i].quiet < r->quiet)
            r->quiet = b[i].quiet;
    }
    /* A slow motor keeps the island active even when sleep_steps is one. */
    wake_motors(w);
    for (size_t i = 0; i < w->n; i++) {
        if (!b[i].inverse_mass)
            continue;
        b[i].quiet = b[b[i].island].quiet;
        b[i].asleep = b[i].quiet >= w->sleep_steps;
        if (b[i].asleep)
            b[i].velocity = b[i].spin = (V){0};
    }
}
