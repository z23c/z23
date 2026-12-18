#include "internal.h"

static bool active(const Body *b) { return b->inverse_mass > 0 && !b->asleep; }

static void push(Body *b, V n, V axis, double lambda, bool split) {
    V *v = split ? &b->correction : &b->velocity;
    V *s = split ? &b->turn : &b->spin;
    *v = add(*v, mul(n, b->inverse_mass * lambda));
    *s = add(*s, mul(apply(b->inverse_inertia, axis), lambda));
}
static double speed(Body *a, Body *b, Row *r, bool split) {
    V v = split ? sub(b->correction, a->correction) : sub(b->velocity, a->velocity);
    return dot(r->linear, v) + dot(r->angular_a, split ? a->turn : a->spin) +
           dot(r->angular_b, split ? b->turn : b->spin);
}
static void sweep(World *w, Joint *j, bool split, bool warm) {
    Body *a = w->bodies + j->a, *b = w->bodies + j->b;
    if (!active(a) && !active(b))
        return;
    if (warm || split)
        zm_build(w, j, split);
    double c = split ? 0 : w->cfm;
    for (unsigned i = 0; i < j->count; i++) {
        Row *r = j->rows + i;
        if (j->kind == ZM_CONTACT && i) {
            r->high = j->friction * j->rows[0].impulse;
            r->low = -r->high;
        }
        if (r->k <= 1e-25) {
            if (!split)
                j->cache[i] = 0;
            continue;
        }
        double old = r->impulse;
        double next = j->cache[i];
        if (!warm) {
            double residual = speed(a, b, r, split) + r->bias + c * old;
            next = old - residual / (r->k + c);
        }
        r->impulse = clamp(next, r->low, r->high);
        if (!split)
            j->cache[i] = r->impulse;
        push(a, mul(r->linear, -1), r->angular_a, r->impulse - old, split);
        push(b, r->linear, r->angular_b, r->impulse - old, split);
    }
}
static V column(Q q, M m, V e) { return rotate(q, apply(m, rotate(conjq(q), e))); }
static void turn(Body *b, V angle, bool split) {
    double t = sqrt(dot(angle, angle));
    if (t == 0)
        return;
    Q q = {cos(t / 2), mul(angle, sin(t / 2) / t)};
    Q p = product(q, b->rotation);
    double inv = 1 / sqrt(p.w * p.w + dot(p.v, p.v));
    b->rotation = (Q){p.w * inv, mul(p.v, inv)};
    M m = b->inverse_inertia;
    V x = column(q, m, (V){1, 0, 0}), y = column(q, m, (V){0, 1, 0}), z = column(q, m, (V){0, 0, 1});
    y.x = x.y;
    z.x = x.z;
    z.y = y.z;
    b->inverse_inertia = (M){x, y, z};
    if (!split) {
        M adj = {cross(m.y, m.z), cross(m.z, m.x), cross(m.x, m.y)};
        V momentum = mul(apply(adj, b->spin), 1 / dot(m.x, adj.x));
        b->spin = apply(b->inverse_inertia, momentum);
    }
}
static bool advance(World *w, bool split) {
    for (size_t i = 0; i < w->n; i++) {
        Body *b = w->bodies + i;
        if (!active(b))
            continue;
        V v = split ? b->correction : mul(b->velocity, w->dt);
        V angle = split ? b->turn : mul(b->spin, w->dt);
        if (!isfinite(dot(angle, angle)))
            return false;
        b->position = add(b->position, v);
        turn(b, angle, split);
        b->correction = b->turn = (V){0};
    }
    return true;
}
bool zm_step(World *w) {
    if (!zm_valid(w))
        return false;
    zm_partition(w);
    for (size_t i = 0; i < w->n; i++) {
        Body *b = w->bodies + i;
        b->correction = b->turn = (V){0};
        if (active(b))
            b->velocity = add(b->velocity, mul(w->gravity, w->dt));
    }
    for (size_t j = 0; j < w->m; j++)
        sweep(w, w->joints + j, false, true);
    for (unsigned i = 0; i < w->iterations; i++)
        for (size_t j = 0; j < w->m; j++)
            sweep(w, w->joints + j, false, false);
    if (!advance(w, false))
        return false;
    for (unsigned i = 0; i < w->projection; i++) {
        for (size_t j = 0; j < w->m; j++)
            sweep(w, w->joints + j, true, false);
        if (!advance(w, true))
            return false;
    }
    zm_sleep(w);
    return zm_valid(w);
}
