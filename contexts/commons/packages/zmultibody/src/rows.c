#include "internal.h"

typedef struct {
    World *w;
    Joint *j;
    Body *a, *b;
    V ra, rb, d;
    bool split;
} Pair;

static Row *emit(Pair *p, V n, V a, V b, double error) {
    Row *r = &p->j->rows[p->j->count++];
    double k = (p->a->inverse_mass + p->b->inverse_mass) * dot(n, n) +
               dot(a, apply(p->a->inverse_inertia, a)) + dot(b, apply(p->b->inverse_inertia, b));
    double scale = p->split ? 0.85 : p->w->beta / p->w->dt;
    *r = (Row){n, a, b, k, error * scale, -INFINITY, INFINITY, 0};
    return r;
}
static Row *linear(Pair *p, V n, bool moving) {
    V arm = moving ? add(p->ra, p->d) : p->ra;
    return emit(p, n, cross(n, arm), cross(p->rb, n), dot(n, p->d));
}
static Row *angular(Pair *p, V n, double error) { return emit(p, (V){0}, mul(n, -1), n, error); }
static void stop(Pair *p, Row *r, double gap, bool lower) {
    if (lower)
        r->low = 0;
    else
        r->high = 0;
    if ((lower ? gap : -gap) > 0) {
        if (p->split)
            r->low = r->high = 0;
        else
            r->bias = gap / p->w->dt;
    }
}
static Row *axis_row(Pair *p, V n, double x) {
    if (p->j->kind == ZM_SLIDER)
        return linear(p, n, true);
    return angular(p, n, x);
}
static void drive(Pair *p, V n, double x) {
    Joint *j = p->j;
    if (!p->split && j->capacity > 0) {
        Row *r = axis_row(p, n, x);
        r->bias = -j->target;
        r->high = j->capacity * p->w->dt;
        r->low = -r->high;
    }
    if (!j->limited && j->kind != ZM_CONE)
        return;
    Row *lo = axis_row(p, n, x - j->lower);
    Row *hi = axis_row(p, n, x - j->upper);
    if (j->kind == ZM_SLIDER) {
        double scale = p->split ? 0.85 : p->w->beta / p->w->dt;
        lo->bias = scale * (x - j->lower);
        hi->bias = scale * (x - j->upper);
    }
    stop(p, lo, x - j->lower, true);
    stop(p, hi, x - j->upper, false);
}
static void contact(Pair *p) {
    V n = p->j->normal;
    double gap = dot(n, p->d);
    stop(p, linear(p, n, false), gap, true);
    if (p->split)
        return;
    V t = cross(n, fabs(n.x) < 0.8 ? (V){1, 0, 0} : (V){0, 1, 0});
    t = mul(t, 1 / sqrt(dot(t, t)));
    linear(p, t, false)->bias = 0;
    linear(p, cross(n, t), false)->bias = 0;
}
static void orient(Pair *p, Q f, Q q) {
    double x = q.v.x, y = q.v.y, z = q.v.z, s = q.w;
    V dy = rotate(f, (V){-z, s, x}), dz = rotate(f, (V){y, -x, s});
    if (p->j->kind == ZM_SLIDER)
        angular(p, rotate(f, (V){s, z, -y}), 2 * x);
    if (p->j->kind != ZM_CONE) {
        angular(p, dy, 2 * y);
        angular(p, dz, 2 * z);
    } else {
        double u = hypot(y, z), v = hypot(s, x);
        double gap = 2 * atan2(u, v) - p->j->swing;
        V axis = u * v > 1e-14 ? mul(add(mul(dy, y), mul(dz, z)), 1 / (u * v)) : rotate(f, (V){0, 1, 0});
        stop(p, angular(p, axis, gap), gap, false);
    }
    V n = rotate(f, (V){1, 0, 0});
    if (p->j->kind == ZM_SLIDER) {
        drive(p, n, dot(n, p->d));
    } else {
        double d = s * s + x * x;
        if (d > 1e-14)
            n = rotate(f, (V){1, (s * z + x * y) / d, (x * z - s * y) / d});
        drive(p, n, 2 * atan2(x, s));
    }
}
void zm_build(World *w, Joint *j, bool split) {
    Body *a = w->bodies + j->a, *b = w->bodies + j->b;
    V ra = rotate(a->rotation, j->anchor_a), rb = rotate(b->rotation, j->anchor_b);
    Pair p = {w, j, a, b, ra, rb, add(sub(b->position, a->position), sub(rb, ra)), split};
    j->count = 0;
    if (j->kind == ZM_CONTACT) {
        contact(&p);
        return;
    }
    Q f = product(a->rotation, j->frame_a);
    if (j->kind == ZM_SLIDER) {
        linear(&p, rotate(f, (V){0, 1, 0}), true);
        linear(&p, rotate(f, (V){0, 0, 1}), true);
    } else {
        linear(&p, (V){1, 0, 0}, false);
        linear(&p, (V){0, 1, 0}, false);
        linear(&p, (V){0, 0, 1}, false);
    }
    if (j->kind == ZM_BALL)
        return;
    Q q = product(conjq(f), product(b->rotation, j->frame_b));
    if (q.w < 0)
        q = (Q){-q.w, mul(q.v, -1)};
    orient(&p, f, q);
}
