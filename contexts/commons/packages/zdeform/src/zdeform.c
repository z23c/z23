/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zdeform/zdeform.h"

#include <math.h>
#include <stdint.h>
#include <string.h>

/* Keep products, including squared volume gradients, in double range. */
static bool bounded(double x) {
    return isfinite(x) && fabs(x) <= 1e10;
}

static bool nonnegative(double x) {
    return bounded(x) && x >= 0;
}

static bool vector_ok(const double a[3]) {
    return bounded(a[0]) && bounded(a[1]) && bounded(a[2]);
}

static void copy3(double dst[3], const double src[3]) {
    memcpy(dst, src, 3 * sizeof(double));
}

static double dot(const double a[3], const double b[3]) {
    return a[0]*b[0] + a[1]*b[1] + a[2]*b[2];
}

static void sub(double out[3], const double a[3], const double b[3]) {
    for (unsigned k = 0; k < 3; ++k) out[k] = a[k] - b[k];
}

static void area_gradient(double g[3], const double a[3], const double b[3]) {
    for (unsigned i = 0; i < 3; ++i) {
        unsigned j = (i+1)%3, k = (i+2)%3;
        g[i] = (a[j]*b[k] - a[k]*b[j]) / 6;
    }
}

static double volume(const double p0[3], const double p1[3],
                     const double p2[3], const double p3[3], double g[4][3]) {
    double a[3], b[3], c[3];
    sub(a, p1, p0);
    sub(b, p2, p0);
    sub(c, p3, p0);
    area_gradient(g[1], b, c);
    area_gradient(g[2], c, a);
    area_gradient(g[3], a, b);
    for (unsigned k = 0; k < 3; ++k)
        g[0][k] = -(g[1][k] + g[2][k] + g[3][k]);
    return dot(a, g[1]);
}

static bool storage_ok(const struct zdef_world *w) {
    return w && w->particles && w->particle_count &&
           w->particle_count <= SIZE_MAX / sizeof *w->particles &&
           (!w->capacity || w->constraints) &&
           w->capacity <= SIZE_MAX / sizeof *w->constraints &&
           w->count <= w->capacity;
}

static bool particles_ok(const struct zdef_world *w) {
    for (size_t i = 0; i < w->particle_count; ++i) {
        const struct zdef_particle *p = &w->particles[i];
        if (!vector_ok(p->pos) || !vector_ok(p->prev_pos) ||
            !vector_ok(p->vel) || !nonnegative(p->inv_mass)) return false;
    }
    return true;
}

bool zdef_init(struct zdef_world *w, struct zdef_particle *particles, size_t n,
               struct zdef_constraint *constraints, size_t capacity) {
    if (!w) return false;
    *w = (struct zdef_world){0};
    struct zdef_world next = {
        .particles = particles, .particle_count = n, .constraints = constraints,
        .capacity = capacity, .gravity = {0, -9.81, 0}, .damping = 0.2
    };
    if (!storage_ok(&next) || !particles_ok(&next)) return false;
    *w = next;
    return true;
}

static bool indices_ok(const struct zdef_world *w, const struct zdef_constraint *c) {
    if (c->arity != 2 && c->arity != 4) return false;
    for (unsigned i = 0; i < c->arity; ++i) {
        if (c->index[i] >= w->particle_count) return false;
        for (unsigned j = 0; j < i; ++j)
            if (c->index[i] == c->index[j]) return false;
    }
    return true;
}

static bool constraint_ok(const struct zdef_world *w, const struct zdef_constraint *c) {
    if (!indices_ok(w, c) || !nonnegative(c->compliance) ||
        !isfinite(c->rest)) return false;
    if (c->arity == 4)
        return fabs(c->rest) >= 1e-20 && fabs(c->rest) <= 1e32 &&
               !c->broken && c->max_strain == 0;
    return bounded(c->rest) && c->rest >= 1e-10 && nonnegative(c->max_strain);
}

bool zdef_add_distance(struct zdef_world *w, size_t a, size_t b,
                       double rest, double compliance, double max_strain) {
    struct zdef_constraint c = {
        .index = {a,b}, .arity = 2, .rest = rest,
        .compliance = compliance, .max_strain = max_strain
    };
    if (!storage_ok(w) || w->count == w->capacity || !constraint_ok(w, &c))
        return false;
    w->constraints[w->count++] = c;
    return true;
}

bool zdef_add_tet_volume(struct zdef_world *w, size_t a, size_t b,
                         size_t c, size_t d, double compliance) {
    struct zdef_constraint t = {
        .index = {a,b,c,d}, .arity = 4, .compliance = compliance
    };
    if (!storage_ok(w) || w->count == w->capacity || !indices_ok(w, &t))
        return false;
    const struct zdef_particle *p = w->particles;
    for (unsigned i = 0; i < 4; ++i)
        if (!vector_ok(p[t.index[i]].pos)) return false;
    double g[4][3];
    t.rest = volume(p[a].pos, p[b].pos, p[c].pos, p[d].pos, g);
    if (!constraint_ok(w, &t)) return false;
    w->constraints[w->count++] = t;
    return true;
}

bool zdef_set_ground(struct zdef_world *w, double y, double friction) {
    if (!storage_ok(w) || !bounded(y) || !nonnegative(friction)) return false;
    w->ground = true;
    w->ground_y = y;
    w->friction = friction;
    return true;
}

static bool valid(const struct zdef_world *w) {
    if (!storage_ok(w) || !particles_ok(w) || !vector_ok(w->gravity) ||
        !nonnegative(w->damping) || !bounded(w->ground_y) ||
        !nonnegative(w->friction)) return false;
    size_t broken = 0;
    for (size_t i = 0; i < w->count; ++i) {
        if (!constraint_ok(w, &w->constraints[i])) return false;
        broken += w->constraints[i].broken;
    }
    return broken == w->broken_count;
}

static bool predict(const struct zdef_world *w, struct zdef_particle *p, double h) {
    if (!p->inv_mass) return true;
    p->normal = 0;
    copy3(p->old, p->x);
    double drag = fmax(0, 1 - w->damping*h);
    for (unsigned k = 0; k < 3; ++k)
        p->x[k] += h * (drag*p->v[k] + h*w->gravity[k]);
    return vector_ok(p->x);
}

static double distance_error(struct zdef_constraint *c, struct zdef_particle **p,
                             double g[4][3]) {
    sub(g[0], p[0]->x, p[1]->x);
    double len = sqrt(dot(g[0], g[0]));
    double error = len - c->rest;
    if (c->max_strain && fabs(error)/c->rest > c->max_strain)
        c->fractured = true;
    /* Coincident endpoints have no unique normal. Choose a fixed axis. */
    for (unsigned k = 0; k < 3; ++k) {
        g[0][k] = len > 1e-30 ? g[0][k]/len : (double)(k == 0);
        g[1][k] = -g[0][k];
    }
    return error;
}

static bool project(struct zdef_world *w, struct zdef_constraint *c, double h) {
    if (c->broken || c->fractured) return true;
    struct zdef_particle *p[4];
    double g[4][3];
    for (unsigned i = 0; i < c->arity; ++i)
        p[i] = &w->particles[c->index[i]];
    double error = c->arity == 2 ? distance_error(c, p, g)
        : volume(p[0]->x, p[1]->x, p[2]->x, p[3]->x, g) - c->rest;
    if (c->fractured) return true;

    double weight = 0;
    for (unsigned i = 0; i < c->arity; ++i)
        weight += p[i]->inv_mass * (c->arity == 2 ? 1 : dot(g[i], g[i]));
    if (!weight) return true;
    double alpha = c->compliance / (h*h);
    if (weight + alpha < 1e-80) return false;
    double dlambda = (-error - alpha*c->lambda) / (weight + alpha);
    c->lambda += dlambda;
    if (fabs(c->lambda) > 1e100) return false;
    for (unsigned i = 0; i < c->arity; ++i) {
        for (unsigned k = 0; k < 3; ++k)
            p[i]->x[k] += p[i]->inv_mass * dlambda * g[i][k];
        if (!vector_ok(p[i]->x)) return false;
    }
    return true;
}

static void contact(struct zdef_world *w) {
    for (size_t i = 0; i < w->particle_count; ++i) {
        struct zdef_particle *p = &w->particles[i];
        if (p->inv_mass && p->x[1] < w->ground_y) {
            p->normal += w->ground_y - p->x[1];
            p->x[1] = w->ground_y;
        }
    }
}

static bool velocity(const struct zdef_world *w, struct zdef_particle *p, double h) {
    if (!p->inv_mass) return true;
    for (unsigned k = 0; k < 3; ++k)
        p->v[k] = (p->x[k] - p->old[k])/h;
    if (p->normal > 0) {
        double speed = hypot(p->v[0], p->v[2]);
        double loss = w->friction * p->normal / h;
        double scale = speed > loss ? 1 - loss/speed : 0;
        p->v[0] *= scale;
        p->v[2] *= scale;
        p->v[1] = fmax(0, p->v[1]);
    }
    return vector_ok(p->v);
}

static bool advance(struct zdef_world *w, double h) {
    for (size_t i = 0; i < w->particle_count; ++i)
        if (!predict(w, &w->particles[i], h)) return false;
    for (size_t i = 0; i < w->count; ++i) w->constraints[i].lambda = 0;
    for (unsigned pass = 0; pass < ZDEF_ITERATIONS; ++pass) {
        for (size_t i = 0; i < w->count; ++i)
            if (!project(w, &w->constraints[i], h)) return false;
        if (w->ground) contact(w);
    }
    for (size_t i = 0; i < w->particle_count; ++i)
        if (!velocity(w, &w->particles[i], h)) return false;
    return true;
}

static void finish(struct zdef_world *w, bool success) {
    for (size_t i = 0; i < w->particle_count; ++i) {
        struct zdef_particle *p = &w->particles[i];
        if (success && p->inv_mass) {
            copy3(p->pos, p->x);
            copy3(p->prev_pos, p->old);
            copy3(p->vel, p->v);
        }
        for (unsigned k = 0; k < 3; ++k) p->x[k] = p->old[k] = p->v[k] = 0;
        p->normal = 0;
    }
    for (size_t i = 0; i < w->count; ++i) {
        struct zdef_constraint *c = &w->constraints[i];
        if (success && c->fractured) {
            c->broken = true;
            ++w->broken_count;
        }
        c->fractured = false;
        c->lambda = 0;
    }
}

bool zdef_step(struct zdef_world *w, double dt, unsigned substeps) {
    if (!bounded(dt) || dt <= 0 || dt > 1 || !substeps ||
        substeps > ZDEF_MAX_SUBSTEPS || !valid(w)) return false;
    double h = dt / substeps;
    if (h < 1e-10) return false;
    for (size_t i = 0; i < w->particle_count; ++i) {
        struct zdef_particle *p = &w->particles[i];
        copy3(p->x, p->pos);
        copy3(p->v, p->vel);
    }
    bool ok = true;
    for (unsigned s = 0; s < substeps && ok; ++s) ok = advance(w, h);
    finish(w, ok);
    return ok;
}
