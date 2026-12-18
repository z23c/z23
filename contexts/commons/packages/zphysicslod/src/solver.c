/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

enum { max_substeps = 128 };

static double max_abs(zphysics_vec3 v)
{
    return fmax(fabs(v.x), fmax(fabs(v.y), fabs(v.z)));
}

static bool due(const zpl_tick *t, size_t i, zpl_tier tier)
{
    return t->s->due[i] && t->s->slots[i].tier == tier;
}

static size_t pack(zpl_tick *t, zpl_tier tier, size_t *dynamic_count)
{
    zpl_scratch *s = t->s;
    size_t count = 0;
    *dynamic_count = 0;
    for (size_t i = 0; i < t->world->count; ++i) {
        s->map[i] = ZPL_END;
        bool fixed = s->bodies[i].motion == ZPHYSICS_STATIC;
        if (!fixed && !due(t, i, tier))
            continue;
        s->indices[count] = i;
        s->map[i] = count;
        s->packed[count++] = s->bodies[i];
        if (!fixed)
            ++*dynamic_count;
    }
    return count;
}

static size_t pack_links(zpl_tick *t)
{
    zpl_scratch *s = t->s;
    size_t count = 0;
    for (size_t i = 0; i < t->world->constraint_count; ++i) {
        zphysics_constraint link = t->world->constraints[i];
        link.a = s->map[link.a];
        link.b = s->map[link.b];
        if (link.a == ZPL_END || link.b == ZPL_END)
            continue;
        if (s->packed[link.a].motion == ZPHYSICS_STATIC &&
            s->packed[link.b].motion == ZPHYSICS_STATIC)
            continue;
        s->constraints[count++] = link;
    }
    return count;
}

static double min_feature(const zphysics_body *body)
{
    zphysics_vec3 extent = zpl_extent(body);
    return fmin(extent.x, fmin(extent.y, extent.z));
}

/* Subdivide when the initial relative travel is large compared with the
 * smallest feature. Resolve contacts between each pair of integrations. */
static double pair_steps(const zphysics_body *a, const zphysics_body *b, zphysics_settings p)
{
    double va = a->motion == ZPHYSICS_DYNAMIC ? max_abs(a->velocity) : 0;
    double vb = b->motion == ZPHYSICS_DYNAMIC ? max_abs(b->velocity) : 0;
    double travel = p.dt * (va + vb + 2 * p.dt * max_abs(p.gravity));
    return ceil(2 * travel / fmin(min_feature(a), min_feature(b)));
}

static unsigned subdivision(const zpl_scratch *s, size_t count, zphysics_settings p)
{
    double steps = 1;
    for (size_t i = 0; i < count; ++i)
        for (size_t j = i + 1; j < count; ++j)
            if ((s->packed[i].motion == ZPHYSICS_DYNAMIC ||
                 s->packed[j].motion == ZPHYSICS_DYNAMIC) &&
                zpl_overlap(s, s->indices[i], s->indices[j]))
                steps = fmax(steps, pair_steps(&s->packed[i], &s->packed[j], p));
    if (steps > max_substeps)
        return 0;
    return (unsigned)steps;
}

static void support_floor(zphysics_body *b, zpl_slot *slot)
{
    slot->grounded = b->position.y <= slot->rest_y;
    if (slot->grounded) {
        b->position.y = slot->rest_y;
        b->velocity.y = fmax(0, b->velocity.y);
    }
}

static void pack_floor(zphysics_body *packed, size_t count, zphysics_settings p, double y)
{
    double xmin = INFINITY, xmax = -INFINITY, zmin = INFINITY, zmax = -INFINITY;
    for (size_t i = 0; i < count; ++i) {
        const zphysics_body *b = &packed[i];
        if (b->motion == ZPHYSICS_STATIC)
            continue;
        zphysics_vec3 extent = zpl_extent(b);
        double dx = extent.x + p.dt * (fabs(b->velocity.x) + p.dt * fabs(p.gravity.x));
        double dz = extent.z + p.dt * (fabs(b->velocity.z) + p.dt * fabs(p.gravity.z));
        xmin = fmin(xmin, b->position.x - dx);
        xmax = fmax(xmax, b->position.x + dx);
        zmin = fmin(zmin, b->position.z - dz);
        zmax = fmax(zmax, b->position.z + dz);
    }
    packed[count] = (zphysics_body){
        .position = {(xmin + xmax) * 0.5, y - 1, (zmin + zmax) * 0.5},
        .half_extents = {(xmax - xmin) * 0.5 + 1, 1, (zmax - zmin) * 0.5 + 1},
        .motion = ZPHYSICS_STATIC, .shape = ZPHYSICS_AABB,
    };
}

static bool run_packed(zpl_tick *t, size_t count, size_t links, zphysics_settings p,
                       unsigned substeps)
{
    zpl_scratch *s = t->s;
    pack_floor(s->packed, count, p, t->world->config.floor_y);
    p.dt /= substeps;
    for (unsigned step = 0; step < substeps; ++step) {
        zphysics_step(s->packed, count + 1, s->constraints, links, p);
        t->stats.solver_work_units += zpl_capsule_pass(s->packed, count + 1, p.baumgarte,
                                                     p.iterations);
        for (size_t j = 0; j < count; ++j) {
            zphysics_body *body = &s->packed[j];
            if (body->motion == ZPHYSICS_DYNAMIC) {
                if (!zpl_vector_ok(body->position) || !zpl_vector_ok(body->velocity))
                    return false;
                support_floor(body, &s->slots[s->indices[j]]);
            }
        }
    }
    return true;
}

static unsigned pending_window(const zpl_scratch *s, size_t count, unsigned remaining)
{
    unsigned window = remaining;
    for (size_t i = 0; i < count; ++i) {
        size_t index = s->indices[i];
        unsigned pending = s->slots[index].pending;
        if (pending && pending < remaining && remaining - pending < window)
            window = remaining - pending;
    }
    return window;
}

static size_t set_window_motion(zpl_scratch *s, size_t count, unsigned remaining)
{
    size_t active = 0;
    for (size_t i = 0; i < count; ++i) {
        size_t index = s->indices[i];
        bool dynamic = s->slots[index].pending >= remaining;
        s->packed[i].motion = dynamic ? ZPHYSICS_DYNAMIC : ZPHYSICS_STATIC;
        active += dynamic;
    }
    return active;
}

/* A joined component can contain bodies sampled at different ticks. Catch
 * up the older bodies while the newer snapshots provide collision support. */
static bool run_windows(zpl_tick *t, size_t count, zphysics_settings base)
{
    zpl_scratch *s = t->s;
    unsigned remaining = 0;
    for (size_t i = 0; i < count; ++i) {
        unsigned pending = s->slots[s->indices[i]].pending;
        if (pending > remaining)
            remaining = pending;
    }
    while (remaining) {
        unsigned ticks = pending_window(s, count, remaining);
        size_t dynamics = set_window_motion(s, count, remaining);
        size_t links = pack_links(t);
        zphysics_settings p = base;
        p.dt *= ticks;
        unsigned passes = subdivision(s, count, p);
        if (!passes || !run_packed(t, count, links, p, passes))
            return false;
        t->stats.solver_work_units += passes * (dynamics + p.iterations * (dynamics + links));
        remaining -= ticks;
    }
    return true;
}

static bool solve_tier(zpl_tick *t, zpl_tier tier)
{
    zpl_scratch *s = t->s;
    size_t dynamics;
    size_t count = pack(t, tier, &dynamics);
    if (!dynamics)
        return true;
    zphysics_settings p = t->world->config.physics;
    if (tier == ZPL_REDUCED) {
        unsigned iterations = t->world->config.reduced_iterations;
        unsigned bias = t->plan.distant_lod_bias;
        p.iterations = (iterations + bias) / (1 + bias);
    }
    if (!run_windows(t, count, p))
        return false;
    for (size_t i = 0; i < count; ++i) {
        if (s->packed[i].motion == ZPHYSICS_STATIC)
            continue;
        size_t body = s->indices[i];
        s->bodies[body] = s->packed[i];
        s->slots[body].pending = 0;
        s->slots[body].wake = false;
    }
    return true;
}

static bool integrate_proxy(zphysics_body *b, zpl_slot *slot, zphysics_settings p)
{
    zphysics_vec3 g = p.gravity, v = b->velocity;
    double dt = p.dt * slot->pending;
    b->position.x += (v.x + 0.5 * g.x * dt) * dt;
    b->position.y += (v.y + 0.5 * g.y * dt) * dt;
    b->position.z += (v.z + 0.5 * g.z * dt) * dt;
    double drag = 1 / (1 + p.damping * dt);
    b->velocity = (zphysics_vec3){(v.x + g.x * dt) * drag,
                                (v.y + g.y * dt) * drag,
                                (v.z + g.z * dt) * drag};
    if (!zpl_vector_ok(b->position) || !zpl_vector_ok(b->velocity))
        return false;
    support_floor(b, slot);
    slot->quiet = 0;
    slot->pending = 0;
    return true;
}

bool zpl_solve(zpl_tick *t)
{
    zpl_scratch *s = t->s;
    if (!solve_tier(t, ZPL_FULL) || !solve_tier(t, ZPL_REDUCED))
        return false;
    for (size_t i = 0; i < t->world->count; ++i)
        if (s->slots[i].tier == ZPL_PROXY &&
            !integrate_proxy(&s->bodies[i], &s->slots[i], t->world->config.physics))
            return false;
    return true;
}
