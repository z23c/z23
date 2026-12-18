/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include "zcollision/zcollision.h"
#include <limits.h>

size_t zpl_root(zpl_scratch *s, size_t i)
{
    while (s->parent[i] != i) {
        s->parent[i] = s->parent[s->parent[i]];
        i = s->parent[i];
    }
    return i;
}

void zpl_join(zpl_scratch *s, size_t a, size_t b)
{
    a = zpl_root(s, a);
    b = zpl_root(s, b);
    if (a < b)
        s->parent[b] = a;
    else
        s->parent[a] = b;
}

static void reset_roots(zpl_tick *t)
{
    for (size_t i = 0; i < t->world->count; ++i)
        t->s->parent[i] = i;
}

/* The interval includes both the present shape and its predicted travel.
 * Cell coordinates provide a cheap rejection before the outward-rounded
 * overlap test. The authoritative narrow phase uses the original doubles. */
static void bounds(zpl_tick *t, size_t i, bool forecast)
{
    zpl_scratch *s = t->s;
    const zphysics_body *b = &s->bodies[i];
    const zpl_config *c = &t->world->config;
    bool moving = forecast && b->motion == ZPHYSICS_DYNAMIC && !b->sleeping;
    double span = moving ? c->physics.dt * c->reduced_divisor : 0;
    zphysics_vec3 v = b->velocity, g = c->physics.gravity;
    zphysics_vec3 p = b->position, h = zpl_extent(b);
    double velocity[] = {v.x, v.y, v.z}, gravity[] = {g.x, g.y, g.z};
    double pos[] = {p.x, p.y, p.z}, half[] = {h.x, h.y, h.z};
    struct zphys_bounds *a = &s->bounds[i];
    for (size_t axis = 0; axis < 3; ++axis) {
        double dv = span * velocity[axis], dg = span * span * gravity[axis];
        a->min[axis] = pos[axis] - half[axis] + fmin(0, dv) + fmin(0, dg);
        a->max[axis] = pos[axis] + half[axis] + fmax(0, dv) + fmax(0, dg);
    }
    zcell_config grid = {.cell_size = c->cell_size, .active_radius = c->cell_size,
                         .load_radius = c->cell_size, .unload_radius = 2 * c->cell_size,
                         .max_budget_bytes = 1};
    if (zcell_coord_of(&grid, (zcell_vec3){a->min[0], a->min[1], a->min[2]}, &s->low[i]))
        s->low[i] = (zcell_coord){INT64_MIN, INT64_MIN, INT64_MIN};
    if (zcell_coord_of(&grid, (zcell_vec3){a->max[0], a->max[1], a->max[2]}, &s->high[i]))
        s->high[i] = (zcell_coord){INT64_MAX, INT64_MAX, INT64_MAX};
}

static struct zcol_aabb box(const struct zphys_bounds *a)
{
    return (struct zcol_aabb){
        {nextafterf((float)a->min[0], -INFINITY), nextafterf((float)a->min[1], -INFINITY),
         nextafterf((float)a->min[2], -INFINITY)},
        {nextafterf((float)a->max[0], INFINITY), nextafterf((float)a->max[1], INFINITY),
         nextafterf((float)a->max[2], INFINITY)},
    };
}

bool zpl_overlap(const zpl_scratch *s, size_t i, size_t j)
{
    zcell_coord a = s->low[i], b = s->high[i], c = s->low[j], d = s->high[j];
    if (b.x < c.x || b.y < c.y || b.z < c.z || d.x < a.x || d.y < a.y || d.z < a.z)
        return false;
    const struct zphys_bounds *x = &s->bounds[i], *y = &s->bounds[j];
    for (size_t axis = 0; axis < 3; ++axis)
        if (x->max[axis] < y->min[axis] || y->max[axis] < x->min[axis])
            return false;
    struct zcol_contact contact;
    return zcol_aabb_test(box(&s->bounds[i]), box(&s->bounds[j]), &contact);
}

static bool active(const zpl_scratch *s, size_t i)
{
    return s->bodies[i].motion == ZPHYSICS_DYNAMIC && s->slots[i].tier <= ZPL_REDUCED;
}

static bool touches(const zpl_scratch *s, size_t i, size_t j, zphysics_contact *contact)
{
    return zpl_overlap(s, i, j) && zpl_contact(&s->bodies[i], &s->bodies[j], contact);
}

static void enqueue(zpl_scratch *s, size_t i, size_t *tail)
{
    if (s->map[i] == ZPL_END) {
        s->map[i] = *tail;
        s->indices[(*tail)++] = i;
    }
}

static void connect_forecast(zpl_scratch *s, size_t i, size_t j, size_t *tail)
{
    if (i == j || s->bodies[j].motion == ZPHYSICS_STATIC)
        return;
    if (!zpl_overlap(s, i, j))
        return;
    if (s->slots[j].tier == ZPL_SLEEP) {
        size_t member = s->slots[j].root;
        for (; member != ZPL_END; member = s->slots[member].next) {
            enqueue(s, member, tail);
            zpl_join(s, i, member);
        }
        zpl_wake_slots(s->slots, s->bodies, j);
    }
    enqueue(s, i, tail);
    enqueue(s, j, tail);
    zpl_join(s, i, j);
}

static void proxy_impacts(zpl_tick *t, size_t sleepers, size_t *tail)
{
    zpl_scratch *s = t->s;
    for (size_t i = 0; i < t->world->count; ++i) {
        if (s->slots[i].tier != ZPL_PROXY)
            continue;
        for (size_t k = 0; k < sleepers; ++k) {
            size_t j = s->sleepers[k];
            if (s->slots[j].tier == ZPL_SLEEP)
                connect_forecast(s, i, j, tail);
        }
    }
}

static void promote_static_impacts(zpl_tick *t)
{
    zpl_scratch *s = t->s;
    size_t n = t->world->count, statics = 0;
    /* Borrow the index buffer before building the active queue. */
    for (size_t i = 0; i < n; ++i)
        if (s->bodies[i].motion == ZPHYSICS_STATIC)
            s->indices[statics++] = i;
    for (size_t i = 0; i < n; ++i) {
        if (s->slots[i].tier != ZPL_PROXY)
            continue;
        /* Static geometry supplies contacts without joining dynamic islands. */
        for (size_t k = 0; k < statics; ++k)
            if (zpl_overlap(s, i, s->indices[k])) {
                s->slots[i].tier = ZPL_FULL;
                break;
            }
    }
}

static void forecast_contacts(zpl_tick *t)
{
    zpl_scratch *s = t->s;
    size_t n = t->world->count;
    size_t tail = 0, sleepers = 0;
    promote_static_impacts(t);
    for (size_t i = 0; i < n; ++i) {
        if (active(s, i))
            enqueue(s, i, &tail);
        if (s->bodies[i].sleeping)
            s->sleepers[sleepers++] = i;
    }
    proxy_impacts(t, sleepers, &tail);
    for (size_t head = 0; head < tail; ++head)
        for (size_t j = 0; j < n; ++j)
            connect_forecast(s, s->indices[head], j, &tail);
}

static void schedule_link(zpl_tick *t, zphysics_constraint link)
{
    zpl_scratch *s = t->s;
    bool dynamic_a = s->bodies[link.a].motion == ZPHYSICS_DYNAMIC;
    bool dynamic_b = s->bodies[link.b].motion == ZPHYSICS_DYNAMIC;
    if ((dynamic_a && s->slots[link.a].tier == ZPL_SLEEP) ||
        (dynamic_b && s->slots[link.b].tier == ZPL_SLEEP))
        return;
    if (dynamic_a && s->slots[link.a].tier == ZPL_PROXY)
        s->slots[link.a].tier = ZPL_REDUCED;
    if (dynamic_b && s->slots[link.b].tier == ZPL_PROXY)
        s->slots[link.b].tier = ZPL_REDUCED;
    if (dynamic_a && dynamic_b)
        zpl_join(s, link.a, link.b);
}

void zpl_schedule(zpl_tick *t)
{
    zpl_scratch *s = t->s;
    size_t n = t->world->count;
    reset_roots(t);
    for (size_t i = 0; i < n; ++i) {
        bounds(t, i, true);
        s->tier[i] = ZPL_SLEEP;
        s->pending[i] = 0;
        s->map[i] = ZPL_END;
        s->due[i] = false;
    }
    for (size_t i = 0; i < t->world->constraint_count; ++i)
        schedule_link(t, t->world->constraints[i]);
    forecast_contacts(t);
    for (size_t i = 0; i < n; ++i) {
        if (s->bodies[i].motion == ZPHYSICS_STATIC || s->slots[i].tier == ZPL_SLEEP)
            continue;
        size_t r = zpl_root(s, i);
        if (s->slots[i].tier < s->tier[r])
            s->tier[r] = s->slots[i].tier;
        ++s->slots[i].pending;
        if (s->slots[i].pending > s->pending[r])
            s->pending[r] = s->slots[i].pending;
    }
    for (size_t i = 0; i < n; ++i) {
        size_t r = zpl_root(s, i);
        s->slots[i].tier = s->tier[r];
        s->due[i] = s->tier[r] == ZPL_FULL ||
                   (s->tier[r] == ZPL_REDUCED &&
                    s->pending[r] >= t->world->config.reduced_divisor);
    }
}

static void rest_contact(zpl_tick *t, size_t i, size_t j)
{
    zpl_scratch *s = t->s;
    zphysics_contact contact;
    if (i == j || s->slots[j].tier == ZPL_PROXY || !touches(s, i, j, &contact))
        return;
    if (s->bodies[j].motion == ZPHYSICS_STATIC) {
        zphysics_vec3 g = t->world->config.physics.gravity;
        s->support[i] |= contact.normal.x * g.x + contact.normal.y * g.y +
                         contact.normal.z * g.z > 0;
    } else if (active(s, j)) {
        zpl_join(s, i, j);
    }
}

static void rest_links(zpl_tick *t)
{
    zpl_scratch *s = t->s;
    for (size_t i = 0; i < t->world->constraint_count; ++i) {
        zphysics_constraint link = t->world->constraints[i];
        bool a = active(s, link.a), b = active(s, link.b);
        if (a && b)
            zpl_join(s, link.a, link.b);
        else if (a && s->bodies[link.b].motion == ZPHYSICS_STATIC)
            s->support[link.a] = true;
        else if (b && s->bodies[link.a].motion == ZPHYSICS_STATIC)
            s->support[link.b] = true;
    }
}

static void resting_graph(zpl_tick *t)
{
    zpl_scratch *s = t->s;
    size_t n = t->world->count;
    reset_roots(t);
    for (size_t i = 0; i < n; ++i) {
        bounds(t, i, false);
        s->support[i] = s->slots[i].grounded && t->world->config.physics.gravity.y < 0;
        s->quiet[i] = true;
        s->pending[i] = UINT_MAX;
    }
    for (size_t i = 0; i < n; ++i)
        if (active(s, i))
            for (size_t j = 0; j < n; ++j)
                rest_contact(t, i, j);
    rest_links(t);
}

static void measure_rest(zpl_tick *t)
{
    zpl_scratch *s = t->s;
    zphysics_vec3 g = t->world->config.physics.gravity;
    bool weightless = g.x == 0 && g.y == 0 && g.z == 0;
    for (size_t i = 0; i < t->world->count; ++i) {
        if (!active(s, i))
            continue;
        size_t r = zpl_root(s, i);
        zphysics_vec3 v = s->bodies[i].velocity;
        double energy = 0.5 * (v.x * v.x + v.y * v.y + v.z * v.z) / s->bodies[i].inv_mass;
        s->quiet[r] &= energy <= t->world->config.sleep_energy;
        s->support[r] |= s->support[i] || weightless;
        if (s->slots[i].quiet < s->pending[r])
            s->pending[r] = s->slots[i].quiet;
    }
}

static void store_rest(zpl_tick *t, size_t i)
{
    zpl_scratch *s = t->s;
    zpl_slot *slot = &s->slots[i];
    if (!active(s, i))
        return;
    size_t r = zpl_root(s, i);
    slot->root = r;
    slot->next = ZPL_END;
    slot->quiet = s->quiet[r] && s->support[r] ? s->pending[r] + 1 : 0;
    if (slot->quiet < t->world->config.sleep_ticks)
        return;
    /* Store an intrusive list only for a sleeping component. */
    if (i != r) {
        slot->next = s->slots[r].next;
        s->slots[r].next = i;
    }
    slot->tier = ZPL_SLEEP;
    slot->pending = 0;
    s->bodies[i].sleeping = true;
}

void zpl_sleep(zpl_tick *t)
{
    zpl_scratch *s = t->s;
    resting_graph(t);
    measure_rest(t);
    for (size_t i = 0; i < t->world->count; ++i) {
        store_rest(t, i);
        if (s->bodies[i].motion == ZPHYSICS_STATIC)
            continue;
        switch (s->slots[i].tier) {
        case ZPL_FULL: ++t->stats.full_count; break;
        case ZPL_REDUCED: ++t->stats.reduced_count; break;
        case ZPL_PROXY: ++t->stats.proxy_count; break;
        case ZPL_SLEEP: ++t->stats.sleeping_count; break;
        }
    }
}
