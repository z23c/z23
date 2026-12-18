/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <string.h>

bool zpl_vector_ok(zphysics_vec3 v)
{
    return fabs(v.x) <= ZPL_LIMIT && fabs(v.y) <= ZPL_LIMIT && fabs(v.z) <= ZPL_LIMIT;
}

static bool positive(double value)
{
    return value > 0 && value <= ZPL_LIMIT;
}

zphysics_vec3 zpl_extent(const zphysics_body *b)
{
    if (b->shape == ZPHYSICS_AABB)
        return b->half_extents;
    double height = b->shape == ZPHYSICS_CAPSULE ? b->half_height : 0;
    return (zphysics_vec3){b->radius, b->radius + height, b->radius};
}

static bool body_material_ok(const zphysics_body *b)
{
    if (b->motion != ZPHYSICS_STATIC && b->motion != ZPHYSICS_DYNAMIC)
        return false;
    if (!(b->inv_mass >= 0 && b->inv_mass <= ZPL_LIMIT) ||
        (b->motion == ZPHYSICS_DYNAMIC && b->inv_mass == 0))
        return false;
    return b->restitution >= 0 && b->restitution <= 1 &&
           b->friction >= 0 && b->friction <= ZPL_LIMIT;
}

bool zpl_body_ok(const zphysics_body *b)
{
    return b && body_material_ok(b) && zpl_vector_ok(b->position) &&
           zpl_vector_ok(b->velocity) && b->shape >= ZPHYSICS_SPHERE &&
           b->shape <= ZPHYSICS_CAPSULE && zpl_vector_ok(b->half_extents) && isfinite(b->radius) &&
           isfinite(b->half_height);
}

static bool shape_ok(const zphysics_body *b)
{
    zphysics_vec3 extent = zpl_extent(b);
    return positive(extent.x) && positive(extent.y) && positive(extent.z) &&
           (b->shape != ZPHYSICS_CAPSULE || b->half_height >= 0);
}

zpl_config zpl_defaults(void)
{
    return (zpl_config){
        .hero_radius = 8, .full_enter = 22, .full_exit = 26,
        .reduced_enter = 65, .reduced_exit = 75,
        .sleep_energy = 0.02, .sleep_ticks = 45, .cell_size = 8,
        .physics = {.dt = 1.0 / 60, .damping = 0.2, .baumgarte = 0.25,
                    .gravity = {0, -9.81, 0}, .iterations = 96},
        .reduced_divisor = 3, .reduced_iterations = 8,
    };
}

static bool config_radii_ok(const zpl_config *c)
{
    return positive(c->hero_radius) && c->hero_radius <= c->full_enter &&
           c->full_enter < c->full_exit && c->full_exit < c->reduced_enter &&
           c->reduced_enter < c->reduced_exit && positive(c->reduced_exit);
}

static bool config_solver_ok(const zpl_config *c)
{
    const zphysics_settings *p = &c->physics;
    return p->dt > 0 && p->dt <= 1.0 / 30 &&
           p->damping >= 0 && p->damping <= ZPL_LIMIT &&
           p->baumgarte > 0 && p->baumgarte <= 1 &&
           zpl_vector_ok(p->gravity) && p->iterations && p->iterations <= 128 &&
           c->reduced_iterations && c->reduced_iterations <= p->iterations;
}

static bool config_ok(const zpl_config *c)
{
    return c && config_radii_ok(c) && config_solver_ok(c) &&
           fabs(c->floor_y) <= ZPL_LIMIT && c->cell_size >= 0.001 &&
           c->cell_size <= ZPL_LIMIT && c->sleep_energy >= 0 &&
           c->sleep_energy <= ZPL_LIMIT && c->sleep_ticks &&
           c->reduced_divisor >= 2 && c->reduced_divisor <= 4;
}

void zpl_count(zpl_world *w)
{
    zpl_telemetry t = {.solver_work_units = w->telemetry.solver_work_units};
    for (size_t i = 0; i < w->count; ++i) {
        if (w->bodies[i].motion == ZPHYSICS_STATIC)
            continue;
        switch (w->slots[i].tier) {
        case ZPL_FULL: ++t.full_count; break;
        case ZPL_REDUCED: ++t.reduced_count; break;
        case ZPL_PROXY: ++t.proxy_count; break;
        case ZPL_SLEEP: ++t.sleeping_count; break;
        }
    }
    w->telemetry = t;
}

bool zpl_init(zpl_world *w, zpl_scratch *scratch, zphysics_body *bodies,
              size_t count, const zpl_config *c)
{
    if (!w || !scratch || !bodies || count > ZPL_MAX_BODIES || !config_ok(c))
        return false;
    for (size_t i = 0; i < count; ++i)
        if (!zpl_body_ok(&bodies[i]) || !shape_ok(&bodies[i]) ||
            c->floor_y + zpl_extent(&bodies[i]).y > ZPL_LIMIT)
            return false;
    w->config = *c;
    w->scratch = scratch;
    w->bodies = bodies;
    w->count = count;
    w->constraint_count = 0;
    w->telemetry = (zpl_telemetry){0};
    for (size_t i = 0; i < count; ++i) {
        bodies[i].sleeping = false;
        w->slots[i] = (zpl_slot){.root = i, .next = ZPL_END,
                                .rest_y = c->floor_y + zpl_extent(&bodies[i]).y};
    }
    zpl_count(w);
    return true;
}

static bool dynamic_index(const zpl_world *w, size_t index)
{
    return w && w->bodies && index < w->count &&
           w->bodies[index].motion == ZPHYSICS_DYNAMIC;
}

void zpl_wake_slots(zpl_slot *slots, zphysics_body *bodies, size_t index)
{
    if (bodies[index].motion == ZPHYSICS_STATIC)
        return;
    size_t i = slots[index].tier == ZPL_SLEEP ? slots[index].root : index;
    while (i != ZPL_END) {
        zpl_slot *slot = &slots[i];
        size_t next = slot->tier == ZPL_SLEEP ? slot->next : ZPL_END;
        slot->tier = ZPL_FULL;
        slot->wake = true;
        slot->quiet = 0;
        slot->root = i;
        slot->next = ZPL_END;
        bodies[i].sleeping = false;
        i = next;
    }
}

bool zpl_wake(zpl_world *w, size_t index)
{
    if (!dynamic_index(w, index))
        return false;
    zpl_wake_slots(w->slots, w->bodies, index);
    w->slots[index].pending = 0;
    zpl_count(w);
    return true;
}

bool zpl_impulse(zpl_world *w, size_t index, zphysics_vec3 impulse)
{
    if (!dynamic_index(w, index) || !zpl_vector_ok(impulse))
        return false;
    zphysics_body *body = &w->bodies[index];
    double inv_mass = body->inv_mass;
    zphysics_vec3 v = {body->velocity.x + impulse.x * inv_mass,
                      body->velocity.y + impulse.y * inv_mass,
                      body->velocity.z + impulse.z * inv_mass};
    if (!zpl_vector_ok(v))
        return false;
    zpl_wake(w, index);
    body->velocity = v;
    return true;
}

static bool constraint_ok(size_t count, zphysics_constraint link)
{
    return link.a < count && link.b < count && link.a != link.b &&
           link.distance >= 0 && link.distance <= ZPL_LIMIT;
}

static void disturb(zpl_world *w, zphysics_constraint link)
{
    zpl_wake_slots(w->slots, w->bodies, link.a);
    zpl_wake_slots(w->slots, w->bodies, link.b);
    w->slots[link.a].pending = 0;
    w->slots[link.b].pending = 0;
}

static bool same_link(zphysics_constraint a, zphysics_constraint b)
{
    return a.a == b.a && a.b == b.b && a.distance == b.distance;
}

bool zpl_set_constraints(zpl_world *w, const zphysics_constraint *links, size_t count)
{
    if (!w || !w->bodies || !links || count > ZPL_MAX_CONSTRAINTS)
        return false;
    for (size_t i = 0; i < count; ++i)
        if (!constraint_ok(w->count, links[i]))
            return false;
    size_t common = count < w->constraint_count ? count : w->constraint_count;
    for (size_t i = 0; i < common; ++i)
        if (!same_link(w->constraints[i], links[i])) {
            disturb(w, w->constraints[i]);
            disturb(w, links[i]);
        }
    for (size_t i = common; i < count; ++i)
        disturb(w, links[i]);
    for (size_t i = common; i < w->constraint_count; ++i)
        disturb(w, w->constraints[i]);
    memcpy(w->constraints, links, count * sizeof(*links));
    w->constraint_count = count;
    zpl_count(w);
    return true;
}

static void disturb_static_neighbors(zpl_world *w, size_t index)
{
    for (size_t i = 0; i < w->count; ++i) {
        zphysics_contact contact;
        if (w->slots[i].tier == ZPL_SLEEP &&
            zpl_contact(&w->bodies[index], &w->bodies[i], &contact))
            zpl_wake_slots(w->slots, w->bodies, i);
    }
    for (size_t i = 0; i < w->constraint_count; ++i)
        if (w->constraints[i].a == index || w->constraints[i].b == index)
            disturb(w, w->constraints[i]);
}

bool zpl_set_body(zpl_world *w, size_t index, const zphysics_body *body, double rest_y)
{
    if (!w || !w->bodies || index >= w->count || !zpl_body_ok(body) || !shape_ok(body))
        return false;
    if (!(fabs(rest_y) <= ZPL_LIMIT && rest_y >= w->config.floor_y + zpl_extent(body).y))
        return false;
    zphysics_body replacement = *body;
    zpl_wake_slots(w->slots, w->bodies, index);
    disturb_static_neighbors(w, index);
    w->bodies[index] = replacement;
    w->bodies[index].sleeping = false;
    w->slots[index] = (zpl_slot){.root = index, .next = ZPL_END,
                               .wake = true, .rest_y = rest_y};
    disturb_static_neighbors(w, index);
    zpl_count(w);
    return true;
}

void zpl_assign(const zpl_config *c, zpl_slot *slot, zphysics_vec3 p,
                zphysics_vec3 observer, const zss_shed_plan *plan)
{
    double pressure = 1.0 / (1 + 0.16 * plan->distant_lod_bias * plan->distant_lod_bias);
    double enter = c->hero_radius + (c->full_enter - c->hero_radius) * pressure;
    double exit = c->hero_radius + (c->full_exit - c->hero_radius) * pressure;
    double dx = p.x - observer.x, dy = p.y - observer.y, dz = p.z - observer.z;
    double distance = dx * dx + dy * dy + dz * dz;
    double full = slot->preferred == ZPL_FULL ? exit : enter;
    double reduced = slot->preferred == ZPL_PROXY ? c->reduced_enter : c->reduced_exit;
    slot->preferred = distance <= full * full ? ZPL_FULL :
                      distance <= reduced * reduced ? ZPL_REDUCED : ZPL_PROXY;
    if (slot->tier != ZPL_SLEEP)
        slot->tier = slot->wake ? ZPL_FULL : slot->preferred;
}

bool zpl_focus(zpl_world *w, zphysics_vec3 observer, const zss_governor *governor)
{
    zss_shed_plan plan;
    if (!w || !w->bodies || !zpl_vector_ok(observer) ||
        !zss_compute_shed_plan(governor, &plan))
        return false;
    for (size_t i = 0; i < w->count; ++i)
        if (w->bodies[i].motion == ZPHYSICS_DYNAMIC)
            zpl_assign(&w->config, &w->slots[i], w->bodies[i].position, observer, &plan);
    zpl_count(w);
    return true;
}

bool zpl_step(zpl_world *w, zphysics_vec3 observer, const zss_governor *governor, double dt)
{
    zpl_tick tick = {.world = w};
    if (!w || !w->bodies || !zpl_vector_ok(observer) || dt != w->config.physics.dt ||
        !zss_compute_shed_plan(governor, &tick.plan))
        return false;
    if (!(w->telemetry.full_count + w->telemetry.reduced_count + w->telemetry.proxy_count)) {
        w->telemetry.solver_work_units = 0;
        return true;
    }
    zpl_scratch *s = w->scratch;
    tick.s = s;
    memcpy(s->bodies, w->bodies, w->count * sizeof(*w->bodies));
    memcpy(s->slots, w->slots, w->count * sizeof(*w->slots));
    for (size_t i = 0; i < w->count; ++i)
        if (s->bodies[i].motion == ZPHYSICS_DYNAMIC && s->slots[i].tier != ZPL_SLEEP)
            zpl_assign(&w->config, &s->slots[i], s->bodies[i].position, observer, &tick.plan);
    zpl_schedule(&tick);
    if (!zpl_solve(&tick))
        return false;
    zpl_sleep(&tick);
    memcpy(w->bodies, s->bodies, w->count * sizeof(*w->bodies));
    memcpy(w->slots, s->slots, w->count * sizeof(*w->slots));
    w->telemetry = tick.stats;
    return true;
}
