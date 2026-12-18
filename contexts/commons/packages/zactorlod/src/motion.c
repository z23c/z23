/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include "zbehavior/zbehavior.h"

static double clamp01(double value)
{
    return fmax(0, fmin(1, value));
}

static double segment_point2(zactorlod_vec p, zactorlod_vec a, zactorlod_vec b)
{
    zactorlod_vec d = lod_sub(b, a);
    double length2 = lod_dot(d, d);
    double t = length2 > 0 ? clamp01(lod_dot(lod_sub(p, a), d) / length2) : 0;
    return lod_dist2(p, lod_add(a, lod_scale(d, t)));
}

static double cross_xy(zactorlod_vec a, zactorlod_vec b)
{
    return a.x * b.y - a.y * b.x;
}

static bool crosses(zactorlod_vec p, zactorlod_vec q, zactorlod_vec a, zactorlod_vec b)
{
    zactorlod_vec d = lod_sub(q, p);
    zactorlod_vec e = lod_sub(b, a);
    zactorlod_vec offset = lod_sub(a, p);
    double cross = cross_xy(d, e);
    if (cross == 0) return false;
    double t = cross_xy(offset, e) / cross;
    double u = cross_xy(offset, d) / cross;
    return t >= 0 && t <= 1 && u >= 0 && u <= 1;
}

static bool wall_clear(const zactorlod_input *input, zactorlod_vec from, zactorlod_vec to)
{
    const double radius2 = LOD_RADIUS * LOD_RADIUS;
    from.z = 0;
    to.z = 0;
    for (size_t i = 0; i < input->wall_count; ++i) {
        zcrowdsim_wall wall = input->walls[i];
        zactorlod_vec a = {wall.a.x, wall.a.y, 0};
        zactorlod_vec b = {wall.b.x, wall.b.y, 0};
        double start = segment_point2(from, a, b);
        double end = segment_point2(to, a, b);
        if (start < radius2 && end > start && !crosses(from, to, a, b)) continue;
        if (start < radius2 || end < radius2 ||
            segment_point2(a, from, to) < radius2 || segment_point2(b, from, to) < radius2 ||
            crosses(from, to, a, b)) return false;
    }
    return true;
}

bool lod_spawn_clear(const zactorlod *city, const zactorlod_input *input,
                     zactorlod_vec position)
{
    if (!wall_clear(input, position, position)) return false;
    const double minimum = 2 * LOD_RADIUS;
    for (size_t i = 0; i < city->world.actor_capacity; ++i) {
        const zactorlod_actor *a = &city->world.actors[i];
        if (a->id && lod_dist2(a->position, position) < minimum * minimum) return false;
    }
    return true;
}

static zactorlod_vec toward(zactorlod_vec from, zactorlod_vec to, double dt)
{
    zactorlod_vec delta = lod_sub(to, from);
    double length = sqrt(lod_dot(delta, delta));
    if (length <= 1e-9) return (zactorlod_vec){0};
    return lod_scale(delta, fmin(LOD_SPEED / length, 1 / dt));
}

static zper_observer observer_for(const zactorlod_actor *a)
{
    return (zper_observer){
        .pos = {(float)a->position.x, (float)a->position.y, (float)a->position.z},
        .forward = {(float)a->heading.x, (float)a->heading.y, (float)a->heading.z},
        .max_range_m = 24, .horizontal_half_rad = 1.4, .vertical_half_rad = 0.9,
        .min_audible_db = 28, .ref_m = 1, .wall_loss_db = 18
    };
}

static unsigned sense(const zactorlod_input *input, const zper_observer *observer,
                      const zper_stimulus *stimulus)
{
    unsigned mode = 0;
    if (zper_can_see(observer, stimulus->pos, input->occluders, input->occluder_count))
        mode |= ZPER_SIGHT;
    if (zper_can_hear(observer, stimulus->pos, stimulus->src_db, input->occluders,
                     input->occluder_count))
        mode |= ZPER_SOUND;
    return mode;
}

static zactorlod_vec hero_target(zactorlod_actor *a, const zactorlod_input *input,
                                 zactorlod_vec route)
{
    zper_observer observer = observer_for(a);
    double nearest = 24 * 24;
    zactorlod_vec target = route;
    a->sensed = 0;
    for (size_t i = 0; i < input->stimulus_count; ++i) {
        const zper_stimulus *s = &input->stimuli[i];
        zactorlod_vec point = {s->pos[0], s->pos[1], s->pos[2]};
        double distance = lod_dist2(a->position, point);
        if (distance >= nearest || s->entity_id == a->id) continue;
        unsigned mode = sense(input, &observer, s);
        if (!mode) continue;
        a->sensed = mode;
        nearest = distance;
        target = point;
    }

    struct zutil_consideration follow = {1, 0, 4, 10000};
    struct zutil_consideration investigate = {(int32_t)a->sensed + (a->sensed != 0),
                                               0, 4, 10000};
    const struct zutil_action actions[] = {{&follow, 1}, {&investigate, 1}};
    struct zutil_choice choice = zutil_select_best(actions, 2);
    a->action = choice.index == 1 ? ZACTORLOD_INVESTIGATE : ZACTORLOD_FOLLOW;
    return a->action == ZACTORLOD_INVESTIGATE ? target : route;
}

static zactorlod_vec mid_velocity(const zactorlod *city, const zactorlod_actor *a,
                                  zactorlod_vec target, double interval)
{
    zactorlod_vec desired = toward(a->position, target, interval);
    for (size_t i = 0; i < city->world.actor_capacity; ++i) {
        const zactorlod_actor *other = &city->world.actors[i];
        if (!other->id || other == a) continue;
        zactorlod_vec away = lod_sub(a->position, other->position);
        double square = lod_dot(away, away);
        if (square > 0 && square < 1.44)
            desired = lod_add(desired, lod_scale(away, 1.2 / sqrt(square) - 1));
    }
    double speed = sqrt(lod_dot(desired, desired));
    return speed > LOD_SPEED ? lod_scale(desired, LOD_SPEED / speed) : desired;
}

static void seek(zactorlod *city, zactorlod_actor *a, const zactorlod_input *input,
                 unsigned stride)
{
    lod_schedule s = lod_get_schedule(city, a->home, a->archetype, input->minute);
    a->activity = s.activity;
    a->district = s.district;
    a->phase = s.phase;
    bool hero = a->tier == ZACTORLOD_HERO;
    if (!hero && city->tick % stride != a->id % stride) return;
    uint64_t first = city->world.ledger[a->home].cohort[a->archetype].first_id;
    uint32_t count = city->world.districts[a->home].population[a->archetype];
    zactorlod_vec target = lod_lane(s, a->archetype, (uint32_t)(a->id - first), count);
    if (hero) {
        target = hero_target(a, input, target);
        a->preferred = toward(a->position, target, input->dt);
    } else {
        a->preferred = mid_velocity(city, a, target, input->dt * stride);
    }
}

static zcrowdsim_agent crowd_agent(const zactorlod_actor *a)
{
    return (zcrowdsim_agent){
        .position = {a->position.x, a->position.y},
        .velocity = {a->velocity.x, a->velocity.y},
        .preferred = {a->preferred.x, a->preferred.y},
        .radius = LOD_RADIUS, .max_speed = LOD_SPEED
    };
}

static bool steer(const zactorlod *city, const zactorlod_input *input)
{
    if (!city->frame.hero) return true;
    const zactorlod_world *w = &city->world;
    zcrowdsim_workspace work = {w->next, w->actor_capacity, w->planes, w->plane_capacity};
    zcrowdsim_config cfg = {input->dt, 1.25, 5};
    zcrowdsim_stats stats;
    return zcrowdsim_run(w->crowd, city->frame.hero, input->walls, input->wall_count,
                         cfg, 1, work, &stats);
}

static bool motion_clear(const zactorlod *city, const zactorlod_input *input,
                          size_t slot, zactorlod_vec velocity)
{
    const zactorlod_actor *a = &city->world.actors[slot];
    zactorlod_vec movement = lod_scale(velocity, input->dt);
    const double separation = 2 * LOD_RADIUS;
    const double range = separation + 2 * LOD_SPEED * input->dt;
    if (!wall_clear(input, a->position, lod_add(a->position, movement))) return false;
    for (size_t j = 0; j < city->world.actor_capacity; ++j) {
        const zactorlod_actor *b = &city->world.actors[j];
        if (!b->id || j == slot) continue;
        zactorlod_vec delta = lod_sub(a->position, b->position);
        if (lod_dot(delta, delta) >= range * range) continue;
        zactorlod_vec relative = movement;
        if (j < slot) relative = lod_sub(movement, lod_scale(b->velocity, input->dt));
        if (segment_point2((zactorlod_vec){0}, delta, lod_add(delta, relative)) <
            separation * separation - 1e-12) return false;
    }
    return true;
}

static void integrate(zactorlod *city, const zactorlod_input *input, bool solved)
{
    zactorlod_actor *actors = city->world.actors;
    size_t hero = 0;
    for (size_t i = 0; i < city->world.actor_capacity; ++i) {
        zactorlod_actor *a = &actors[i];
        if (!a->id) continue;
        zactorlod_vec velocity = a->preferred;
        if (a->tier == ZACTORLOD_HERO) {
            zcrowdsim_vec v = city->world.crowd[hero++].velocity;
            velocity = solved ? (zactorlod_vec){v.x, v.y, velocity.z} : (zactorlod_vec){0};
            double speed = sqrt(lod_dot(velocity, velocity));
            if (speed > LOD_SPEED) velocity = lod_scale(velocity, LOD_SPEED / speed);
        }
        a->velocity = motion_clear(city, input, i, velocity) ? velocity : (zactorlod_vec){0};
    }
}

static void publish_positions(zactorlod *city, double dt)
{
    zactorlod_actor *actors = city->world.actors;
    for (size_t i = 0; i < city->world.actor_capacity; ++i) {
        zactorlod_actor *a = &actors[i];
        if (!a->id) continue;
        if (a->tier == ZACTORLOD_HERO) {
            for (size_t j = i + 1; j < city->world.actor_capacity; ++j) {
                const zactorlod_actor *b = &actors[j];
                if (!b->id || b->tier != ZACTORLOD_HERO) continue;
                zactorlod_vec start = lod_sub(a->position, b->position);
                zactorlod_vec end = lod_add(start, lod_scale(lod_sub(a->velocity, b->velocity), dt));
                double d = sqrt(segment_point2((zactorlod_vec){0}, start, end));
                city->frame.min_hero_clearance = fmin(city->frame.min_hero_clearance,
                                                       d - 2 * LOD_RADIUS);
            }
        }
        a->position = lod_add(a->position, lod_scale(a->velocity, dt));
        double speed2 = lod_dot(a->velocity, a->velocity);
        if (speed2 > 1e-12) a->heading = lod_scale(a->velocity, 1 / sqrt(speed2));
    }
}

void lod_move(zactorlod *city, const zactorlod_input *input, unsigned stride)
{
    size_t hero = 0;
    for (size_t i = 0; i < city->world.actor_capacity; ++i) {
        zactorlod_actor *a = &city->world.actors[i];
        if (!a->id) continue;
        seek(city, a, input, stride);
        if (a->tier == ZACTORLOD_HERO) city->world.crowd[hero++] = crowd_agent(a);
    }
    integrate(city, input, steer(city, input));
    publish_positions(city, input->dt);
}
