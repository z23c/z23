/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
/* Reciprocal collision-cone half-planes for local crowd avoidance. */
#include "znav/znav.h"
#include "znav_internal.h"
#include "orca_lp.h"

/* Planned clearance, so that overlap projection is rarely needed. */
#define ZNAVI_MARGIN 1.05

struct znavi_near {
    size_t index[ZNAVI_ORCA_NEAREST];
    double gap[ZNAVI_ORCA_NEAREST];
    size_t count;
};

struct znavi_cone {
    struct znav_vec2 offset;   /* other centre minus own centre */
    struct znav_vec2 closing;  /* own velocity minus other velocity */
    double radius;             /* combined */
    double horizon;
    double dt;
};

/* Keeps the nearest entries in ascending order; ties keep the lower index. */
static void znavi_near_add(struct znavi_near *near, size_t index, double gap)
{
    size_t at = near->count;
    if (at == ZNAVI_ORCA_NEAREST) {
        if (!(gap < near->gap[at - 1]))
            return;
        at--;
    } else {
        near->count++;
    }
    while (at > 0 && near->gap[at - 1] > gap) {
        near->gap[at] = near->gap[at - 1];
        near->index[at] = near->index[at - 1];
        at--;
    }
    near->gap[at] = gap;
    near->index[at] = index;
}

/* Direction of the boundary and the smallest velocity change to reach it,
 * for a pair that does not overlap yet. */
static struct znav_vec2 znavi_cone_apart(const struct znavi_cone *c,
                                         struct znav_vec2 *direction)
{
    struct znav_vec2 p = c->offset;
    double inverse = 1.0 / c->horizon;
    struct znav_vec2 w = {c->closing.x - p.x * inverse,
                          c->closing.y - p.y * inverse};
    double distance_sq = p.x * p.x + p.y * p.y;
    double dot = w.x * p.x + w.y * p.y;
    double length = hypot(w.x, w.y);
    double along;
    if (dot < 0.0 && dot * dot > c->radius * c->radius * length * length &&
        length > 0.0) {
        double push = c->radius * inverse - length;
        *direction = (struct znav_vec2){w.y / length, -w.x / length};
        return (struct znav_vec2){w.x / length * push, w.y / length * push};
    }
    {
        double leg = sqrt(distance_sq - c->radius * c->radius);
        /* A dead-centre approach picks the same side for both agents. */
        if (p.x * w.y - p.y * w.x > 0.0) {
            direction->x = (p.x * leg - p.y * c->radius) / distance_sq;
            direction->y = (p.x * c->radius + p.y * leg) / distance_sq;
        } else {
            direction->x = -(p.x * leg + p.y * c->radius) / distance_sq;
            direction->y = -(-p.x * c->radius + p.y * leg) / distance_sq;
        }
    }
    along = c->closing.x * direction->x + c->closing.y * direction->y;
    return (struct znav_vec2){along * direction->x - c->closing.x,
                              along * direction->y - c->closing.y};
}

/* Already touching: separate within one time step. */
static struct znav_vec2 znavi_cone_overlap(const struct znavi_cone *c,
                                           struct znav_vec2 *direction)
{
    double inverse = 1.0 / c->dt;
    struct znav_vec2 w = {c->closing.x - c->offset.x * inverse,
                          c->closing.y - c->offset.y * inverse};
    double length = hypot(w.x, w.y);
    struct znav_vec2 unit = {1.0, 0.0};
    double push;
    if (length > 0.0)
        unit = (struct znav_vec2){w.x / length, w.y / length};
    push = c->radius * inverse - length;
    *direction = (struct znav_vec2){unit.y, -unit.x};
    return (struct znav_vec2){unit.x * push, unit.y * push};
}

/* share is this agent's part of the correction: half against an agent,
 * all of it against a fixed obstacle. */
static struct znavi_line znavi_cone_line(const struct znavi_cone *c,
                                         struct znav_vec2 velocity,
                                         double share)
{
    struct znavi_line line;
    double distance_sq = c->offset.x * c->offset.x +
                         c->offset.y * c->offset.y;
    struct znav_vec2 change = distance_sq > c->radius * c->radius
        ? znavi_cone_apart(c, &line.direction)
        : znavi_cone_overlap(c, &line.direction);
    line.point.x = velocity.x + share * change.x;
    line.point.y = velocity.y + share * change.y;
    return line;
}

static size_t znavi_obstacle_lines(const struct znav_agent *self,
                                   const struct znav_obstacle *obstacles,
                                   size_t count,
                                   const struct znav_crowd_config *config,
                                   struct znavi_line *lines)
{
    struct znavi_near near = {.count = 0};
    size_t i;
    for (i = 0; i < count; i++) {
        double gap = znav_distance(self->position, obstacles[i].center) -
                     obstacles[i].radius;
        if (gap <= config->neighbor_distance)
            znavi_near_add(&near, i, gap);
    }
    for (i = 0; i < near.count; i++) {
        const struct znav_obstacle *o = &obstacles[near.index[i]];
        struct znavi_cone cone = {
            {o->center.x - self->position.x, o->center.y - self->position.y},
            self->velocity, ZNAVI_MARGIN * (self->radius + o->radius),
            config->time_horizon,
            config->dt};
        lines[i] = znavi_cone_line(&cone, self->velocity, 1.0);
    }
    return near.count;
}

static size_t znavi_agent_lines(const struct znav_agent *agents, size_t count,
                                size_t self,
                                const struct znav_crowd_config *config,
                                struct znavi_line *lines)
{
    const struct znav_agent *me = &agents[self];
    struct znavi_near near = {.count = 0};
    size_t i;
    for (i = 0; i < count; i++) {
        double distance = znav_distance(me->position, agents[i].position);
        if (i != self && distance <= config->neighbor_distance)
            znavi_near_add(&near, i, distance);
    }
    for (i = 0; i < near.count; i++) {
        const struct znav_agent *other = &agents[near.index[i]];
        struct znavi_cone cone = {
            {other->position.x - me->position.x,
             other->position.y - me->position.y},
            {me->velocity.x - other->velocity.x,
             me->velocity.y - other->velocity.y},
            ZNAVI_MARGIN * (me->radius + other->radius), config->time_horizon,
            config->dt};
        /* Coincident centres: opposite pushes chosen by index order. */
        if (cone.offset.x == 0.0 && cone.offset.y == 0.0)
            cone.offset.x = self < near.index[i] ? 1.0e-6 : -1.0e-6;
        lines[i] = znavi_cone_line(&cone, me->velocity, 0.5);
    }
    return near.count;
}

/* Turns a velocity clockwise, the side every agent passes on. */
static struct znav_vec2 znavi_turn(struct znav_vec2 v, double cosine,
                                   double sine)
{
    return (struct znav_vec2){v.x * cosine + v.y * sine,
                              v.y * cosine - v.x * sine};
}

static struct znav_vec2 znavi_orca_velocity(
    const struct znav_agent *agents, size_t count, size_t self,
    const struct znav_obstacle *obstacles, size_t obstacle_count,
    const struct znav_crowd_config *config)
{
    struct znavi_line lines[ZNAVI_ORCA_LINES];
    struct znav_vec2 preferred = agents[self].preferred_velocity;
    struct znav_vec2 wanted = preferred;
    struct znav_vec2 result;
    double speed = agents[self].max_speed;
    size_t hard = znavi_obstacle_lines(&agents[self], obstacles,
                                       obstacle_count, config, lines);
    size_t total = hard + znavi_agent_lines(agents, count, self, config,
                                            lines + hard);
    /* Fifteen degrees breaks head-on and ring symmetry. */
    if (znavi_orca_violates(lines, total, wanted))
        wanted = znavi_turn(preferred, 0.96592582628906829,
                            0.25881904510252076);
    result = znavi_orca_solve(lines, total, hard, speed, wanted);
    /* Nearly stopped beside an obstacle: lean thirty degrees to clear it. */
    if (hard > 0 &&
        hypot(result.x, result.y) < 0.3 * hypot(preferred.x, preferred.y))
        result = znavi_orca_solve(
            lines, total, hard, speed,
            znavi_turn(preferred, 0.86602540378443865, 0.5));
    return result;
}

bool znav_crowd_step_orca(struct znav_agent *agents, size_t agent_count,
                          const struct znav_obstacle *obstacles,
                          size_t obstacle_count,
                          const struct znav_crowd_config *config,
                          struct znav_agent *next)
{
    size_t i;
    if (agent_count > ZNAV_CROWD_MAX_AGENTS ||
        !znavi_crowd_inputs_valid(agents, agent_count, obstacles,
                                  obstacle_count, config, next))
        return false;
    for (i = 0; i < agent_count; i++) {
        struct znav_vec2 velocity = znavi_orca_velocity(
            agents, agent_count, i, obstacles, obstacle_count, config);
        znavi_integrate(&agents[i], velocity, config, &next[i]);
    }
    return znavi_crowd_commit(agents, agent_count, 128, obstacles, obstacle_count,
                              next);
}
