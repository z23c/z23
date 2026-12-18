/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
/* Crowd input checks, motion limits, overlap projection and commit. */
#include "znav/znav.h"
#include "znav_internal.h"

static int znav_crowd_config_valid(const struct znav_crowd_config *config)
{
    if (!config || !isfinite(config->dt) || !isfinite(config->max_accel) ||
        !isfinite(config->neighbor_distance) ||
        !isfinite(config->time_horizon) || !isfinite(config->separation))
        return 0;
    return config->dt > 0.0 && config->max_accel > 0.0 &&
           config->neighbor_distance > 0.0 && config->time_horizon > 0.0 &&
           config->separation >= 0.0;
}

static int znav_agent_valid(const struct znav_agent *agent)
{
    if (!agent || !znav_finite_vec(&agent->position) ||
        !znav_finite_vec(&agent->velocity) ||
        !znav_finite_vec(&agent->preferred_velocity))
        return 0;
    return isfinite(agent->radius) && isfinite(agent->max_speed) &&
           agent->radius > 0.0 && agent->max_speed > 0.0;
}

static int znav_crowd_valid(const struct znav_agent *agents, size_t count,
                            const struct znav_obstacle *obstacles,
                            size_t obstacle_count,
                            const struct znav_agent *next)
{
    size_t i;
    if (!agents || count == 0 || !next || next == agents ||
        (obstacle_count > 0 && !obstacles))
        return 0;
    for (i = 0; i < count; i++) {
        if (!znav_agent_valid(&agents[i]))
            return 0;
    }
    for (i = 0; i < obstacle_count; i++) {
        if (!znav_finite_vec(&obstacles[i].center) ||
            !isfinite(obstacles[i].radius) || obstacles[i].radius <= 0.0)
            return 0;
    }
    return 1;
}

struct znav_vec2 znavi_separation(const struct znav_agent *agents,
                                        size_t count, size_t self,
                                        const struct znav_crowd_config *config)
{
    struct znav_vec2 result = {0.0, 0.0};
    size_t i;
    for (i = 0; i < count; i++) {
        struct znav_vec2 delta;
        double distance;
        double combined;
        double push;
        if (i == self)
            continue;
        delta.x = agents[self].position.x - agents[i].position.x;
        delta.y = agents[self].position.y - agents[i].position.y;
        distance = hypot(delta.x, delta.y);
        combined = agents[self].radius + agents[i].radius;
        if (!(distance < combined) || distance == 0.0)
            continue;
        push = 0.5 * config->separation * (combined - distance) / distance;
        result.x += delta.x * push;
        result.y += delta.y * push;
    }
    return result;
}

struct znav_vec2 znavi_cap_velocity(struct znav_vec2 velocity,
                                          double maximum)
{
    double speed = hypot(velocity.x, velocity.y);
    if (isfinite(speed) && speed > maximum) {
        velocity.x *= maximum / speed;
        velocity.y *= maximum / speed;
    }
    return velocity;
}

static struct znav_vec2 znav_limit_accel(struct znav_vec2 velocity,
                                         struct znav_vec2 target,
                                         double maximum)
{
    struct znav_vec2 delta = {target.x - velocity.x, target.y - velocity.y};
    double length = hypot(delta.x, delta.y);
    if (length > maximum && length > 0.0) {
        delta.x *= maximum / length;
        delta.y *= maximum / length;
    }
    velocity.x += delta.x;
    velocity.y += delta.y;
    return velocity;
}

static void znav_project_pair(struct znav_agent *a, struct znav_agent *b,
                              size_t a_index, size_t b_index)
{
    struct znav_vec2 delta = {a->position.x - b->position.x,
                              a->position.y - b->position.y};
    double distance = hypot(delta.x, delta.y);
    double combined = a->radius + b->radius;
    double overlap = combined - distance;
    if (!(overlap > 0.0))
        return;
    if (distance == 0.0) {
        double angle = 2.0 * 3.14159265358979323846 *
                       (double)((a_index + b_index) % 16) / 16.0;
        delta.x = cos(angle);
        delta.y = sin(angle);
        distance = 1.0;
    }
    a->position.x += delta.x * (0.5 * overlap / distance);
    a->position.y += delta.y * (0.5 * overlap / distance);
    b->position.x -= delta.x * (0.5 * overlap / distance);
    b->position.y -= delta.y * (0.5 * overlap / distance);
}

static void znav_project_agents(struct znav_agent *agents, size_t count)
{
    size_t i;
    size_t j;
    for (i = 0; i < count; i++) {
        for (j = i + 1; j < count; j++)
            znav_project_pair(&agents[i], &agents[j], i, j);
    }
}

static void znav_project_obstacles(struct znav_agent *agents, size_t count,
                                   const struct znav_obstacle *obstacles,
                                   size_t obstacle_count)
{
    size_t i;
    size_t j;
    for (i = 0; i < count; i++) {
        for (j = 0; j < obstacle_count; j++) {
            struct znav_vec2 delta = {
                agents[i].position.x - obstacles[j].center.x,
                agents[i].position.y - obstacles[j].center.y};
            double distance = hypot(delta.x, delta.y);
            double combined = agents[i].radius + obstacles[j].radius;
            if (!(distance < combined))
                continue;
            if (distance == 0.0) {
                delta.x = 1.0;
                delta.y = 0.0;
                distance = 1.0;
            }
            agents[i].position.x = obstacles[j].center.x + delta.x * combined / distance;
            agents[i].position.y = obstacles[j].center.y + delta.y * combined / distance;
        }
    }
}

static int znav_obstacles_clear(const struct znav_agent *agents, size_t count,
                                const struct znav_obstacle *obstacles,
                                size_t obstacle_count)
{
    size_t i;
    size_t j;
    for (i = 0; i < count; i++) {
        for (j = 0; j < obstacle_count; j++) {
            double combined = agents[i].radius + obstacles[j].radius;
            if (!(znav_distance(agents[i].position, obstacles[j].center) >=
                  combined - 1.0e-5))
                return 0;
        }
    }
    return 1;
}

static int znav_agents_separated(const struct znav_agent *agents, size_t count)
{
    size_t i;
    size_t j;
    for (i = 0; i < count; i++) {
        for (j = i + 1; j < count; j++) {
            double combined = agents[i].radius + agents[j].radius;
            if (!(znav_distance(agents[i].position, agents[j].position) >=
                  combined - 1.0e-5))
                return 0;
        }
    }
    return 1;
}

static int znav_next_valid(const struct znav_agent *agents, size_t count)
{
    size_t i;
    for (i = 0; i < count; i++) {
        if (!znav_agent_valid(&agents[i]))
            return 0;
    }
    return 1;
}

int znavi_crowd_inputs_valid(const struct znav_agent *agents, size_t count,
                             const struct znav_obstacle *obstacles,
                             size_t obstacle_count,
                             const struct znav_crowd_config *config,
                             const struct znav_agent *next)
{
    return znav_crowd_config_valid(config) &&
           znav_crowd_valid(agents, count, obstacles, obstacle_count, next);
}

void znavi_integrate(const struct znav_agent *agent, struct znav_vec2 target,
                     const struct znav_crowd_config *config,
                     struct znav_agent *next)
{
    *next = *agent;
    next->velocity = znav_limit_accel(agent->velocity, target,
                                      config->max_accel * config->dt);
    next->velocity = znavi_cap_velocity(next->velocity, agent->max_speed);
    next->position.x += next->velocity.x * config->dt;
    next->position.y += next->velocity.y * config->dt;
}

bool znavi_crowd_commit(struct znav_agent *agents, size_t count, int passes,
                        const struct znav_obstacle *obstacles,
                        size_t obstacle_count, struct znav_agent *next)
{
    size_t i;
    int pass;
    for (pass = 0; pass < passes; pass++) {
        znav_project_agents(next, count);
        znav_project_obstacles(next, count, obstacles, obstacle_count);
        if (pass > 0 && znav_agents_separated(next, count) &&
            znav_obstacles_clear(next, count, obstacles, obstacle_count))
            break;
    }
    if (!znav_next_valid(next, count) || !znav_agents_separated(next, count) ||
        !znav_obstacles_clear(next, count, obstacles, obstacle_count))
        return false;
    for (i = 0; i < count; i++)
        agents[i] = next[i];
    return true;
}
