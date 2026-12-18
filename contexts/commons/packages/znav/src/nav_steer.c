/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
/* Velocity-obstacle sampling crowd step. */
#include "znav/znav.h"
#include "znav_internal.h"

static double znav_dot(struct znav_vec2 a, struct znav_vec2 b)
{
    return a.x * b.x + a.y * b.y;
}

static double znav_collision_time(struct znav_vec2 a_pos,
                                  struct znav_vec2 a_vel,
                                  struct znav_vec2 b_pos,
                                  struct znav_vec2 b_vel, double radius,
                                  double horizon)
{
    struct znav_vec2 p = {a_pos.x - b_pos.x, a_pos.y - b_pos.y};
    struct znav_vec2 v = {a_vel.x - b_vel.x, a_vel.y - b_vel.y};
    double c = znav_dot(p, p) - radius * radius;
    double a = znav_dot(v, v);
    double b = znav_dot(p, v);
    double discriminant;
    double time;
    if (c <= 0.0)
        return 0.0;
    if (!(a > 0.0) || !isfinite(a) || b >= 0.0 || !isfinite(b))
        return INFINITY;
    discriminant = b * b - a * c;
    if (!isfinite(discriminant) || discriminant < 0.0)
        return INFINITY;
    time = (-b - sqrt(discriminant)) / a;
    if (time >= 0.0 && time <= horizon)
        return time;
    return INFINITY;
}

static double znav_time_penalty(double time, double horizon, double weight)
{
    if (!isfinite(time))
        return 0.0;
    return weight * (horizon - time + 1.0) / (time + 0.05);
}

static double znav_neighbor_score(const struct znav_agent *agents, size_t count,
                                  size_t self, struct znav_vec2 candidate,
                                  const struct znav_crowd_config *config)
{
    double score = 0.0;
    size_t i;
    for (i = 0; i < count; i++) {
        double radius;
        double time;
        if (i == self)
            continue;
        if (znav_distance(agents[self].position, agents[i].position) >
            config->neighbor_distance)
            continue;
        radius = agents[self].radius + agents[i].radius;
        time = znav_collision_time(agents[self].position, candidate,
                                   agents[i].position, agents[i].velocity,
                                   radius, config->time_horizon);
        score += znav_time_penalty(time, config->time_horizon, 2.0);
    }
    return score;
}

static double znav_obstacle_score(const struct znav_agent *agent,
                                  const struct znav_obstacle *obstacles,
                                  size_t count, struct znav_vec2 candidate,
                                  const struct znav_crowd_config *config)
{
    double score = 0.0;
    size_t i;
    for (i = 0; i < count; i++) {
        struct znav_vec2 zero = {0.0, 0.0};
        double time = znav_collision_time(agent->position, candidate,
                                          obstacles[i].center, zero,
                                          agent->radius + obstacles[i].radius,
                                          config->time_horizon);
        score += znav_time_penalty(time, config->time_horizon, 4.0);
    }
    return score;
}

static struct znav_vec2 znav_candidate(const struct znav_agent *agent,
                                       struct znav_vec2 desired, size_t index)
{
    static const double pi = 3.14159265358979323846;
    struct znav_vec2 result;
    size_t direction;
    double angle;
    double speed;
    if (index == 0)
        return znavi_cap_velocity(desired, agent->max_speed);
    if (index == 1)
        return znavi_cap_velocity(agent->velocity, agent->max_speed);
    if (index == 2)
        return (struct znav_vec2){0.0, 0.0};
    direction = (index - 3) % 16;
    speed = index < 19 ? agent->max_speed : agent->max_speed * 0.5;
    angle = 2.0 * pi * (double)direction / 16.0;
    result.x = cos(angle) * speed;
    result.y = sin(angle) * speed;
    return result;
}

static double znav_candidate_score(const struct znav_agent *agents,
                                   size_t count, size_t self,
                                   const struct znav_obstacle *obstacles,
                                   size_t obstacle_count,
                                   const struct znav_crowd_config *config,
                                   struct znav_vec2 desired,
                                   struct znav_vec2 candidate)
{
    double score = znav_distance(candidate, desired);
    score += 0.1 * znav_distance(candidate, agents[self].velocity);
    score += znav_neighbor_score(agents, count, self, candidate, config);
    score += znav_obstacle_score(&agents[self], obstacles, obstacle_count,
                                 candidate, config);
    return score;
}

static struct znav_vec2 znav_choose_velocity(const struct znav_agent *agents,
                                             size_t count, size_t self,
                                             const struct znav_obstacle *obstacles,
                                             size_t obstacle_count,
                                             const struct znav_crowd_config *config)
{
    struct znav_vec2 separation = znavi_separation(agents, count, self, config);
    struct znav_vec2 desired = agents[self].preferred_velocity;
    struct znav_vec2 best = {0.0, 0.0};
    double best_score = INFINITY;
    size_t i;
    desired.x += separation.x;
    desired.y += separation.y;
    for (i = 0; i < 35; i++) {
        struct znav_vec2 candidate = znav_candidate(&agents[self], desired, i);
        double score = znav_candidate_score(agents, count, self, obstacles,
                                            obstacle_count, config, desired,
                                            candidate);
        if (score < best_score) {
            best_score = score;
            best = candidate;
        }
    }
    return best;
}


bool znav_crowd_step(struct znav_agent *agents, size_t agent_count,
                     const struct znav_obstacle *obstacles,
                     size_t obstacle_count,
                     const struct znav_crowd_config *config,
                     struct znav_agent *next)
{
    size_t i;
    if (!znavi_crowd_inputs_valid(agents, agent_count, obstacles,
                                  obstacle_count, config, next))
        return false;
    for (i = 0; i < agent_count; i++) {
        struct znav_vec2 velocity = znav_choose_velocity(
            agents, agent_count, i, obstacles, obstacle_count, config);
        znavi_integrate(&agents[i], velocity, config, &next[i]);
    }
    return znavi_crowd_commit(agents, agent_count, 16, obstacles, obstacle_count,
                              next);
}
