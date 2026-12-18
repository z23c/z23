/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
/* Private helpers shared between the translation units of this package. */
#ifndef ZNAV_INTERNAL_H
#define ZNAV_INTERNAL_H

#include "znav/znav.h"

#include <math.h>

static inline int znav_finite_vec(const struct znav_vec2 *v)
{
    return v && isfinite(v->x) && isfinite(v->y);
}

static inline double znav_distance(struct znav_vec2 a, struct znav_vec2 b)
{
    return hypot(a.x - b.x, a.y - b.y);
}

static inline double znav_weight(const struct znav_grid *grid, uint32_t cell)
{
    if (!grid->weights)
        return 1.0;
    return grid->weights[cell];
}

/* heap.c: caller-owned binary min-heap ordered by f, h, then node index. */
int znavi_work_valid(struct znav_workspace *work, size_t count);
void znavi_work_reset(struct znav_workspace *work, size_t count);
void znavi_heap_up(struct znav_workspace *work, size_t at);
void znavi_heap_down(struct znav_workspace *work, size_t at);
void znavi_heap_push(struct znav_workspace *work, uint32_t node);
uint32_t znavi_heap_pop(struct znav_workspace *work);

/* znav.c */
int znavi_grid_valid(const struct znav_grid *grid, size_t *count);

/* mesh_path.c */
int znavi_mesh_valid(const struct znav_mesh *mesh);

/* nav_funnel.c: receives each taut waypoint. vertex is the mesh vertex
 * index of a corner, or UINT32_MAX for the start and goal points. */
struct znavi_sink {
    enum znav_status (*emit)(struct znavi_sink *sink, struct znav_vec2 point,
                             uint32_t vertex);
};

/* Inputs must already be validated by the caller. */
enum znav_status znavi_funnel_run(const struct znav_mesh *mesh,
                                  const struct znav_vec2 *start,
                                  const struct znav_vec2 *goal,
                                  const uint32_t *polygons,
                                  const uint32_t *portal_ids,
                                  size_t portal_count,
                                  struct znavi_sink *sink);

/* crowd_project.c: shared crowd validation, motion limits and commit. */
int znavi_crowd_inputs_valid(const struct znav_agent *agents, size_t count,
                             const struct znav_obstacle *obstacles,
                             size_t obstacle_count,
                             const struct znav_crowd_config *config,
                             const struct znav_agent *next);
struct znav_vec2 znavi_cap_velocity(struct znav_vec2 velocity,
                                    double maximum);
struct znav_vec2 znavi_separation(const struct znav_agent *agents,
                                  size_t count, size_t self,
                                  const struct znav_crowd_config *config);
void znavi_integrate(const struct znav_agent *agent, struct znav_vec2 target,
                     const struct znav_crowd_config *config,
                     struct znav_agent *next);
bool znavi_crowd_commit(struct znav_agent *agents, size_t count, int passes,
                        const struct znav_obstacle *obstacles,
                        size_t obstacle_count, struct znav_agent *next);

#endif /* ZNAV_INTERNAL_H */
