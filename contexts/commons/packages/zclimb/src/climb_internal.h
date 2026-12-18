/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCLIMB_INTERNAL_H
#define ZCLIMB_INTERNAL_H

#include "zclimb/zclimb.h"
#include <math.h>

typedef struct zcol_vec3 climb_vec;

static inline climb_vec climb_add(climb_vec a, climb_vec b)
{
    return (climb_vec){a.x + b.x, a.y + b.y, a.z + b.z};
}

static inline climb_vec climb_sub(climb_vec a, climb_vec b)
{
    return (climb_vec){a.x - b.x, a.y - b.y, a.z - b.z};
}

static inline climb_vec climb_scale(climb_vec a, double k)
{
    return (climb_vec){a.x * k, a.y * k, a.z * k};
}

static inline double climb_dot(climb_vec a, climb_vec b)
{
    return (double)a.x * b.x + (double)a.y * b.y + (double)a.z * b.z;
}

static inline climb_vec climb_lerp(climb_vec a, climb_vec b, double t)
{
    return (climb_vec){
        a.x + ((double)b.x - a.x) * t,
        a.y + ((double)b.y - a.y) * t,
        a.z + ((double)b.z - a.z) * t
    };
}

static inline climb_vec climb_right(climb_vec normal)
{
    return (climb_vec){normal.z, 0, -normal.x};
}

bool climb_vector_valid(climb_vec v);
bool climb_world_valid(const struct zclimb_world *world);
bool climb_ladder_valid(const struct zclimb_ladder *ladder);
bool climb_ledge_valid(const struct zclimb_ledge *ledge);
bool climb_clear(const struct zclimb_world *world, const struct zclimb_state *s,
    climb_vec from, climb_vec to);
bool climb_path_clear(const struct zclimb_world *world,
    const struct zclimb_state *s, const climb_vec *path, unsigned count);
bool climb_support(const struct zclimb_world *world, float radius,
    climb_vec *bottom, float highest, float lowest);
bool climb_box_plan(const struct zclimb_world *w, struct zclimb_state *s,
    climb_vec forward);
bool climb_attach_plan(const struct zclimb_world *w, struct zclimb_state *s,
    climb_vec forward);
bool climb_ladder_exit(const struct zclimb_world *w, struct zclimb_state *s);
const struct zcol_aabb *climb_ledge_face(const struct zclimb_world *w,
    const struct zclimb_ledge *ledge);
climb_vec climb_hang(const struct zclimb_state *s, double along);
double climb_ledge_margin(const struct zclimb_state *s);
double climb_shimmy_stages(double span, double margin);
climb_vec climb_rung(const struct zclimb_ladder *ladder, double index);
struct zclimb_pose climb_pose(const struct zclimb_world *w, const struct zclimb_state *s);

#endif
