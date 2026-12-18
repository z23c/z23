/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <math.h>

bool zsb_between(double value, double low, double high)
{
    return value >= low && value <= high;
}

bool zsb_vec_valid(zsb_vec v, double limit)
{
    return zsb_between(v.x, -limit, limit) && zsb_between(v.y, -limit, limit)
        && zsb_between(v.z, -limit, limit);
}

bool zsb_unit(zsb_vec v)
{
    return fabs(zsb_dot(v, v) - 1.0) <= 1e-12;
}

bool zsb_pose_valid(struct zsb_pose pose, double limit)
{
    return zsb_vec_valid(pose.position, limit) && zcontract_si_quat_unit(pose.orientation);
}

zsb_vec zsb_add(zsb_vec a, zsb_vec b)
{
    return (zsb_vec){a.x + b.x, a.y + b.y, a.z + b.z};
}

zsb_vec zsb_sub(zsb_vec a, zsb_vec b)
{
    return zsb_add(a, zsb_scale(b, -1.0));
}

zsb_vec zsb_scale(zsb_vec v, double scale)
{
    return (zsb_vec){v.x * scale, v.y * scale, v.z * scale};
}

double zsb_dot(zsb_vec a, zsb_vec b)
{
    return a.x * b.x + a.y * b.y + a.z * b.z;
}

double zsb_length(zsb_vec v)
{
    return sqrt(zsb_dot(v, v));
}

static zsb_vec cross(zsb_vec a, zsb_vec b)
{
    return (zsb_vec){a.y * b.z - a.z * b.y, a.z * b.x - a.x * b.z,
                     a.x * b.y - a.y * b.x};
}

static zsb_quat normalized(zsb_quat q)
{
    double length = sqrt(q.w * q.w + q.x * q.x + q.y * q.y + q.z * q.z);
    return (zsb_quat){q.w / length, q.x / length, q.y / length, q.z / length};
}

zsb_quat zsb_turn(zsb_vec axis, double angle)
{
    double sine = sin(angle * 0.5);
    return (zsb_quat){cos(angle * 0.5), axis.x * sine, axis.y * sine, axis.z * sine};
}

zsb_quat zsb_mul(zsb_quat a, zsb_quat b)
{
    return (zsb_quat){
        a.w * b.w - a.x * b.x - a.y * b.y - a.z * b.z,
        a.w * b.x + a.x * b.w + a.y * b.z - a.z * b.y,
        a.w * b.y - a.x * b.z + a.y * b.w + a.z * b.x,
        a.w * b.z + a.x * b.y - a.y * b.x + a.z * b.w
    };
}

zsb_vec zsb_rotate(zsb_quat q, zsb_vec v)
{
    zsb_vec axis = {q.x, q.y, q.z};
    zsb_vec twice = zsb_scale(cross(axis, v), 2.0);
    return zsb_add(v, zsb_add(zsb_scale(twice, q.w), cross(axis, twice)));
}

zsb_quat zsb_nlerp(zsb_quat p, zsb_quat q, double t)
{
    double dot = p.w * q.w + p.x * q.x + p.y * q.y + p.z * q.z;
    double k = dot < 0.0 ? -t : t;
    return normalized((zsb_quat){(1.0 - t) * p.w + k * q.w, (1.0 - t) * p.x + k * q.x,
                                 (1.0 - t) * p.y + k * q.y, (1.0 - t) * p.z + k * q.z});
}

struct zsb_pose zsb_lerp(struct zsb_pose a, struct zsb_pose b, double t)
{
    return (struct zsb_pose){
        zsb_add(a.position, zsb_scale(zsb_sub(b.position, a.position), t)),
        zsb_nlerp(a.orientation, b.orientation, t)
    };
}

zsb_vec zsb_world_point(const struct zsb_motion *motion, zsb_vec point)
{
    if (motion->air)
        point = zcontract_enu_to_yup_vec3(point);
    return zsb_add(motion->parent.position, zsb_rotate(motion->parent.orientation, point));
}

struct zsb_pose zsb_world_pose(const struct zsb_motion *motion, struct zsb_pose local)
{
    if (motion->air)
        local.orientation = zcontract_enu_to_yup_quat(local.orientation);
    return (struct zsb_pose){
        zsb_world_point(motion, local.position),
        normalized(zsb_mul(motion->parent.orientation, local.orientation))
    };
}

struct zsb_pose zsb_seat_root(const struct zsb_definition *def,
                              const struct zsb_motion *motion, double hip_height)
{
    zsb_vec front = def->backrest_normal;
    if (motion->air)
        front = zcontract_enu_to_yup_vec3(front);
    double yaw = atan2(-front.x, -front.z);
    double pitch = atan2(front.y, hypot(front.x, front.z));
    zsb_quat local = zsb_mul(zsb_turn((zsb_vec){0, 1, 0}, yaw),
                             zsb_turn((zsb_vec){1, 0, 0}, pitch));
    zsb_quat world = normalized(zsb_mul(motion->parent.orientation, local));
    zsb_vec hip = zsb_world_point(motion, def->hip);
    return (struct zsb_pose){zsb_sub(hip, zsb_rotate(world, (zsb_vec){0, hip_height, 0})),
                             world};
}

double zsb_hip_height(const struct zsb_actor *actor)
{
    double legs = 0.52 * actor->limb_ratio;
    return actor->height_m * legs / (legs + 0.48 * actor->torso_ratio);
}
