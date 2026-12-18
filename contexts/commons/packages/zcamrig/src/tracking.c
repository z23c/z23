/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#define CAM_TAU 6.2831853071795864769

/* Solve x'' + 2 rate x' + rate^2 (x - goal) = 0 for a linear goal. */
static void spring(double *x, double *velocity, double goal, double travel,
                   double rate, double dt)
{
    if (dt >= 64.0 / rate) {
        *velocity = travel / dt;
        *x = goal - *velocity * (2 / rate);
        return;
    }
    double step = rate * dt;
    double gap = (*x - goal) + travel;
    double decay = exp(-step);
    double progress = -expm1(-step);
    double tangent = *velocity + rate * gap;
    *x += -gap * progress + (tangent * decay) * dt;
    *velocity = (*velocity - tangent * step) * decay;
    if (travel == 0) return;

    /* The series avoids cancellation in the response to goal movement. */
    double pos_weight, vel_weight;
    if (step < 0.001) {
        pos_weight = step * step * (1.0/6 - step/12 + step*step/40);
        vel_weight = rate * step * (0.5 - step/3 + step*step/8);
    } else {
        double response = progress - step * decay;
        pos_weight = progress - 2 * response / step;
        vel_weight = response / dt;
    }
    *x += travel * pos_weight;
    *velocity += travel * vel_weight;
}

static cam_vec chase_lag(struct zcamrig_state *s, const struct zcamrig_config *c,
                         cam_vec eye, double dt, bool active)
{
    cam_vec travel = cam_add(eye, cam_scale(s->previous_eye, -1));
    s->previous_eye = eye;
    if (!active) {
        s->chase_eye = eye;
        s->chase_velocity = (cam_vec){0};
        return (cam_vec){0};
    }
    spring(&s->chase_eye.x, &s->chase_velocity.x, eye.x, travel.x, c->chase_rate, dt);
    spring(&s->chase_eye.y, &s->chase_velocity.y, eye.y, travel.y, c->chase_rate, dt);
    spring(&s->chase_eye.z, &s->chase_velocity.z, eye.z, travel.z, c->chase_rate, dt);
    cam_vec lag = cam_add(s->chase_eye, cam_scale(eye, -1));
    double length = cam_length(lag);
    double limit = 0.5 * c->desired_arm;
    if (length <= limit) return lag;
    return cam_scale(lag, limit / length);
}

static void angles(const struct zcamrig_input *in, bool chase, double speed,
                   double *yaw, double *pitch)
{
    *yaw = remainder(in->yaw, CAM_TAU);
    *pitch = cam_clamp(in->pitch, -ZCAMRIG_PITCH_LIMIT, ZCAMRIG_PITCH_LIMIT);
    if (!chase || speed < 0.01) return;
    double flat = hypot(in->velocity.x, in->velocity.z);
    if (flat >= 0.01) *yaw = atan2(in->velocity.x, -(double)in->velocity.z);
    *pitch += atan2(in->velocity.y, flat);
}

static void track_angles(struct zcamrig_state *s, const struct zcamrig_config *c,
                         double yaw, double pitch, double dt, bool snap, bool chase)
{
    double lo = fmax(c->min_pitch, -ZCAMRIG_PITCH_LIMIT);
    double hi = fmin(c->max_pitch, ZCAMRIG_PITCH_LIMIT);
    pitch = cam_clamp(pitch, lo, hi);
    if (snap) {
        s->yaw = yaw;
        s->pitch = pitch;
        s->yaw_velocity = 0;
        s->pitch_velocity = 0;
        return;
    }

    double rate = chase ? c->chase_rate : c->angular_rate;
    double goal = s->yaw + remainder(yaw - s->yaw, CAM_TAU);
    spring(&s->yaw, &s->yaw_velocity, goal, 0, rate, dt);
    s->yaw = remainder(s->yaw, CAM_TAU);
    spring(&s->pitch, &s->pitch_velocity, pitch, 0, rate, dt);
    double bounded = cam_clamp(s->pitch, lo, hi);
    if (bounded != s->pitch) s->pitch_velocity = 0;
    s->pitch = bounded;
}

static void track_framing(struct zcamrig_state *s, const struct zcamrig_config *c,
                          bool arm, bool chase, double speed, double dt, bool snap)
{
    double blend = arm;
    double fov = (double)c->base_fov;
    if (chase) {
        double fraction = fmin(1, speed / c->chase_full_speed);
        fov += ((double)c->chase_fov - c->base_fov) * fraction;
    }
    s->blend += (blend - s->blend) * (snap ? 1 : cam_ease(c->blend_rate, dt));
    if (fabs(blend - s->blend) < 1e-8) s->blend = blend;
    s->fov = snap ? fov : s->fov + (fov - s->fov) * cam_ease(c->fov_rate, dt);
}

static cam_vec look_ahead(const struct zcamrig_config *c, cam_vec velocity,
                          double speed, double blend)
{
    if (speed == 0) return (cam_vec){0};
    double distance = fmin(c->max_look_ahead, speed * c->look_ahead_seconds);
    return cam_scale(velocity, blend * distance / speed);
}

static void lead_angles(const struct zcamrig_config *c, cam_vec lead,
                        double *yaw, double *pitch)
{
    /* Tilt the viewing ray toward the lead while retaining forward framing. */
    double sy = sin(*yaw), cy = cos(*yaw);
    double along = lead.x * sy - lead.z * cy;
    double across = lead.x * cy + lead.z * sy;
    double length = c->desired_arm;
    *yaw += atan2(across, length + fmax(0, along));
    *pitch += atan2(lead.y, length + fabs(along));
}

void cam_track(struct zcamrig_state *s, const struct zcamrig_config *c,
               const struct zcamrig_input *in, double dt, bool snap,
               struct zcamrig_pose *pose, cam_vec *offset)
{
    bool chase = in->mode == ZCAMRIG_VEHICLE_CHASE;
    bool arm = chase || in->mode == ZCAMRIG_THIRD_PERSON_ORBIT;
    cam_vec velocity = cam_widen(in->velocity);
    double speed = cam_length(velocity);
    track_framing(s, c, arm, chase, speed, dt, snap);

    cam_vec lead = look_ahead(c, velocity, speed, s->blend);
    double yaw, pitch;
    angles(in, chase, speed, &yaw, &pitch);
    lead_angles(c, lead, &yaw, &pitch);
    track_angles(s, c, yaw, pitch, dt, snap, chase);
    cam_orientation(s->yaw, s->pitch, pose);
    pose->look_ahead = lead;
    pose->fov = s->fov;

    cam_vec lag = chase_lag(s, c, cam_widen(in->eye), dt, chase && !snap);
    cam_vec boom = cam_add(cam_scale(pose->forward, -c->desired_arm),
                          cam_scale(pose->right, c->shoulder_offset));
    *offset = cam_scale(cam_add(boom, lag), s->blend);
    if (in->mode != ZCAMRIG_CINEMATIC_CUT)
        offset->y += (1 - s->blend) * in->head_bob;
}
