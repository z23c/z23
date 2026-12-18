/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Acceptance scenarios shared by the test and the demo app. */
#ifndef ZCM_SCENARIOS_H
#define ZCM_SCENARIOS_H

#include "zcontactmotion/zcontactmotion.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#define ZCM_GOLDEN_DIGEST UINT64_C(0x4acc73504f523c99)
#define ZCM_DT (1.0 / 60.0)
#define ZCM_STAIR_Z0 2.0
#define ZCM_STAIR_TREAD 0.4
#define ZCM_STAIR_RISE 0.2
#define ZCM_STAIR_COUNT 5u
#define ZCM_LANDING_Z (ZCM_STAIR_Z0 + ZCM_STAIR_COUNT * ZCM_STAIR_TREAD + 1.0)
#define ZCM_LANDING_Y (ZCM_STAIR_COUNT * ZCM_STAIR_RISE)
#define ZCM_RAMP_DEG 20.0
#define ZCM_RAMP_DROP 0.03
#define ZCM_STAIR_SPEED 2.0
#define ZCM_PLATFORM_TOP 0.6
#define ZCM_RIDE_TICKS 120u
#define ZCM_SURFACES_STAIRS ((1u << ZCM_SURFACE_FLAT) | (1u << ZCM_SURFACE_STAIR) | \
                             (1u << ZCM_SURFACE_SLOPE))
#define ZCM_SURFACES_PLATFORM (1u << ZCM_SURFACE_PLATFORM)

struct zcm_metrics {
    double wall_displacement;
    double wall_speed;
    double wall_contact_speed;
    double wall_skate;
    double wall_locked;
    double stair_max_y;
    double stair_landing_lo;
    double stair_landing_hi;
    double stair_final_y;
    double stair_airborne;
    double stair_pelvis_step;
    double stair_foot_step;
    double stair_skate;
    double stair_surfaces_ok;
    double platform_carry_error;
    double platform_speed;
    double platform_skate;
    double platform_heading_error;
    double platform_surface_ok;
    double platform_vx_error;
    double platform_vz_error;
    double off_airborne;
    double off_landed;
    double upper_length_error;
    double lower_length_error;
    double grounded_reach_error;
    double planted_drift;
    unsigned limited_ticks;
    unsigned grounded_limited_ticks;
};

struct zcm_report {
    unsigned ticks;
    struct zcm_metrics m;
    bool ok;
    uint64_t digest;
};

struct zcm_check {
    const char *name;
    double value;
    double lo;
    double hi;
};

static uint64_t zcm_hash_u64(uint64_t h, uint64_t word)
{
    for (unsigned i = 0; i < 8; ++i)
        h = (h ^ (uint8_t)(word >> (8 * i))) * UINT64_C(1099511628211);
    return h;
}

static uint64_t zcm_hash_fixed(uint64_t h, double v)
{
    int64_t w = INT64_MAX;
    if (isfinite(v)) {
        double q = round(v * 1000000.0);
        if (q > 9.0e15)
            q = 9.0e15;
        if (q < -9.0e15)
            q = -9.0e15;
        w = (int64_t)q;
    }
    return zcm_hash_u64(h, (uint64_t)w);
}

static uint64_t zcm_hash_leg(uint64_t h, const zfootik_pose *leg)
{
    const double values[] = {
        leg->joint.x, leg->joint.y, leg->joint.z, leg->end.x, leg->end.y, leg->end.z,
        leg->upper.w, leg->upper.x, leg->upper.y, leg->upper.z,
        leg->lower.w, leg->lower.x, leg->lower.y, leg->lower.z
    };
    for (size_t i = 0; i < sizeof values / sizeof *values; ++i)
        h = zcm_hash_fixed(h, values[i]);
    return zcm_hash_u64(h, (unsigned)leg->limited | ((unsigned)leg->fallback << 1));
}

static uint64_t zcm_hash_tick(uint64_t h, const struct zcm_state *s)
{
    const struct zcm_contact *c = &s->contact;
    uint8_t flags;
    for (int i = 0; i < 3; ++i) {
        h = zcm_hash_fixed(h, s->body.position[i]);
        h = zcm_hash_fixed(h, s->body.velocity[i]);
    }
    h = zcm_hash_fixed(h, s->heading);
    h = zcm_hash_fixed(h, s->speed.value);
    h = zcm_hash_fixed(h, s->stride_phase);
    h = zcm_hash_fixed(h, c->ground_speed);
    h = zcm_hash_fixed(h, s->pelvis[1]);
    h = zcm_hash_fixed(h, s->pelvis_drop_m);
    for (int i = 0; i < 2; ++i) {
        uint8_t locked = c->foot[i].locked ? 1u : 0u;
        for (int k = 0; k < 3; ++k)
            h = zcm_hash_fixed(h, c->foot[i].target[k]);
        h = zcm_hash_fixed(h, c->foot[i].slip);
        h = (h ^ locked) * UINT64_C(1099511628211);
        h = zcm_hash_leg(h, &s->leg[i]);
    }
    flags = (uint8_t)((s->grounded ? 1u : 0u) | (s->on_platform ? 2u : 0u) |
                      (c->turn_in_place ? 4u : 0u) | ((unsigned)c->surface << 3));
    h = (h ^ flags) * UINT64_C(1099511628211);
    return zcm_hash_u64(h, zpm_pose_digest(&s->pose));
}

static void zcm_ground_plane(struct zchar_plane *plane)
{
    memset(plane, 0, sizeof *plane);
    plane->normal[1] = 1.0;
}

static double zcm_wrap(double a)
{
    double w = fmod(a + 3.14159265358979323846, 6.28318530717958647692);
    if (w < 0.0)
        w += 6.28318530717958647692;
    return w - 3.14159265358979323846;
}

static void zcm_rotate(const double v[3], double angle, double out[3])
{
    out[0] = v[0] * cos(angle) + v[2] * sin(angle);
    out[1] = v[1];
    out[2] = -v[0] * sin(angle) + v[2] * cos(angle);
}

static double zcm_distance(zfootik_vec a, zfootik_vec b)
{
    return hypot(hypot(a.x - b.x, a.y - b.y), a.z - b.z);
}

static zfootik_vec zcm_vec(const double v[3])
{
    return (zfootik_vec){v[0], v[1], v[2]};
}

static double zcm_foot_drift(zfootik_vec end, zfootik_vec before,
                             const struct zcm_platform *p)
{
    if (p) {
        double offset[3] = {before.x - p->position[0], before.y - p->position[1],
                            before.z - p->position[2]};
        double expected[3];
        zcm_rotate(offset, p->yaw_rate * ZCM_DT, expected);
        for (int k = 0; k < 3; ++k)
            expected[k] += p->position[k] + p->delta_pos[k];
        before = zcm_vec(expected);
    }
    return zcm_distance(end, before);
}

static bool zcm_track_leg(struct zcm_metrics *m, const struct zcm_state *s,
                           const struct zcm_state *prev, const struct zcm_platform *carry, int i)
{
    const struct zcm_config *cfg = &s->config;
    const struct zcm_foot *foot = &s->contact.foot[i];
    const zfootik_pose *leg = &s->leg[i];
    double side = i == ZCM_LEFT ? cfg->hip_half_width : -cfg->hip_half_width;
    zfootik_vec root = {s->pelvis[0] + side * cos(s->heading),
                        s->pelvis[1] + cfg->hip_height - s->pelvis_drop_m,
                        s->pelvis[2] - side * sin(s->heading)};
    double upper = zcm_distance(root, leg->joint);
    double lower = zcm_distance(leg->joint, leg->end);
    double reach = zcm_distance(leg->end, zcm_vec(foot->target));
    double slip = foot->locked ? hypot(leg->end.x - s->plant[i][0],
                                      leg->end.z - s->plant[i][2]) : 0.0;
    if (!isfinite(upper) || !isfinite(lower) || !isfinite(reach) ||
        !(fabs(slip - foot->slip) <= 1e-12))
        return false;
    m->upper_length_error = fmax(m->upper_length_error, fabs(upper - cfg->leg_upper));
    m->lower_length_error = fmax(m->lower_length_error, fabs(lower - cfg->leg_lower));
    if (s->grounded)
        m->grounded_reach_error = fmax(m->grounded_reach_error, reach);
    if (s->grounded && prev->grounded && foot->locked && prev->contact.foot[i].locked)
        m->planted_drift = fmax(m->planted_drift, zcm_foot_drift(leg->end, prev->leg[i].end, carry));
    return true;
}

static bool zcm_tick(struct zcm_report *r, struct zcm_state *s, const struct zchar_input *in,
                     const struct zchar_world *w, const struct zcm_platform *p)
{
    struct zcm_state prev = *s;
    if (!zcm_step(s, in, w, p, ZCM_DT))
        return false;
    const struct zcm_platform *carry = (prev.on_platform || s->on_platform) ? p : NULL;
    for (int i = 0; i < 2; ++i) {
        if (!zcm_track_leg(&r->m, s, &prev, carry, i))
            return false;
    }
    if (s->leg[0].limited || s->leg[1].limited) {
        ++r->m.limited_ticks;
        r->m.grounded_limited_ticks += s->grounded;
    }
    r->ticks++;
    r->digest = zcm_hash_tick(r->digest, s);
    return true;
}

/* Scenario 1: walk into a solid wall, then push against it for sixty ticks. */
static bool zcm_scenario_wall(struct zcm_report *r)
{
    struct zcm_metrics *m = &r->m;
    struct zchar_aabb wall = {.min = {-5.0, 0.0, 3.0}, .max = {5.0, 3.0, 4.0}};
    struct zchar_plane ground;
    struct zchar_world world = {.aabbs = &wall, .aabb_count = 1};
    struct zchar_input input = {.move = {0.0, 1.0}};
    struct zcm_state s;
    double start[2] = {0.0, 0.5};
    double previous = 0.0;
    unsigned tick;
    zcm_ground_plane(&ground);
    world.planes = &ground;
    world.plane_count = 1;
    if (!zcm_init(&s, NULL, (double[]){0.0, 0.0, 0.5}, 0.0))
        return false;
    for (tick = 0; tick < 600; ++tick) {
        previous = s.body.position[2];
        if (!zcm_tick(r, &s, &input, &world, NULL))
            return false;
        if (tick > 20 && s.body.position[2] > 2.6 &&
            fabs(s.body.position[2] - previous) < 1e-7)
            break;
    }
    if (tick == 600)
        return false;
    start[0] = s.body.position[0];
    start[1] = s.body.position[2];
    for (tick = 0; tick < 60; ++tick) {
        if (!zcm_tick(r, &s, &input, &world, NULL))
            return false;
        m->wall_skate += s.contact.foot_slip;
    }
    m->wall_displacement = hypot(s.body.position[0] - start[0],
                                 s.body.position[2] - start[1]);
    m->wall_speed = s.speed.value;
    m->wall_contact_speed = s.contact.ground_speed;
    m->wall_locked = (double)((unsigned)s.contact.foot[0].locked +
                              (unsigned)s.contact.foot[1].locked);
    return true;
}

/* Five risers of 0.20 m stacked to a landing, then a twenty degree ramp. */
static void zcm_build_stairs(struct zchar_aabb boxes[ZCM_STAIR_COUNT],
                             struct zchar_plane *ramp)
{
    const double pi = 3.14159265358979323846;
    double angle = ZCM_RAMP_DEG * pi / 180.0;
    for (unsigned i = 0; i < ZCM_STAIR_COUNT; ++i) {
        struct zchar_aabb *b = &boxes[i];
        b->min[0] = -3.0;
        b->min[1] = 0.0;
        b->min[2] = ZCM_STAIR_Z0 + i * ZCM_STAIR_TREAD;
        b->max[0] = 3.0;
        b->max[1] = (i + 1) * ZCM_STAIR_RISE;
        b->max[2] = ZCM_LANDING_Z;
    }
    memset(ramp, 0, sizeof *ramp);
    ramp->normal[1] = cos(angle);
    ramp->normal[2] = -sin(angle);
    ramp->offset = cos(angle) * (ZCM_LANDING_Y - ZCM_RAMP_DROP) -
                   sin(angle) * ZCM_LANDING_Z;
}

static void zcm_track_stairs(struct zcm_metrics *m, const struct zcm_state *s,
                             const struct zcm_state *prev)
{
    m->stair_airborne += s->grounded ? 0.0 : 1.0;
    m->stair_skate += s->contact.foot_slip;
    if (s->body.position[1] > m->stair_max_y)
        m->stair_max_y = s->body.position[1];
    if (s->body.position[2] > 4.0 && s->body.position[2] < 4.7) {
        m->stair_landing_lo = fmin(m->stair_landing_lo, s->body.position[1]);
        m->stair_landing_hi = fmax(m->stair_landing_hi, s->body.position[1]);
    }
    if (!prev)
        return;
    m->stair_pelvis_step = fmax(m->stair_pelvis_step, fabs(s->pelvis[1] - prev->pelvis[1]));
    for (int i = 0; i < 2; ++i) {
        double dx = s->contact.foot[i].target[0] - prev->contact.foot[i].target[0];
        double dy = s->contact.foot[i].target[1] - prev->contact.foot[i].target[1];
        double dz = s->contact.foot[i].target[2] - prev->contact.foot[i].target[2];
        m->stair_foot_step = fmax(m->stair_foot_step, hypot(dx, hypot(dy, dz)));
    }
}

/* Scenario 2: climb the staircase, cross the landing, walk up the ramp and
 * come back down the same way. */
static bool zcm_scenario_stairs(struct zcm_report *r)
{
    struct zcm_metrics *m = &r->m;
    struct zchar_aabb boxes[ZCM_STAIR_COUNT];
    struct zchar_plane planes[2];
    struct zchar_world world;
    struct zchar_input input = {.move = {0.0, 1.0}};
    struct zcm_state s, prev;
    struct zcm_config config;
    unsigned tick;
    unsigned surfaces = 0;
    bool first = true;
    zcm_build_stairs(boxes, &planes[1]);
    zcm_ground_plane(&planes[0]);
    world.aabbs = boxes;
    world.aabb_count = ZCM_STAIR_COUNT;
    world.planes = planes;
    world.plane_count = 2;
    zcm_config_init(&config);
    config.max_speed = ZCM_STAIR_SPEED; /* a brisk walk keeps the feet readable */
    if (!zcm_init(&s, &config, (double[]){0.0, 0.0, 0.0}, 0.0))
        return false;
    for (tick = 0; tick < 1200 && s.body.position[2] < 7.0; ++tick) {
        prev = s;
        if (!zcm_tick(r, &s, &input, &world, NULL))
            return false;
        zcm_track_stairs(m, &s, first ? NULL : &prev);
        surfaces |= 1u << (unsigned)s.contact.surface;
        first = false;
    }
    if (s.body.position[2] < 7.0)
        return false;
    input.move[1] = -1.0;
    for (tick = 0; tick < 1200 && s.body.position[2] > 0.5; ++tick) {
        prev = s;
        if (!zcm_tick(r, &s, &input, &world, NULL))
            return false;
        zcm_track_stairs(m, &s, &prev);
        surfaces |= 1u << (unsigned)s.contact.surface;
    }
    m->stair_final_y = s.body.position[1];
    m->stair_surfaces_ok = (surfaces & ZCM_SURFACES_STAIRS) == ZCM_SURFACES_STAIRS ? 1.0 : 0.0;
    return s.body.position[2] <= 0.5;
}

static void zcm_platform_box(struct zchar_aabb *box, const double pivot[3])
{
    box->min[0] = pivot[0] - 2.0;
    box->min[1] = pivot[1] - 0.1;
    box->min[2] = pivot[2] - 2.0;
    box->max[0] = pivot[0] + 2.0;
    box->max[1] = pivot[1];
    box->max[2] = pivot[2] + 2.0;
}

static void zcm_track_platform_velocity(struct zcm_metrics *m, const struct zcm_state *s,
                                         const struct zcm_platform *p)
{
    double end_x = p->position[0] + p->delta_pos[0];
    double end_z = p->position[2] + p->delta_pos[2];
    double vx = p->delta_pos[0] / ZCM_DT + p->yaw_rate * (s->body.position[2] - end_z);
    double vz = p->delta_pos[2] / ZCM_DT - p->yaw_rate * (s->body.position[0] - end_x);
    m->platform_vx_error = fmax(m->platform_vx_error,
                                fabs(s->body.velocity[0] - s->contact.velocity[0] - vx));
    m->platform_vz_error = fmax(m->platform_vz_error,
                                fabs(s->body.velocity[2] - s->contact.velocity[1] - vz));
}

static bool zcm_platform_ride(struct zcm_report *r, struct zcm_state *s,
                              struct zcm_platform *platform, const struct zchar_world *world,
                              const double delta[3], const double offset0[3])
{
    struct zcm_metrics *m = &r->m;
    struct zchar_input idle = {0};
    double expected[3], rotated[3];
    for (unsigned tick = 0; tick < ZCM_RIDE_TICKS; ++tick) {
        zcm_platform_box(&platform->bounds, platform->position);
        if (!zcm_tick(r, s, &idle, world, platform))
            return false;
        zcm_track_platform_velocity(m, s, platform);
        zcm_rotate(offset0, platform->yaw_rate * ((double)tick + 1.0) * ZCM_DT, rotated);
        for (int k = 0; k < 3; ++k) {
            expected[k] = platform->position[k] + delta[k] + rotated[k];
            platform->position[k] += delta[k];
            m->platform_carry_error =
                fmax(m->platform_carry_error, fabs(s->body.position[k] - expected[k]));
        }
        m->platform_speed = fmax(m->platform_speed, s->contact.ground_speed);
        m->platform_skate += s->contact.foot_slip;
        if (s->contact.surface == ZCM_SURFACE_PLATFORM)
            m->platform_surface_ok = 1.0;
    }
    return true;
}

static bool zcm_platform_step_off(struct zcm_report *r, struct zcm_state *s,
                                  struct zcm_platform *platform, const struct zchar_world *world,
                                  const double delta[3])
{
    struct zcm_metrics *m = &r->m;
    struct zchar_input walk = {.move = {0.0, 1.0}};
    bool left = false;
    for (unsigned tick = 0; tick < 480; ++tick) {
        bool was_riding = s->on_platform;
        zcm_platform_box(&platform->bounds, platform->position);
        if (!zcm_tick(r, s, &walk, world, platform))
            return false;
        if (was_riding && !s->on_platform) {
            left = true;
            zcm_track_platform_velocity(m, s, platform);
        }
        m->off_airborne += (left && !s->grounded) ? 1.0 : 0.0;
        if (left && s->grounded && fabs(s->body.position[1]) < 1e-6) {
            m->off_landed = 1.0;
            break;
        }
        for (int k = 0; k < 3; ++k)
            platform->position[k] += delta[k];
    }
    return left;
}

/* Scenario 3: ride a translating, rising and rotating platform, then step
 * off it and land on the ground. */
static bool zcm_scenario_platform(struct zcm_report *r)
{
    struct zchar_plane ground;
    struct zchar_world world = {0};
    struct zcm_platform platform;
    struct zcm_state s;
    double delta[3] = {1.5 * ZCM_DT, 0.1 * ZCM_DT, -0.4 * ZCM_DT};
    double offset0[3];
    double heading0;
    zcm_ground_plane(&ground);
    world.planes = &ground;
    world.plane_count = 1;
    memset(&platform, 0, sizeof platform);
    platform.active = true;
    platform.yaw_rate = 0.6;
    platform.position[1] = ZCM_PLATFORM_TOP;
    memcpy(platform.delta_pos, delta, sizeof delta);
    if (!zcm_init(&s, NULL, (double[]){0.3, ZCM_PLATFORM_TOP, 0.2}, 0.4))
        return false;
    heading0 = s.heading;
    for (int k = 0; k < 3; ++k)
        offset0[k] = s.body.position[k] - platform.position[k];
    if (!zcm_platform_ride(r, &s, &platform, &world, delta, offset0))
        return false;
    r->m.platform_heading_error =
        fabs(zcm_wrap(s.heading - heading0 - platform.yaw_rate * ZCM_RIDE_TICKS * ZCM_DT));
    return zcm_platform_step_off(r, &s, &platform, &world, delta);
}

static void zcm_scenarios_run(struct zcm_report *r)
{
    memset(r, 0, sizeof *r);
    r->digest = UINT64_C(14695981039346656037);
    r->m.stair_landing_lo = 1e9;
    r->ok = zcm_scenario_wall(r) && zcm_scenario_stairs(r) && zcm_scenario_platform(r);
    if (r->digest == 0)
        r->digest = 1;
}

/* Every acceptance bound in one table; both the test and the app use it. */
static unsigned zcm_report_checks(const struct zcm_report *r, struct zcm_check *out)
{
    const struct zcm_metrics *m = &r->m;
    unsigned n = 0;
    out[n++] = (struct zcm_check){"wall_displacement", m->wall_displacement, 0.0, 1e-6};
    out[n++] = (struct zcm_check){"wall_speed", m->wall_speed, 0.0, 0.01};
    out[n++] = (struct zcm_check){"wall_contact_speed", m->wall_contact_speed, 0.0, 1e-6};
    out[n++] = (struct zcm_check){"wall_skate", m->wall_skate, 0.0, 0.0};
    out[n++] = (struct zcm_check){"wall_locked", m->wall_locked, 2.0, 2.0};
    out[n++] = (struct zcm_check){"stair_airborne", m->stair_airborne, 0.0, 0.0};
    out[n++] = (struct zcm_check){"stair_max_y", m->stair_max_y, 1.65, 1.85};
    out[n++] = (struct zcm_check){"stair_landing_lo", m->stair_landing_lo, 0.999, 1.001};
    out[n++] = (struct zcm_check){"stair_landing_hi", m->stair_landing_hi, 0.999, 1.001};
    out[n++] = (struct zcm_check){"stair_final_y", m->stair_final_y, -1e-6, 1e-6};
    out[n++] = (struct zcm_check){"stair_pelvis_step", m->stair_pelvis_step, 0.0, 0.06};
    out[n++] = (struct zcm_check){"stair_foot_step", m->stair_foot_step, 0.0, 0.16};
    out[n++] = (struct zcm_check){"stair_skate", m->stair_skate, 0.0, 0.0};
    out[n++] = (struct zcm_check){"stair_surfaces_ok", m->stair_surfaces_ok, 1.0, 1.0};
    out[n++] = (struct zcm_check){"platform_carry_error", m->platform_carry_error, 0.0, 1e-4};
    out[n++] = (struct zcm_check){"platform_speed", m->platform_speed, 0.0, 1e-9};
    out[n++] = (struct zcm_check){"platform_skate", m->platform_skate, 0.0, 0.0};
    out[n++] = (struct zcm_check){"platform_heading_error", m->platform_heading_error, 0.0, 1e-9};
    out[n++] = (struct zcm_check){"platform_surface_ok", m->platform_surface_ok, 1.0, 1.0};
    out[n++] = (struct zcm_check){"platform_vx_error", m->platform_vx_error, 0.0, 1e-9};
    out[n++] = (struct zcm_check){"platform_vz_error", m->platform_vz_error, 0.0, 1e-9};
    out[n++] = (struct zcm_check){"off_airborne", m->off_airborne, 1.0, 480.0};
    out[n++] = (struct zcm_check){"off_landed", m->off_landed, 1.0, 1.0};
    out[n++] = (struct zcm_check){"upper_length_error", m->upper_length_error, 0.0, 1e-9};
    out[n++] = (struct zcm_check){"lower_length_error", m->lower_length_error, 0.0, 1e-9};
    out[n++] = (struct zcm_check){"grounded_reach_error", m->grounded_reach_error, 0.0, 1e-8};
    out[n++] = (struct zcm_check){"planted_drift", m->planted_drift, 0.0, 1e-8};
    /* Brief step-off flight can still extend a leg beyond reach. */
    out[n++] = (struct zcm_check){"limited_ticks", m->limited_ticks, 0.0, 12.0};
    out[n++] = (struct zcm_check){"grounded_limited_ticks", m->grounded_limited_ticks, 0.0, 0.0};
    return n;
}

#endif /* ZCM_SCENARIOS_H */
