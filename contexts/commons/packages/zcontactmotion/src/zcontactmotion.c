/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* Post-collision displacement-driven character locomotion. */
#include "zcm_internal.h"

#include <string.h>

static const uint64_t k_fnv_offset = UINT64_C(14695981039346656037);
static const uint64_t k_fnv_prime = UINT64_C(1099511628211);
static const double k_quantum = 1000000.0;
static const double k_word_limit = 9.0e15;

void zcm_config_init(struct zcm_config *config)
{
    if (!config)
        return;
    *config = (struct zcm_config){
        .radius = 0.3,
        .height = 1.8,
        .max_speed = 3.0,
        .acceleration = 20.0,
        .deceleration = 25.0,
        .max_slope_rad = 0.8726646259971648, /* fifty degrees */
        .max_step_height = 0.3,
        .snap_distance = 0.35,
        .turn_rate = 10.0,
        .turn_stride = 0.5,
        .lean_gain = 0.012,
        .hip_half_width = 0.12,
        .hip_height = 0.85,
        .foot_height = 0.08,
        .leg_upper = 0.45,
        .leg_lower = 0.45,
        .gravity = 20.0};
}

static bool zcm_range(double v, double lo, double hi)
{
    return zcm_bounded(v) && v >= lo && v <= hi;
}

static bool zcm_shape_ok(const struct zcm_config *c)
{
    if (!zcm_range(c->radius, 0.05, 5.0) || !zcm_range(c->height, 2.0 * c->radius, 10.0))
        return false;
    if (!zcm_range(c->max_speed, 0.05, 100.0) || !zcm_range(c->acceleration, 0.1, 1000.0))
        return false;
    return zcm_range(c->deceleration, 0.1, 1000.0) && zcm_range(c->gravity, 0.1, 100.0);
}

static bool zcm_terrain_ok(const struct zcm_config *c)
{
    if (!zcm_range(c->max_slope_rad, 0.0, 1.5) || !zcm_range(c->max_step_height, 0.0, 2.0))
        return false;
    return zcm_range(c->snap_distance, 0.0, 1.0);
}

static bool zcm_gait_config_ok(const struct zcm_config *c)
{
    if (!zcm_range(c->turn_rate, 0.05, 100.0) || !zcm_range(c->turn_stride, 0.0, 100.0) ||
        !zcm_range(c->lean_gain, 0.0, 10.0))
        return false;
    if (!zcm_range(c->hip_half_width, 0.01, c->radius) || !zcm_range(c->foot_height, 0.0, 1.0))
        return false;
    if (!zcm_range(c->leg_upper, 0.1, 5.0) || !zcm_range(c->leg_lower, 0.1, 5.0))
        return false;
    return zcm_range(c->hip_height, 0.1, c->leg_upper + c->leg_lower);
}

bool zcm_config_ok(const struct zcm_config *c)
{
    return c && zcm_shape_ok(c) && zcm_terrain_ok(c) && zcm_gait_config_ok(c);
}

static void zcm_body_configure(struct zcm_state *s)
{
    const struct zcm_config *cfg = &s->config;
    struct zchar_controller *b = &s->body;
    b->max_slope_deg = cfg->max_slope_rad * 180.0 / ZCM_PI;
    b->step_height = cfg->max_step_height;
    b->gravity = cfg->gravity;
    b->air_control = 0.35;
    b->walk_speed = cfg->max_speed;
    b->run_speed = cfg->max_speed;
    b->acceleration = cfg->acceleration;
}

bool zcm_init(struct zcm_state *out, const struct zcm_config *config,
              const double position[3], double heading)
{
    struct zcm_state next;
    struct zcm_state *state = &next;
    if (!out)
        return false;
    memset(state, 0, sizeof *state);
    if (config)
        state->config = *config;
    else
        zcm_config_init(&state->config);
    if (!zcm_config_ok(&state->config) || !position || !zcm_bounded3(position) ||
        !zcm_bounded(heading))
        goto fail;
    zchar_controller_init(&state->body, state->config.radius, state->config.height);
    zcm_body_configure(state);
    memcpy(state->body.position, position, sizeof state->body.position);
    state->body.jump_speed = 6.0;
    state->body.coyote_remaining = state->body.coyote_time;
    state->heading = zcm_wrap(heading);
    state->gait_dir[0] = sin(heading);
    state->gait_dir[1] = cos(heading);
    state->grounded = true;
    state->contact.grounded = true;
    state->ground_normal[1] = 1.0;
    for (int foot = 0; foot < 2; ++foot) {
        double lateral[3];
        zcm_left_vector(state->heading, lateral);
        for (int k = 0; k < 3; ++k)
            state->plant[foot][k] = position[k] + lateral[k] * (foot == ZCM_LEFT ? 1.0 : -1.0) *
                                                     state->config.hip_half_width;
        state->planted[foot] = true;
        state->contact.foot[foot].locked = true;
        memcpy(state->contact.foot[foot].target, state->plant[foot],
               sizeof state->plant[foot]);
        state->contact.foot[foot].normal[1] = 1.0;
        if (!zcm_foot_pose(state, foot, true, state->plant[foot], state->ground_normal))
            goto fail;
    }
    if (zcm_pelvis(state, 0.0) && zpm_init(&state->puppet)) {
        *out = next;
        return true;
    }
fail:
    memset(out, 0, sizeof *out);
    return false;
}

static bool zcm_world_ok(const struct zchar_world *world)
{
    if (world->aabb_count > ZCM_MAX_STATIC_AABBS || world->plane_count > ZCHAR_MAX_OBSTACLES)
        return false;
    if ((world->aabb_count && !world->aabbs) || (world->plane_count && !world->planes))
        return false;
    for (size_t i = 0; i < world->aabb_count; ++i) {
        const struct zchar_aabb *box = &world->aabbs[i];
        for (int axis = 0; axis < 3; ++axis) {
            if (!isfinite(box->min[axis]) || !isfinite(box->max[axis]) ||
                box->min[axis] > box->max[axis])
                return false;
        }
    }
    return true;
}

static bool zcm_args_ok(const struct zcm_state *s, const struct zchar_input *input,
                        const struct zchar_world *world,
                        const struct zcm_platform *platform, double dt)
{
    if (!s || !input || !world || !zcm_config_ok(&s->config))
        return false;
    if (!zcm_platform_ok(platform) || !isfinite(input->move[0]) || !isfinite(input->move[1]))
        return false;
    return isnormal(dt) && dt > 0.0 && dt <= 0.25 && zcm_world_ok(world);
}

/* Accelerate or decelerate depending on whether the body is speeding up. */
static void zcm_prepare_body(struct zcm_state *s, const struct zchar_input *input)
{
    struct zchar_controller *b = &s->body;
    double length = hypot(input->move[0], input->move[1]);
    double target, current;
    zcm_body_configure(s);
    if (length > 1.0)
        length = 1.0;
    target = length * s->config.max_speed * (input->crouch ? 0.5 : 1.0);
    current = hypot(b->velocity[0], b->velocity[2]);
    b->acceleration = target < current ? s->config.deceleration : s->config.acceleration;
}

/* Put the platform share back into the world velocity (momentum inheritance
 * when the body leaves the platform) and remember it for the next tick. */
static void zcm_restore_platform_velocity(struct zcm_state *s,
                                          const struct zcm_platform *p, bool riding,
                                          double dt)
{
    double velocity[3] = {0.0, 0.0, 0.0};
    if (riding)
        zcm_platform_velocity(p, s->body.position, dt, velocity);
    for (int i = 0; i < 3; ++i) {
        s->body.velocity[i] += velocity[i];
        s->platform_velocity[i] = velocity[i];
    }
}

static bool zcm_state_ok(const struct zcm_state *s)
{
    if (!zcm_bounded3(s->body.position) || !zcm_bounded3(s->body.velocity) ||
        !zcm_bounded(s->heading) || !zcm_bounded(s->stride_phase))
        return false;
    for (int i = 0; i < 2; ++i) {
        if (!zcm_bounded3(s->contact.foot[i].target) || !zcm_bounded(s->contact.foot[i].slip))
            return false;
    }
    return zcm_bounded3(s->pelvis) && zcm_bounded(s->contact.ground_speed) &&
           zcm_bounded(s->air_height);
}

/* Step transitions: lift onto a climbable riser before the capsule touches
 * it, keep the lifted body floating at the riser's top with that box out of
 * the physics view, and suspend gravity while the body crosses an edge so
 * the descent follows the capsule's clearance curve instead of touching it. */
static void zcm_step_prepare(struct zcm_state *s, struct zcm_world_view *view,
                             const struct zchar_input *input, double dt,
                             bool was_grounded, struct zcm_exclusion *ex)
{
    const double *v = s->body.velocity;
    double speed = hypot(v[0], v[2]);
    double dir[2] = {sin(s->heading), cos(s->heading)};
    size_t stepped = 0;
    ptrdiff_t index;
    bool stepping;
    ex->active = false;
    if (input->jump) {
        s->stepping = false;
        return;
    }
    if (speed > ZCM_STOP_SPEED) {
        dir[0] = v[0] / speed;
        dir[1] = v[2] / speed;
    }
    stepping = zcm_step_up(s, view, dir, false, speed, &stepped);
    stepping = stepping || s->stepping || (was_grounded && zcm_edge_ahead(view, s, dt));
    s->stepping = stepping;
    if (!stepping)
        return;
    s->body.gravity = 0.0;
    s->body.air_control = 1.0;
    index = stepped ? (ptrdiff_t)(stepped - 1) : zcm_step_index(view, s, dir);
    if (index >= 0)
        zcm_view_exclude(view, (size_t)index, ex);
}

static void zcm_step_restore(struct zcm_state *s)
{
    s->body.gravity = s->config.gravity;
    s->body.air_control = 0.35;
}

bool zcm_step(struct zcm_state *state, const struct zchar_input *input,
              const struct zchar_world *world, const struct zcm_platform *platform,
              double dt)
{
    struct zcm_state next;
    struct zcm_world_view view;
    struct zcm_carry carry;
    struct zcm_adhere adhere;
    struct zcm_exclusion exclusion;
    double before[3], heading_before, delta[2], speed, dir[2], travel, hold_y;
    bool riding, was_grounded;
    if (!zcm_args_ok(state, input, world, platform, dt))
        return false;
    next = *state;
    memset(&carry, 0, sizeof carry);
    memcpy(before, next.body.position, sizeof before);
    heading_before = next.heading;
    was_grounded = next.grounded;
    if (!zcm_view_build(&view, world, platform, 0.0))
        return false;
    riding = zcm_riding(&next, &view);
    if (riding) {
        zcm_carry_compute(&carry, &next, platform, dt);
        zcm_carry_apply(&next, &carry, platform);
    }
    if (!zcm_view_build(&view, world, platform, 1.0))
        return false;
    /* While riding, the body is simulated relative to the platform: the stored
     * world velocity gives up the platform share it already carries, so
     * standing still has zero contact-relative velocity and a platform that
     * speeds up carries the body instead of sliding under it. */
    if (riding) {
        for (int i = 0; i < 3; ++i)
            next.body.velocity[i] -= next.platform_velocity[i];
    }
    zcm_prepare_body(&next, input);
    zcm_step_prepare(&next, &view, input, dt, was_grounded, &exclusion);
    hold_y = next.body.position[1];
    if (!zchar_step(&next.body, input, &view.world, dt))
        return false;
    zcm_view_include(&view, &exclusion);
    zcm_step_restore(&next);
    zcm_restore_platform_velocity(&next, platform, riding, dt);
    delta[0] = next.body.position[0] - before[0] - carry.delta[0];
    delta[1] = next.body.position[2] - before[2] - carry.delta[2];
    travel = hypot(delta[0], delta[1]);
    speed = travel / dt;
    if (travel > ZCM_EPS) {
        dir[0] = delta[0] / travel;
        dir[1] = delta[1] / travel;
    } else {
        dir[0] = sin(next.heading);
        dir[1] = cos(next.heading);
    }
    adhere.jump = input->jump;
    adhere.was_grounded = was_grounded;
    adhere.hold_y = hold_y;
    adhere.speed = speed;
    zcm_adhere(&next, &view, dir, &adhere);
    if (!next.on_platform)
        memset(next.platform_velocity, 0, sizeof next.platform_velocity);
    if (!zcm_features(&next, before, heading_before, &carry, input, dt))
        return false;
    if (!zcm_gait(&next, &view, input, dt))
        return false;
    if (!zcm_state_ok(&next))
        return false;
    *state = next;
    return true;
}

static uint64_t zcm_hash_byte(uint64_t hash, uint8_t byte)
{
    return (hash ^ byte) * k_fnv_prime;
}

static uint64_t zcm_hash_u64(uint64_t hash, uint64_t value)
{
    for (int i = 0; i < 8; ++i)
        hash = zcm_hash_byte(hash, (uint8_t)(value >> (8 * i)));
    return hash;
}

static uint64_t zcm_hash_fixed(uint64_t hash, double v)
{
    double q;
    if (!isfinite(v))
        return zcm_hash_u64(hash, UINT64_MAX);
    q = round(v * k_quantum);
    if (q > k_word_limit)
        q = k_word_limit;
    if (q < -k_word_limit)
        q = -k_word_limit;
    return zcm_hash_u64(hash, (uint64_t)(int64_t)q);
}

uint64_t zcm_contact_digest(const struct zcm_state *state)
{
    static const char domain[] = "zcontactmotion.contact.v1";
    const struct zcm_contact *c;
    uint64_t hash = k_fnv_offset;
    size_t i;
    if (!state)
        return 0;
    for (i = 0; i < sizeof domain - 1; ++i)
        hash = zcm_hash_byte(hash, (uint8_t)domain[i]);
    c = &state->contact;
    for (i = 0; i < 3; ++i) {
        hash = zcm_hash_fixed(hash, c->displacement[i]);
        hash = zcm_hash_fixed(hash, c->carry[i]);
        hash = zcm_hash_fixed(hash, c->contact_delta[i]);
    }
    hash = zcm_hash_fixed(hash, c->velocity[0]);
    hash = zcm_hash_fixed(hash, c->velocity[1]);
    hash = zcm_hash_fixed(hash, c->ground_speed);
    hash = zcm_hash_fixed(hash, c->heading_delta);
    hash = zcm_hash_fixed(hash, c->slope_rad);
    hash = zcm_hash_fixed(hash, c->stride_phase);
    hash = zcm_hash_fixed(hash, c->foot_slip);
    hash = zcm_hash_byte(hash, (uint8_t)(c->turn_in_place | (c->grounded << 1) |
                                         (c->on_platform << 2) | ((unsigned)c->surface << 3)));
    for (i = 0; i < 2; ++i) {
        size_t k;
        for (k = 0; k < 3; ++k)
            hash = zcm_hash_fixed(hash, c->foot[i].target[k]);
        hash = zcm_hash_fixed(hash, c->foot[i].slip);
        hash = zcm_hash_byte(hash, c->foot[i].locked ? 1u : 0u);
    }
    return hash ? hash : 1;
}
