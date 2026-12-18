/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "climb_internal.h"

static bool dimensions_valid(double radius, double height)
{
    return radius > 0 && height >= 2 * radius && height <= 20
        && (float)radius > 0 && (float)height >= 2 * (float)radius;
}

static bool character_valid(const struct zchar_controller *c)
{
    if (!c || !dimensions_valid(c->radius, c->height)) return false;
    for (unsigned i = 0; i < 3; ++i)
        if (!(fabs(c->position[i]) <= 1e6) || !isfinite(c->velocity[i])) return false;
    return true;
}

static float outward_float(double value)
{
    float narrowed = (float)value;
    return narrowed < value ? nextafterf(narrowed, INFINITY) : narrowed;
}

static bool intent_valid(const struct zclimb_intent *intent)
{
    if (!intent || intent->mode < ZCLIMB_GROUNDED || intent->mode > ZCLIMB_AUTO) return false;
    return climb_vector_valid(intent->forward) && intent->forward.y == 0
        && (intent->mode == ZCLIMB_GROUNDED || climb_dot(intent->forward, intent->forward) > 0);
}

static void publish(const struct zclimb_world *w, struct zclimb_state *state, struct zclimb_pose *out,
    const struct zclimb_state *next)
{
    *out = climb_pose(w, next);
    *state = *next;
}

enum zcontract_err zclimb_begin(struct zclimb_state *state,
    const struct zclimb_world *world, const struct zchar_controller *character,
    const struct zclimb_intent *intent, struct zclimb_pose *out)
{
    if (!state || !out || !character_valid(character) || !intent_valid(intent)
        || !climb_world_valid(world)) return ZCONTRACT_INVALID_ARG;
    if (state->phase != ZCLIMB_IDLE && state->phase != ZCLIMB_RELEASE) return ZCONTRACT_DENIED;
    struct zclimb_state next = {
        .bottom = {character->position[0], character->position[1], character->position[2]},
        .normal = {0, 0, 1}, .tangent = {1, 0, 0}, .mode = intent->mode,
        .radius = outward_float(character->radius), .height = outward_float(character->height),
        .grounded = character->grounded
    };
    next.height = fmaxf(next.height, 2 * next.radius);
    next.segment_start = next.bottom;
    if (!climb_clear(world, &next, next.bottom, next.bottom)) return ZCONTRACT_DENIED;
    if (next.mode != ZCLIMB_GROUNDED) {
        climb_vec f = climb_scale(intent->forward, 1 / sqrt(climb_dot(intent->forward, intent->forward)));
        bool attach = next.mode == ZCLIMB_LADDER || next.mode == ZCLIMB_LEDGE_SHIMMY;
        if (!attach && !next.grounded) return ZCONTRACT_DENIED;
        if (!(attach ? climb_attach_plan(world, &next, f) : climb_box_plan(world, &next, f)))
            return ZCONTRACT_DENIED;
        next.phase = ZCLIMB_APPROACH;
    }
    publish(world, state, out, &next);
    return ZCONTRACT_OK;
}

static bool tick_valid(const struct zclimb_state *s, const struct zclimb_input *input,
    double dt)
{
    return s && input && zcontract_si_finite_dt(dt)
        && fabsf(input->drive) <= 1 && input->stamina >= 0 && input->stamina <= 1
        && dimensions_valid(s->radius, s->height) && climb_vector_valid(s->bottom)
        && s->mode >= ZCLIMB_GROUNDED && s->mode < ZCLIMB_AUTO
        && s->phase >= ZCLIMB_IDLE && s->phase <= ZCLIMB_RELEASE
        && s->segment < 5 && s->progress >= 0 && s->progress <= 1;
}

static bool move_to(const struct zclimb_world *w, struct zclimb_state *s, climb_vec target)
{
    if (!climb_clear(w, s, s->bottom, target)) return false;
    s->bottom = target;
    return true;
}

static bool shimmy(const struct zclimb_world *w, struct zclimb_state *s, double travel, float drive)
{
    climb_vec edge = climb_sub(s->ledge.last, s->ledge.first);
    double length = sqrt(climb_dot(edge, edge));
    double reach = climb_ledge_margin(s);
    double margin = reach / length;
    double span = length - 2 * reach;
    double stride = .25 * span / climb_shimmy_stages(span, reach);
    double desired = s->progress + drive * (fmin(travel, stride) / length);
    s->progress = fmax(margin, fmin(1 - margin, desired));
    s->edge_stop = (drive < 0 && desired <= margin) || (drive > 0 && desired >= 1 - margin);
    return move_to(w, s, climb_hang(s, s->progress));
}

static bool ladder(const struct zclimb_world *w, struct zclimb_state *s, double travel, float drive)
{
    if (s->progress == 1 && drive > 0) {
        if (!climb_ladder_exit(w, s)) return false;
        s->phase = ZCLIMB_TOP_OUT;
        s->segment = 3;
        s->segment_start = s->bottom;
        s->segment_travel = 0;
        return true;
    }
    climb_vec axis = climb_sub(s->path[2], s->path[1]);
    double length = sqrt(climb_dot(axis, axis));
    if (!(length > 0)) return false;
    double max_stride = .25 / (s->ladder.rung_count - 1);
    double delta = fmin(max_stride, travel / length);
    s->progress = fmax(0, fmin(1, s->progress + drive * delta));
    return move_to(w, s, climb_lerp(s->path[1], s->path[2], s->progress));
}

static bool finish_segment(const struct zclimb_world *w, struct zclimb_state *s)
{
    static const enum zclimb_phase phases[] = {
        ZCLIMB_ATTACH, ZCLIMB_TRAVERSE, ZCLIMB_TOP_OUT, ZCLIMB_TOP_OUT, ZCLIMB_RELEASE
    };
    s->phase = phases[s->segment];
    if (s->phase != ZCLIMB_RELEASE) {
        ++s->segment;
        s->grounded = false;
        s->segment_start = s->bottom;
        s->segment_travel = 0;
        return true;
    }
    s->grounded = climb_support(w, s->radius, &s->bottom, s->bottom.y, s->bottom.y);
    return s->grounded;
}

static bool follow_path(const struct zclimb_world *w, struct zclimb_state *s, double travel)
{
    climb_vec target = s->path[s->segment];
    climb_vec gap = climb_sub(target, s->segment_start);
    double distance = sqrt(climb_dot(gap, gap));
    s->segment_travel += travel;
    if (s->segment_travel < distance) {
        climb_vec point = climb_lerp(s->segment_start, target, s->segment_travel / distance);
        if (!move_to(w, s, point)) return false;
        if (s->grounded)
            s->grounded = climb_support(w, s->radius, &s->bottom, s->bottom.y, s->bottom.y);
        return true;
    }
    return move_to(w, s, target) && finish_segment(w, s);
}

static bool advance(const struct zclimb_world *w, struct zclimb_state *s,
    const struct zclimb_input *input, double dt)
{
    if (s->phase == ZCLIMB_IDLE || s->phase == ZCLIMB_RELEASE)
        return climb_clear(w, s, s->bottom, s->bottom);
    if (input->cancel || input->stamina == 0) {
        s->phase = ZCLIMB_RELEASE;
        s->grounded = false;
        s->edge_stop = false;
        return climb_clear(w, s, s->bottom, s->bottom);
    }
    if (s->mode == ZCLIMB_LEDGE_SHIMMY && !climb_ledge_face(w, &s->ledge)) return false;
    if (s->phase == ZCLIMB_TRAVERSE) {
        if (s->mode == ZCLIMB_LADDER) return ladder(w, s, dt, input->drive);
        if (s->mode == ZCLIMB_LEDGE_SHIMMY) return shimmy(w, s, dt * .85, input->drive);
    }
    return follow_path(w, s, dt * 2);
}

enum zcontract_err zclimb_tick(struct zclimb_state *state,
    const struct zclimb_world *world, const struct zclimb_input *input,
    double dt, struct zclimb_pose *out)
{
    if (!out || !tick_valid(state, input, dt) || !climb_world_valid(world))
        return ZCONTRACT_INVALID_ARG;
    struct zclimb_state next = *state;
    if (!advance(world, &next, input, fmin(dt, 1e6))) return ZCONTRACT_DENIED;
    publish(world, state, out, &next);
    return ZCONTRACT_OK;
}

enum zcontract_err zclimb_handoff(const struct zclimb_pose *pose,
    struct zchar_controller *character)
{
    if (!pose || !character_valid(character) || !climb_vector_valid(pose->bottom)
        || pose->phase != ZCLIMB_RELEASE) return ZCONTRACT_INVALID_ARG;
    character->position[0] = pose->bottom.x;
    character->position[1] = pose->bottom.y;
    character->position[2] = pose->bottom.z;
    for (unsigned i = 0; i < 3; ++i) {
        character->velocity[i] = 0;
        character->ground_normal[i] = 0;
    }
    character->ground_normal[1] = pose->grounded ? 1 : 0;
    character->grounded = pose->grounded;
    character->state = pose->grounded ? ZCHAR_IDLE : ZCHAR_FALL;
    character->ceiling_hit = false;
    character->coyote_remaining = 0;
    character->jump_buffer_remaining = 0;
    return ZCONTRACT_OK;
}
