/* SPDX-License-Identifier: Apache-2.0 */
#include <string.h>
#include "zbp_internal.h"

enum {
    FRAME_TICK_LIMIT = 25,
    /* Bounce and gutter, plus hit, down and wall per pin, plus every pair. */
    TICK_EVENT_LIMIT = 2 + 3*ZBP_PIN_COUNT + ZBP_PIN_COUNT*(ZBP_PIN_COUNT-1)/2,
    FRAME_EVENT_LIMIT = FRAME_TICK_LIMIT * TICK_EVENT_LIMIT
};

void zbp_emit(struct zbp_output *out, enum zbp_event_type type, vec p, double impulse,
              unsigned a, unsigned b, double time)
{
    if (out->count == out->cap) return;
    out->events[out->count++] = (struct zbp_event){
        .type = type, .time_s = time, .pos = {p.x,p.y,p.z}, .impulse_ns = impulse,
        .board = board(p.x), .body_a = a, .body_b = b
    };
}

static bool buffers_valid(struct zbp_world *world, struct zbp_event *events, size_t cap,
                          const size_t *count)
{
    if (!world || !count || cap > SIZE_MAX / sizeof(*events)) return false;
    size_t bytes = cap * sizeof(*events);
    if (bytes && !events) return false;
    return !zbp_overlap(world, sizeof(*world), count, sizeof(*count)) &&
           !zbp_overlap(world, sizeof(*world), events, bytes) &&
           !zbp_overlap(events, bytes, count, sizeof(*count));
}

enum zcontract_err zbp_world_step(struct zbp_world *world, double dt,
                                  struct zbp_event *events, size_t cap, size_t *out_count)
{
    if (!buffers_valid(world, events, cap, out_count)) return ZCONTRACT_INVALID_ARG;
    if (!zcontract_si_finite_dt(dt) || !range(dt, 0, 0.05)) return ZCONTRACT_OUT_OF_RANGE;
    if (!zbp_world_valid(world)) return ZCONTRACT_CORRUPT;

    double elapsed = world->remainder_s + dt;
    unsigned ticks = (unsigned)floor(elapsed / ZBP_SUBSTEP_S + 1e-10);
    if (ticks > ZBP_MAX_TICKS - world->ticks) return ZCONTRACT_OVERFLOW;

    /* Stage the complete frame so a numerical range failure can preserve
       caller bytes, including any event prefix produced before the failure. */
    struct zbp_world next = *world;
    struct zbp_event frame_events[FRAME_EVENT_LIMIT];
    struct zbp_output out = {
        .events = frame_events, .cap = cap < FRAME_EVENT_LIMIT ? cap : FRAME_EVENT_LIMIT
    };
    next.remainder_s = fmax(0, elapsed - ticks * ZBP_SUBSTEP_S);
    for (unsigned i = 0; i < ticks; ++i) {
        out.time = (double)++next.ticks * ZBP_SUBSTEP_S;
        if (next.released) zbp_ball_tick(&next, &out);
        zbp_pins_tick(&next, &out);
    }
    if (!zbp_world_valid(&next)) return ZCONTRACT_OUT_OF_RANGE;
    *world = next;
    if (out.count) memcpy(events, frame_events, out.count * sizeof(*events));
    *out_count = out.count;
    return ZCONTRACT_OK;
}

bool zbp_world_settled(const struct zbp_world *world)
{
    if (!world) return false;
    for (unsigned i = 0; i < ZBP_PIN_COUNT; ++i)
        if (!world->pins[i].asleep) return false;
    if (!world->released) return true;
    const struct zbp_ball_state *ball = &world->ball;
    if (ball->pit) return ball->body.pos.y < -0.55;
    return ball->in_contact && norm(ball->body.vel) < 1e-3 && norm(ball->body.omega) < 1e-2;
}

unsigned zbp_world_standing(const struct zbp_world *world)
{
    if (!world) return 0;
    unsigned standing = 0;
    for (unsigned i = 0; i < ZBP_PIN_COUNT; ++i)
        if (!zbp_pin_down(&world->pins[i])) ++standing;
    return standing;
}
