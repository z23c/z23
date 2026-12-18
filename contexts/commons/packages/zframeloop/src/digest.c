/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static void byte(struct zframeloop *loop, uint8_t value)
{
    loop->digest ^= value;
    loop->digest *= UINT64_C(1099511628211);
}

static void number(struct zframeloop *loop, uint64_t value)
{
    for (unsigned i = 0; i < 8u; ++i) {
        byte(loop, (uint8_t)value);
        value >>= 8u;
    }
}

static void tag(struct zframeloop *loop, uint8_t value)
{
    byte(loop, value);
}

void zfl_digest_init(struct zframeloop *loop)
{
    loop->digest = UINT64_C(14695981039346656037);
    tag(loop, 0x01u);
    number(loop, loop->config.fixed_dt_ns);
    number(loop, loop->config.max_catchup_steps);
    number(loop, loop->config.initial_tier);
}

void zfl_digest_frame_start(struct zframeloop *loop, uint64_t delta_ns,
                            uint64_t steps, uint64_t dropped)
{
    tag(loop, 0x10u);
    number(loop, loop->frames);
    number(loop, delta_ns);
    number(loop, steps);
    number(loop, dropped);
    number(loop, loop->accumulator_ns);
}

void zfl_digest_stage(struct zframeloop *loop, enum zframeloop_stage stage,
                      uint64_t tick, bool succeeded)
{
    tag(loop, 0x20u);
    number(loop, (uint64_t)stage);
    number(loop, tick);
    number(loop, loop->frames);
    byte(loop, succeeded ? 1u : 0u);
}

void zfl_digest_frame_end(struct zframeloop *loop)
{
    tag(loop, 0x40u);
    number(loop, loop->last_frame.status);
    number(loop, loop->last_frame.failed_stage);
    number(loop, loop->last_frame.ticks);
    number(loop, loop->last_frame.dropped_ticks);
    number(loop, loop->alpha_num);
    number(loop, loop->alpha_den);
}

uint64_t zframeloop_digest(const struct zframeloop *loop)
{
    return loop ? loop->digest : 0;
}
