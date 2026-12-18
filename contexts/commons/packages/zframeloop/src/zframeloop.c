/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <string.h>

struct plan {
    uint64_t remainder;
    uint64_t steps;
    uint64_t dropped;
    uint32_t run;
};

static bool valid_config(const struct zframeloop_config *config)
{
    return config->fixed_dt_ns && config->max_catchup_steps &&
           config->history_size && config->history_size <= ZFRAMELOOP_HISTORY_CAP &&
           config->down_after && config->up_after && config->recovery_permille &&
           config->recovery_permille < 1000u && config->min_tier <= config->initial_tier &&
           config->initial_tier <= config->max_tier;
}

void zframeloop_config_default(struct zframeloop_config *config)
{
    if (!config)
        return;
    memset(config, 0, sizeof *config);
    config->fixed_dt_ns = UINT64_C(16666667);
    config->max_catchup_steps = 8u;
    config->history_size = 16u;
    config->down_after = 4u;
    config->up_after = 8u;
    config->recovery_permille = 800u;
    config->max_tier = 3u;
    config->initial_tier = 3u;
}

bool zframeloop_init(struct zframeloop *loop,
                     const struct zframeloop_config *config)
{
    if (!loop || !config)
        return false;
    struct zframeloop_config copy = *config;
    if (!valid_config(&copy))
        return false;
    memset(loop, 0, sizeof *loop);
    loop->config = copy;
    loop->quality_tier = copy.initial_tier;
    loop->alpha_den = copy.fixed_dt_ns;
    loop->last_frame.failed_stage = ZFRAMELOOP_STAGE_NONE;
    zfl_digest_init(loop);
    return true;
}

static bool valid_loop(const struct zframeloop *loop)
{
    return loop && valid_config(&loop->config) &&
           loop->accumulator_ns < loop->config.fixed_dt_ns &&
           loop->alpha_den == loop->config.fixed_dt_ns &&
           loop->alpha_num < loop->alpha_den &&
           loop->history_count <= loop->config.history_size &&
           loop->history_next < loop->config.history_size;
}

static struct plan make_plan(const struct zframeloop *loop, uint64_t delta_ns)
{
    struct plan plan = {0};
    uint64_t dt = loop->config.fixed_dt_ns;
    uint64_t add_remainder = delta_ns % dt;
    uint64_t gap = dt - loop->accumulator_ns;
    bool carry = add_remainder >= gap;
    plan.remainder = carry ? add_remainder - gap : loop->accumulator_ns + add_remainder;
    plan.steps = delta_ns / dt + (carry ? 1u : 0u);
    plan.run = plan.steps > loop->config.max_catchup_steps ?
               loop->config.max_catchup_steps : (uint32_t)plan.steps;
    plan.dropped = plan.steps - plan.run;
    return plan;
}

static struct zframeloop_result result(const struct zframeloop *loop,
                                       enum zframeloop_status status,
                                       enum zframeloop_stage failed)
{
    struct zframeloop_result out = {0};
    out.status = status;
    out.failed_stage = failed;
    if (loop) {
        if (status != ZFRAMELOOP_INVALID && status != ZFRAMELOOP_OVERFLOW) {
            out.ticks = loop->last_frame.ticks;
            out.dropped_ticks = loop->last_frame.dropped_ticks;
        }
        out.digest = loop->digest;
    }
    return out;
}

static void drop_ticks(struct zframeloop *loop, uint64_t count)
{
    uint64_t ns = zfl_sat_mul(count, loop->config.fixed_dt_ns);
    loop->last_frame.dropped_ticks = zfl_sat_add(loop->last_frame.dropped_ticks, count);
    loop->last_frame.dropped_ns = zfl_sat_add(loop->last_frame.dropped_ns, ns);
    loop->dropped_ticks = zfl_sat_add(loop->dropped_ticks, count);
    loop->dropped_ns = zfl_sat_add(loop->dropped_ns, ns);
}

static bool run_stage(struct zframeloop *loop, enum zframeloop_stage stage)
{
    struct zframeloop_stage_info info = {
        .tick = loop->tick,
        .frame = loop->frames - 1u,
        .fixed_dt_ns = loop->config.fixed_dt_ns,
        .alpha_num = loop->alpha_num,
        .alpha_den = loop->alpha_den,
        .quality_tier = loop->quality_tier,
        .stage = stage
    };
    struct zframeloop_measurement measurement = {0};
    zframeloop_stage_fn callback = loop->config.stages[stage];
    bool ok = !callback || callback(loop->config.user, &info, &measurement);
    zfl_account_stage(loop, stage, &measurement);
    zfl_digest_stage(loop, stage, info.tick, ok);
    return ok;
}

static struct zframeloop_result finish(struct zframeloop *loop,
                                       enum zframeloop_status status,
                                       enum zframeloop_stage failed,
                                       uint32_t completed)
{
    loop->last_frame.ticks = completed;
    loop->last_frame.status = status;
    loop->last_frame.failed_stage = failed;
    zfl_digest_frame_end(loop);
    return result(loop, status, failed);
}

static struct zframeloop_result abort_frame(struct zframeloop *loop,
                                            enum zframeloop_stage stage,
                                            uint32_t completed,
                                            uint32_t planned)
{
    drop_ticks(loop, planned - completed);
    return finish(loop, ZFRAMELOOP_STAGE_FAILED, stage, completed);
}

static bool advance_tick(struct zframeloop *loop, enum zframeloop_stage *failed)
{
    for (unsigned stage = ZFRAMELOOP_INPUT; stage <= ZFRAMELOOP_WORLD_TX; ++stage) {
        if (!run_stage(loop, (enum zframeloop_stage)stage)) {
            *failed = (enum zframeloop_stage)stage;
            return false;
        }
    }
    ++loop->tick;
    return true;
}

struct zframeloop_result zframeloop_frame(struct zframeloop *loop,
                                          uint64_t delta_ns)
{
    if (!valid_loop(loop))
        return result(loop, ZFRAMELOOP_INVALID, ZFRAMELOOP_STAGE_NONE);
    struct plan plan = make_plan(loop, delta_ns);
    if (loop->frames == UINT64_MAX || plan.run > UINT64_MAX - loop->tick)
        return result(loop, ZFRAMELOOP_OVERFLOW, ZFRAMELOOP_STAGE_NONE);
    ++loop->frames;
    memset(&loop->last_frame, 0, sizeof loop->last_frame);
    loop->last_frame.failed_stage = ZFRAMELOOP_STAGE_NONE;
    loop->accumulator_ns = plan.remainder;
    loop->alpha_num = plan.remainder;
    drop_ticks(loop, plan.dropped);
    zfl_digest_frame_start(loop, delta_ns, plan.steps, plan.dropped);
    uint32_t completed = 0;
    while (completed < plan.run) {
        enum zframeloop_stage failed = ZFRAMELOOP_STAGE_NONE;
        if (!advance_tick(loop, &failed))
            return abort_frame(loop, failed, completed, plan.run);
        ++completed;
    }
    for (unsigned stage = ZFRAMELOOP_AUDIO; stage <= ZFRAMELOOP_RENDER; ++stage) {
        if (!run_stage(loop, (enum zframeloop_stage)stage))
            return abort_frame(loop, (enum zframeloop_stage)stage,
                               completed, plan.run);
    }
    zfl_governor(loop);
    return finish(loop, plan.dropped ? ZFRAMELOOP_CLAMPED : ZFRAMELOOP_OK,
                  ZFRAMELOOP_STAGE_NONE, completed);
}
