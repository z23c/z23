/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Ordered phase execution with a fail-closed latch and a call trace.
 */
#include "zruntime/zruntime.h"
#include "zrt_internal.h"

#include <stddef.h>
#include <string.h>

zrt_status zrt_pipeline_init(zrt_pipeline *pipeline)
{
    if (!pipeline)
        return ZRT_ERR_ARG;
    memset(pipeline, 0, sizeof *pipeline);
    pipeline->phase_mask = (1u << ZRT_PHASE_COUNT) - 1u;
    return ZRT_OK;
}

zrt_status zrt_pipeline_add(zrt_pipeline *pipeline, zrt_phase phase,
                            uint32_t id, zrt_system_fn fn, void *user)
{
    if (!pipeline || !fn || id == 0 || (unsigned)phase >= ZRT_PHASE_COUNT)
        return ZRT_ERR_ARG;
    if (pipeline->running)
        return ZRT_ERR_BUSY;
    for (uint32_t i = 0; i < pipeline->count; i++)
        if (pipeline->systems[i].id == id)
            return ZRT_ERR_ARG;
    if (pipeline->count >= ZRT_MAX_SYSTEMS)
        return ZRT_ERR_FULL;
    pipeline->systems[pipeline->count++] =
        (zrt_system){ .fn = fn, .user = user, .id = id, .phase = phase };
    return ZRT_OK;
}

zrt_status zrt_pipeline_set_phase(zrt_pipeline *pipeline, zrt_phase phase,
                                  bool enabled)
{
    if (!pipeline || (unsigned)phase >= ZRT_PHASE_COUNT)
        return ZRT_ERR_ARG;
    if (pipeline->running)
        return ZRT_ERR_BUSY;
    if (enabled)
        pipeline->phase_mask |= 1u << phase;
    else
        pipeline->phase_mask &= ~(1u << phase);
    return ZRT_OK;
}

void zrt_pipeline_clear_halt(zrt_pipeline *pipeline)
{
    if (pipeline)
        pipeline->halted = false;
}

/* One pass over the systems of tick->phase. */
static zrt_status zrt_run_pass(const zrt_pipeline *pipeline,
                               const zrt_tick *tick, zrt_run *out)
{
    for (uint32_t i = 0; i < pipeline->count; i++) {
        const zrt_system *system = &pipeline->systems[i];
        if (system->phase != tick->phase)
            continue;
        int rc = system->fn(system->user, tick);
        out->calls++;
        out->trace = zrt_mix(out->trace, tick->frame_id);
        out->trace = zrt_mix(out->trace, tick->tick_id);
        out->trace = zrt_mix(out->trace, (uint64_t)tick->phase);
        out->trace = zrt_mix(out->trace, tick->substep);
        out->trace = zrt_mix(out->trace, system->id);
        out->trace = zrt_mix(out->trace, (uint64_t)(int64_t)rc);
        if (rc != 0) {
            out->failed_phase = tick->phase;
            out->failed_id = system->id;
            out->failed_rc = rc;
            return ZRT_ERR_SYSTEM;
        }
    }
    return ZRT_OK;
}

static zrt_status zrt_run_phase(const zrt_pipeline *pipeline,
                                const zrt_step *step, zrt_phase phase,
                                zrt_run *out)
{
    bool fixed = phase == ZRT_PHASE_FIXED_PHYSICS;
    uint32_t passes = fixed ? step->substeps : 1u;
    for (uint32_t pass = 0; pass < passes; pass++) {
        zrt_tick tick = {
            .phase = phase, .substep = pass, .substeps = step->substeps,
            .tick_id = step->first_tick_id + pass,
            .frame_id = step->frame_id, .fixed_dt_s = step->fixed_dt_s,
            .alpha = step->alpha
        };
        zrt_status status = zrt_run_pass(pipeline, &tick, out);
        if (status != ZRT_OK)
            return status;
    }
    return ZRT_OK;
}

static uint32_t zrt_elapsed_us(uint64_t from, uint64_t to)
{
    uint64_t spent = to > from ? to - from : 0;
    return spent > UINT32_MAX ? UINT32_MAX : (uint32_t)spent;
}

zrt_status zrt_pipeline_run(zrt_pipeline *pipeline, const zrt_step *step,
                            zrt_clock_fn clock, void *clock_user,
                            zrt_run *out)
{
    if (!pipeline || !step || !out || step->substeps > ZRT_MAX_SUBSTEPS)
        return ZRT_ERR_ARG;
    if (pipeline->running)
        return ZRT_ERR_BUSY;
    memset(out, 0, sizeof *out);
    out->trace = zrt_mix_seed;
    if (pipeline->halted)
        return ZRT_ERR_HALTED;
    pipeline->running = true;
    zrt_status status = ZRT_OK;
    for (int p = 0; p < ZRT_PHASE_COUNT && status == ZRT_OK; p++) {
        if (!(pipeline->phase_mask & (1u << p)))
            continue;
        uint64_t begin = clock ? clock(clock_user) : 0;
        status = zrt_run_phase(pipeline, step, (zrt_phase)p, out);
        if (clock)
            out->phase_us[p] = zrt_elapsed_us(begin, clock(clock_user));
    }
    pipeline->running = false;
    pipeline->halted = status != ZRT_OK;
    return status;
}
