/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Whole-frame orchestration and status names.
 */
#include "zruntime/zruntime.h"

#include <stddef.h>
#include <string.h>

const char *zrt_status_name(zrt_status status)
{
    static const char *const names[] = {
        "ok", "bad-argument", "bad-delta", "capacity-full", "system-failed",
        "halted", "busy", "entity-exists", "entity-missing", "bad-value"
    };
    if ((unsigned)status >= sizeof names / sizeof names[0])
        return "unknown";
    return names[status];
}

/* Everything that can be refused is refused before time is consumed. */
static zrt_status zrt_runtime_check(const zrt_runtime *rt)
{
    if (!rt || !rt->pacer || !rt->pipeline)
        return ZRT_ERR_ARG;
    if (rt->tx && (!rt->world || !rt->scratch ||
                   rt->scratch == rt->world->entities))
        return ZRT_ERR_ARG;
    if (rt->pipeline->running)
        return ZRT_ERR_BUSY;
    return rt->pipeline->halted ? ZRT_ERR_HALTED : ZRT_OK;
}

static uint64_t zrt_now(const zrt_runtime *rt)
{
    return rt->clock ? rt->clock(rt->clock_user) : 0;
}

static void zrt_runtime_record(const zrt_runtime *rt, uint64_t start_us,
                               const zrt_run *run)
{
    if (!rt->profile || !rt->clock)
        return;
    uint64_t end_us = zrt_now(rt);
    uint64_t spent = end_us > start_us ? end_us - start_us : 0;
    if (spent > UINT32_MAX)
        spent = UINT32_MAX;
    (void)zrt_profile_record(rt->profile, run->phase_us, (uint32_t)spent);
}

zrt_status zrt_runtime_frame(zrt_runtime *runtime, double dt_s,
                             zrt_frame *out)
{
    if (!out)
        return ZRT_ERR_ARG;
    memset(out, 0, sizeof *out);
    zrt_status status = zrt_runtime_check(runtime);
    if (status != ZRT_OK)
        return status;
    uint64_t start_us = zrt_now(runtime);
    status = zrt_pacer_advance(runtime->pacer, dt_s, &out->step);
    if (status != ZRT_OK)
        return status;
    status = zrt_pipeline_run(runtime->pipeline, &out->step, runtime->clock,
                              runtime->clock_user, &out->run);
    if (status != ZRT_OK) {
        zrt_tx_discard(runtime->tx);
    } else if (runtime->tx) {
        out->tx_status = zrt_tx_commit(runtime->tx, runtime->world,
                                       runtime->scratch,
                                       &out->tx_failed_index);
        status = out->tx_status;
    }
    zrt_runtime_record(runtime, start_us, &out->run);
    return status;
}
