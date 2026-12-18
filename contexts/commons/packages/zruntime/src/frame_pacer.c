/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Fixed-step accumulator.  The delta is rounded to whole nanoseconds once;
 * after that all arithmetic is integer, so tick counts cannot drift.
 */
#include "zruntime/zruntime.h"

#include <math.h>
#include <string.h>

static const uint64_t zrt_tick_units = 1000000000ull; /* ns * tick_hz */

zrt_status zrt_pacer_init(zrt_pacer *pacer, const zrt_pacer_config *cfg)
{
    if (!pacer)
        return ZRT_ERR_ARG;
    memset(pacer, 0, sizeof *pacer);
    if (!cfg || cfg->tick_hz < 1 || cfg->tick_hz > ZRT_MAX_TICK_HZ)
        return ZRT_ERR_ARG;
    if (cfg->max_substeps < 1 || cfg->max_substeps > ZRT_MAX_SUBSTEPS)
        return ZRT_ERR_ARG;
    if (!isfinite(cfg->max_dt_s) || cfg->max_dt_s < 1e-9 ||
        cfg->max_dt_s > ZRT_MAX_DT_LIMIT_S)
        return ZRT_ERR_ARG;
    pacer->cfg = *cfg;
    pacer->ready = true;
    return ZRT_OK;
}

zrt_status zrt_pacer_advance(zrt_pacer *pacer, double dt_s, zrt_step *out)
{
    if (!pacer || !out || !pacer->ready)
        return ZRT_ERR_ARG;
    memset(out, 0, sizeof *out);
    if (!isfinite(dt_s) || dt_s <= 0.0)
        return ZRT_ERR_DT;
    bool clamped = dt_s > pacer->cfg.max_dt_s;
    double used_s = clamped ? pacer->cfg.max_dt_s : dt_s;
    uint64_t delta_ns = (uint64_t)(used_s * 1e9 + 0.5);
    if (delta_ns == 0)
        return ZRT_ERR_DT;

    pacer->accumulator += delta_ns * pacer->cfg.tick_hz;
    uint64_t due = pacer->accumulator / zrt_tick_units;
    pacer->accumulator %= zrt_tick_units;
    uint64_t run = due > pacer->cfg.max_substeps ? pacer->cfg.max_substeps
                                                 : due;
    out->substeps = (uint32_t)run;
    out->dropped_ticks = due - run;
    out->dt_clamped = clamped;
    out->alpha = (double)pacer->accumulator / (double)zrt_tick_units;
    out->fixed_dt_s = 1.0 / (double)pacer->cfg.tick_hz;
    out->first_tick_id = pacer->tick_id;
    out->frame_id = pacer->frame_id;
    pacer->tick_id += run;
    pacer->frame_id++;
    return ZRT_OK;
}
