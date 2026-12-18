/* SPDX-License-Identifier: Apache-2.0 */
#include "zcontract/zcontract.h"

enum zcontract_err zcontract_clock_init(struct zcontract_clock *clock, uint64_t step_ns,
                                        uint32_t max_substeps)
{
    if (!clock || !step_ns || !max_substeps)
        return ZCONTRACT_INVALID_ARG;
    *clock = (struct zcontract_clock){.step_ns = step_ns, .max_substeps = max_substeps};
    return ZCONTRACT_OK;
}

enum zcontract_err zcontract_clock_advance(struct zcontract_clock *clock, uint64_t frame_dt_ns,
                                           uint32_t *out_steps)
{
    if (!clock || !out_steps || !clock->step_ns || !clock->max_substeps)
        return ZCONTRACT_INVALID_ARG;
    const uint64_t step = clock->step_ns;
    if (clock->accum_ns >= step)
        return ZCONTRACT_CORRUPT;

    /* Divide first so even a full-width frame plus carry cannot wrap. */
    uint64_t steps = frame_dt_ns / step;
    uint64_t rest = frame_dt_ns % step;
    uint64_t gap = step - clock->accum_ns;
    if (rest >= gap) {
        ++steps;
        rest -= gap;
    } else {
        rest += clock->accum_ns;
    }
    if (steps > clock->max_substeps)
        steps = clock->max_substeps;
    if (steps > UINT64_MAX - clock->tick)
        return ZCONTRACT_OVERFLOW;

    clock->tick += steps;
    clock->accum_ns = rest;
    double alpha = (double)rest / (double)step;
    clock->alpha = alpha < 1 ? alpha : 0x1.fffffffffffffp-1;
    *out_steps = (uint32_t)steps;
    return ZCONTRACT_OK;
}
