/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zroadnet/zroadnet.h"

#include <math.h>

static bool transit_schedule_valid(const struct zroadnet_line_cfg *cfg)
{
    double arrival = 0;
    for (uint32_t stop = 0; stop < cfg->stop_count; ++stop) {
        double departure = cfg->departure_s[stop];
        double travel = cfg->travel_s[stop];
        double dwell = cfg->dwell_s[stop];
        double next_arrival = departure + travel;
        if (!isfinite(departure) || !zcontract_si_finite_dt(travel) ||
            !isfinite(dwell) || dwell < 0 || departure < arrival ||
            dwell > departure - arrival || next_arrival <= departure ||
            next_arrival > cfg->period_s)
            return false;
        arrival = next_arrival;
    }
    return true;
}

static void transit_locate(struct zroadnet_line *line)
{
    const struct zroadnet_line_cfg *cfg = &line->cfg;
    for (uint32_t stop = 0; stop < cfg->stop_count; ++stop) {
        double departure = cfg->departure_s[stop];
        double arrival = departure + cfg->travel_s[stop];
        if (line->elapsed_s < arrival) {
            line->stop = stop;
            line->moving = line->elapsed_s >= departure;
            return;
        }
    }
    line->stop = 0;
    line->moving = false;
}

/* Binary division keeps the full loop count even beyond double's integer precision. */
static enum zcontract_err transit_divide(double period, double *time, uint64_t *loops)
{
    if (*time < period)
        return ZCONTRACT_OK;
    int time_exponent, period_exponent;
    double time_fraction = frexp(*time, &time_exponent);
    double period_fraction = frexp(period, &period_exponent);
    int bit = time_exponent - period_exponent;
    if (time_fraction < period_fraction)
        --bit;
    if (bit >= 64)
        return ZCONTRACT_OVERFLOW;
    for (; bit >= 0; --bit) {
        double chunk = ldexp(period, bit);
        if (*time >= chunk) {
            *time -= chunk;
            *loops |= UINT64_C(1) << bit;
        }
    }
    return ZCONTRACT_OK;
}

enum zcontract_err zroadnet_transit_init(struct zroadnet_transit *table,
                                        uint32_t node_count)
{
    if (!table || node_count == 0)
        return ZCONTRACT_INVALID_ARG;
    *table = (struct zroadnet_transit){.node_count = node_count};
    return ZCONTRACT_OK;
}

enum zcontract_err zroadnet_transit_add(struct zroadnet_transit *table,
                                       const struct zroadnet_line_cfg *cfg,
                                       uint32_t *line)
{
    if (!table || !cfg || !line || table->node_count == 0)
        return ZCONTRACT_INVALID_ARG;
    if (table->line_count >= ZROADNET_TRANSIT_MAX_LINES)
        return ZCONTRACT_CAPACITY;
    if (cfg->stop_count < 2 || cfg->stop_count > ZROADNET_TRANSIT_MAX_STOPS ||
        cfg->capacity == 0 || !zcontract_si_finite_dt(cfg->period_s))
        return ZCONTRACT_INVALID_ARG;
    if (cfg->kind != ZROADNET_BUS && cfg->kind != ZROADNET_TRAM)
        return ZCONTRACT_INVALID_ARG;
    for (uint32_t stop = 0; stop < cfg->stop_count; ++stop)
        if (cfg->stops[stop] >= table->node_count)
            return ZCONTRACT_OUT_OF_RANGE;
    if (!transit_schedule_valid(cfg))
        return ZCONTRACT_INVALID_ARG;

    uint32_t index = table->line_count;
    table->lines[index] = (struct zroadnet_line){.cfg = *cfg};
    transit_locate(&table->lines[index]);
    table->line_count = index + 1;
    *line = index;
    return ZCONTRACT_OK;
}

enum zcontract_err zroadnet_transit_step(struct zroadnet_transit *table,
                                        uint32_t line, double dt)
{
    if (!table || !isfinite(dt) || dt < 0)
        return ZCONTRACT_INVALID_ARG;
    if (line >= table->line_count || line >= ZROADNET_TRANSIT_MAX_LINES)
        return ZCONTRACT_OUT_OF_RANGE;

    struct zroadnet_line *record = &table->lines[line];
    double period = record->cfg.period_s;
    uint64_t loops = 0;
    enum zcontract_err err = transit_divide(period, &dt, &loops);
    if (err != ZCONTRACT_OK)
        return err;

    /* Use the larger phase to compute the wrap distance before adding phases. */
    double large = fmax(dt, record->elapsed_s);
    double small = fmin(dt, record->elapsed_s);
    double to_wrap = period - large;
    uint64_t remaining_loops = UINT64_MAX - record->loops;
    if (loops > remaining_loops)
        return ZCONTRACT_OVERFLOW;
    double phase;
    if (small >= to_wrap) {
        if (loops == remaining_loops)
            return ZCONTRACT_OVERFLOW;
        ++loops;
        phase = small - to_wrap;
    } else {
        phase = fmin(large + small, nextafter(period, 0));
    }

    record->loops += loops;
    record->elapsed_s = phase;
    transit_locate(record);
    return ZCONTRACT_OK;
}

enum zcontract_err zroadnet_transit_exchange(struct zroadnet_transit *table,
                                            uint32_t line, uint32_t alight,
                                            uint32_t board)
{
    if (!table)
        return ZCONTRACT_INVALID_ARG;
    if (line >= table->line_count || line >= ZROADNET_TRANSIT_MAX_LINES)
        return ZCONTRACT_OUT_OF_RANGE;
    struct zroadnet_line *record = &table->lines[line];
    if (record->moving)
        return ZCONTRACT_DENIED;
    if (alight > record->onboard)
        return ZCONTRACT_OUT_OF_RANGE;
    uint32_t remaining = record->onboard - alight;
    if (board > record->cfg.capacity - remaining)
        return ZCONTRACT_CAPACITY;
    record->onboard = remaining + board;
    return ZCONTRACT_OK;
}
