/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Two-axis signal with all-red clearance, conflict-zone reservation and the
 * stop-line rule. Phases only ever advance in order, one per step.
 */
#include "ztrf_internal.h"

static bool cfg_ok(const struct ztrf_signal_cfg *cfg)
{
    return ztrf_within(cfg->green_s, ZTRF_MIN_PHASE_S, ZTRF_MAX_PHASE_S) &&
           ztrf_within(cfg->yellow_s, ZTRF_MIN_PHASE_S, ZTRF_MAX_PHASE_S) &&
           ztrf_within(cfg->all_red_s, ZTRF_MIN_PHASE_S, ZTRF_MAX_PHASE_S);
}

static bool signal_ok(const struct ztrf_signal *sig)
{
    return cfg_ok(&sig->cfg) && sig->phase <= ZTRF_ALL_RED_BEFORE_NS &&
           ztrf_within(sig->elapsed, 0.0, ZTRF_MAX_PHASE_S);
}

static double phase_length(const struct ztrf_signal *sig)
{
    switch (sig->phase) {
    case ZTRF_NS_GREEN:
    case ZTRF_EW_GREEN:
        return sig->cfg.green_s;
    case ZTRF_NS_YELLOW:
    case ZTRF_EW_YELLOW:
        return sig->cfg.yellow_s;
    default:
        return sig->cfg.all_red_s;
    }
}

static uint32_t light_of(uint32_t phase, uint32_t axis)
{
    uint32_t first = axis == ZTRF_NS ? ZTRF_NS_GREEN : ZTRF_EW_GREEN;

    if (phase == first)
        return ZTRF_GREEN;
    return phase == first + 1u ? ZTRF_YELLOW : ZTRF_RED;
}

int ztrf_signal_init(struct ztrf_signal *sig,
                     const struct ztrf_signal_cfg *cfg)
{
    if (sig == NULL || cfg == NULL)
        return ZTRF_E_NULL;
    if (ztrf_overlaps(sig, sizeof *sig, cfg, sizeof *cfg))
        return ZTRF_E_ALIAS;
    if (!cfg_ok(cfg))
        return ZTRF_E_RANGE;
    *sig = (struct ztrf_signal){ *cfg, 0.0, ZTRF_NS_GREEN };
    return ZTRF_OK;
}

int ztrf_signal_step(struct ztrf_signal *sig, double dt)
{
    if (sig == NULL)
        return ZTRF_E_NULL;
    if (!signal_ok(sig) || !(dt > 0.0 && dt <= ZTRF_MAX_DT))
        return ZTRF_E_RANGE;
    sig->elapsed += dt;
    double length = phase_length(sig);
    if (sig->elapsed >= length) {
        sig->elapsed -= length;
        sig->phase = (sig->phase + 1u) % (ZTRF_ALL_RED_BEFORE_NS + 1u);
    }
    return ZTRF_OK;
}

int ztrf_signal_light(const struct ztrf_signal *sig, uint32_t axis,
                      uint32_t *light)
{
    if (sig == NULL || light == NULL)
        return ZTRF_E_NULL;
    if (!signal_ok(sig) || axis > ZTRF_EW)
        return ZTRF_E_RANGE;
    if (ztrf_overlaps(light, sizeof *light, sig, sizeof *sig))
        return ZTRF_E_ALIAS;
    *light = light_of(sig->phase, axis);
    return ZTRF_OK;
}

int ztrf_zone_init(struct ztrf_zone *zone)
{
    if (zone == NULL)
        return ZTRF_E_NULL;
    *zone = (struct ztrf_zone){ 0 };
    return ZTRF_OK;
}

static uint32_t zone_find(const struct ztrf_zone *zone, uint32_t id)
{
    uint32_t i = 0;

    while (i < zone->count && zone->ids[i] != id)
        ++i;
    return i;
}

int ztrf_zone_reserve(struct ztrf_zone *zone, const struct ztrf_signal *sig,
                      uint32_t axis, uint32_t id)
{
    if (zone == NULL || sig == NULL)
        return ZTRF_E_NULL;
    if (ztrf_overlaps(zone, sizeof *zone, sig, sizeof *sig))
        return ZTRF_E_ALIAS;
    if (!signal_ok(sig) || axis > ZTRF_EW || zone->count > ZTRF_ZONE_MAX)
        return ZTRF_E_RANGE;
    if (light_of(sig->phase, axis) == ZTRF_RED ||
        (zone->count != 0u && zone->axis != axis))
        return ZTRF_E_BUSY;
    if (zone_find(zone, id) < zone->count)
        return ZTRF_OK;
    if (zone->count == ZTRF_ZONE_MAX)
        return ZTRF_E_FULL;
    zone->axis = axis;
    zone->ids[zone->count++] = id;
    return ZTRF_OK;
}

int ztrf_zone_release(struct ztrf_zone *zone, uint32_t id)
{
    if (zone == NULL)
        return ZTRF_E_NULL;
    if (zone->count > ZTRF_ZONE_MAX)
        return ZTRF_E_RANGE;
    uint32_t at = zone_find(zone, id);
    if (at == zone->count)
        return ZTRF_E_RANGE;
    zone->ids[at] = zone->ids[--zone->count];
    zone->ids[zone->count] = 0u;
    return ZTRF_OK;
}

int ztrf_gate_from_signal(const struct ztrf_signal *sig,
                          const struct ztrf_zone *zone, uint32_t axis,
                          double stop_pos, int pedestrians,
                          struct ztrf_gate *gate)
{
    if (sig == NULL || gate == NULL)
        return ZTRF_E_NULL;
    if (ztrf_overlaps(gate, sizeof *gate, sig, sizeof *sig) ||
        (zone != NULL &&
         ztrf_overlaps(gate, sizeof *gate, zone, sizeof *zone)))
        return ZTRF_E_ALIAS;
    if (!signal_ok(sig) || axis > ZTRF_EW ||
        !ztrf_within(stop_pos, -ZTRF_MAX_POS, ZTRF_MAX_POS) ||
        (zone != NULL && zone->count > ZTRF_ZONE_MAX))
        return ZTRF_E_RANGE;
    bool crossing = zone != NULL && zone->count != 0u && zone->axis != axis;
    *gate = (struct ztrf_gate){ stop_pos, light_of(sig->phase, axis),
                                pedestrians != 0 || crossing };
    return ZTRF_OK;
}

bool ztrf_gate_ok(const struct ztrf_gate *gate)
{
    return ztrf_within(gate->stop_pos, -ZTRF_MAX_POS, ZTRF_MAX_POS) &&
           gate->light <= ZTRF_GREEN && gate->occupied <= 1u;
}

bool ztrf_must_stop(const struct ztrf_idm_params *p,
                    const struct ztrf_car *car, const struct ztrf_gate *gate)
{
    double ahead = gate->stop_pos - car->pos;

    if (ahead < 0.0)
        return false;
    /* Red and occupied are mandatory, however close and fast the car is. */
    if (gate->light == ZTRF_RED || gate->occupied != 0u)
        return true;
    /* Only an unoccupied yellow is optional: v^2 <= 2*b*d. */
    return gate->light == ZTRF_YELLOW &&
           car->speed * car->speed <= 2.0 * p->b_comf * ahead;
}

int ztrf_gate_holds(const struct ztrf_idm_params *p,
                    const struct ztrf_car *car, const struct ztrf_gate *gate,
                    int *holds)
{
    if (p == NULL || car == NULL || gate == NULL || holds == NULL)
        return ZTRF_E_NULL;
    if (ztrf_overlaps(holds, sizeof *holds, p, sizeof *p) ||
        ztrf_overlaps(holds, sizeof *holds, car, sizeof *car) ||
        ztrf_overlaps(holds, sizeof *holds, gate, sizeof *gate))
        return ZTRF_E_ALIAS;
    if (!ztrf_params_ok(p) || !ztrf_car_ok(car) || !ztrf_gate_ok(gate))
        return ZTRF_E_RANGE;
    *holds = ztrf_must_stop(p, car, gate);
    return ZTRF_OK;
}
