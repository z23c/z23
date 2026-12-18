/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zroadnet/zroadnet.h"

/* ztraffic owns the single zone slot. The full generational handle stays
 * with the intersection so a stale vehicle cannot release the slot. */
enum { VEHICLE_SLOT = 0 };

static bool all_red(uint32_t phase)
{
    return phase == ZTRF_ALL_RED_BEFORE_EW || phase == ZTRF_ALL_RED_BEFORE_NS;
}

static bool walk_duration_valid(double seconds)
{
    return seconds >= ZTRF_MIN_PHASE_S && seconds <= ZTRF_MAX_PHASE_S;
}

enum zcontract_err zroadnet_signal_init(struct zroadnet_signal *signal,
                                       const struct zroadnet_signal_cfg *cfg,
                                       const struct zroadnet_network *network,
                                       uint32_t node)
{
    if (signal == nullptr || cfg == nullptr || network == nullptr)
        return ZCONTRACT_INVALID_ARG;
    if (node >= network->node_count || !walk_duration_valid(cfg->walk_s))
        return ZCONTRACT_OUT_OF_RANGE;

    struct zroadnet_signal next = {
        .network = network,
        .node = node,
        .walk_s = cfg->walk_s,
    };
    if (ztrf_signal_init(&next.vehicle, &cfg->vehicle) != ZTRF_OK)
        return ZCONTRACT_OUT_OF_RANGE;
    ztrf_zone_init(&next.zone);
    *signal = next;
    return ZCONTRACT_OK;
}

static void step_walk(struct zroadnet_signal *signal, double dt)
{
    signal->walk_elapsed += dt;
    if (signal->walk_elapsed >= signal->walk_s) {
        signal->walk_elapsed = 0.0;
        signal->walking = false;
        signal->post_walk = true;
    }
}

static void step_vehicle(struct zroadnet_signal *signal, struct ztrf_signal next)
{
    uint32_t phase = signal->vehicle.phase;
    if (all_red(phase) && signal->zone.count != 0)
        return;
    if (phase == ZTRF_ALL_RED_BEFORE_NS && next.phase == ZTRF_NS_GREEN) {
        if (!signal->post_walk) {
            signal->vehicle.elapsed = 0.0;
            signal->walking = true;
            return;
        }
        signal->post_walk = false;
    }
    /* Give each all-red interval its full duration, including after an
     * occupied intersection clears. */
    if (all_red(next.phase) && phase != next.phase)
        next.elapsed = 0.0;
    signal->vehicle = next;
}

enum zcontract_err zroadnet_signal_step(struct zroadnet_signal *signal, double dt)
{
    if (signal == nullptr || signal->network == nullptr)
        return ZCONTRACT_INVALID_ARG;

    struct ztrf_signal next = signal->vehicle;
    if (ztrf_signal_step(&next, dt) != ZTRF_OK)
        return ZCONTRACT_OUT_OF_RANGE;
    if (signal->walking)
        step_walk(signal, dt);
    else
        step_vehicle(signal, next);
    return ZCONTRACT_OK;
}

enum zcontract_err zroadnet_signal_phase(const struct zroadnet_signal *signal,
                                        enum zroadnet_phase *phase)
{
    static const enum zroadnet_phase phases[] = {
        [ZTRF_NS_GREEN] = ZROADNET_NS_GREEN,
        [ZTRF_NS_YELLOW] = ZROADNET_NS_YELLOW,
        [ZTRF_ALL_RED_BEFORE_EW] = ZROADNET_ALL_RED,
        [ZTRF_EW_GREEN] = ZROADNET_EW_GREEN,
        [ZTRF_EW_YELLOW] = ZROADNET_EW_YELLOW,
        [ZTRF_ALL_RED_BEFORE_NS] = ZROADNET_ALL_RED,
    };

    if (signal == nullptr || signal->network == nullptr || phase == nullptr)
        return ZCONTRACT_INVALID_ARG;
    if (signal->vehicle.phase > ZTRF_ALL_RED_BEFORE_NS)
        return ZCONTRACT_OUT_OF_RANGE;
    *phase = signal->walking ? ZROADNET_PED_WALK : phases[signal->vehicle.phase];
    return ZCONTRACT_OK;
}

enum zcontract_err zroadnet_signal_light(const struct zroadnet_signal *signal,
                                        enum ztrf_axis axis, enum ztrf_light *light)
{
    if (signal == nullptr || signal->network == nullptr || light == nullptr)
        return ZCONTRACT_INVALID_ARG;
    uint32_t vehicle_light;
    if (ztrf_signal_light(&signal->vehicle, (uint32_t)axis, &vehicle_light) != ZTRF_OK)
        return ZCONTRACT_OUT_OF_RANGE;
    *light = signal->walking ? ZTRF_RED : (enum ztrf_light)vehicle_light;
    return ZCONTRACT_OK;
}

enum zcontract_err zroadnet_signal_enter(const struct zroadnet_network *network,
                                        struct zroadnet_signal *signal, uint32_t node,
                                        uint32_t in_lane, uint32_t out_lane,
                                        enum zroadnet_mode mode, zcontract_handle vehicle)
{
    if (network == nullptr || signal == nullptr || network != signal->network ||
        node != signal->node || !zcontract_handle_is_valid(vehicle))
        return ZCONTRACT_INVALID_ARG;
    if (!zroadnet_turn_allowed(network, in_lane, out_lane, mode))
        return ZCONTRACT_DENIED;
    const struct zroadnet_lane *approach = &network->lanes[in_lane];
    if (approach->to != node || network->lanes[out_lane].from != node)
        return ZCONTRACT_DENIED;

    enum ztrf_light light;
    enum zcontract_err result = zroadnet_signal_light(signal, approach->axis, &light);
    if (result != ZCONTRACT_OK)
        return result;
    if (light != ZTRF_GREEN || signal->zone.count != 0)
        return ZCONTRACT_DENIED;
    if (ztrf_zone_reserve(&signal->zone, &signal->vehicle, approach->axis,
                          VEHICLE_SLOT) != ZTRF_OK)
        return ZCONTRACT_DENIED;
    signal->occupant = vehicle;
    return ZCONTRACT_OK;
}

enum zcontract_err zroadnet_signal_leave(struct zroadnet_signal *signal,
                                        zcontract_handle vehicle)
{
    if (signal == nullptr || signal->network == nullptr)
        return ZCONTRACT_INVALID_ARG;
    if (!zcontract_handle_is_valid(vehicle) || vehicle != signal->occupant)
        return ZCONTRACT_STALE_HANDLE;
    if (ztrf_zone_release(&signal->zone, VEHICLE_SLOT) != ZTRF_OK)
        return ZCONTRACT_STALE_HANDLE;
    signal->occupant = 0;
    return ZCONTRACT_OK;
}
