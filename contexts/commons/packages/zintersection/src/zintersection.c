/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zix_internal.h"
#include "zcontract/zcontract.h"

#include <math.h>

#define NS_THROUGH_RIGHT 0x0505u
#define EW_THROUGH_RIGHT 0x5050u
#define ALL_VEHICLES 0x7777u
#define ALL_ROUTES 0xffffu

/* Rows and columns are approach-major, in movement order. Only through
 * and right turns along the same axis share vehicle phases. */
static const unsigned conflicts[16] = {
    ALL_ROUTES ^ NS_THROUGH_RIGHT, ALL_ROUTES, ALL_ROUTES ^ NS_THROUGH_RIGHT, ALL_VEHICLES,
    ALL_ROUTES ^ EW_THROUGH_RIGHT, ALL_ROUTES, ALL_ROUTES ^ EW_THROUGH_RIGHT, ALL_VEHICLES,
    ALL_ROUTES ^ NS_THROUGH_RIGHT, ALL_ROUTES, ALL_ROUTES ^ NS_THROUGH_RIGHT, ALL_VEHICLES,
    ALL_ROUTES ^ EW_THROUGH_RIGHT, ALL_ROUTES, ALL_ROUTES ^ EW_THROUGH_RIGHT, ALL_VEHICLES,
};

unsigned zix_approach_bit(enum zix_approach leg)
{
    return (unsigned)leg <= ZIX_W ? 1u << leg : 0u;
}

unsigned zix_movement_bit(enum zix_approach leg, enum zix_movement movement)
{
    if ((unsigned)leg > ZIX_W || (unsigned)movement > ZIX_CROSSWALK) return 0;
    return ZIX_MOVEMENT_BIT(leg, movement);
}

static bool valid_controls(const struct zix_config *cfg)
{
    unsigned legs = cfg->approaches;
    if ((unsigned)cfg->control > ZIX_ROUNDABOUT) return false;
    if (legs != 7u && legs != 11u && legs != 13u && legs != 14u && legs != 15u) return false;
    if (cfg->control != ZIX_TWO_WAY_STOP) return cfg->priority_approaches == 0u;
    return cfg->priority_approaches == (legs & 5u) || cfg->priority_approaches == (legs & 10u);
}

static bool valid_durations(const struct zix_config *cfg)
{
    return zcontract_si_finite_dt(cfg->green_s) &&
           zcontract_si_finite_dt(cfg->yellow_s) &&
           zcontract_si_finite_dt(cfg->all_red_s) &&
           zcontract_si_finite_dt(cfg->walk_s) &&
           zcontract_si_finite_dt(cfg->flashing_s) &&
           isfinite(cfg->extension_s) && cfg->extension_s >= 0.0;
}

static void available_routes(struct zix_junction *j)
{
    static const unsigned exit_offset[] = {2u, 1u, 3u};
    for (unsigned leg = ZIX_N; leg <= ZIX_W; ++leg) {
        if (!(j->cfg.approaches & zix_approach_bit(leg))) continue;
        j->crosswalks |= ZIX_MOVEMENT_BIT(leg, ZIX_CROSSWALK);
        for (unsigned move = ZIX_THROUGH; move <= ZIX_RIGHT; ++move) {
            unsigned exit_leg = (leg + exit_offset[move]) % 4u;
            if (j->cfg.approaches & zix_approach_bit(exit_leg))
                j->vehicles |= ZIX_MOVEMENT_BIT(leg, move);
        }
    }
}

enum zix_status zix_init(struct zix_junction *j, const struct zix_config *cfg)
{
    if (!j || !cfg || !valid_controls(cfg) || !valid_durations(cfg)) return ZIX_INVALID;
    struct zix_junction next = {.cfg = *cfg};
    available_routes(&next);
    if (cfg->control == ZIX_SIGNALIZED) zix_start_phase(&next);
    *j = next;
    return ZIX_OK;
}

unsigned zix_route_bit(const struct zix_junction *j, struct zix_route route)
{
    return zix_movement_bit(route.approach, route.movement) & (j->vehicles | j->crosswalks);
}

enum zix_status zix_conflicts(const struct zix_junction *j,
                             struct zix_route a, struct zix_route b, bool *out)
{
    if (!j || !out || !zix_route_bit(j, a)) return ZIX_INVALID;
    unsigned bit = zix_route_bit(j, b);
    if (!bit) return ZIX_INVALID;
    *out = (conflicts[4u * a.approach + a.movement] & bit) != 0;
    return ZIX_OK;
}

static enum zix_indication vehicle_indication(const struct zix_junction *j, unsigned bit)
{
    if (j->cfg.control != ZIX_SIGNALIZED || !(j->active & bit)) return ZIX_RED;
    if (j->stage == ZIX_STAGE_GREEN) return ZIX_GREEN;
    if (j->stage == ZIX_STAGE_YELLOW) return ZIX_YELLOW;
    return ZIX_RED;
}

static enum zix_indication pedestrian_indication(const struct zix_junction *j, unsigned bit)
{
    if (j->walking & bit) return ZIX_WALK;
    if (!(j->active & bit)) return ZIX_DONT_WALK;
    if (j->stage == ZIX_STAGE_WALK) return ZIX_WALK;
    if (j->stage == ZIX_STAGE_FLASHING) return ZIX_FLASHING_DONT_WALK;
    return ZIX_DONT_WALK;
}

enum zix_status zix_get_indication(const struct zix_junction *j,
                                  struct zix_route route, enum zix_indication *out)
{
    if (!j || !out) return ZIX_INVALID;
    unsigned bit = zix_route_bit(j, route);
    if (!bit) return ZIX_INVALID;
    *out = route.movement == ZIX_CROSSWALK ? pedestrian_indication(j, bit)
                                          : vehicle_indication(j, bit);
    return ZIX_OK;
}
