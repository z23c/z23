/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zix_internal.h"
#include "zcontract/zcontract.h"

static const unsigned phases[] = {
    ZIX_MOVEMENT_BIT(ZIX_N, ZIX_THROUGH) | ZIX_MOVEMENT_BIT(ZIX_N, ZIX_RIGHT) |
    ZIX_MOVEMENT_BIT(ZIX_S, ZIX_THROUGH) | ZIX_MOVEMENT_BIT(ZIX_S, ZIX_RIGHT),
    ZIX_MOVEMENT_BIT(ZIX_N, ZIX_LEFT),
    ZIX_MOVEMENT_BIT(ZIX_S, ZIX_LEFT),
    ZIX_MOVEMENT_BIT(ZIX_E, ZIX_THROUGH) | ZIX_MOVEMENT_BIT(ZIX_E, ZIX_RIGHT) |
    ZIX_MOVEMENT_BIT(ZIX_W, ZIX_THROUGH) | ZIX_MOVEMENT_BIT(ZIX_W, ZIX_RIGHT),
    ZIX_MOVEMENT_BIT(ZIX_E, ZIX_LEFT),
    ZIX_MOVEMENT_BIT(ZIX_W, ZIX_LEFT),
    ZIX_MOVEMENT_BIT(ZIX_N, ZIX_CROSSWALK) | ZIX_MOVEMENT_BIT(ZIX_E, ZIX_CROSSWALK) |
    ZIX_MOVEMENT_BIT(ZIX_S, ZIX_CROSSWALK) | ZIX_MOVEMENT_BIT(ZIX_W, ZIX_CROSSWALK),
};

static void set_stage(struct zix_junction *j, enum zix_stage stage, double duration)
{
    j->stage = stage;
    j->remaining_s = duration;
}

void zix_start_phase(struct zix_junction *j)
{
    size_t count = sizeof phases / sizeof phases[0];
    unsigned routes = j->vehicles | j->crosswalks;
    while (!(phases[j->phase] & routes)) j->phase = (j->phase + 1u) % count;
    j->active = phases[j->phase] & routes;
    j->extended = false;
    if (j->active & j->crosswalks)
        set_stage(j, ZIX_STAGE_WALK, j->cfg.walk_s);
    else
        set_stage(j, ZIX_STAGE_GREEN, j->cfg.green_s);
}

static void leave_all_red(struct zix_junction *j)
{
    if (j->occupant) return;
    if (j->emergency_pending) {
        j->emergency_active = j->emergency_pending;
        j->emergency_pending = 0;
        j->active = j->emergency_active;
        set_stage(j, ZIX_STAGE_GREEN, j->cfg.green_s);
        return;
    }
    j->emergency_active = 0;
    j->phase = (j->phase + 1u) % (sizeof phases / sizeof phases[0]);
    zix_start_phase(j);
}

static void end_green(struct zix_junction *j, unsigned demand)
{
    if (!j->emergency_pending && !j->emergency_active && !j->extended &&
        j->cfg.extension_s > 0.0 && (demand & j->active)) {
        j->extended = true;
        set_stage(j, ZIX_STAGE_GREEN, j->cfg.extension_s);
        return;
    }
    set_stage(j, ZIX_STAGE_YELLOW, j->cfg.yellow_s);
}

enum zix_status zix_step(struct zix_junction *j, double dt, unsigned demand)
{
    if (!j || !zcontract_si_finite_dt(dt) || (demand & ~j->vehicles)) return ZIX_INVALID;
    if (j->cfg.control != ZIX_SIGNALIZED) return ZIX_OK;
    if (j->stage == ZIX_STAGE_GREEN && j->emergency_pending) {
        end_green(j, demand);
        return ZIX_OK;
    }
    if (dt < j->remaining_s) {
        j->remaining_s -= dt;
        return ZIX_OK;
    }
    switch (j->stage) {
    case ZIX_STAGE_GREEN: end_green(j, demand); break;
    case ZIX_STAGE_WALK: set_stage(j, ZIX_STAGE_FLASHING, j->cfg.flashing_s); break;
    case ZIX_STAGE_YELLOW:
    case ZIX_STAGE_FLASHING: set_stage(j, ZIX_STAGE_ALL_RED, j->cfg.all_red_s); break;
    case ZIX_STAGE_ALL_RED:
        j->remaining_s = 0.0;
        leave_all_red(j);
        break;
    }
    return ZIX_OK;
}

enum zix_status zix_preempt(struct zix_junction *j, struct zix_route corridor)
{
    if (!j) return ZIX_INVALID;
    unsigned bit = zix_route_bit(j, corridor) & j->vehicles;
    if (!bit || j->cfg.control != ZIX_SIGNALIZED) return ZIX_INVALID;
    if (j->emergency_pending == bit || j->emergency_active == bit) return ZIX_OK;
    if (j->emergency_pending || j->emergency_active) return ZIX_DENIED;
    j->emergency_pending = bit;
    return ZIX_OK;
}
