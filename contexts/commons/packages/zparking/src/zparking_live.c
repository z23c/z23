/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zparking_internal.h"

static enum zcontract_err zpk_ready(struct zpk_lot *lot, const struct zpk_vehicle *vehicle,
                                   uint32_t stall_id, struct zpk_stall **out)
{
    struct zpk_stall *s = zpk_by_id(lot, stall_id);
    struct zpk_stall *held;
    if (!s)
        return ZCONTRACT_NOT_FOUND;
    if (!zpk_fits(s, vehicle) || !zpk_policy_ok(s, vehicle))
        return ZCONTRACT_DENIED;
    held = zpk_held(lot, vehicle->vehicle_id);
    if (held && held != s)
        return ZCONTRACT_DENIED;
    *out = s;
    return ZCONTRACT_OK;
}

enum zcontract_err zpk_reserve(struct zpk_lot *lot, uint32_t stall_id,
                              const struct zpk_vehicle *vehicle, double timeout_s)
{
    struct zpk_stall *s = NULL;
    enum zcontract_err err = zpk_lot_ok(lot);
    if (err != ZCONTRACT_OK)
        return err;
    if (!zpk_vehicle_ok(vehicle) || !zpk_positive(timeout_s))
        return ZCONTRACT_INVALID_ARG;
    if (zpk_hits_lot(lot, vehicle, sizeof *vehicle))
        return ZCONTRACT_INVALID_ARG;
    err = zpk_ready(lot, vehicle, stall_id, &s);
    if (err != ZCONTRACT_OK)
        return err;
    if (s->state != ZPK_FREE)
        return ZCONTRACT_DENIED;
    zpk_take(s, vehicle->vehicle_id, ZPK_RESERVED, timeout_s);
    return ZCONTRACT_OK;
}

enum zcontract_err zpk_park(struct zpk_lot *lot, uint32_t stall_id,
                           const struct zpk_vehicle *vehicle)
{
    struct zpk_stall *s = NULL;
    enum zcontract_err err = zpk_lot_ok(lot);
    if (err != ZCONTRACT_OK)
        return err;
    if (!zpk_vehicle_ok(vehicle) || zpk_hits_lot(lot, vehicle, sizeof *vehicle))
        return ZCONTRACT_INVALID_ARG;
    err = zpk_ready(lot, vehicle, stall_id, &s);
    if (err != ZCONTRACT_OK)
        return err;
    if (s->state == ZPK_OCCUPIED || s->state == ZPK_BLOCKED)
        return ZCONTRACT_DENIED;
    if (s->state == ZPK_RESERVED && s->vehicle_id != vehicle->vehicle_id)
        return ZCONTRACT_DENIED;
    if (s->state != ZPK_FREE && s->state != ZPK_RESERVED)
        return ZCONTRACT_DENIED;
    zpk_take(s, vehicle->vehicle_id, ZPK_OCCUPIED, 0.0);
    return ZCONTRACT_OK;
}

enum zcontract_err zpk_leave(struct zpk_lot *lot, uint64_t vehicle_id)
{
    struct zpk_stall *s;
    enum zcontract_err err = zpk_lot_ok(lot);
    if (err != ZCONTRACT_OK)
        return err;
    if (vehicle_id == 0)
        return ZCONTRACT_INVALID_ARG;
    s = zpk_held(lot, vehicle_id);
    if (!s)
        return ZCONTRACT_NOT_FOUND;
    zpk_clear(s);
    return ZCONTRACT_OK;
}

enum zcontract_err zpk_block(struct zpk_lot *lot, uint32_t stall_id)
{
    struct zpk_stall *s;
    enum zcontract_err err = zpk_lot_ok(lot);
    if (err != ZCONTRACT_OK)
        return err;
    s = zpk_by_id(lot, stall_id);
    if (!s)
        return ZCONTRACT_NOT_FOUND;
    if (s->state != ZPK_FREE)
        return ZCONTRACT_DENIED;
    s->state = ZPK_BLOCKED;
    return ZCONTRACT_OK;
}

enum zcontract_err zpk_unblock(struct zpk_lot *lot, uint32_t stall_id)
{
    struct zpk_stall *s;
    enum zcontract_err err = zpk_lot_ok(lot);
    if (err != ZCONTRACT_OK)
        return err;
    s = zpk_by_id(lot, stall_id);
    if (!s)
        return ZCONTRACT_NOT_FOUND;
    if (s->state != ZPK_BLOCKED)
        return ZCONTRACT_DENIED;
    zpk_clear(s);
    return ZCONTRACT_OK;
}

static int zpk_step_safe(const struct zpk_stall *s, double dt)
{
    if (s->state == ZPK_RESERVED) {
        if (dt >= s->meter_s)
            return 1;
        return zpk_finite(s->meter_s - dt);
    }
    if (s->state == ZPK_OCCUPIED)
        return zpk_finite(s->meter_s + dt);
    return zpk_finite(s->meter_s);
}

static void zpk_step_stall(struct zpk_stall *s, double dt)
{
    if (s->state == ZPK_RESERVED) {
        if (dt >= s->meter_s) {
            zpk_clear(s);
            return;
        }
        s->meter_s -= dt;
        return;
    }
    if (s->state != ZPK_OCCUPIED)
        return;
    s->meter_s += dt;
    if ((s->zone_flags & ZPK_TIME_LIMITED) != 0 && s->meter_s > s->max_stay_s)
        s->overstay = true;
}

enum zcontract_err zpk_step(struct zpk_lot *lot, double dt_s)
{
    uint32_t i;
    enum zcontract_err err = zpk_lot_ok(lot);
    if (err != ZCONTRACT_OK)
        return err;
    if (!zpk_nonneg(dt_s))
        return ZCONTRACT_INVALID_ARG;
    for (i = 0; i < lot->count; i++) {
        if (!zpk_step_safe(&lot->stalls[i], dt_s))
            return ZCONTRACT_CORRUPT;
    }
    for (i = 0; i < lot->count; i++)
        zpk_step_stall(&lot->stalls[i], dt_s);
    return ZCONTRACT_OK;
}

static void zpk_tally(const struct zpk_lot *lot, struct zpk_stats *out)
{
    uint32_t i;
    out->total = lot->count;
    out->free = 0;
    out->reserved = 0;
    out->occupied = 0;
    out->overstayed = 0;
    out->occupancy_ratio = 0.0;
    for (i = 0; i < lot->count; i++) {
        const struct zpk_stall *s = &lot->stalls[i];
        if (s->state == ZPK_FREE)
            out->free += 1;
        else if (s->state == ZPK_RESERVED)
            out->reserved += 1;
        else if (s->state == ZPK_OCCUPIED) {
            out->occupied += 1;
            if (s->overstay)
                out->overstayed += 1;
        }
    }
    if (out->total > 0)
        out->occupancy_ratio = (double)out->occupied / (double)out->total;
}

enum zcontract_err zpk_stats(const struct zpk_lot *lot, struct zpk_stats *out)
{
    enum zcontract_err err = zpk_lot_ok(lot);
    if (err != ZCONTRACT_OK)
        return err;
    if (!out || zpk_hits_lot(lot, out, sizeof *out))
        return ZCONTRACT_INVALID_ARG;
    zpk_tally(lot, out);
    return ZCONTRACT_OK;
}
