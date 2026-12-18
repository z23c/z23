/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zparking_internal.h"

static int zpk_coord_ok(double v)
{
    return v >= -1e9 && v <= 1e9;
}

static int zpk_desc_ok(const struct zpk_stall_desc *d)
{
    uint32_t kind = (uint32_t)d->kind;
    if (kind < ZPK_CURBSIDE_PARALLEL || kind > ZPK_EV_CHARGER)
        return 0;
    if ((d->zone_flags & ~(uint32_t)ZPK_ZONE_KNOWN) != 0)
        return 0;
    if (!zpk_coord_ok(d->x) || !zpk_coord_ok(d->y) || !zpk_coord_ok(d->z))
        return 0;
    if (!zpk_finite(d->yaw_rad) || !zpk_positive(d->length_m))
        return 0;
    if (!zpk_positive(d->width_m) || !zpk_nonneg(d->max_stay_s))
        return 0;
    return 1;
}

enum zcontract_err zpk_lot_init(struct zpk_lot *lot, struct zpk_stall *stalls, uint32_t capacity)
{
    size_t bytes;
    if (!lot)
        return ZCONTRACT_INVALID_ARG;
    if (capacity > ZPK_STALL_CAP_MAX)
        return ZCONTRACT_INVALID_ARG;
    if (capacity > 0 && !stalls)
        return ZCONTRACT_INVALID_ARG;
    bytes = (size_t)capacity * sizeof *stalls;
    if (capacity > 0 && zpk_span_bad(lot, sizeof *lot, stalls, bytes))
        return ZCONTRACT_INVALID_ARG;
    lot->stalls = stalls;
    lot->capacity = capacity;
    lot->count = 0;
    return ZCONTRACT_OK;
}

enum zcontract_err zpk_register(struct zpk_lot *lot, const struct zpk_stall_desc *desc)
{
    struct zpk_stall *slot;
    enum zcontract_err err = zpk_lot_ok(lot);
    if (err != ZCONTRACT_OK)
        return err;
    if (!desc)
        return ZCONTRACT_INVALID_ARG;
    if (lot->count == lot->capacity)
        return ZCONTRACT_CAPACITY;
    if (zpk_hits_lot(lot, desc, sizeof *desc) || !zpk_desc_ok(desc))
        return ZCONTRACT_INVALID_ARG;
    if (zpk_by_id(lot, desc->stall_id))
        return ZCONTRACT_INVALID_ARG;
    slot = &lot->stalls[lot->count];
    *slot = (struct zpk_stall){
        .stall_id = desc->stall_id,
        .kind = desc->kind,
        .x = desc->x,
        .y = desc->y,
        .z = desc->z,
        .yaw_rad = desc->yaw_rad,
        .length_m = desc->length_m,
        .width_m = desc->width_m,
        .zone_flags = desc->zone_flags,
        .max_stay_s = desc->max_stay_s,
        .state = ZPK_FREE,
        .vehicle_id = 0,
        .meter_s = 0.0,
        .overstay = false
    };
    lot->count += 1;
    return ZCONTRACT_OK;
}

static double zpk_dist2(const struct zpk_stall *s, const struct zpk_seek *q)
{
    double dx = s->x - q->x;
    double dy = s->y - q->y;
    double dz = s->z - q->z;
    return dx * dx + dy * dy + dz * dz;
}

static int zpk_closer(int have, double d2, double best, uint32_t id, uint32_t best_id)
{
    if (!have || d2 < best)
        return 1;
    if (d2 != best)
        return 0;
    return id < best_id;
}

static int zpk_seek_ok(const struct zpk_seek *q)
{
    if (!q || !zpk_vehicle_ok(&q->vehicle))
        return 0;
    return zpk_coord_ok(q->x) && zpk_coord_ok(q->y) && zpk_coord_ok(q->z);
}

static enum zcontract_err zpk_pick(const struct zpk_lot *lot, const struct zpk_seek *seek,
                                  uint32_t *out)
{
    uint32_t i, best_id = 0;
    int have = 0;
    double best = 0.0;
    for (i = 0; i < lot->count; i++) {
        const struct zpk_stall *s = &lot->stalls[i];
        double d2;
        if (s->state != ZPK_FREE)
            continue;
        if (!zpk_fits(s, &seek->vehicle) || !zpk_policy_ok(s, &seek->vehicle))
            continue;
        if (!zpk_coord_ok(s->x) || !zpk_coord_ok(s->y) || !zpk_coord_ok(s->z))
            return ZCONTRACT_CORRUPT;
        d2 = zpk_dist2(s, seek);
        if (zpk_closer(have, d2, best, s->stall_id, best_id)) {
            have = 1;
            best = d2;
            best_id = s->stall_id;
        }
    }
    if (!have)
        return ZCONTRACT_NOT_FOUND;
    *out = best_id;
    return ZCONTRACT_OK;
}

enum zcontract_err zpk_find_nearest(const struct zpk_lot *lot, const struct zpk_seek *seek,
                                   uint32_t *stall_id)
{
    enum zcontract_err err = zpk_lot_ok(lot);
    if (err != ZCONTRACT_OK)
        return err;
    if (!zpk_seek_ok(seek) || !stall_id)
        return ZCONTRACT_INVALID_ARG;
    if (zpk_hits_lot(lot, seek, sizeof *seek) || zpk_hits_lot(lot, stall_id, sizeof *stall_id))
        return ZCONTRACT_INVALID_ARG;
    if (zpk_span_bad(seek, sizeof *seek, stall_id, sizeof *stall_id))
        return ZCONTRACT_INVALID_ARG;
    return zpk_pick(lot, seek, stall_id);
}
