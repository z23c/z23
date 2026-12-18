/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZPARKING_INTERNAL_H
#define ZPARKING_INTERNAL_H

#include "zparking/zparking.h"

#include <stdint.h>

enum {
    ZPK_ZONE_KNOWN = ZPK_NO_PARKING_FIRE | ZPK_PERMIT_ONLY | ZPK_TIME_LIMITED,
    ZPK_VEH_KNOWN = ZPK_VEH_PERMIT | ZPK_VEH_ACCESSIBLE | ZPK_VEH_EV
};

static inline int zpk_finite(double v)
{
    return v == v && v <= 0x1.fffffffffffffp+1023 && v >= -0x1.fffffffffffffp+1023;
}

static inline int zpk_positive(double v)
{
    return zpk_finite(v) && v > 0.0;
}

static inline int zpk_nonneg(double v)
{
    return zpk_finite(v) && v >= 0.0;
}

static inline int zpk_span_bad(const void *p, size_t n, const void *q, size_t m)
{
    uintptr_t a, b;
    if (!p || !q || n == 0 || m == 0)
        return 0;
    a = (uintptr_t)p;
    b = (uintptr_t)q;
    if (n > UINTPTR_MAX - a || m > UINTPTR_MAX - b)
        return 1;
    return a < b + m && b < a + n;
}

static inline enum zcontract_err zpk_lot_ok(const struct zpk_lot *lot)
{
    if (!lot)
        return ZCONTRACT_INVALID_ARG;
    if (lot->capacity > ZPK_STALL_CAP_MAX || lot->count > lot->capacity)
        return ZCONTRACT_INVALID_ARG;
    if (lot->capacity > 0 && !lot->stalls)
        return ZCONTRACT_INVALID_ARG;
    return ZCONTRACT_OK;
}

static inline int zpk_hits_lot(const struct zpk_lot *lot, const void *p, size_t n)
{
    size_t bytes;
    if (zpk_span_bad(lot, sizeof *lot, p, n))
        return 1;
    if (!lot->stalls || lot->capacity == 0)
        return 0;
    bytes = (size_t)lot->capacity * sizeof *lot->stalls;
    return zpk_span_bad(lot->stalls, bytes, p, n);
}

static inline struct zpk_stall *zpk_by_id(const struct zpk_lot *lot, uint32_t id)
{
    uint32_t i;
    for (i = 0; i < lot->count; i++) {
        if (lot->stalls[i].stall_id == id)
            return &lot->stalls[i];
    }
    return NULL;
}

static inline struct zpk_stall *zpk_held(const struct zpk_lot *lot, uint64_t vehicle_id)
{
    uint32_t i;
    for (i = 0; i < lot->count; i++) {
        struct zpk_stall *s = &lot->stalls[i];
        int live = s->state == ZPK_RESERVED || s->state == ZPK_OCCUPIED;
        if (s->vehicle_id == vehicle_id && live)
            return s;
    }
    return NULL;
}

static inline int zpk_vehicle_ok(const struct zpk_vehicle *v)
{
    if (!v || v->vehicle_id == 0)
        return 0;
    if ((v->flags & ~(uint32_t)ZPK_VEH_KNOWN) != 0)
        return 0;
    return zpk_positive(v->length_m) && zpk_positive(v->width_m);
}

static inline int zpk_fits(const struct zpk_stall *s, const struct zpk_vehicle *v)
{
    return v->length_m <= s->length_m && v->width_m <= s->width_m;
}

static inline int zpk_policy_ok(const struct zpk_stall *s, const struct zpk_vehicle *v)
{
    if ((s->zone_flags & ZPK_NO_PARKING_FIRE) != 0)
        return 0;
    if ((s->zone_flags & ZPK_PERMIT_ONLY) != 0 && (v->flags & ZPK_VEH_PERMIT) == 0)
        return 0;
    if (s->kind == ZPK_ACCESSIBLE && (v->flags & ZPK_VEH_ACCESSIBLE) == 0)
        return 0;
    if (s->kind == ZPK_EV_CHARGER && (v->flags & ZPK_VEH_EV) == 0)
        return 0;
    return 1;
}

static inline void zpk_clear(struct zpk_stall *s)
{
    s->state = ZPK_FREE;
    s->vehicle_id = 0;
    s->meter_s = 0.0;
    s->overstay = false;
}

static inline void zpk_take(struct zpk_stall *s, uint64_t vehicle_id,
                           enum zpk_state state, double meter)
{
    s->state = state;
    s->vehicle_id = vehicle_id;
    s->meter_s = meter;
    s->overstay = false;
}

#endif
