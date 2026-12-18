/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZPARKING_H
#define ZPARKING_H

#include "zcontract/zcontract.h"

#include <stddef.h>
#include <stdint.h>

/* Caller-owned curbside, driveway, garage and lot stalls.
 * An occupied stall, or a vehicle that already holds one, returns
 * ZCONTRACT_DENIED. The shared status list has no separate busy code.
 * A rejected call does not write lot, stall, or output bytes. */

enum zpk_kind {
    ZPK_CURBSIDE_PARALLEL = 1,
    ZPK_LOT_PERPENDICULAR = 2,
    ZPK_LOT_ANGLED = 3,
    ZPK_DRIVEWAY = 4,
    ZPK_LOADING_ZONE = 5,
    ZPK_ACCESSIBLE = 6,
    ZPK_EV_CHARGER = 7
};

enum zpk_zone_flag {
    ZPK_NO_PARKING_FIRE = 1u << 0,
    ZPK_PERMIT_ONLY = 1u << 1,
    /* Overstay starts once parked time exceeds max_stay_s, including zero. */
    ZPK_TIME_LIMITED = 1u << 2
};

enum zpk_vehicle_flag {
    ZPK_VEH_PERMIT = 1u << 0,
    ZPK_VEH_ACCESSIBLE = 1u << 1,
    ZPK_VEH_EV = 1u << 2
};

enum zpk_state {
    ZPK_FREE = 0,
    ZPK_RESERVED = 1,
    ZPK_OCCUPIED = 2,
    ZPK_BLOCKED = 3
};

enum { ZPK_STALL_CAP_MAX = 4096 };

struct zpk_stall {
    uint32_t stall_id;
    enum zpk_kind kind;
    double x, y, z;
    double yaw_rad;
    double length_m, width_m;
    uint32_t zone_flags;
    double max_stay_s;
    enum zpk_state state;
    uint64_t vehicle_id;
    /* RESERVED: seconds remaining. OCCUPIED: seconds parked. */
    double meter_s;
    bool overstay;
};

struct zpk_lot {
    struct zpk_stall *stalls;
    uint32_t capacity;
    uint32_t count;
};

struct zpk_stall_desc {
    uint32_t stall_id;
    enum zpk_kind kind;
    /* Each coordinate is in metres, within ±1e9 m inclusive. */
    double x, y, z;
    double yaw_rad;
    double length_m, width_m;
    double max_stay_s;
    uint32_t zone_flags;
};

struct zpk_vehicle {
    uint64_t vehicle_id;
    double length_m, width_m;
    uint32_t flags;
};

struct zpk_seek {
    /* Each coordinate is in metres, within ±1e9 m inclusive. */
    double x, y, z;
    struct zpk_vehicle vehicle;
};

struct zpk_stats {
    uint32_t total;
    uint32_t free;
    uint32_t reserved;
    uint32_t occupied;
    uint32_t overstayed;
    double occupancy_ratio;
};

enum zcontract_err zpk_lot_init(struct zpk_lot *lot, struct zpk_stall *stalls,
                               uint32_t capacity);
enum zcontract_err zpk_register(struct zpk_lot *lot, const struct zpk_stall_desc *desc);
enum zcontract_err zpk_find_nearest(const struct zpk_lot *lot, const struct zpk_seek *seek,
                                   uint32_t *stall_id);
enum zcontract_err zpk_reserve(struct zpk_lot *lot, uint32_t stall_id,
                              const struct zpk_vehicle *vehicle, double timeout_s);
enum zcontract_err zpk_park(struct zpk_lot *lot, uint32_t stall_id,
                           const struct zpk_vehicle *vehicle);
enum zcontract_err zpk_leave(struct zpk_lot *lot, uint64_t vehicle_id);
/* Blocking requires a free stall. Unblocking returns a blocked stall to free. */
enum zcontract_err zpk_block(struct zpk_lot *lot, uint32_t stall_id);
enum zcontract_err zpk_unblock(struct zpk_lot *lot, uint32_t stall_id);
enum zcontract_err zpk_step(struct zpk_lot *lot, double dt_s);
enum zcontract_err zpk_stats(const struct zpk_lot *lot, struct zpk_stats *out);

#endif
