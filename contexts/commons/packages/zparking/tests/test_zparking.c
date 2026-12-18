/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include "zparking/zparking.h"

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static uint64_t digest = UINT64_C(14695981039346656037);

static void mix(uint64_t v)
{
    int i;
    for (i = 0; i < 8; i++) {
        digest = (digest ^ (uint8_t)v) * UINT64_C(1099511628211);
        v >>= 8;
    }
}

static void mix_err(enum zcontract_err err)
{
    mix((uint64_t)err);
}

static double from_bits(uint64_t bits)
{
    double v;
    memcpy(&v, &bits, sizeof v);
    return v;
}

static int load(struct zpk_lot *lot, const struct zpk_stall_desc *rows, uint32_t n)
{
    uint32_t i;
    for (i = 0; i < n; i++) {
        if (zpk_register(lot, &rows[i]) != ZCONTRACT_OK)
            return 0;
    }
    return 1;
}

static uint32_t nearest(struct zpk_lot *lot, struct zpk_vehicle v, double x)
{
    struct zpk_seek seek;
    uint32_t id = 0;
    seek.x = x;
    seek.y = 0.0;
    seek.z = 0.0;
    seek.vehicle = v;
    assert(zpk_find_nearest(lot, &seek, &id) == ZCONTRACT_OK);
    return id;
}

static void scenario_fit(void)
{
    static const struct zpk_stall_desc rows[] = {
        {10, ZPK_CURBSIDE_PARALLEL, 0, 0, 0, 0, 5.0, 2.2, 0, 0},
        {11, ZPK_CURBSIDE_PARALLEL, 12, 0, 0, 0, 6.0, 2.4, 0, 0},
        {12, ZPK_CURBSIDE_PARALLEL, 24, 0, 0, 1.2, 4.8, 2.1, 0, 0},
        {20, ZPK_LOT_PERPENDICULAR, 0, 0, 40, 1.5, 5.5, 2.6, 0, 0},
        {21, ZPK_LOT_PERPENDICULAR, 8, 0, 40, 1.5, 5.5, 2.6, 0, 0},
        {22, ZPK_LOT_ANGLED, 16, 0, 40, 0.6, 5.8, 2.7, 0, 0},
        {30, ZPK_LOADING_ZONE, 30, 0, 0, 0, 12.0, 3.5, 0, 0},
        {40, ZPK_ACCESSIBLE, 4, 0, 1, 0, 6.5, 3.8, 0, 0},
        {50, ZPK_DRIVEWAY, 2, 0, 1, 0, 7.0, 3.0, 0, ZPK_PERMIT_ONLY},
        {60, ZPK_DRIVEWAY, 80, 0, 0, 0, 10.0, 3.2, 0, 0},
        {70, ZPK_EV_CHARGER, 6, 0, 2, 0, 6.0, 2.8, 0, 0},
        {80, ZPK_CURBSIDE_PARALLEL, 1, 0, 0, 0, 9.0, 3.0, 0, ZPK_NO_PARKING_FIRE}
    };
    struct zpk_stall stalls[12];
    struct zpk_stall tie_stalls[2];
    struct zpk_lot lot, ties;
    struct zpk_vehicle car = {7, 4.2, 1.8, 0};
    struct zpk_vehicle truck = {8, 7.5, 2.4, 0};
    struct zpk_vehicle other = {9, 4.2, 1.8, 0};
    struct zpk_stats stats;
    struct zpk_stall_desc a = {5, ZPK_CURBSIDE_PARALLEL, 3, 0, 0, 0, 6, 2.5, 0, 0};
    struct zpk_stall_desc b = {2, ZPK_CURBSIDE_PARALLEL, 0, 0, 3, 0, 6, 2.5, 0, 0};
    uint32_t car_id, truck_id, tie_id;
    assert(sizeof rows / sizeof rows[0] == 12);
    assert(zpk_lot_init(&lot, stalls, 12) == ZCONTRACT_OK);
    assert(load(&lot, rows, 12));
    car_id = nearest(&lot, car, 0.0);
    truck_id = nearest(&lot, truck, 0.0);
    assert(car_id == 10);
    assert(truck_id == 30);
    assert(zpk_park(&lot, car_id, &car) == ZCONTRACT_OK);
    assert(zpk_park(&lot, car_id, &other) == ZCONTRACT_DENIED);
    assert(stalls[0].state == ZPK_OCCUPIED && stalls[0].vehicle_id == 7);
    assert(zpk_park(&lot, 11, &car) == ZCONTRACT_DENIED);
    assert(stalls[1].state == ZPK_FREE);
    assert(zpk_leave(&lot, car.vehicle_id) == ZCONTRACT_OK);
    assert(stalls[0].state == ZPK_FREE && stalls[0].vehicle_id == 0);
    assert(zpk_park(&lot, 11, &car) == ZCONTRACT_OK);
    assert(stalls[1].state == ZPK_OCCUPIED);
    assert(zpk_stats(&lot, &stats) == ZCONTRACT_OK);
    assert(stats.total == 12 && stats.occupied == 1 && stats.free == 11);
    assert(stats.reserved == 0 && stats.overstayed == 0);
    assert(stats.occupancy_ratio > 0.083 && stats.occupancy_ratio < 0.084);
    assert(zpk_lot_init(&ties, tie_stalls, 2) == ZCONTRACT_OK);
    assert(zpk_register(&ties, &a) == ZCONTRACT_OK);
    assert(zpk_register(&ties, &b) == ZCONTRACT_OK);
    tie_id = nearest(&ties, car, 0.0);
    assert(tie_id == 2);
    mix(car_id);
    mix(truck_id);
    mix(tie_id);
    mix(stats.total);
    mix(stats.free);
    mix(stats.occupied);
    mix_err(ZCONTRACT_DENIED);
}

static void scenario_time(void)
{
    struct zpk_stall stalls[2];
    struct zpk_lot lot;
    struct zpk_stall_desc hold = {1, ZPK_CURBSIDE_PARALLEL, 0, 0, 0, 0, 6, 2.5, 0, 0};
    struct zpk_stall_desc meter = {
        2, ZPK_LOT_PERPENDICULAR, 10, 0, 0, 0, 6, 2.5, 60.0, ZPK_TIME_LIMITED
    };
    struct zpk_vehicle van = {3, 4.5, 1.8, 0};
    struct zpk_vehicle cab = {4, 4.4, 1.7, 0};
    struct zpk_stats stats;
    assert(zpk_lot_init(&lot, stalls, 2) == ZCONTRACT_OK);
    assert(zpk_register(&lot, &hold) == ZCONTRACT_OK);
    assert(zpk_register(&lot, &meter) == ZCONTRACT_OK);
    assert(zpk_reserve(&lot, 1, &van, 30.0) == ZCONTRACT_OK);
    assert(stalls[0].state == ZPK_RESERVED && stalls[0].meter_s == 30.0);
    assert(zpk_step(&lot, 30.0) == ZCONTRACT_OK);
    assert(stalls[0].state == ZPK_FREE && stalls[0].vehicle_id == 0);
    assert(stalls[0].meter_s == 0.0 && !stalls[0].overstay);
    assert(zpk_reserve(&lot, 1, &van, 30.0) == ZCONTRACT_OK);
    assert(zpk_park(&lot, 2, &van) == ZCONTRACT_DENIED);
    assert(zpk_step(&lot, 35.0) == ZCONTRACT_OK);
    assert(stalls[0].state == ZPK_FREE && stalls[0].vehicle_id == 0);
    assert(stalls[0].meter_s == 0.0 && stalls[0].overstay == false);
    assert(zpk_park(&lot, 2, &cab) == ZCONTRACT_OK);
    assert(stalls[1].overstay == false && stalls[1].meter_s == 0.0);
    assert(zpk_step(&lot, 60.0) == ZCONTRACT_OK);
    assert(stalls[1].meter_s == 60.0 && !stalls[1].overstay);
    assert(zpk_step(&lot, 0.01) == ZCONTRACT_OK);
    assert(stalls[1].meter_s == 60.01 && stalls[1].overstay);
    assert(zpk_step(&lot, 75.0 - stalls[1].meter_s) == ZCONTRACT_OK);
    assert(stalls[1].overstay == true && stalls[1].meter_s == 75.0);
    assert(stalls[1].state == ZPK_OCCUPIED);
    assert(zpk_stats(&lot, &stats) == ZCONTRACT_OK);
    assert(stats.reserved == 0 && stats.occupied == 1 && stats.overstayed == 1);
    assert(stats.free == 1 && stats.total == 2);
    mix(stats.overstayed);
    mix(stats.free);
    mix((uint64_t)stalls[1].overstay);
    mix(75);
}

static void scenario_block_and_reserve(void)
{
    struct zpk_stall stall;
    struct zpk_lot lot;
    struct zpk_stall_desc row = {
        1, ZPK_DRIVEWAY, 0, 0, 0, 0, 6, 2.5, 0, ZPK_TIME_LIMITED
    };
    struct zpk_vehicle owner = {3, 4.5, 1.8, 0};
    struct zpk_vehicle other = {4, 4.4, 1.7, 0};
    assert(zpk_lot_init(&lot, &stall, 1) == ZCONTRACT_OK);
    assert(zpk_register(&lot, &row) == ZCONTRACT_OK);
    assert(zpk_unblock(&lot, 1) == ZCONTRACT_DENIED);
    assert(zpk_unblock(&lot, 2) == ZCONTRACT_NOT_FOUND);
    assert(zpk_block(&lot, 1) == ZCONTRACT_OK);
    assert(stall.state == ZPK_BLOCKED);
    assert(zpk_park(&lot, 1, &owner) == ZCONTRACT_DENIED);
    assert(zpk_reserve(&lot, 1, &owner, 30.0) == ZCONTRACT_DENIED);
    assert(stall.state == ZPK_BLOCKED && stall.vehicle_id == 0);
    assert(zpk_unblock(&lot, 1) == ZCONTRACT_OK);
    assert(stall.state == ZPK_FREE);
    assert(zpk_reserve(&lot, 1, &owner, 30.0) == ZCONTRACT_OK);
    assert(zpk_park(&lot, 1, &other) == ZCONTRACT_DENIED);
    assert(stall.state == ZPK_RESERVED && stall.vehicle_id == owner.vehicle_id);
    assert(stall.meter_s == 30.0);
    assert(zpk_park(&lot, 1, &owner) == ZCONTRACT_OK);
    assert(stall.state == ZPK_OCCUPIED && stall.vehicle_id == owner.vehicle_id);
    assert(zpk_step(&lot, 0.0) == ZCONTRACT_OK);
    assert(stall.meter_s == 0.0 && !stall.overstay);
    assert(zpk_step(&lot, 0.01) == ZCONTRACT_OK);
    assert(stall.meter_s == 0.01 && stall.overstay);
}

static void scenario_eligibility(void)
{
    static const struct zpk_stall_desc rows[] = {
        {1, ZPK_DRIVEWAY, 0, 0, 0, 0, 6, 2.5, 0, 0},
        {2, ZPK_ACCESSIBLE, 10, 0, 0, 0, 6, 2.5, 0, 0},
        {3, ZPK_EV_CHARGER, 20, 0, 0, 0, 6, 2.5, 0, 0}
    };
    struct zpk_stall stalls[3];
    struct zpk_lot lot;
    struct zpk_vehicle car = {7, 4.2, 1.8, 0};
    assert(zpk_lot_init(&lot, stalls, 3) == ZCONTRACT_OK);
    assert(load(&lot, rows, 3));
    assert(nearest(&lot, car, 10.0) == 1);
    assert(nearest(&lot, car, 20.0) == 1);
    car.flags = ZPK_VEH_ACCESSIBLE;
    assert(nearest(&lot, car, 10.0) == 2);
    car.flags = ZPK_VEH_EV;
    assert(nearest(&lot, car, 20.0) == 3);
}

static void scenario_coord_limit(void)
{
    static const struct zpk_stall_desc rows[] = {
        {1, ZPK_DRIVEWAY, -1e9, -1e9, -1e9, 0, 6, 2.5, 0, 0},
        {2, ZPK_DRIVEWAY, 1e9, 1e9, 1e9, 0, 6, 2.5, 0, 0}
    };
    struct zpk_stall stalls[2];
    struct zpk_lot lot;
    struct zpk_seek seek = {1e9, 1e9, 1e9, {7, 4.2, 1.8, 0}};
    uint32_t id = 99;
    assert(zpk_lot_init(&lot, stalls, 2) == ZCONTRACT_OK);
    assert(load(&lot, rows, 2));
    assert(zpk_find_nearest(&lot, &seek, &id) == ZCONTRACT_OK);
    assert(id == 2);
    stalls[0].x = -1e308;
    assert(zpk_find_nearest(&lot, &seek, &id) == ZCONTRACT_CORRUPT);
    assert(id == 2);
}

static void keep(const struct zpk_stall *before, const struct zpk_lot *lot, uint32_t n,
                 uint32_t count, enum zcontract_err got, enum zcontract_err want)
{
    assert(got == want);
    assert(lot->count == count);
    assert(memcmp(before, lot->stalls, n * sizeof *before) == 0);
    mix_err(got);
}

static void scenario_reject(void)
{
    struct zpk_stall stalls[4];
    struct zpk_stall image[4];
    struct zpk_lot lot;
    struct zpk_stall_desc base = {1, ZPK_CURBSIDE_PARALLEL, 0, 0, 0, 0, 6, 2.5, 0, 0};
    struct zpk_stall_desc bad;
    struct zpk_vehicle car = {7, 4.2, 1.8, 0};
    struct zpk_seek seek;
    struct zpk_lot blank, blank_before, lot_before;
    uint32_t id = 99;
    uint32_t count;
    union {
        struct zpk_stall stalls[2];
        struct zpk_stall_desc desc;
    } alias;
    memset(stalls, 0x5a, sizeof stalls);
    assert(zpk_lot_init(&lot, stalls, 4) == ZCONTRACT_OK);
    assert(zpk_register(&lot, &base) == ZCONTRACT_OK);
    count = lot.count;
    memcpy(image, stalls, sizeof image);
    memcpy(&lot_before, &lot, sizeof lot);
    bad = base;
    bad.stall_id = 2;
    bad.x = 1e308;
    assert(zpk_register(&lot, &bad) == ZCONTRACT_INVALID_ARG);
    seek = (struct zpk_seek){1e308, 0, 0, car};
    assert(zpk_find_nearest(&lot, &seek, &id) == ZCONTRACT_INVALID_ARG);
    assert(id == 99);
    assert(memcmp(image, stalls, sizeof image) == 0);
    assert(memcmp(&lot_before, &lot, sizeof lot) == 0);
    bad.x = from_bits(UINT64_C(0x7ff8000000000001));
    keep(image, &lot, 4, count, zpk_register(&lot, &bad), ZCONTRACT_INVALID_ARG);
    bad = base;
    bad.stall_id = 2;
    bad.length_m = -1.0;
    keep(image, &lot, 4, count, zpk_register(&lot, &bad), ZCONTRACT_INVALID_ARG);
    bad = base;
    bad.width_m = 0.0;
    keep(image, &lot, 4, count, zpk_register(&lot, &bad), ZCONTRACT_INVALID_ARG);
    bad = base;
    keep(image, &lot, 4, count, zpk_register(&lot, &bad), ZCONTRACT_INVALID_ARG);
    bad = base;
    bad.stall_id = 3;
    bad.yaw_rad = from_bits(UINT64_C(0x7ff0000000000000));
    keep(image, &lot, 4, count, zpk_register(&lot, &bad), ZCONTRACT_INVALID_ARG);
    keep(image, &lot, 4, count, zpk_step(&lot, from_bits(UINT64_C(0x7ff8000000000001))),
         ZCONTRACT_INVALID_ARG);
    keep(image, &lot, 4, count, zpk_step(&lot, -5.0), ZCONTRACT_INVALID_ARG);
    seek.x = 0.0;
    seek.y = 0.0;
    seek.z = from_bits(UINT64_C(0x7ff0000000000000));
    seek.vehicle = car;
    keep(image, &lot, 4, count, zpk_find_nearest(&lot, &seek, &id), ZCONTRACT_INVALID_ARG);
    assert(id == 99);
    keep(image, &lot, 4, count, zpk_park(&lot, 1, NULL), ZCONTRACT_INVALID_ARG);
    keep(image, &lot, 4, count, zpk_park(&lot, 999, &car), ZCONTRACT_NOT_FOUND);
    keep(image, &lot, 4, count, zpk_leave(&lot, 12345), ZCONTRACT_NOT_FOUND);
    keep(image, &lot, 4, count, zpk_reserve(&lot, 1, &car, -1.0), ZCONTRACT_INVALID_ARG);
    keep(image, &lot, 4, count, zpk_stats(&lot, (struct zpk_stats *)lot.stalls),
         ZCONTRACT_INVALID_ARG);
    memset(&blank, 0xa5, sizeof blank);
    blank_before = blank;
    image[0] = stalls[0];
    assert(zpk_lot_init(NULL, stalls, 4) == ZCONTRACT_INVALID_ARG);
    assert(memcmp(&blank, &blank_before, sizeof blank) == 0);
    assert(stalls[0].stall_id == image[0].stall_id);
    memset(&alias, 0x3c, sizeof alias);
    assert(zpk_lot_init(&lot, alias.stalls, 2) == ZCONTRACT_OK);
    memcpy(image, alias.stalls, sizeof alias.stalls);
    assert(zpk_register(&lot, &alias.desc) == ZCONTRACT_INVALID_ARG);
    assert(memcmp(image, alias.stalls, sizeof alias.stalls) == 0);
    mix(id);
}

int main(void)
{
    scenario_fit();
    scenario_time();
    scenario_block_and_reserve();
    scenario_eligibility();
    scenario_coord_limit();
    scenario_reject();
    assert(digest == UINT64_C(0xc1400bb0f5c82a39));
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
