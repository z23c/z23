/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zvd_internal.h"

#include "zcontract/zcontract.h"

#include <math.h>
#include <string.h>

enum { ZVD_CRUSH_UM = 400000 };

static bool span(double value, double lo, double hi)
{
    return isfinite(value) && value >= lo && value <= hi;
}

static bool car_ok(const struct zchassis_car *car)
{
    if (!zcontract_si_finite_mass(car->mass) || car->mass > 50000.0)
        return false;
    if (!span(car->wheelbase, 0.5, 20.0) || !span(car->track, 0.5, 10.0))
        return false;
    if (!span(car->radius, 0.1, 2.0) || !span(car->cg_height, 0.05, 5.0))
        return false;
    return true;
}

static int32_t um32(double metres)
{
    int64_t value = 0;
    if (!zvd_i_um(metres, &value) || value > 2000000000 || value < -2000000000)
        return 0;
    return (int32_t)value;
}

static void place(struct zvd_zone_store *zone, int32_t x, int32_t y, int32_t z,
                  int32_t radius, int64_t capacity_mJ, int32_t tx, int32_t ty, int32_t tz)
{
    int64_t dx, dy, dz;
    uint64_t len;
    memset(zone, 0, sizeof *zone);
    zone->cx = x;
    zone->cy = y;
    zone->cz = z;
    zone->radius_um = radius;
    zone->max_crush_um = ZVD_CRUSH_UM;
    zone->capacity_mJ = capacity_mJ;
    dx = (int64_t)tx - x;
    dy = (int64_t)ty - y;
    dz = (int64_t)tz - z;
    len = zvd_i_isqrt((uint64_t)(dx * dx + dy * dy + dz * dz));
    if (len == 0) {
        zone->ix = -1000000;
        return;
    }
    zone->ix = (int32_t)(dx * 1000000 / (int64_t)len);
    zone->iy = (int32_t)(dy * 1000000 / (int64_t)len);
    zone->iz = (int32_t)(dz * 1000000 / (int64_t)len);
}

static bool seal_box(struct zvd_vehicle *v, int32_t nose, int32_t side, int32_t roof)
{
    struct zcol_contact contact;
    v->bounds.min.x = (float)(-nose) / 1000000.f;
    v->bounds.max.x = (float)nose / 1000000.f;
    v->bounds.min.y = (float)(-side) / 1000000.f;
    v->bounds.max.y = (float)side / 1000000.f;
    v->bounds.min.z = 0.f;
    v->bounds.max.z = (float)roof / 1000000.f;
    return zcol_aabb_test(v->bounds, v->bounds, &contact);
}

static bool build(struct zvd_vehicle *v, const struct zchassis_car *car)
{
    int32_t wb = um32(car->wheelbase);
    int32_t track = um32(car->track);
    int32_t radius = um32(car->radius);
    int32_t cg = um32(car->cg_height);
    int32_t half = wb / 2;
    int32_t nose = half + radius * 3;
    int32_t side = track / 2 + radius / 4;
    int32_t roof = cg * 2 + radius;
    int64_t joule = 1000;
    if (wb <= 0 || track <= 0 || radius <= 0 || cg <= 0 || nose <= half)
        return false;
    memset(v, 0, sizeof *v);
    v->chassis = *car;
    v->mass_kg = car->mass;
    v->center_x = 0;
    v->center_y = 0;
    v->center_z = cg;
    v->max_crush_um = ZVD_CRUSH_UM;
    place(&v->store[ZVD_ZONE_FRONT], nose - radius, 0, cg, 1400000, 500000 * joule, 0, 0, cg);
    place(&v->store[ZVD_ZONE_REAR], -(nose - radius), 0, cg, 1100000, 500000 * joule, 0, 0, cg);
    place(&v->store[ZVD_ZONE_FENDER_L], half + radius / 2, side - radius / 5, cg, 900000,
          140000 * joule, 0, 0, cg);
    place(&v->store[ZVD_ZONE_FENDER_R], half + radius / 2, -(side - radius / 5), cg, 900000,
          140000 * joule, 0, 0, cg);
    place(&v->store[ZVD_ZONE_DOOR_L], 0, side, cg + radius / 2, 1650000, 70000 * joule, 0, 0, cg);
    place(&v->store[ZVD_ZONE_DOOR_R], 0, -side, cg + radius / 2, 1650000, 70000 * joule, 0, 0, cg);
    place(&v->store[ZVD_ZONE_ROOF], 0, 0, roof, 1200000, 200000 * joule, 0, 0, cg);
    place(&v->store[ZVD_ZONE_UNDER], 0, 0, radius / 2, 1500000, 180000 * joule, 0, 0, cg);
    place(&v->store[ZVD_ZONE_WHEEL_FL], half, side - radius / 8, radius, 560000, 8000 * joule, 0, 0, cg);
    place(&v->store[ZVD_ZONE_WHEEL_FR], half, -(side - radius / 8), radius, 560000, 8000 * joule, 0, 0, cg);
    place(&v->store[ZVD_ZONE_WHEEL_RL], -half, side - radius / 8, radius, 560000, 8000 * joule, 0, 0, cg);
    place(&v->store[ZVD_ZONE_WHEEL_RR], -half, -(side - radius / 8), radius, 560000, 8000 * joule, 0, 0, cg);
    if (!seal_box(v, nose, side, roof))
        return false;
    zvd_i_publish(v);
    return true;
}

enum zvd_status zvd_init(const struct zchassis_car *car, struct zvd_vehicle *out)
{
    struct zvd_vehicle tmp;
    if (!car || !out)
        return ZVD_INVALID;
    if (!car_ok(car))
        return ZVD_INVALID;
    if (!build(&tmp, car))
        return ZVD_INVALID;
    *out = tmp;
    return ZVD_OK;
}

enum zvd_status zvd_stock(struct zvd_vehicle *out)
{
    struct zchassis_coupe coupe;
    if (!out)
        return ZVD_INVALID;
    coupe = zchassis_sports_coupe();
    return zvd_init(&coupe.car, out);
}
