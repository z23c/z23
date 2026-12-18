/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zvd_internal.h"

#include "zcontract/zcontract.h"

#include <math.h>
#include <stdint.h>
#include <string.h>

static bool mass_g(double kg, int64_t *grams)
{
    volatile double scaled;
    volatile double rounded;
    if (!grams || !zcontract_si_finite_mass(kg) || kg > 1000000.0)
        return false;
    scaled = kg * 1000.0;
    rounded = scaled + 0.5;
    *grams = (int64_t)rounded;
    return *grams > 0;
}

static bool speed_mm(double v_rel, int32_t *mm)
{
    volatile double scaled;
    volatile double rounded;
    if (!mm || !isfinite(v_rel) || v_rel < 0.0 || v_rel > 80.0)
        return false;
    scaled = v_rel * 1000.0;
    rounded = scaled + 0.5;
    *mm = (int32_t)rounded;
    return *mm >= 0;
}

static bool reduced_g(int64_t car_g, int64_t hit_g, int64_t *meff)
{
    int64_t sum;
    if (!meff || car_g <= 0 || hit_g <= 0)
        return false;
    if (car_g > INT64_MAX - hit_g)
        return false;
    sum = car_g + hit_g;
    if (hit_g != 0 && car_g > INT64_MAX / hit_g)
        return false;
    *meff = car_g * hit_g / sum;
    return *meff > 0;
}

static bool kinetic_mJ(int64_t meff, int32_t v_mm, int64_t *energy)
{
    int64_t speed;
    int64_t mv;
    if (!energy || meff <= 0 || v_mm < 0)
        return false;
    speed = v_mm;
    if (speed > 0 && meff > INT64_MAX / speed)
        return false;
    mv = meff * speed;
    if (speed > 0 && mv > INT64_MAX / speed)
        return false;
    *energy = mv * speed / 2000000;
    return *energy >= 0;
}

static bool map_point(const struct zvd_impact *hit, int64_t *x, int64_t *y, int64_t *z)
{
    int32_t ax, ay, az, bx, by, bz, cx, cy, cz;
    int64_t ox, oy, oz, px, py, pz, dx, dy, dz;
    if (!hit->world)
        return zvd_i_um3(hit->point, x, y, z);
    if (!zvd_i_unit(hit->axis_x, &ax, &ay, &az))
        return false;
    if (!zvd_i_unit(hit->axis_y, &bx, &by, &bz))
        return false;
    if (!zvd_i_unit(hit->axis_z, &cx, &cy, &cz))
        return false;
    if (!zvd_i_um3(hit->origin, &ox, &oy, &oz) || !zvd_i_um3(hit->point, &px, &py, &pz))
        return false;
    dx = px - ox;
    dy = py - oy;
    dz = pz - oz;
    *x = (dx * ax + dy * ay + dz * az) / 1000000;
    *y = (dx * bx + dy * by + dz * bz) / 1000000;
    *z = (dx * cx + dy * cy + dz * cz) / 1000000;
    return true;
}

static bool map_normal(const struct zvd_impact *hit, int32_t *x, int32_t *y, int32_t *z)
{
    int32_t nx, ny, nz, ax, ay, az, bx, by, bz, cx, cy, cz;
    int64_t lx, ly, lz;
    uint64_t len;
    if (!hit->world)
        return zvd_i_unit(hit->normal, x, y, z);
    if (!zvd_i_unit(hit->normal, &nx, &ny, &nz))
        return false;
    if (!zvd_i_unit(hit->axis_x, &ax, &ay, &az))
        return false;
    if (!zvd_i_unit(hit->axis_y, &bx, &by, &bz))
        return false;
    if (!zvd_i_unit(hit->axis_z, &cx, &cy, &cz))
        return false;
    lx = ((int64_t)nx * ax + (int64_t)ny * ay + (int64_t)nz * az) / 1000000;
    ly = ((int64_t)nx * bx + (int64_t)ny * by + (int64_t)nz * bz) / 1000000;
    lz = ((int64_t)nx * cx + (int64_t)ny * cy + (int64_t)nz * cz) / 1000000;
    len = zvd_i_isqrt((uint64_t)(lx * lx + ly * ly + lz * lz));
    if (len == 0)
        return false;
    *x = (int32_t)(lx * 1000000 / (int64_t)len);
    *y = (int32_t)(ly * 1000000 / (int64_t)len);
    *z = (int32_t)(lz * 1000000 / (int64_t)len);
    return true;
}

static bool load_energy(const struct zvd_impact *hit, double car_kg, int64_t *energy)
{
    int64_t car_g = 0;
    int64_t hit_g = 0;
    int64_t meff = 0;
    int32_t v_mm = 0;
    if (!mass_g(car_kg, &car_g) || !mass_g(hit->impact_mass_kg, &hit_g))
        return false;
    if (!speed_mm(hit->v_rel, &v_mm))
        return false;
    if (!reduced_g(car_g, hit_g, &meff))
        return false;
    return kinetic_mJ(meff, v_mm, energy);
}

static void give(struct zvd_zone_store *zone, int64_t share)
{
    int64_t room;
    if (share <= 0)
        return;
    room = zone->capacity_mJ - zone->absorbed_mJ;
    if (room <= 0)
        return;
    if (share > room)
        share = room;
    zone->absorbed_mJ += share;
}

static int64_t zone_d2(const struct zvd_zone_store *zone, int64_t x, int64_t y, int64_t z)
{
    int64_t dx = zvd_i_lim_um(x - zone->cx);
    int64_t dy = zvd_i_lim_um(y - zone->cy);
    int64_t dz = zvd_i_lim_um(z - zone->cz);
    return dx * dx + dy * dy + dz * dz;
}

static int64_t energy_share(int64_t energy, int64_t weight, int64_t sum)
{
    const int64_t radix = 65536;
    /* Split the product into high and low terms before dividing. The
     * 1650 mm maximum radius bounds each weight below 2^32 and the
     * 12 weights sum to less than 2^36. Impact energy is below 2^41. */
    int64_t high = (energy / radix) * weight;
    int64_t low = (energy % radix) * weight;
    return (high / sum) * radix + ((high % sum) * radix + low) / sum;
}

static void deposit(struct zvd_vehicle *v, int64_t x, int64_t y, int64_t z,
                    int32_t nx, int32_t ny, int32_t nz, int64_t energy)
{
    int64_t weight[ZVD_ZONE_COUNT];
    int64_t sum = 0;
    int64_t best;
    int near = 0;
    int i;
    best = INT64_MAX;
    for (i = 0; i < ZVD_ZONE_COUNT; i++) {
        int64_t dist;
        weight[i] = zvd_i_weight(&v->store[i], x, y, z, nx, ny, nz);
        sum += weight[i];
        dist = zone_d2(&v->store[i], x, y, z);
        if (dist < best) {
            best = dist;
            near = i;
        }
    }
    if (sum <= 0) {
        weight[near] = 1;
        sum = 1;
    }
    for (i = 0; i < ZVD_ZONE_COUNT; i++) {
        int64_t share = 0;
        if (weight[i] > 0 && energy > 0)
            share = energy_share(energy, weight[i], sum);
        give(&v->store[i], share);
    }
}

enum zvd_status zvd_apply_impact(struct zvd_vehicle *vehicle, const struct zvd_impact *hit,
                                 double *energy_j)
{
    int64_t x, y, z, energy = 0;
    int32_t nx, ny, nz;
    struct zvd_vehicle tmp;
    if (!vehicle || !hit)
        return ZVD_INVALID;
    if (!map_point(hit, &x, &y, &z) || !map_normal(hit, &nx, &ny, &nz))
        return ZVD_INVALID;
    if (!load_energy(hit, vehicle->mass_kg, &energy))
        return ZVD_INVALID;
    tmp = *vehicle;
    deposit(&tmp, x, y, z, nx, ny, nz, energy);
    zvd_i_publish(&tmp);
    if (energy_j)
        *energy_j = (double)energy / 1000.0;
    *vehicle = tmp;
    return ZVD_OK;
}

enum zvd_status zvd_impact_from_contact(const struct zcol_contact *contact, double v_rel,
                                        double impact_mass_kg, struct zvd_impact *out)
{
    struct zvd_impact tmp;
    int64_t x, y, z, grams = 0;
    int32_t nx, ny, nz, mm = 0;
    if (!contact || !out || !contact->hit)
        return ZVD_INVALID;
    memset(&tmp, 0, sizeof tmp);
    tmp.point.x = (double)contact->point.x;
    tmp.point.y = (double)contact->point.y;
    tmp.point.z = (double)contact->point.z;
    tmp.normal.x = (double)contact->normal.x;
    tmp.normal.y = (double)contact->normal.y;
    tmp.normal.z = (double)contact->normal.z;
    tmp.v_rel = v_rel;
    tmp.impact_mass_kg = impact_mass_kg;
    if (!zvd_i_um3(tmp.point, &x, &y, &z))
        return ZVD_INVALID;
    if (!zvd_i_unit(tmp.normal, &nx, &ny, &nz))
        return ZVD_INVALID;
    if (!mass_g(impact_mass_kg, &grams) || !speed_mm(v_rel, &mm))
        return ZVD_INVALID;
    *out = tmp;
    return ZVD_OK;
}
