/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#include "zvehicledamage/zvehicledamage.h"

static uint64_t g_hash = UINT64_C(14695981039346656037);

static void mix_u(uint64_t value)
{
    int i;
    for (i = 0; i < 8; i++) {
        g_hash ^= (value >> (8 * i)) & 0xffu;
        g_hash *= UINT64_C(1099511628211);
    }
}

static void mix_vehicle(const struct zvd_vehicle *vehicle)
{
    mix_u(zvd_digest(vehicle));
}

static void mix_vertices(const struct zvd_vec3 *vertices, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        mix_u((uint64_t)llround(vertices[i].x * 1000000.0));
        mix_u((uint64_t)llround(vertices[i].y * 1000000.0));
        mix_u((uint64_t)llround(vertices[i].z * 1000000.0));
    }
}

static struct zvd_impact local_hit(double x, double y, double z, double nx, double ny, double nz,
                                   double speed, double mass)
{
    struct zvd_impact hit;
    memset(&hit, 0, sizeof hit);
    hit.point = (struct zvd_vec3){x, y, z};
    hit.normal = (struct zvd_vec3){nx, ny, nz};
    hit.v_rel = speed;
    hit.impact_mass_kg = mass;
    return hit;
}

static void scenario_speed(void)
{
    struct zvd_vehicle bump, wall, world;
    struct zvd_impact hit, wide;
    double bump_j = -1;
    double wall_j = -1;
    assert(zvd_stock(&bump) == ZVD_OK);
    wall = bump;
    world = bump;
    hit = local_hit(2.31, 0, 0.52, -1, 0, 0, 3, 1500);
    assert(zvd_apply_impact(&bump, &hit, &bump_j) == ZVD_OK);
    hit = local_hit(2.31, 0, 0.52, -1, 0, 0, 22, 500000);
    assert(zvd_apply_impact(&wall, &hit, &wall_j) == ZVD_OK);
    wide = hit;
    wide.world = true;
    wide.origin = (struct zvd_vec3){0, 0, 0};
    wide.axis_x = (struct zvd_vec3){1, 0, 0};
    wide.axis_y = (struct zvd_vec3){0, 1, 0};
    wide.axis_z = (struct zvd_vec3){0, 0, 1};
    assert(zvd_apply_impact(&world, &wide, NULL) == ZVD_OK);
    assert(bump.zone[ZVD_ZONE_FRONT].health > 0.97);
    assert(bump.zone[ZVD_ZONE_FRONT].crush_m < 0.02);
    assert(bump.zone[ZVD_ZONE_FRONT].crush_m > 0.0);
    assert(bump.mech.engine_power_scale == 1.0);
    assert(bump.mech.smoke_intensity == 0.0);
    assert(!bump.mech.engine_stalled);
    assert(bump.zone[ZVD_ZONE_REAR].health == 1.0);
    assert(bump.zone[ZVD_ZONE_REAR].crush_m == 0.0);
    assert(wall.zone[ZVD_ZONE_FRONT].crush_m > 0.20);
    assert(wall.zone[ZVD_ZONE_FRONT].health < 0.40);
    assert(wall.mech.engine_power_scale < 0.9);
    assert(wall.mech.engine_power_scale > 0.2);
    assert(wall.mech.smoke_intensity > 0.0);
    assert(wall.zone[ZVD_ZONE_REAR].health == 1.0);
    assert(wall.zone[ZVD_ZONE_REAR].crush_m == 0.0);
    assert(memcmp(&wall, &world, sizeof wall) == 0);
    assert(wall_j > bump_j);
    mix_vehicle(&bump);
    mix_vehicle(&wall);
}

static void scenario_corner(void)
{
    struct zvd_vehicle car;
    struct zvd_impact hit;
    struct zvd_vec3 rest[2];
    struct zvd_vec3 dent[2];
    double dx, dy, dz, rx, ry, rz, dist2, lim;
    assert(zvd_stock(&car) == ZVD_OK);
    hit = local_hit(1.35, 0.84, 0.32, -1.0, -0.7, 0.1, 12, 1500);
    assert(zvd_apply_impact(&car, &hit, NULL) == ZVD_OK);
    rest[0] = (struct zvd_vec3){1.50, 0.95, 0.40};
    rest[1] = (struct zvd_vec3){-1.50, -0.95, 0.35};
    assert(zvd_deform_vertices(&car, rest, 2, dent, 2) == ZVD_OK);
    dx = dent[0].x - rest[0].x;
    dy = dent[0].y - rest[0].y;
    dz = dent[0].z - rest[0].z;
    rx = rest[0].x;
    ry = rest[0].y;
    rz = rest[0].z - (double)car.center_z / 1000000.0;
    dist2 = dx * dx + dy * dy + dz * dz;
    lim = car.zone[ZVD_ZONE_WHEEL_FL].max_crush_m;
    assert(car.mech.steering_pull_rad > 0.005);
    assert(car.mech.door_l == ZVD_DOOR_JAMMED);
    assert(car.mech.door_r == ZVD_DOOR_INTACT);
    assert(!car.mech.wheel_detached[0]);
    assert(car.mech.wheel_wobble[0] > 0.0);
    assert(car.mech.corner_integrity[0] < 1.0);
    assert(car.mech.corner_integrity[3] == 1.0);
    assert(dist2 > 1e-6);
    assert(dist2 <= lim * lim + 1e-8);
    assert(dx * rx + dy * ry + dz * rz < 0.0);
    assert(dent[1].x == rest[1].x);
    assert(dent[1].y == rest[1].y);
    assert(dent[1].z == rest[1].z);
    mix_vehicle(&car);
    mix_vertices(dent, 2);
}

static void scenario_near_center(void)
{
    struct zchassis_car chassis = zchassis_sports_coupe().car;
    struct zvd_vehicle car;
    struct zvd_impact hit;
    struct zvd_vec3 rest[3], dent[3];
    double center_z;
    chassis.wheelbase = 0.5;
    assert(zvd_init(&chassis, &car) == ZVD_OK);
    center_z = (double)car.center_z / 1000000.0;
    hit = local_hit((double)car.store[ZVD_ZONE_FRONT].cx / 1000000.0 + 1.0,
                    0, center_z, -1, 0, 0, 80, 980000);
    assert(zvd_apply_impact(&car, &hit, NULL) == ZVD_OK);
    assert(car.zone[ZVD_ZONE_FRONT].crush_m == car.zone[ZVD_ZONE_FRONT].max_crush_m);
    rest[0] = (struct zvd_vec3){0.0005, 0, center_z};
    rest[1] = (struct zvd_vec3){0, 0, center_z};
    rest[2] = (struct zvd_vec3){0.25, 0, center_z};
    assert(zvd_deform_vertices(&car, rest, 3, dent, 3) == ZVD_OK);
    assert(dent[0].x == rest[0].x);
    assert(dent[1].x == rest[1].x);
    assert(dent[2].x > 0 && dent[2].x < rest[2].x);
    mix_vertices(dent, 3);
}

static void scenario_heavy(void)
{
    struct zchassis_car chassis = zchassis_sports_coupe().car;
    struct zvd_vehicle car;
    struct zvd_impact hit;
    int64_t absorbed_mJ = 0;
    double energy_j;
    chassis.mass = 20000;
    chassis.wheelbase = 20.0;
    chassis.track = 10.0;
    assert(zvd_init(&chassis, &car) == ZVD_OK);
    /* Isolate the left door and leave room for the entire impact. */
    car.store[ZVD_ZONE_DOOR_L].capacity_mJ = INT64_C(10000000000);
    hit = local_hit(0, (double)car.store[ZVD_ZONE_DOOR_L].cy / 1000000.0,
                    (double)car.store[ZVD_ZONE_DOOR_L].cz / 1000000.0, 0, -1, 0, 25, 980000);
    assert(zvd_apply_impact(&car, &hit, &energy_j) == ZVD_OK);
    assert(energy_j == 6125000.0);
    assert(car.zone[ZVD_ZONE_DOOR_L].crush_m > 0.0);
    for (int i = 0; i < ZVD_ZONE_COUNT; i++)
        absorbed_mJ += car.store[i].absorbed_mJ;
    assert(absorbed_mJ == INT64_C(6125000000));
    assert((double)absorbed_mJ / 1000.0 == energy_j);
    mix_vehicle(&car);
}

static void scenario_repair(void)
{
    struct zvd_vehicle pristine, car;
    struct zvd_impact hit;
    struct zvd_bill bill;
    assert(zvd_stock(&pristine) == ZVD_OK);
    car = pristine;
    hit = local_hit(2.31, 0, (double)car.center_z / 1000000.0, -1, 0, 0, 22, 500000);
    assert(zvd_apply_impact(&car, &hit, NULL) == ZVD_OK);
    hit = local_hit(0, 0.88, 0.68, 0, -1, 0, 8, 1500);
    assert(zvd_apply_impact(&car, &hit, NULL) == ZVD_OK);
    assert(car.zone[ZVD_ZONE_FRONT].health < 1.0);
    assert(car.zone[ZVD_ZONE_DOOR_L].health < 1.0);
    memset(&bill, 0, sizeof bill);
    assert(zvd_repair_zone(&car, ZVD_ZONE_FRONT, &bill) == ZVD_OK);
    assert(car.zone[ZVD_ZONE_FRONT].health == 1.0);
    assert(car.zone[ZVD_ZONE_FRONT].crush_m == 0.0);
    assert(car.zone[ZVD_ZONE_DOOR_L].health < 1.0);
    assert(bill.zone_id == ZVD_ZONE_FRONT);
    assert(bill.cost_units > 0.0);
    assert(bill.zone_cost[ZVD_ZONE_FRONT] == bill.cost_units);
    assert(bill.zone_cost[ZVD_ZONE_DOOR_L] == 0.0);
    mix_vehicle(&car);
    assert(zvd_repair_all(&car, &bill) == ZVD_OK);
    assert(bill.zone_id == -1);
    assert(bill.cost_units > 0.0);
    assert(bill.zone_cost[ZVD_ZONE_DOOR_L] > 0.0);
    assert(memcmp(&car, &pristine, sizeof car) == 0);
    mix_vehicle(&car);
}

static void scenario_invalid(void)
{
    struct zvd_vehicle car, snap;
    struct zvd_impact hit, hit_snap;
    struct zvd_bill bill, bill_snap;
    struct zvd_vec3 rest[2], dent[2], dent_snap[2];
    double energy;
    struct zcol_contact contact;
    assert(zvd_stock(&car) == ZVD_OK);
    snap = car;
    hit = local_hit(2.31, 0, 0.52, -1, 0, 0, 10, 1500);
    energy = -42.0;
    assert(zvd_apply_impact(NULL, &hit, &energy) == ZVD_INVALID);
    assert(energy == -42.0);
    assert(zvd_apply_impact(&car, NULL, &energy) == ZVD_INVALID);
    assert(energy == -42.0);
    hit.point.x = NAN;
    assert(zvd_apply_impact(&car, &hit, &energy) == ZVD_INVALID);
    hit = local_hit(2.31, 0, 0.52, INFINITY, 0, 0, 10, 1500);
    assert(zvd_apply_impact(&car, &hit, &energy) == ZVD_INVALID);
    hit = local_hit(2.31, 0, 0.52, 0, 0, 0, 10, 1500);
    assert(zvd_apply_impact(&car, &hit, &energy) == ZVD_INVALID);
    hit = local_hit(2.31, 0, 0.52, -1, 0, 0, -4, 1500);
    assert(zvd_apply_impact(&car, &hit, &energy) == ZVD_INVALID);
    hit = local_hit(2.31, 0, 0.52, -1, 0, 0, 10, -5);
    assert(zvd_apply_impact(&car, &hit, &energy) == ZVD_INVALID);
    hit = local_hit(2.31, 0, 0.52, -1, 0, 0, 10, NAN);
    assert(zvd_apply_impact(&car, &hit, &energy) == ZVD_INVALID);
    hit = local_hit(2.31, 0, 0.52, -1, 0, 0, INFINITY, 1500);
    assert(zvd_apply_impact(&car, &hit, &energy) == ZVD_INVALID);
    assert(energy == -42.0);
    assert(memcmp(&car, &snap, sizeof car) == 0);
    memset(&bill, 0x5a, sizeof bill);
    bill_snap = bill;
    assert(zvd_repair_zone(&car, -1, &bill) == ZVD_INVALID);
    assert(zvd_repair_zone(&car, ZVD_ZONE_COUNT, &bill) == ZVD_INVALID);
    assert(zvd_repair_zone(NULL, ZVD_ZONE_FRONT, &bill) == ZVD_INVALID);
    assert(memcmp(&bill, &bill_snap, sizeof bill) == 0);
    assert(memcmp(&car, &snap, sizeof car) == 0);
    rest[0] = (struct zvd_vec3){1.5, 0.9, 0.4};
    rest[1] = (struct zvd_vec3){-1.5, -0.9, 0.3};
    dent[0] = (struct zvd_vec3){7, 7, 7};
    dent[1] = (struct zvd_vec3){8, 8, 8};
    dent_snap[0] = dent[0];
    dent_snap[1] = dent[1];
    assert(zvd_deform_vertices(&car, rest, 2, dent, 1) == ZVD_INVALID);
    assert(zvd_deform_vertices(&car, NULL, 2, dent, 2) == ZVD_INVALID);
    rest[0].x = NAN;
    assert(zvd_deform_vertices(&car, rest, 2, dent, 2) == ZVD_INVALID);
    assert(memcmp(dent, dent_snap, sizeof dent) == 0);
    assert(memcmp(&car, &snap, sizeof car) == 0);
    memset(&contact, 0, sizeof contact);
    memset(&hit, 0x5a, sizeof hit);
    hit_snap = hit;
    assert(zvd_impact_from_contact(&contact, 3, 1500, &hit) == ZVD_INVALID);
    assert(memcmp(&hit, &hit_snap, sizeof hit) == 0);
    contact.hit = true;
    contact.point = (struct zcol_vec3){2.31f, 0.f, 0.52f};
    contact.normal = (struct zcol_vec3){-1.f, 0.f, 0.f};
    assert(zvd_impact_from_contact(&contact, 3, 1500, &hit) == ZVD_OK);
    assert(zvd_apply_impact(&car, &hit, &energy) == ZVD_OK);
    assert(car.zone[ZVD_ZONE_FRONT].crush_m > 0.0);
    mix_vehicle(&snap);
}

int main(void)
{
    scenario_speed();
    scenario_corner();
    scenario_near_center();
    scenario_heavy();
    scenario_repair();
    scenario_invalid();
    printf("%016" PRIx64 "\n", g_hash);
    assert(g_hash == UINT64_C(0xcd1f1721628dea83));
    return 0;
}
