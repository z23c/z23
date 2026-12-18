/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZVEHICLEDAMAGE_H
#define ZVEHICLEDAMAGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "zchassis/zchassis.h"
#include "zcollision/zcollision.h"

/* Twelve structural zones. Wheels follow chassis corner order FL, FR, RL, RR.
 * Local frame: +X forward, +Y left, +Z up, metres. Caller owns every byte. */
enum {
    ZVD_ZONE_FRONT = 0,
    ZVD_ZONE_REAR = 1,
    ZVD_ZONE_FENDER_L = 2,
    ZVD_ZONE_FENDER_R = 3,
    ZVD_ZONE_DOOR_L = 4,
    ZVD_ZONE_DOOR_R = 5,
    ZVD_ZONE_ROOF = 6,
    ZVD_ZONE_UNDER = 7,
    ZVD_ZONE_WHEEL_FL = 8,
    ZVD_ZONE_WHEEL_FR = 9,
    ZVD_ZONE_WHEEL_RL = 10,
    ZVD_ZONE_WHEEL_RR = 11,
    ZVD_ZONE_COUNT = 12,
    ZVD_WHEEL_COUNT = 4
};

enum zvd_door_state {
    ZVD_DOOR_INTACT = 0,
    ZVD_DOOR_JAMMED = 1,
    ZVD_DOOR_DETACHED = 2
};

enum zvd_status {
    ZVD_OK = 0,
    ZVD_INVALID = 1
};

struct zvd_vec3 {
    double x, y, z;
};

struct zvd_zone {
    double crush_m;
    double health;
    double max_crush_m;
};

struct zvd_mechanics {
    double engine_power_scale;
    double overheat_per_s;
    double steering_pull_rad;
    double wheel_wobble[ZVD_WHEEL_COUNT];
    double corner_integrity[ZVD_WHEEL_COUNT];
    bool wheel_detached[ZVD_WHEEL_COUNT];
    enum zvd_door_state door_l;
    enum zvd_door_state door_r;
    bool engine_stalled;
    double smoke_intensity;
    double fire_risk;
};

struct zvd_zone_store {
    int32_t cx, cy, cz;
    int32_t ix, iy, iz;
    int32_t radius_um;
    int32_t max_crush_um;
    int64_t capacity_mJ;
    int64_t absorbed_mJ;
};

struct zvd_vehicle {
    struct zchassis_car chassis;
    struct zcol_aabb bounds;
    double mass_kg;
    int32_t center_x, center_y, center_z;
    int32_t max_crush_um;
    struct zvd_zone zone[ZVD_ZONE_COUNT];
    struct zvd_mechanics mech;
    struct zvd_zone_store store[ZVD_ZONE_COUNT];
};

/* world false: point and normal are local. world true: both are world-space
 * and axis_* are the vehicle's local axes expressed in the world. */
struct zvd_impact {
    struct zvd_vec3 point;
    struct zvd_vec3 normal;
    double v_rel;
    double impact_mass_kg;
    bool world;
    struct zvd_vec3 origin;
    struct zvd_vec3 axis_x;
    struct zvd_vec3 axis_y;
    struct zvd_vec3 axis_z;
};

struct zvd_bill {
    int zone_id;
    double cost_units;
    double zone_cost[ZVD_ZONE_COUNT];
};

enum zvd_status zvd_init(const struct zchassis_car *car, struct zvd_vehicle *out);
enum zvd_status zvd_stock(struct zvd_vehicle *out);
enum zvd_status zvd_impact_from_contact(const struct zcol_contact *contact,
                                        double v_rel, double impact_mass_kg,
                                        struct zvd_impact *out);
enum zvd_status zvd_apply_impact(struct zvd_vehicle *vehicle,
                                 const struct zvd_impact *hit, double *energy_j);
enum zvd_status zvd_deform_vertices(const struct zvd_vehicle *vehicle,
                                    const struct zvd_vec3 *rest, size_t count,
                                    struct zvd_vec3 *out, size_t capacity);
enum zvd_status zvd_repair_zone(struct zvd_vehicle *vehicle, int zone_id,
                                struct zvd_bill *bill);
enum zvd_status zvd_repair_all(struct zvd_vehicle *vehicle, struct zvd_bill *bill);
uint64_t zvd_digest(const struct zvd_vehicle *vehicle);

#endif
