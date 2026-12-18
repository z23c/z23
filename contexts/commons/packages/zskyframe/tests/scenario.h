/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSF_SCENARIO_H
#define ZSF_SCENARIO_H

#include "zskyframe/zskyframe.h"
#include "zscene/zscene.h"

#include <math.h>
#include <stdio.h>

#define CHECK(condition) do {                                         \
    if (!(condition)) {                                               \
        fprintf(stderr, "line %d: %s\n", __LINE__, #condition);         \
        return false;                                                 \
    }                                                                 \
} while (0)

static double distance(struct zcontract_vec3d a, struct zcontract_vec3d b)
{
    return hypot(hypot(a.x - b.x, a.y - b.y), a.z - b.z);
}

static bool digest_sample(struct zcontract_digest *digest, uint32_t sample)
{
    const uint8_t bytes[] = {
        (uint8_t)sample, (uint8_t)(sample >> 8), (uint8_t)(sample >> 16), (uint8_t)(sample >> 24)
    };
    return zcontract_digest_update(digest, bytes, sizeof bytes) == ZCONTRACT_OK;
}

static bool geodetic_case(struct zsf_geodetic point, struct zcontract_digest *digest)
{
    const double radians_to_metres = 6400000.0;
    struct zsf_geodetic back;
    struct zcontract_vec3d ecef;
    CHECK(zsf_geodetic_to_ecef(point, &ecef));
    CHECK(zsf_ecef_to_geodetic(ecef, &back));
    CHECK(fabs(back.latitude_rad - point.latitude_rad) * radians_to_metres < 1e-6);
    CHECK(fabs(back.longitude_rad - point.longitude_rad) * radians_to_metres < 1e-6);
    CHECK(fabs(back.height_m - point.height_m) < 1e-6);

    struct zsf_frame frame;
    CHECK(zsf_frame_init(&frame, (struct zsf_geodetic){
        point.latitude_rad - 0.001, point.longitude_rad + 0.002, 100.0
    }));
    struct zcontract_vec3d enu = zsf_ecef_to_enu(&frame, ecef);
    struct zcontract_vec3d yup = zsf_enu_to_yup((struct zair_vec3){enu.x, enu.y, enu.z});
    struct zair_vec3 enu_back = zsf_yup_to_enu(yup);
    CHECK(enu.x == enu_back.x && enu.y == enu_back.y && enu.z == enu_back.z);
    CHECK(distance(zsf_ecef_to_yup(&frame, ecef), yup) < 1e-12);
    CHECK(distance(zsf_enu_to_ecef(&frame, enu), ecef) < 1e-6);
    CHECK(distance(zsf_yup_to_ecef(&frame, yup), ecef) < 1e-6);
    return digest_sample(digest, (uint32_t)lround(back.height_m * 1000.0));
}

static bool geodesy(struct zcontract_digest *digest)
{
    CHECK(geodetic_case((struct zsf_geodetic){0.0, 0.0, 0.0}, digest));
    CHECK(geodetic_case((struct zsf_geodetic){0.73, -2.17, 119.125}, digest));
    CHECK(geodetic_case((struct zsf_geodetic){-0.82, 2.85, 20000.0}, digest));

    struct zcontract_vec3d ecef;
    struct zsf_geodetic geo;
    CHECK(zsf_geodetic_to_ecef((struct zsf_geodetic){0.0, 0.0, 0.0}, &ecef));
    CHECK(ecef.x == 6378137.0 && ecef.y == 0.0 && ecef.z == 0.0);
    CHECK(zsf_ecef_to_geodetic((struct zcontract_vec3d){0.0, 0.0, 6356752.314245179}, &geo));
    CHECK(fabs(geo.latitude_rad - 1.5707963267948966) < 1e-15);
    CHECK(geo.longitude_rad == 0.0 && fabs(geo.height_m) < 1e-6);
    CHECK(!zsf_ecef_to_geodetic((struct zcontract_vec3d){0}, &geo));
    return true;
}

static bool aircraft_round_trip(struct zsf_pose pose, const struct zair_state *aircraft)
{
    struct zair_state back = {.omega_rad_s = aircraft->omega_rad_s,
                              .fuel_kg = aircraft->fuel_kg, .sim_time_s = aircraft->sim_time_s};
    zsf_yup_to_aircraft(pose, &back);
    CHECK(distance(zsf_enu_to_yup(back.pos_m), pose.position_m) == 0.0);
    CHECK(distance(zsf_enu_to_yup(back.vel_mps), pose.velocity_mps) == 0.0);
    CHECK(back.ori.w == 0.5 && back.ori.x == 0.5 && back.ori.y == -0.5 && back.ori.z == 0.5);
    CHECK(back.omega_rad_s.x == 1.0 && back.omega_rad_s.y == 2.0 && back.omega_rad_s.z == 3.0);
    CHECK(back.fuel_kg == 5.0 && back.sim_time_s == 7.0);
    return true;
}

static bool climb(const struct zsf_frame *frame, const ztl_grid *terrain, struct zsf_pose pose,
                  struct zsf_atmosphere ground, struct zcontract_digest *digest)
{
    double clearance;
    CHECK(zsf_terrain_clearance(terrain, pose.position_m, &clearance) && clearance == 20000.0);
    struct zsf_atmosphere cruise;
    CHECK(zsf_atmosphere_at(frame, pose.position_m, ground.ellipsoid_height_m, &cruise));
    CHECK(fabs(cruise.isa_altitude_m - 20000.0) < 0.001);
    CHECK(cruise.density_kgm3 > 0.0 && cruise.density_kgm3 < ground.density_kgm3);

    struct zsf_geodetic h;
    CHECK(zsf_ecef_to_geodetic(zsf_yup_to_ecef(frame, pose.position_m), &h));
    double horizon, horizon_east;
    CHECK(zsf_horizon_distance(h, 0.0, &horizon));
    CHECK(zsf_horizon_distance(h, 1.5707963267948966, &horizon_east));
    CHECK(horizon > 500000.0 && horizon < 510000.0);
    CHECK(horizon_east > 500000.0 && horizon_east < 510000.0 && horizon_east != horizon);
    return digest_sample(digest, (uint32_t)lround(horizon));
}

static bool aircraft_and_terrain(struct zcontract_digest *digest)
{
    static const double heights[] = {10.0, 14.0, 18.0, 12.0, 16.0, 20.0, 14.0, 18.0, 22.0};
    const ztl_grid terrain = {heights, 9, 2, 128.0};
    struct zsf_frame frame;
    CHECK(zsf_frame_init(&frame, (struct zsf_geodetic){0.73, 0.6, 100.0}));
    struct zair_state aircraft = {
        .pos_m = {32.0, -64.0, 12.0}, .vel_mps = {31.25, -4.0, 6.75},
        .ori = {0.5, 0.5, -0.5, 0.5}, .omega_rad_s = {1.0, 2.0, 3.0},
        .fuel_kg = 5.0, .sim_time_s = 7.0
    };
    struct zsf_pose pose = zsf_aircraft_to_yup(&aircraft);
    CHECK(distance(pose.position_m, (struct zcontract_vec3d){32.0, 12.0, 64.0}) == 0.0);
    CHECK(distance(pose.velocity_mps, (struct zcontract_vec3d){31.25, 6.75, 4.0}) == 0.0);
    CHECK(pose.attitude.w == 0.5 && pose.attitude.x == 0.5 &&
          pose.attitude.y == 0.5 && pose.attitude.z == 0.5);
    double clearance;
    CHECK(zsf_terrain_clearance(&terrain, pose.position_m, &clearance) && clearance == 0.0);
    struct zsf_geodetic runway;
    CHECK(zsf_ecef_to_geodetic(zsf_yup_to_ecef(&frame, pose.position_m), &runway));
    struct zsf_atmosphere ground;
    CHECK(zsf_atmosphere_at(&frame, pose.position_m, runway.height_m, &ground));
    CHECK(ground.isa_altitude_m == 0.0);

    aircraft.pos_m.z += 20000.0;
    pose = zsf_aircraft_to_yup(&aircraft);
    CHECK(aircraft_round_trip(pose, &aircraft));
    return climb(&frame, &terrain, pose, ground, digest);
}

static bool instruments(struct zcontract_vec3d camera, struct zcontract_digest *digest)
{
    struct zcontract_vec3d a = {camera.x - 0.0003, camera.y + 0.00031, camera.z - 0.0002};
    struct zcontract_vec3d b = {a.x + 0.3, a.y, a.z + 0.4};
    struct zcontract_vec3f ra, rb;
    CHECK(zsf_camera_rel(a, camera, &ra) == ZCONTRACT_OK);
    CHECK(zsf_camera_rel(b, camera, &rb) == ZCONTRACT_OK);
    CHECK(distance((struct zcontract_vec3d){ra.x, ra.y, ra.z},
                   (struct zcontract_vec3d){a.x - camera.x, a.y - camera.y, a.z - camera.z}) < 1e-4);
    CHECK(fabs((double)(float)a.y - a.y) > 1e-4);

    double separation = hypot((double)rb.x - ra.x, (double)rb.z - ra.z);
    double naive = hypot((float)b.x - (float)a.x, (float)b.z - (float)a.z);
    CHECK(fabs(separation - 0.5) < 1e-4);
    CHECK(fabs(naive - 0.5) > 1e-4);

    /* Feed the camera-relative point to a scene root and transform to camera axes. */
    unsigned char storage[1024];
    struct zscene scene;
    CHECK(zscene_init(&scene, storage, sizeof storage, 1, 0, 0));
    zscene_node_t node = zscene_node_create(&scene, "instrument", ZSCENE_NODE_NULL);
    CHECK(node != ZSCENE_NODE_NULL);
    CHECK(zscene_node_set_local_trs(&scene, node, (float[]){rb.x, rb.y, rb.z},
                                   (float[]){0, 0, 0, 1}, (float[]){1, 1, 1}));
    CHECK(zscene_update_world_transforms(&scene));
    float pos[3], rot[4], scale[3], view[16];
    CHECK(zscene_node_get_world_trs(&scene, node, pos, rot, scale));
    const double half = 0.7071067811865475244;
    CHECK(zsf_camera_view((struct zcontract_quatd){half, 0, half, 0}, view));
    CHECK(fabs(pos[0] * view[0] + pos[2] * view[8] + rb.z) < 1e-4);
    CHECK(fabs(pos[0] * view[2] + pos[2] * view[10] - rb.x) < 1e-4);
    CHECK(view[12] == 0.0f && view[13] == 0.0f && view[14] == 0.0f && view[15] == 1.0f);
    return digest_sample(digest, (uint32_t)lround(separation * 1000000.0));
}

static bool flight_track(struct zcontract_digest *digest)
{
    struct zsf_region region = {.radius_m = 512.0};
    const struct zcontract_vec3d landmark = {31001.123456789, 20000.123456789, -31.123456789};
    struct zsf_body bodies[2] = {{landmark, landmark}};
    bodies[1].world_m = (struct zcontract_vec3d){120.0, 10.0, -25.0};
    CHECK(zsf_region_rebase(&region, (struct zcontract_vec3d){512.0, 0.0, 0.0},
                            bodies, 2) == ZSF_REBASE_UNCHANGED);
    CHECK(distance(bodies[1].local_m, bodies[1].world_m) == 0.0);
    for (unsigned i = 1; i <= 128; ++i) {
        unsigned leg = i % 100;
        double east = 640.0 * (leg <= 50 ? leg : 100 - leg);
        struct zcontract_vec3d player = {east, 0.375 * east, -0.0001 * east};
        bodies[1].world_m = player;
        CHECK(zsf_region_rebase(&region, player, bodies, 2) == ZSF_REBASED);
        CHECK(distance(bodies[1].local_m, (struct zcontract_vec3d){0}) == 0.0);
        CHECK(distance(bodies[0].world_m, landmark) == 0.0);
        struct zcontract_vec3d local = bodies[0].local_m;
        struct zcontract_vec3d recovered = {region.origin_m.x + local.x,
                                            region.origin_m.y + local.y,
                                            region.origin_m.z + local.z};
        CHECK(distance(recovered, landmark) < 1e-9);
    }
    struct zcontract_vec3d origin = region.origin_m, local = bodies[0].local_m;
    bodies[1].world_m.x = NAN;
    CHECK(zsf_region_rebase(&region, origin, bodies, 2) == ZSF_REBASE_INVALID);
    CHECK(distance(origin, region.origin_m) == 0.0 && distance(local, bodies[0].local_m) == 0.0);
    CHECK(zsf_region_rebase(&region, (struct zcontract_vec3d){0}, bodies, 2) == ZSF_REBASE_INVALID);
    CHECK(distance(origin, region.origin_m) == 0.0 && distance(local, bodies[0].local_m) == 0.0);
    return digest_sample(digest, (uint32_t)lround(origin.x));
}

static bool scenario(struct zcontract_digest *digest)
{
    zcontract_digest_init(digest);
    return geodesy(digest) && aircraft_and_terrain(digest) &&
           instruments((struct zcontract_vec3d){16000.0, 12000.0, 16000.0}, digest) &&
           instruments((struct zcontract_vec3d){18000.0, 20000.0, 16000.0}, digest) &&
           flight_track(digest);
}

#endif
