/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSKYFRAME_H
#define ZSKYFRAME_H

#include "zaircraft/zaircraft.h"
#include "zcontract/zcontract.h"
#include "zterrainlod/zterrainlod.h"

struct zsf_geodetic {
    double latitude_rad, longitude_rad, height_m;
};

struct zsf_frame {
    struct zsf_geodetic anchor;
    struct zcontract_vec3d ecef_m;
    /* Rows are local unit axes expressed in ECEF. The inverses are transposes. */
    struct zcontract_vec3d ecef_to_enu[3], ecef_to_yup[3];
};

/* WGS-84 ellipsoidal height. Accepts heights greater than -6000000 m and
 * latitude in [-pi/2, pi/2]. Inverse longitude is in [-pi, pi], zero on
 * the exact polar axis. Failed calls with outputs leave them untouched. */
bool zsf_geodetic_to_ecef(struct zsf_geodetic point, struct zcontract_vec3d *out);
bool zsf_ecef_to_geodetic(struct zcontract_vec3d point, struct zsf_geodetic *out);
bool zsf_frame_init(struct zsf_frame *frame, struct zsf_geodetic anchor);

/* Position transforms take an initialized frame and finite Cartesian points. */
struct zcontract_vec3d zsf_ecef_to_enu(const struct zsf_frame *, struct zcontract_vec3d);
struct zcontract_vec3d zsf_enu_to_ecef(const struct zsf_frame *, struct zcontract_vec3d);
struct zcontract_vec3d zsf_ecef_to_yup(const struct zsf_frame *, struct zcontract_vec3d);
struct zcontract_vec3d zsf_yup_to_ecef(const struct zsf_frame *, struct zcontract_vec3d);
struct zcontract_vec3d zsf_enu_to_yup(struct zair_vec3);
struct zair_vec3 zsf_yup_to_enu(struct zcontract_vec3d);

struct zsf_pose {
    struct zcontract_vec3d position_m, velocity_mps;
    struct zcontract_quatd attitude;
};

/* Re-expresses both the aircraft body and reference axes. On return to an
 * aircraft state only position, linear velocity and attitude are assigned. */
struct zsf_pose zsf_aircraft_to_yup(const struct zair_state *state);
void zsf_yup_to_aircraft(struct zsf_pose pose, struct zair_state *state);

/* Camera and world share the same Y-up axes. Subtraction precedes narrowing. */
enum zcontract_err zsf_camera_rel(struct zcontract_vec3d world_m,
                                  struct zcontract_vec3d camera_m,
                                  struct zcontract_vec3f *out);
/* Column-major view matrix for already camera-relative points. Attitude is
 * a unit camera-to-world quaternion, with the camera looking down -Z. */
bool zsf_camera_view(struct zcontract_quatd attitude, float out[16]);

struct zsf_region {
    struct zcontract_vec3d origin_m;
    double radius_m;
};

struct zsf_body {
    struct zcontract_vec3d world_m, local_m;
};

enum zsf_rebase_result { ZSF_REBASE_INVALID, ZSF_REBASE_UNCHANGED, ZSF_REBASED };

/* Run at a physics step boundary with exclusive access to both buffers.
 * Outside radius_m, recenter on focus_m and derive every local position
 * directly from its current authoritative world position. Any failure
 * leaves all state intact. All axes and derivatives remain fixed. */
enum zsf_rebase_result zsf_region_rebase(struct zsf_region *region,
                                        struct zcontract_vec3d focus_m,
                                        struct zsf_body *bodies, size_t count);

/* Terrain is in frame-local Y-up coordinates. Clearance is along local +Y. */
bool zsf_terrain_clearance(const ztl_grid *terrain, struct zcontract_vec3d point,
                           double *out_m);
struct zsf_atmosphere {
    double ellipsoid_height_m, isa_altitude_m, density_kgm3, temperature_k;
};
/* Supply the local ellipsoidal height of the ISA zero-altitude datum. */
bool zsf_atmosphere_at(const struct zsf_frame *frame, struct zcontract_vec3d point,
                       double isa_datum_m, struct zsf_atmosphere *out);
/* Straight-line geometric horizon using the local normal-section curvature
 * radius, with bearing clockwise from north. Terrain and refraction are
 * excluded. Points at or below the ellipsoid have zero horizon distance. */
bool zsf_horizon_distance(struct zsf_geodetic point, double bearing_rad, double *out_m);

#endif
