/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZWATERCONTACT_H
#define ZWATERCONTACT_H

#include <zcontract/zcontract.h>

#define ZWC_KELVIN_HALF_ANGLE_RAD 0.33983690945412194
#define ZWC_MAX_STEP_SECONDS 1.0

typedef struct {
    double pos_local[3];
    double volume_m3, area_m2, radius_m;
    double drag_coeff, slam_coeff;
} zwc_station;

typedef struct {
    const zwc_station *stations;
    size_t count;
    double mass_kg;
    struct zcontract_vec3d center_of_mass_local, inertia_kg_m2;
} zwc_hull;

typedef struct {
    double elevation_m;
    struct zcontract_vec3d normal, velocity_m_s;
} zwc_surface;

/* Return true and fill the sample. The normal must point upward.
 * The callback and its context must not modify solver inputs or outputs. */
typedef bool (*zwc_surface_fn)(double x, double z, double time,
                               zwc_surface *sample, void *ctx);

typedef struct {
    double density_kg_m3, gravity_m_s2;
    zwc_surface_fn sample;
    void *ctx;
} zwc_water;

/* World position is the center of mass. Orientation maps local to world.
 * Both velocities are world-space. Coordinates are +Y up and -Z forward. */
typedef struct {
    struct zcontract_vec3d pos, velocity, omega;
    struct zcontract_quatd quat;
    double time_s;
} zwc_body;

typedef struct {
    struct zcontract_vec3d force_n, torque_nm;
} zwc_load;

typedef struct {
    struct zcontract_vec3d stern, direction;
    double speed_m_s, draft_m, width_m, foam, half_angle_rad;
    double bow_spray_m_s;
    struct zcontract_vec3d spray_origin;
} zwc_wake;

typedef struct {
    zwc_load water_load;
    struct zcontract_vec3d slam_ns, slam_angular_nms;
    double buoyancy_n, displacement_m3, planing_lift_n;
    zwc_wake wake;
} zwc_result;

/* previous and submerged each have hull.count elements. Initialize previous
 * to zero for dry stations, or seed it using the submerged values from solve.
 * solve leaves previous intact. On failure only scratch may change.
 * All buffers and objects must be disjoint, with scratch_count >= hull.count. */
enum zcontract_err zwc_solve(const zwc_hull *hull, const zwc_water *water,
                            const zwc_body *body, const double *previous,
                            double *submerged, double *scratch, size_t scratch_count,
                            zwc_result *result);

/* external is constant over dt and excludes gravity. On success previous is
 * updated and the result contains last-substep loads and stern wake, total
 * entry impulses and peak bow spray across the step. Only scratch may change
 * on failure. Buffers and objects must be disjoint as for solve. */
enum zcontract_err zwc_step(const zwc_hull *hull, const zwc_water *water,
                           zwc_body *body, const zwc_load *external, double dt,
                           double *previous, double *scratch, size_t scratch_count,
                           zwc_result *result);

#endif
