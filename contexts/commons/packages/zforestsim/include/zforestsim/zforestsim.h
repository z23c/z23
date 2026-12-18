/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZFORESTSIM_H
#define ZFORESTSIM_H

#include <zcontract/zcontract.h>

typedef enum {
    ZFS_PIONEER_PINE, ZFS_CANOPY_OAK, ZFS_SHADE_FIR, ZFS_UNDERSTORY_SHRUB,
    ZFS_SPECIES_COUNT
} zfs_species_id;

typedef enum { ZFS_LIVING, ZFS_SNAG, ZFS_FALLEN_LOG } zfs_wood;

typedef struct {
    double max_height_m, max_crown_radius_m, max_dbh_m;
    double growth_rate, shade_limit, preferred_light, extinction;
    double maturity_yr, lifespan_yr, dispersal_m, fire_susceptibility;
} zfs_species;

typedef struct {
    double x, z, age_yr, height_m, crown_radius_m, dbh_m, vigor, light;
    zfs_species_id species_id;
    bool alive;
    zfs_wood wood;
    double deadwood_yr;
} zfs_tree;

typedef struct {
    zfs_tree *trees;
    size_t count, capacity;
    double width_m, depth_m;
    uint64_t seed, year;
    double year_fraction;
} zfs_stand;

const zfs_species *zfs_species_get(zfs_species_id species_id);

/* Storage must hold capacity trees and be disjoint from stand. The caller keeps
 * it alive and owns it exclusively during calls. No function allocates storage. */
enum zcontract_err zfs_init(zfs_stand *stand, zfs_tree *trees, size_t capacity,
                            double width_m, double depth_m, uint64_t seed);
/* Copy a living tree or deadwood record into the stand. The input may alias
 * an existing tree in the stand. Coordinates are half-open on both axes. */
enum zcontract_err zfs_plant(zfs_stand *stand, const zfs_tree *tree);
/* Read light through a circular, horizontal sampling area at height_m.
 * out_light must be disjoint from the stand and its tree storage. */
enum zcontract_err zfs_light_at(const zfs_stand *stand, double x, double z,
                               double height_m, double radius_m, double *out_light);
/* Moisture and temperature suitability are in [0, 1]. Step length is in
 * (0, 1000] years. Recruitment and deadwood removal occur at year boundaries.
 * Tree light records the light used for its latest growth pass. */
enum zcontract_err zfs_step_year(zfs_stand *stand, double soil_moisture,
                                double temperature_suitability, double dt_years);
/* Clearing leaves fallen logs. Fire leaves snags, thinning at intensities
 * between zero and one. At intensity one all stems within the circle die. */
enum zcontract_err zfs_clear_circle(zfs_stand *stand, double x, double z, double radius_m);
enum zcontract_err zfs_fire_event(zfs_stand *stand, double x, double z, double radius_m,
                                 double intensity);

#endif
