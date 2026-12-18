/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZGEOWORLD_H
#define ZGEOWORLD_H

#include "zcontract/zcontract.h"

struct zgw_geodetic { double lat_deg, lon_deg, alt_m; };

struct zgw_geodesic {
    double distance_m, forward_azimuth_rad, final_azimuth_rad;
};

/* Angles in geodetic points are degrees in [-90,90] and [-180,180].
 * ECEF uses metres. The polar axis has canonical longitude zero. */
bool zgw_geodetic_to_ecef(struct zgw_geodetic point, struct zcontract_vec3d *out);
bool zgw_ecef_to_geodetic(struct zcontract_vec3d point, struct zgw_geodetic *out);

/* Surface paths ignore height. Direct preserves the start height in its result.
 * Azimuths run clockwise from north in [-pi,pi]. The final azimuth points in
 * the direction of continued travel. Coincident points give zero distance
 * and zero azimuths. At an antipode one shortest path is chosen deterministically. */
bool zgw_geodesic_inverse(struct zgw_geodetic start, struct zgw_geodetic end,
                         struct zgw_geodesic *out);
bool zgw_geodesic_direct(struct zgw_geodetic start, double azimuth_rad, double distance_m,
                        struct zgw_geodetic *out, double *out_final_azimuth_rad);

enum zgw_projection { ZGW_PLATE_CARREE, ZGW_MERCATOR };
struct zgw_tile { unsigned level, tx, ty; };
struct zgw_bounds { double south_deg, west_deg, north_deg, east_deg; };

#define ZGW_TILE_MAX_LEVEL 20u
#define ZGW_DEM_MAX_LEVEL 16u

bool zgw_tile_for_geodetic(enum zgw_projection projection, double lat_deg, double lon_deg,
                           unsigned level, struct zgw_tile *out);
bool zgw_tile_bounds(enum zgw_projection projection, struct zgw_tile key,
                     struct zgw_bounds *out);
/* East-west sample spacing along the ellipsoidal parallel at lat_deg.
 * samples_per_tile is the number of intervals across the tile. */
bool zgw_tile_gsd(enum zgw_projection projection, struct zgw_tile key, double lat_deg,
                  size_t samples_per_tile, double *out_gsd_m);
bool zgw_tile_parent(struct zgw_tile key, struct zgw_tile *out);
/* Four children in northwest, northeast, southwest, southeast order. */
bool zgw_tile_children(struct zgw_tile key, struct zgw_tile *out, size_t capacity);
bool zgw_tile_neighbor(struct zgw_tile key, int dx, int dy, struct zgw_tile *out);

struct zgw_dem_tile {
    struct zgw_tile key;
    size_t width, height;
    const double *samples_m;
    size_t sample_count;
};

struct zgw_dem {
    enum zgw_projection projection;
    struct zgw_dem_tile *slots;
    size_t count, capacity;
};

/* Grids are row-major and run west to east, north to south, including both
 * endpoints on each axis. Slots and immutable samples are caller-owned.
 * Initialize count to zero. Registering an existing key replaces the grid. */
bool zgw_dem_register(struct zgw_dem *mosaic, struct zgw_dem_tile tile);
bool zgw_dem_sample(const struct zgw_dem *mosaic, double lat_deg, double lon_deg,
                    double *out_elev, struct zcontract_vec3d *out_normal_enu);

#endif
