/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCITYDISTRICT_H
#define ZCITYDISTRICT_H

#include <zcontract/zcontract.h>

#define ZCD_WORLD_SPAN_M 16000
#define ZCD_MIN_DISTRICT_SPAN_M 128
#define ZCD_STREET_SPACING_M 64
#define ZCD_ARTERIAL_SPACING_M 128
#define ZCD_ARTERIAL_OFFSET_M 64
#define ZCD_ARTERIAL_WIDTH_M 16
#define ZCD_LOCAL_WIDTH_M 8
#define ZCD_PERIMETER_INSET_M 4

typedef enum zcd_zone {
    ZCD_DOWNTOWN, ZCD_COMMERCIAL, ZCD_RESIDENTIAL, ZCD_INDUSTRIAL, ZCD_PARK
} zcd_zone;

typedef enum zcd_land_use {
    ZCD_OPEN_SPACE, ZCD_PLAZA, ZCD_BUILDING, ZCD_LANDMARK, ZCD_PAVILION
} zcd_land_use;

typedef enum zcd_roof {
    ZCD_ROOF_NONE, ZCD_ROOF_FLAT, ZCD_ROOF_GABLE, ZCD_ROOF_HIP, ZCD_ROOF_STEPPED
} zcd_roof;

typedef enum zcd_frontage { ZCD_FRONT_MIN_Z, ZCD_FRONT_MAX_Z } zcd_frontage;

typedef struct zcd_bounds {
    double min_x, min_z, max_x, max_z;
} zcd_bounds;

/* Grade magnitude as rise/run at the lot center. Invalid grades leave land open. */
typedef double (*zcd_terrain_slope_cb)(double x_m, double z_m, void *context);

typedef struct zcd_parcel {
    zcd_bounds lot, footprint;
    uint64_t building_id; /* Stable slot identity, including open lots. */
    uint32_t block_index;
    unsigned floors;     /* Zero for lots without buildings. */
    double height_m, coverage;
    zcd_land_use use;
    zcd_roof roof;
    zcd_frontage frontage;
    bool has_frontage, ground_floor_retail, driveway, walking_path;
} zcd_parcel;

/* World coordinates of roads crossing the two opposite borders.
 * Read centerlines as first_m + i * ZCD_ARTERIAL_SPACING_M for i < count. */
typedef struct zcd_connectors {
    double first_m;
    size_t count;
} zcd_connectors;

typedef struct zcd_district {
    zcd_bounds bounds;
    uint32_t district_id;
    zcd_zone zone;
    zcd_connectors arterials_x, arterials_z;
    size_t block_count, parcel_count, building_count;
    double mean_building_height_m, max_building_height_m, lot_coverage;
} zcd_district;

/* Required number of parcels for these bounds and zone, independent of terrain. */
enum zcontract_err zcd_count_parcels(zcd_bounds bounds, zcd_zone zone, size_t *out);

/* IDs must be unique within a world. Parcel and summary storage must be disjoint.
 * All pointers except the callback context are required. Errors leave outputs intact. */
enum zcontract_err zcd_generate_district(uint64_t world_seed, uint32_t district_id,
                                        zcd_bounds bounds, zcd_zone zone,
                                        zcd_terrain_slope_cb terrain_slope, void *context,
                                        zcd_parcel *parcels, size_t capacity,
                                        zcd_district *out);

typedef enum zcd_lod {
    ZCD_DETAIL_INTERIORS, ZCD_EXTERIOR_PARCELS, ZCD_SKYLINE_IMPOSTOR, ZCD_UNLOADED
} zcd_lod;

typedef struct zcd_stream_district {
    zcd_district district;
    zcd_lod previous;
} zcd_stream_district;

typedef struct zcd_stream_limits {
    double near_m, mid_m, far_m;
    size_t max_loaded; /* Maximum resident district count (not parcels/buildings). */
} zcd_stream_limits;

typedef struct zcd_residency {
    size_t district_index;
    double distance_m;
    zcd_lod lod;
} zcd_residency;

typedef struct zcd_stream_summary {
    size_t resident_districts, resident_parcels, resident_buildings, resident_impostors;
} zcd_stream_summary;

/* One output per input in the same order. Ranges use distance to the center at
 * y = 0. A prior tier holds up to 10% beyond its normal radius, subject to the
 * budget. All pointers are required, and arrays and summary must be disjoint.
 * Errors leave outputs intact. Use ZCD_UNLOADED for the first plan. */
enum zcontract_err zcd_plan_streaming(const zcd_stream_district *districts, size_t count,
                                      struct zcontract_vec3d camera, zcd_stream_limits limits,
                                      zcd_residency *residency, size_t capacity,
                                      zcd_stream_summary *out);

#endif
