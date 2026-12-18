/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZSNOWFIELD_H
#define ZSNOWFIELD_H

#include <stddef.h>
#include <stdint.h>

#include "zcontract/zcontract.h"
#include "zsnowcover/zsnowcover.h"

enum zsnf_cell_flag {
    ZSNF_CELL_NONE = 0,
    ZSNF_CELL_ROAD = 1u << 0,
    ZSNF_CELL_CURB = 1u << 1,
    ZSNF_CELL_EXPOSED_ROAD = 1u << 2,
    ZSNF_CELL_FROZEN_BANK = 1u << 3
};

struct zsnf_cell {
    double depth_m;         /* Snow depth (m), >= 0 */
    double density_kg_m3;   /* Bulk density (kg/m^3), 0 when bare, [80, 750] occupied */
    double compaction;      /* Mechanical compaction fraction [0, 1] */
    double temp_c;          /* Snowpack temperature (C), <= 0 for frozen pack */
    double liquid_water;    /* Liquid water mass fraction [0, 1] */
    double albedo;          /* Surface albedo [0.55, 0.85] when occupied */
    uint8_t flags;          /* Bitmask of enum zsnf_cell_flag */
};

struct zsnf_ledger {
    double initial_mass_kg;
    double current_mass_kg;
    double added_snowfall_kg;
    double melted_runoff_kg;
    double exported_mass_kg;
};

struct zsnf_config {
    uint32_t width;              /* Grid columns (+X) */
    uint32_t height;             /* Grid rows (+Y) */
    double cell_size_m;          /* Uniform square cell size (m) */
    double origin_x_m;           /* World X of cell (0,0) lower-left corner */
    double origin_y_m;           /* World Y of cell (0,0) lower-left corner */
    double exposed_threshold_m;  /* Road depth below this sets ZSNF_CELL_EXPOSED_ROAD */
    zsc_config snowcover;        /* Underlying zsnowcover thermodynamics config */
};

struct zsnf_field {
    struct zsnf_config cfg;
    struct zsnf_cell *cells;     /* Caller-owned array of length >= width * height */
    size_t cell_capacity;
    struct zsnf_ledger ledger;
};

struct zsnf_stats {
    double total_mass_kg;
    double max_depth_m;
    double mean_depth_m;
    uint32_t road_cells;
    uint32_t exposed_road_cells;
    double exposed_road_fraction;
};

/* Default configuration for a caller-owned snowfield tile. */
struct zsnf_config zsnf_default_config(uint32_t width, uint32_t height,
                                       double cell_size_m);

/* Validate snowfield configuration. */
enum zcontract_err zsnf_validate_config(const struct zsnf_config *cfg);

/* Initialize a bare snowfield backed by caller-owned cells storage. */
enum zcontract_err zsnf_init(const struct zsnf_config *cfg,
                             struct zsnf_cell *cells,
                             size_t cell_capacity,
                             struct zsnf_field *field);

/* Fill entire field with uniform initial snowpack and reset initial_mass_kg. */
enum zcontract_err zsnf_fill_uniform(struct zsnf_field *field,
                                     double depth_m,
                                     double density_kg_m3,
                                     double temp_c,
                                     double liquid_water);

/* Mark a rectangular grid band as road and/or curb and refresh exposed flags. */
enum zcontract_err zsnf_mark_road_band(struct zsnf_field *field,
                                       uint32_t x0, uint32_t y0,
                                       uint32_t x1, uint32_t y1,
                                       uint8_t flags);

/* World-to-grid coordinate mapping; returns false if outside grid bounds. */
bool zsnf_world_to_cell(const struct zsnf_field *field,
                        double wx_m, double wy_m,
                        uint32_t *out_gx, uint32_t *out_gy);

/* Direct mutable cell access; returns NULL if out of bounds. */
struct zsnf_cell *zsnf_cell_at(struct zsnf_field *field, uint32_t gx, uint32_t gy);
const struct zsnf_cell *zsnf_cell_const(const struct zsnf_field *field,
                                        uint32_t gx, uint32_t gy);

/* Exact mass (kg) currently stored in one cell. */
double zsnf_cell_mass_kg(const struct zsnf_field *field,
                         const struct zsnf_cell *cell);

/* Conservatively add snow mass to cell (gx, gy), mixing density/temp/liquid/compaction. */
enum zcontract_err zsnf_deposit_mass(struct zsnf_field *field,
                                     uint32_t gx, uint32_t gy,
                                     double mass_kg,
                                     double density_kg_m3,
                                     double temp_c,
                                     double liquid_water,
                                     double compaction);

/* Conservatively remove up to max_mass_kg from cell (gx, gy); returns actual removed mass. */
enum zcontract_err zsnf_extract_mass(struct zsnf_field *field,
                                     uint32_t gx, uint32_t gy,
                                     double max_mass_kg,
                                     double *out_removed_kg);

/* Record snow mass intentionally exported outside tile boundaries in the ledger. */
enum zcontract_err zsnf_record_export(struct zsnf_field *field, double mass_kg);

/* Recompute current_mass_kg using compensated summation and refresh exposed flags. */
enum zcontract_err zsnf_recompute_mass(struct zsnf_field *field);

/* |current_mass - (initial_mass + snowfall - melt - export)| in kg. */
double zsnf_conservation_error_kg(const struct zsnf_field *field);

/* Summarize mass, max/mean depth, and exposed-road coverage. */
enum zcontract_err zsnf_compute_stats(const struct zsnf_field *field,
                                      struct zsnf_stats *out);

/* Step thermodynamics across all cells via zsnowcover (accumulation, melt, refreeze). */
enum zcontract_err zsnf_step_weather(struct zsnf_field *field,
                                     const zwx_conditions *weather,
                                     const zsc_environment *env,
                                     double dt_s);

/* Deterministic compressed (RLE + delta quantized) serialization to caller buffer. */
enum zcontract_err zsnf_serialize(const struct zsnf_field *field,
                                  uint8_t *out_buf,
                                  size_t out_capacity,
                                  size_t *out_written);

/* Deserialize compressed tile back into caller-owned cells storage. */
enum zcontract_err zsnf_deserialize(const uint8_t *bytes,
                                    size_t byte_size,
                                    struct zsnf_cell *cells,
                                    size_t cell_capacity,
                                    struct zsnf_field *out_field);

/* Deterministic FNV-1a replay digest over config, ledger, and all cells. */
uint64_t zsnf_digest(const struct zsnf_field *field);

#endif
