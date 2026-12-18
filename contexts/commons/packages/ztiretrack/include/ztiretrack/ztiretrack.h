/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZTIRETRACK_H
#define ZTIRETRACK_H

#include "zcontract/zcontract.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Caller-owned multi-axle tire contact footprints and compacted snow ruts.
 * Coordinates are right-handed metres (+Y up, ground plane XZ). Angles are
 * radians with 0 along -Z and positive yaw rotating toward +X. A failed call
 * leaves caller outputs unchanged unless noted. */

enum {
    ZTTK_MAX_AXLES = 6,
    ZTTK_CELL_QUADS = 64,
    ZTTK_MAX_CELLS = 64,
    ZTTK_SERIAL_MAGIC = 0x5A54544Bu,
    ZTTK_SERIAL_VERSION = 1u,
    ZTTK_HEADER_BYTES = 32u,
    ZTTK_QUAD_SERIAL_BYTES = 56u
};

enum zttk_tread_pattern {
    ZTTK_TREAD_RIB = 0,
    ZTTK_TREAD_LUG = 1,
    ZTTK_TREAD_WINTER_SIPE = 2,
    ZTTK_TREAD_CHAINS = 3,
    ZTTK_TREAD_COUNT = 4
};

enum zttk_wheel_config {
    ZTTK_WHEEL_SINGLE = 0,
    ZTTK_WHEEL_DUAL = 1,
    ZTTK_WHEEL_TANDEM_DUAL = 2,
    ZTTK_WHEEL_CONFIG_COUNT = 3
};

struct zttk_config {
    double cell_size_m;
    double max_rut_depth_m;
    double base_snow_crr;
    double rut_crr_per_m;
    double dual_spacing_m;
    double tandem_spacing_m;
};

struct zttk_axle_stamp {
    double x;
    double z;
    double heading_rad;
    double speed_mps;
    double track_width_m;
    double axle_half_span_m;
    double snow_depth_m;
    double normal_load_n;
    double timestamp_s;
    uint8_t axle_index;
    enum zttk_wheel_config wheel_config;
    enum zttk_tread_pattern tread;
};

struct zttk_track_quad {
    float cx;
    float cz;
    float heading_rad;
    float length_m;
    float width_m;
    float depth_m;
    float compaction;
    float timestamp_s;
    float u_start;
    float u_end;
    uint8_t axle_index;
    uint8_t tread;
    uint8_t side_flags;
    uint8_t reserved;
};

struct zttk_cell {
    int32_t cell_x;
    int32_t cell_z;
    uint32_t count;
    uint32_t write_head;
    uint8_t occupied;
    uint8_t reserved[3];
    struct zttk_track_quad quads[ZTTK_CELL_QUADS];
};

struct zttk_world {
    struct zttk_config cfg;
    struct zttk_cell cells[ZTTK_MAX_CELLS];
    uint32_t active_cells;
    uint32_t cell_evict_cursor;
    uint64_t total_quads_recorded;
    double last_timestamp_s;
    double prev_x[ZTTK_MAX_AXLES];
    double prev_z[ZTTK_MAX_AXLES];
    float prev_u[ZTTK_MAX_AXLES];
    uint8_t has_prev[ZTTK_MAX_AXLES];
};

struct zttk_query_result {
    double rut_depth_m;
    double compaction;
    double rolling_resistance_coeff;
    double heading_rad;
    double last_timestamp_s;
    enum zttk_tread_pattern dominant_tread;
    uint32_t overlapping_quads;
    bool in_rut;
};

struct zttk_decal_vertex {
    float pos[3];
    float normal[3];
    float uv[2];
    float depth_m;
    float compaction;
    float alpha;
    uint32_t tread_id;
};

struct zttk_decal_strip {
    uint32_t vertex_count;
    uint32_t index_count;
    uint32_t quad_count;
};

enum zcontract_err zttk_default_config(struct zttk_config *out);
enum zcontract_err zttk_init(struct zttk_world *world, const struct zttk_config *cfg);

enum zcontract_err zttk_record_quad(struct zttk_world *world,
                                    const struct zttk_track_quad *quad);

enum zcontract_err zttk_record_axle(struct zttk_world *world,
                                    const struct zttk_axle_stamp *stamp,
                                    uint32_t *out_quads_added);

enum zcontract_err zttk_query(const struct zttk_world *world,
                              double x, double z,
                              struct zttk_query_result *out);

enum zcontract_err zttk_build_decal_strip(const struct zttk_world *world,
                                          double center_x, double center_z,
                                          double radius_m,
                                          struct zttk_decal_vertex *vertices,
                                          uint32_t vertex_cap,
                                          uint32_t *indices,
                                          uint32_t index_cap,
                                          struct zttk_decal_strip *out_stats);

size_t zttk_serialize_size(const struct zttk_world *world);
enum zcontract_err zttk_serialize(const struct zttk_world *world,
                                  uint8_t *buf, size_t cap,
                                  size_t *out_written);
enum zcontract_err zttk_deserialize(const uint8_t *buf, size_t size,
                                    struct zttk_world *out_world);

enum zcontract_err zttk_world_digest(const struct zttk_world *world,
                                     uint64_t *out_digest);

const char *zttk_tread_name(enum zttk_tread_pattern tread);

#ifdef __cplusplus
}
#endif

#endif
