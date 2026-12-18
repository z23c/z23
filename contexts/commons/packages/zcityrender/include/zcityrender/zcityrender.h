/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZCITYRENDER_H
#define ZCITYRENDER_H

#include <stddef.h>
#include <stdint.h>
#include "zbuilding/zbuilding.h"
#include "zcity/zcity.h"
#include "zcontract/zcontract.h"
#include "zroadmesh/zroadmesh.h"

/* Modular winter downtown architecture & GPU mesh/instance baker.
 * Generates 4-block downtown winter geometry (brick/stone/cornice facades,
 * recessed illuminated storefronts, pitched/parapet snow-capped roofs, wet
 * asphalt roads/curbs/sidewalks via zroadmesh, streetlamps, traffic/pedestrian
 * proxies), articulated 24-node municipal snowplow GLB hierarchy, 3-tier LODs,
 * AABB frustum culling, cell residency streaming, and 64-byte indexed PBR
 * GPU vertex/index buffers ready for OpenGL VAO/VBO or Vulkan upload.
 * All storage is caller-owned; zero heap allocations. */

enum {
    ZCRN_LOD_COUNT = 3,
    ZCRN_TRUCK_NODE_COUNT = 24,
    ZCRN_FRUSTUM_PLANES = 6,
    ZCRN_MAX_CELLS = 16
};

enum zcrn_lod {
    ZCRN_LOD0_HIGH = 0,
    ZCRN_LOD1_MEDIUM = 1,
    ZCRN_LOD2_LOW = 2
};

enum zcrn_material_id {
    ZCRN_MAT_WET_ASPHALT = 0,
    ZCRN_MAT_LANE_MARKING = 1,
    ZCRN_MAT_CURB_CONCRETE = 2,
    ZCRN_MAT_SIDEWALK = 3,
    ZCRN_MAT_SNOW_PACK = 4,
    ZCRN_MAT_BRICK = 5,
    ZCRN_MAT_STONE = 6,
    ZCRN_MAT_CORNICE = 7,
    ZCRN_MAT_STOREFRONT_GLASS = 8,
    ZCRN_MAT_WINDOW_LIT = 9,
    ZCRN_MAT_STEEL_DARK = 10,
    ZCRN_MAT_PLOW_YELLOW = 11,
    ZCRN_MAT_HEADLIGHT_LENS = 12,
    ZCRN_MAT_BEACON_AMBER = 13,
    ZCRN_MAT_RUBBER_TIRE = 14,
    ZCRN_MAT_PROXY_TRAFFIC = 15,
    ZCRN_MAT_PROXY_PEDESTRIAN = 16
};

enum zcrn_residency {
    ZCRN_CELL_UNLOADED = 0,
    ZCRN_CELL_LOADING = 1,
    ZCRN_CELL_RESIDENT = 2,
    ZCRN_CELL_EVICTING = 3
};

enum zcrn_truck_node_id {
    ZCRN_NODE_CHASSIS = 0,
    ZCRN_NODE_CAB = 1,
    ZCRN_NODE_WHEEL_FL = 2,
    ZCRN_NODE_WHEEL_FR = 3,
    ZCRN_NODE_WHEEL_ML = 4,
    ZCRN_NODE_WHEEL_MR = 5,
    ZCRN_NODE_WHEEL_RL = 6,
    ZCRN_NODE_WHEEL_RR = 7,
    ZCRN_NODE_BLADE_PIVOT = 8,
    ZCRN_NODE_BLADE_LIFT = 9,
    ZCRN_NODE_BLADE_ANGLE = 10,
    ZCRN_NODE_HYDRAULIC_L = 11,
    ZCRN_NODE_HYDRAULIC_R = 12,
    ZCRN_NODE_SALT_HOPPER = 13,
    ZCRN_NODE_SALT_SPREADER = 14,
    ZCRN_NODE_STEERING_WHEEL = 15,
    ZCRN_NODE_WIPER_L = 16,
    ZCRN_NODE_WIPER_R = 17,
    ZCRN_NODE_BEACON_L = 18,
    ZCRN_NODE_BEACON_R = 19,
    ZCRN_NODE_HEADLIGHT_L = 20,
    ZCRN_NODE_HEADLIGHT_R = 21,
    ZCRN_NODE_DRIVER_SEAT = 22,
    ZCRN_NODE_CAMERA_CABIN = 23
};

/* 64-byte indexed PBR GPU vertex ready for OpenGL VAO/VBO or Vulkan upload. */
struct zcrn_gpu_vertex {
    float pos[3];
    float normal[3];
    float uv[2];
    float color[4];
    float rough_metal_emissive_mat[4];
};

struct zcrn_aabb {
    float min[3];
    float max[3];
};

struct zcrn_frustum {
    float planes[ZCRN_FRUSTUM_PLANES][4];
};

struct zcrn_mesh_buf {
    struct zcrn_gpu_vertex *vertices;
    uint32_t vertex_cap;
    uint32_t vertex_count;
    uint32_t *indices;
    uint32_t index_cap;
    uint32_t index_count;
    struct zcrn_aabb bounds;
};

struct zcrn_lamp_anchor {
    float pos[3];
    float color[3];
    float intensity;
    float range_m;
};

struct zcrn_city_cfg {
    uint64_t seed;
    float block_size_m;
    float road_width_m;
    float sidewalk_width_m;
    float snow_depth_m;
    float wetness;
    uint32_t streetlamps_per_block;
    uint32_t traffic_proxies;
    uint32_t pedestrian_proxies;
};

struct zcrn_cell_state {
    uint32_t cell_id;
    uint32_t block_x;
    uint32_t block_z;
    struct zcrn_aabb bounds;
    uint32_t first_index[ZCRN_LOD_COUNT];
    uint32_t index_count[ZCRN_LOD_COUNT];
    enum zcrn_residency residency;
    enum zcrn_lod target_lod;
    enum zcrn_lod resident_lod;
    uint64_t last_visible_frame;
    bool visible;
};

struct zcrn_stream_cfg {
    float lod0_max_dist_m;
    float lod1_max_dist_m;
    float stream_load_radius_m;
    float stream_evict_radius_m;
    uint32_t max_loads_per_frame;
    uint32_t max_evicts_per_frame;
    uint64_t evict_grace_frames;
};

struct zcrn_draw_cmd {
    uint32_t cell_id;
    enum zcrn_lod lod;
    uint32_t first_index;
    uint32_t index_count;
};

struct zcrn_stream_stats {
    uint32_t visible_cells;
    uint32_t culled_cells;
    uint32_t resident_cells;
    uint32_t loading_cells;
    uint32_t draw_count;
    uint32_t total_triangles;
};

/* Caller-owned scratch buffers for zcity and zroadmesh integration. */
struct zcrn_city_workspace {
    struct zcity_layout layout;
    zrm_output road_mesh;
    struct zcrn_lamp_anchor *lamps;
    uint32_t lamp_cap;
    uint32_t lamp_count;
    struct zcrn_cell_state *cells;
    uint32_t cell_cap;
    uint32_t cell_count;
};

/* Articulation inputs for the 24-node municipal snowplow truck GLB hierarchy. */
struct zcrn_truck_controls {
    float root_pos[3];
    float root_yaw_rad;
    float root_pitch_rad;
    float root_roll_rad;
    float steer_rad;
    float wheel_spin_rad;
    float plow_lift_m;
    float plow_yaw_rad;
    float plow_tilt_rad;
    float beacon_l_rad;
    float beacon_r_rad;
    float salt_spinner_rad;
    float wiper_rad;
    bool headlights_on;
    bool beacons_on;
};

struct zcrn_truck_node {
    uint32_t id;
    int32_t parent;
    const char *name;
    float local_pos[3];
    float local_rot_xyz[3];
    float box_half_extents[3];
    float world_mat[16];
    struct zcrn_aabb world_bounds;
};

struct zcrn_truck_rig {
    struct zcrn_truck_node nodes[ZCRN_TRUCK_NODE_COUNT];
    struct zcrn_aabb total_bounds;
};

/* Initialize default 4-block winter downtown and streaming parameters. */
void zcrn_default_city_cfg(struct zcrn_city_cfg *cfg);
void zcrn_default_stream_cfg(struct zcrn_stream_cfg *cfg);
void zcrn_default_truck_controls(struct zcrn_truck_controls *ctrl);

/* Reset caller-owned GPU mesh buffer counts and bounds. */
void zcrn_mesh_reset(struct zcrn_mesh_buf *mesh);

/* Bake full 4-block winter downtown across all 3 LODs into indexed PBR GPU buffers.
 * Populates cell LOD index ranges, cell AABBs, and streetlamp anchors. */
enum zcontract_err zcrn_bake_city(const struct zcrn_city_cfg *cfg,
                                  struct zcrn_city_workspace *ws,
                                  struct zcrn_mesh_buf *out_mesh);

/* Return canonical GLB node name for index [0..23], or NULL if out of range. */
const char *zcrn_truck_node_name(uint32_t node_id);

/* Evaluate 24-node articulated snowplow truck world transforms and AABBs. */
enum zcontract_err zcrn_truck_eval(const struct zcrn_truck_controls *ctrl,
                                   struct zcrn_truck_rig *out_rig);

/* Bake the evaluated 24-node municipal snowplow truck into indexed PBR GPU buffers. */
enum zcontract_err zcrn_bake_truck(const struct zcrn_truck_rig *rig,
                                   const struct zcrn_truck_controls *ctrl,
                                   struct zcrn_mesh_buf *out_mesh);

/* Extract 6 normalized frustum planes from a column-major view_proj 4x4 matrix. */
enum zcontract_err zcrn_frustum_from_vp(const float view_proj[16],
                                        bool vulkan_depth_0_1,
                                        struct zcrn_frustum *out);

/* Return true if AABB intersects or lies inside the view frustum. */
bool zcrn_frustum_test_aabb(const struct zcrn_frustum *frustum,
                            const struct zcrn_aabb *box);

/* Update cell AABB culling, 3-tier LOD selection, residency streaming state, and
 * emit GPU draw commands for visible resident cells. */
enum zcontract_err zcrn_stream_update(struct zcrn_cell_state *cells,
                                      uint32_t cell_count,
                                      const struct zcrn_stream_cfg *cfg,
                                      const float camera_pos[3],
                                      const struct zcrn_frustum *frustum,
                                      uint64_t frame_index,
                                      struct zcrn_draw_cmd *out_draws,
                                      uint32_t draw_cap,
                                      struct zcrn_stream_stats *out_stats);

/* Deterministic quantized digests via zcontract_digest. */
uint64_t zcrn_mesh_digest(const struct zcrn_mesh_buf *mesh);
uint64_t zcrn_rig_digest(const struct zcrn_truck_rig *rig);

#endif
