/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
/* purpose: Project Snowplow winter downtown simulation, 24-node truck contract, and GPU renderer API. */
#ifndef SKY_COMBAT_OPENWORLD_SNOWPLOW_H
#define SKY_COMBAT_OPENWORLD_SNOWPLOW_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    SP_GRID_N = 144,
    SP_GRID_CELLS = SP_GRID_N * SP_GRID_N,
    SP_MAX_BUILDINGS = 48,
    SP_MAX_LAMPS = 32,
    SP_MAX_CARS = 8,
    SP_MAX_PEDS = 12,
    SP_MAX_TREES = 36,
    SP_MAX_LIGHTS = 12,
};

/* Exact 24 named nodes matching docs/commons/SNOWPLOW_ASSETS.md (Z23_Snowplow_Truck.glb). */
enum sp_truck_node {
    SP_NODE_CHASSIS = 0,
    SP_NODE_CAB,
    SP_NODE_WHEEL_FL,
    SP_NODE_WHEEL_FR,
    SP_NODE_WHEEL_ML,
    SP_NODE_WHEEL_MR,
    SP_NODE_WHEEL_RL,
    SP_NODE_WHEEL_RR,
    SP_NODE_BLADE_PIVOT,
    SP_NODE_BLADE_LIFT,
    SP_NODE_BLADE_ANGLE,
    SP_NODE_HYDRAULIC_L,
    SP_NODE_HYDRAULIC_R,
    SP_NODE_SALT_HOPPER,
    SP_NODE_SALT_SPREADER,
    SP_NODE_STEERING_WHEEL,
    SP_NODE_WIPER_L,
    SP_NODE_WIPER_R,
    SP_NODE_BEACON_L,
    SP_NODE_BEACON_R,
    SP_NODE_HEADLIGHT_L,
    SP_NODE_HEADLIGHT_R,
    SP_NODE_DRIVER_SEAT,
    SP_NODE_CAMERA_CABIN,
    SP_NODE_COUNT
};

enum sp_surface_kind {
    SP_SURF_ROAD = 0,
    SP_SURF_SIDEWALK = 1,
    SP_SURF_LOT = 2,
};

enum sp_stage {
    SP_STAGE_INSIDE_HOUSE = 0,
    SP_STAGE_WALK_TO_TRUCK,
    SP_STAGE_START_TRUCK,
    SP_STAGE_PLOW_DOWNTOWN,
    SP_STAGE_REVERSE_INSPECT,
    SP_STAGE_LEAVE_AND_RETURN,
    SP_STAGE_SAVE_RELOAD,
    SP_STAGE_EXIT_ON_FOOT,
    SP_STAGE_COMPLETE,
};

struct sp_snow_cell {
    float depth;     /* loose/packed snow depth in metres [0..1.5] */
    float bank;      /* curb/edge plowed snowbank accumulation in metres [0..1.6] */
    float wetness;   /* exposed wet asphalt sheen [0..1] */
    float track;     /* persistent dual tire-track imprint [0..1] */
    uint8_t surface; /* enum sp_surface_kind */
    uint8_t pad[3];
};

struct sp_node_xform {
    float pos[3];
    float rot[3]; /* local Euler XYZ in radians */
};

struct sp_truck {
    float x, y, z;
    float yaw;
    float speed;
    float steer_angle;
    float wheel_spin;
    float blade_lift;   /* 0.0 = down scraping road, 1.0 = raised transport */
    float blade_angle;  /* -0.55..+0.55 rad; positive pushes snow right */
    float beacon_phase;
    float wiper_phase;
    float spreader_spin;
    float distance_driven_m;
    float distance_plowed_m;
    float snow_displaced_m3;
    bool engine_on;
    bool headlights_on;
    bool beacons_on;
    bool wipers_on;
    bool salt_spreader_on;
    struct sp_node_xform nodes[SP_NODE_COUNT];
};

struct sp_player {
    float x, y, z;
    float yaw, pitch;
    float walk_phase;
    bool in_house;
    bool in_truck;
    bool cabin_camera;
};

struct sp_building {
    float x, z;
    float w, h, d;
    uint8_t style;
    uint8_t floors;
    uint8_t awning_kind;
    uint8_t glow_seed;
};

struct sp_lamp {
    float x, z;
    float arm_dx, arm_dz;
};

struct sp_traffic_car {
    float x, z, yaw, speed;
    uint8_t route_id;
    uint8_t color_id;
    uint8_t waypoint;
    bool stopped;
};

struct sp_pedestrian {
    float x, z, yaw, walk_phase;
    float x0, z0, x1, z1;
    float t, dir;
    uint8_t coat_id;
};

struct sp_tree {
    float x, z, scale;
};

struct sp_input {
    float throttle;
    float steer;
    float move_fwd;
    float move_right;
    float look_yaw;
    float look_pitch;
    bool toggle_enter_exit;
    bool toggle_engine;
    bool toggle_lights;
    bool toggle_beacons;
    bool toggle_camera;
    bool toggle_wipers;
    bool blade_lower;
    bool blade_raise;
    bool blade_left;
    bool blade_right;
};

struct sp_acceptance_metrics {
    double initial_snow_mass_m3;
    double current_snow_mass_m3;
    double mass_error_ratio;
    float cleared_road_m;
    float max_bank_height_m;
    uint32_t cleared_cells;
    uint32_t bank_cells;
    uint32_t tire_track_cells;
    uint64_t digest_before_leave;
    uint64_t digest_after_return;
    uint64_t digest_before_save;
    uint64_t digest_after_reload;
    bool leave_return_verified;
    bool save_reload_verified;
    bool all_stages_passed;
};

struct sp_world {
    struct sp_snow_cell cells[SP_GRID_CELLS];
    struct sp_truck truck;
    struct sp_player player;
    struct sp_building buildings[SP_MAX_BUILDINGS];
    struct sp_lamp lamps[SP_MAX_LAMPS];
    struct sp_traffic_car cars[SP_MAX_CARS];
    struct sp_pedestrian peds[SP_MAX_PEDS];
    struct sp_tree trees[SP_MAX_TREES];
    uint32_t building_count;
    uint32_t lamp_count;
    uint32_t car_count;
    uint32_t ped_count;
    uint32_t tree_count;
    enum sp_stage stage;
    uint32_t stage_ticks;
    uint32_t route_wp;
    float time_sec;
    uint64_t tick;
    bool snow_dirty;
    bool away_from_district;
    bool save_done;
    struct sp_acceptance_metrics metrics;
};

/* Grid coordinate mapping helpers: 1.0 m cells covering [-72, +72) m. */
static inline float sp_grid_origin(void) { return -72.0f; }
static inline float sp_grid_cell_m(void) { return 1.0f; }

const char *sp_truck_node_name(enum sp_truck_node node);
const char *sp_stage_name(enum sp_stage stage);

void sp_world_init(struct sp_world *w);
void sp_world_step(struct sp_world *w, struct sp_input in, float dt);
void sp_world_update_metrics(struct sp_world *w);

double sp_world_total_snow_mass(const struct sp_world *w);
uint64_t sp_world_snow_digest(const struct sp_world *w);

bool sp_world_save(const struct sp_world *w, const char *path);
bool sp_world_load(struct sp_world *w, const char *path);

/* Automated 8-stage First Playable Acceptance Scenario driver (60 Hz). */
struct sp_input sp_demo_autopilot(struct sp_world *w, const char *save_path);

/* Real OpenGL 3.3 GPU renderer entrypoint for z23-openworld --snowplow / --snowplow-demo. */
int sp_run_app(bool demo_mode, const char *capture_dir,
               const char *capture_png, const char *save_path);

#endif
