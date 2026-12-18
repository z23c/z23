/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
/* purpose: Project Redshift shared C23 contract — 120 Hz flight simulation, checkpoint ring race,
 * multi-primitive GLB assets from Z23 P2P asset vault, PBR/shadow/volumetric-cloud/water GPU
 * renderer, cinematic director, 48 kHz realistic flight audio, and NVENC capture. */
#ifndef SKY_COMBAT_OPENWORLD_REDSHIFT_H
#define SKY_COMBAT_OPENWORLD_REDSHIFT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    RS_SIM_HZ = 120,
    RS_RENDER_FPS = 60,
    RS_STD_SECS = 36,
    RS_EXT_SECS = 90,
    RS_GAMEPLAY_SECS = 15,
    RS_GAMEPLAY_START = 102 * RS_SIM_HZ / 10,
    RS_MAX_TICKS = RS_EXT_SECS * RS_SIM_HZ + RS_GAMEPLAY_START,
    RS_MAX_PRIMS = 32,
    RS_MAX_TEXTURES = 16,
    RS_MAX_JOINTS = 64,
    RS_MAX_VFX = 4096,
    RS_MAX_REPLAY_STEPS = RS_MAX_TICKS,
    RS_MAX_RINGS = 12,
    RS_MAX_CLOUDS = 48,
    RS_MAX_WORLD_OAKS = 320,
    RS_MAX_WORLD_PINES = 180,
    RS_MAX_WORLD_COTTAGES = 48,
    RS_MAX_WORLD_CHURCHES = 4,
};

struct rs_vec3 {
    float x;
    float y;
    float z;
};

struct rs_basis {
    struct rs_vec3 o;
    struct rs_vec3 x;
    struct rs_vec3 y;
    struct rs_vec3 z;
};

struct rs_flight {
    struct rs_vec3 pos;
    float speed;
    float yaw;
    float flight;
    float roll;
    float rate;
    float load;
};

struct rs_control {
    float roll;
    float pitch;
    float power;
};

struct rs_input_rec {
    float roll;
    float pitch;
    float power;
    uint8_t flags;
};

enum rs_cam_mode {
    RS_CAM_DIRECTOR = 0,
    RS_CAM_COCKPIT = 1,
    RS_CAM_CHASE = 2,
    RS_CAM_FREE = 3,
};

struct rs_ring {
    struct rs_vec3 pos;
    struct rs_vec3 fwd;
    float radius;
    bool cleared;
    float clear_time;
};

struct rs_cloud_puff {
    struct rs_vec3 pos;
    float radius_x;
    float radius_y;
    float radius_z;
    float seed;
};

/* One per rendered gameplay frame, plus the state after the last step. */
struct rs_audio_frame {
    struct rs_flight flight;
    enum rs_cam_mode camera;
    float throttle;
    float prop_angle;
    float boost;
    uint8_t ring_passed;
    uint8_t in_arch;
};

enum rs_mat_class {
    RS_MAT_PAINT = 0,
    RS_MAT_CANVAS_WING = 1,
    RS_MAT_METAL_BRASS = 2,
    RS_MAT_WOOD = 3,
    RS_MAT_LEATHER = 4,
    RS_MAT_SKIN = 5,
    RS_MAT_SOLAR_VISOR = 6,
    RS_MAT_TEXTILE = 7,
    RS_MAT_WIRE_DARK = 8,
    RS_MAT_TERRAIN = 9,
    RS_MAT_STONE = 10,
    RS_MAT_FOLIAGE = 11,
    RS_MAT_FUTURE_TOWER = 12,
    RS_MAT_EMISSIVE = 13,
    RS_MAT_PROP_BLUR = 14,
    RS_MAT_RING_GATE = 15,
    RS_MAT_GLASS = 16,
};

enum rs_vfx_kind {
    RS_VFX_SMOKE = 0,
    RS_VFX_FLAME = 1,
    RS_VFX_SPARK = 2,
    RS_VFX_TRACER = 3,
    RS_VFX_GLOW = 4,
    RS_VFX_RIFT_ARC = 5,
    RS_VFX_CONTRAIL = 6,
    RS_VFX_CLOUD_PUFF = 7,
};

struct rs_vfx_item {
    struct rs_vec3 pos;
    struct rs_vec3 pos2;
    struct rs_vec3 color;
    float radius;
    float alpha;
    float seed;
    uint8_t kind;
};

struct rs_vfx_list {
    struct rs_vfx_item items[RS_MAX_VFX];
    int count;
};

struct rs_camera_state {
    struct rs_vec3 eye;
    struct rs_vec3 target;
    struct rs_vec3 up;
    float fov_deg;
    float bank;
    float dof_strength;
    float dof_focus_m;
    float shake;
    float cloud_mist;
    float speed_factor;
    bool cockpit;
    bool closeup;
    bool future_era;
};

struct rs_title_card {
    bool active;
    float alpha;
    const char *eyebrow;
    const char *headline;
    bool ice_accent;
    bool hero_end;
};

struct rs_session {
    struct rs_flight path[RS_MAX_TICKS + 1];
    struct rs_input_rec replay[RS_MAX_REPLAY_STEPS];
    struct rs_flight pilot;
    struct rs_flight prev_pilot;
    struct rs_basis viaduct;
    struct rs_ring rings[RS_MAX_RINGS];
    struct rs_cloud_puff clouds[RS_MAX_CLOUDS];
    int ring_count;
    int rings_cleared;
    int next_ring;
    int score;
    int combo;
    int last_ring_points;
    int crossed_ring_index;
    float crossed_ring_offset_m;
    float crossed_ring_radius_m;
    int cloud_count;
    int duration_secs;
    int end_tick;
    int tick;
    int replay_len;
    bool manual;
    bool auto_ring_race;
    bool gameplay_demo;
    bool replaying_input;
    bool bridge_challenge;
    bool ring_race;
    bool easy_assist;
    bool mouse_steer;
    bool boosting;
    bool boost_cmd;
    bool ring_just_cleared;
    bool mission_mode;
    bool mission_won;
    bool mission_ai_vs_ai;
    bool controlling_rival;
    float mission_time_left;
    float pursuit_lock_secs;
    int mission_arch_passes;
    int mission_rival_score;
    struct rs_flight rival_flight;
    struct rs_flight prev_rival_flight;
    int rival_next_ring;
    bool failed;
    bool passed;
    bool completed;
    bool menu_open;
    enum rs_cam_mode cam_mode;
    struct rs_vec3 free_pos;
    float free_yaw;
    float free_pitch;
    float cmd_roll;
    float cmd_pitch;
    float cmd_power;
    float prop_angle;
    float wind_phase;
    float rival_damage;
    float race_time;
    float boost_charge;
    float ring_flash_timer;
    float ring_burst_timer;
    float ring_burst_strength;
    struct rs_vec3 ring_burst_pos;
    struct rs_vec3 ring_burst_rgb;
    char ring_callout[64];
    float rival_lead_m;
    bool live_rules_active;
    struct rs_vec3 live_trail_rgb;
    float live_trail_intensity;
    float live_trail_width;
    float live_trail_always_on;
    struct rs_vec3 live_exhaust_rgb;
    float live_exhaust_intensity;
    float live_boost_flame;
    float live_sun_warmth;
    float live_haze_scale;
    struct rs_vec3 live_cloud_tint;
    float live_bloom_scale;
    float live_roll_scale;
    float live_pitch_scale;
    float live_thrust_scale;
    float live_boost_power_scale;
    float live_rival_speed_scale;
    float live_rival_agility_scale;
    void (*on_ring_crossed)(struct rs_session *s, int ring_idx,
                            float offset_m, float radius_m, void *ctx);
    void *on_ring_crossed_ctx;
};

struct rs_prim_cpu {
    float *pos;
    float *norm;
    float *uv;
    float *color;
    uint16_t *joints;
    float *weights;
    uint32_t *indices;
    uint32_t vert_count;
    uint32_t index_count;
    float base_color[4];
    float metallic;
    float roughness;
    int base_tex;
    int mr_tex;
    int norm_tex;
    int mat_class;
};

struct rs_tex_cpu {
    uint8_t *rgba;
    int width;
    int height;
};

struct rs_joint_cpu {
    char name[48];
    int parent;
    float rest_t[3];
    float rest_r[4];
    float rest_s[3];
    float inv_bind[16];
};

struct rs_model_cpu {
    struct rs_prim_cpu prims[RS_MAX_PRIMS];
    int prim_count;
    struct rs_tex_cpu textures[RS_MAX_TEXTURES];
    int tex_count;
    struct rs_joint_cpu joints[RS_MAX_JOINTS];
    int joint_count;
    uint32_t total_triangles;
    uint32_t buffer_view_count;
    float bounds_min[3];
    float bounds_max[3];
    bool loaded;
    bool has_skin;
};

struct rs_prim_gpu {
    unsigned int vao;
    unsigned int vbo;
    unsigned int ebo;
    uint32_t draw_count;
    uint32_t vert_count;
    bool indexed;
    float base_color[4];
    float metallic;
    float roughness;
    int base_tex;
    int mr_tex;
    int norm_tex;
    int mat_class;
};

struct rs_model_gpu {
    struct rs_prim_gpu prims[RS_MAX_PRIMS];
    int prim_count;
    unsigned int textures[RS_MAX_TEXTURES];
    int tex_count;
    struct rs_model_cpu *skin_src;
    uint32_t total_triangles;
    bool uploaded;
};

struct rs_mesh_gpu {
    unsigned int vao;
    unsigned int vbo;
    unsigned int ebo;
    uint32_t index_count;
    uint32_t instance_count;
    unsigned int inst_vbo;
};

struct rs_world_inst {
    float x;
    float y;
    float z;
    float yaw;
    float scale;
};

struct rs_world_gpu {
    struct rs_mesh_gpu terrain;
    unsigned int terrain_tex;
    struct rs_mesh_gpu river;
    struct rs_mesh_gpu viaduct_stone;
    struct rs_mesh_gpu viaduct_pale;
    struct rs_mesh_gpu viaduct_soot;
    struct rs_mesh_gpu viaduct_iron;
    struct rs_mesh_gpu train_dark;
    struct rs_mesh_gpu train_brass;
    struct rs_mesh_gpu train_coach;
    struct rs_mesh_gpu train_windows;
    struct rs_mesh_gpu village_walls;
    struct rs_mesh_gpu village_roofs;
    struct rs_mesh_gpu village_slate;
    struct rs_mesh_gpu village_windows;
    struct rs_mesh_gpu tree_trunks;
    struct rs_mesh_gpu tree_canopies;
    struct rs_mesh_gpu city_towers;
    struct rs_mesh_gpu city_neon_cyan;
    struct rs_mesh_gpu city_neon_amber;
    struct rs_mesh_gpu airfield_strip;
    struct rs_mesh_gpu airfield_hangar;
    struct rs_mesh_gpu prop_blur_disc;
    struct rs_mesh_gpu fallback_ring;
    struct rs_model_gpu vault_oak;
    struct rs_model_gpu vault_pine;
    struct rs_model_gpu vault_cottage;
    struct rs_model_gpu vault_church;
    struct rs_model_gpu vault_train;
    struct rs_model_gpu vault_ring;
    bool has_vault_oak;
    bool has_vault_pine;
    bool has_vault_cottage;
    bool has_vault_church;
    bool has_vault_train;
    bool has_vault_ring;
    struct rs_world_inst oak_insts[RS_MAX_WORLD_OAKS];
    int oak_count;
    struct rs_world_inst pine_insts[RS_MAX_WORLD_PINES];
    int pine_count;
    struct rs_world_inst cottage_insts[RS_MAX_WORLD_COTTAGES];
    int cottage_count;
    struct rs_world_inst church_insts[RS_MAX_WORLD_CHURCHES];
    int church_count;
    bool initialized;
};

struct rs_perf_stats {
    char adapter[128];
    char vendor[128];
    char gl_version[128];
    char encoder[32];
    bool is_software;
    int width;
    int height;
    int frames;
    int dropped_frames;
    uint64_t total_draw_calls;
    uint64_t total_triangles;
    double cpu_p50_ms;
    double cpu_p95_ms;
    double cpu_p99_ms;
    double gpu_p50_ms;
    double gpu_p95_ms;
    double gpu_p99_ms;
    double shader_compile_ms;
    double capture_overhead_ms;
    double vram_total_mb;
    double vram_used_mb;
    double ram_peak_mb;
};

struct rs_capture {
    unsigned int pbo[3];
    int pbo_w;
    int pbo_h;
    int pbo_idx;
    int frames_submitted;
    int frames_written;
    int fps;
    void *pipe_handle;
    char encoder[32];
    char mp4_path[512];
    char wav_path[512];
    bool active;
};

struct rs_launch_opts {
    bool enabled;
    bool demo_mode;
    bool capture_mode;
    bool gameplay_demo;
    bool benchmark_mode;
    bool hidden_window;
    bool live_mode;
    bool live_bench_mode;
    bool live_bench_visible;
    bool combined_test_mode;
    bool mission_mode;
    bool learn_mode;
    bool gpu_profile;
    bool no_audio;
    bool watch_mode;
    bool play_mode;
    int width;
    int height;
    int duration_secs;
    const char *assets_dir;
    const char *pilot_glb;
    const char *out_mp4;
    const char *shots_dir;
    const char *report_path;
    const char *live_source;
    const char *live_dir;
    const char *live_look_glsl;
    const char *live_assets_dir;
    const char *ai_prompt;
    int live_bench_reloads;
    int live_bench_errors;
    int live_bench_soak_secs;
    float single_shot_sec;
    const char *single_shot_png;
    int clip_start_frame;
    int clip_end_frame;
    bool mp_host_mode;
    bool mp_skywar_mode;
    bool mp_showcase_movie;
    bool mp_converge;
    bool mp_reconnect_test;
    const char *mp_connect;
    const char *mp_callsign;
    int mp_port;
    int mp_bots;
    int mp_drones;
    int mp_swarm_clients;
    int mp_team;
};

struct rs_vec3 rs_v3(float x, float y, float z);
struct rs_vec3 rs_v3_add(struct rs_vec3 a, struct rs_vec3 b);
struct rs_vec3 rs_v3_sub(struct rs_vec3 a, struct rs_vec3 b);
struct rs_vec3 rs_v3_mul(struct rs_vec3 a, float s);
struct rs_vec3 rs_v3_mad(struct rs_vec3 a, struct rs_vec3 b, float s);
float rs_v3_dot(struct rs_vec3 a, struct rs_vec3 b);
struct rs_vec3 rs_v3_cross(struct rs_vec3 a, struct rs_vec3 b);
float rs_v3_len(struct rs_vec3 a);
struct rs_vec3 rs_v3_norm(struct rs_vec3 a);
struct rs_vec3 rs_v3_mix(struct rs_vec3 a, struct rs_vec3 b, float t);
struct rs_vec3 rs_basis_local(struct rs_basis b, float x, float y, float z);
struct rs_basis rs_basis_facing(struct rs_vec3 pos, struct rs_vec3 fwd, float roll);

void rs_sim_init(struct rs_session *s, int duration_secs);
void rs_sim_reset(struct rs_session *s);
void rs_sim_take_control(struct rs_session *s);
void rs_sim_start_bridge_challenge(struct rs_session *s);
void rs_sim_start_ring_race(struct rs_session *s);
void rs_sim_start_auto_race(struct rs_session *s);
void rs_sim_toggle_autopilot(struct rs_session *s);
void rs_sim_start_mission(struct rs_session *s, bool ai_vs_ai);
void rs_sim_swap_aircraft(struct rs_session *s);
void rs_sim_start_gameplay(struct rs_session *s, int duration_secs);
void rs_sim_gameplay_camera(struct rs_session *s);
void rs_sim_step_gameplay(struct rs_session *s);
void rs_sim_toggle_easy_assist(struct rs_session *s);
void rs_sim_set_boost(struct rs_session *s, bool active);
float rs_sim_cloud_density(const struct rs_session *s, struct rs_vec3 pos);
float rs_sim_engine_hz(float airspeed, float throttle);
void rs_sim_start_replay(struct rs_session *s);
void rs_sim_cycle_camera(struct rs_session *s);
struct rs_flight rs_sim_advance(struct rs_flight a, struct rs_control c);
struct rs_control rs_sim_pilot_program(float t, int duration_secs);
void rs_sim_step_substep(struct rs_session *s, float roll, float pitch, float power);
void rs_sim_step_frame(struct rs_session *s, float roll, float pitch, float power);
struct rs_flight rs_sim_sample_path(const struct rs_session *s, float t);
struct rs_flight rs_sim_interp_pilot(const struct rs_session *s, float alpha);
struct rs_basis rs_sim_flight_basis(struct rs_flight a, bool apply_roll);
float rs_sim_arch_distance(const struct rs_session *s, struct rs_vec3 p);
struct rs_vec3 rs_sim_rival_pos(const struct rs_session *s, float t);
struct rs_basis rs_sim_rival_basis(const struct rs_session *s, float t);
struct rs_basis rs_sim_crossing_basis(const struct rs_session *s, float t, float when, int dir);
float rs_sim_stream_x(float z);
float rs_sim_shore_dist(float x, float z);
float rs_sim_terrain_height(float x, float z);

void rs_director_eval_camera(const struct rs_session *s, float alpha,
                             struct rs_camera_state *out);
void rs_director_eval_vfx(const struct rs_session *s, float t,
                          struct rs_vfx_list *out);
void rs_director_eval_title(const struct rs_session *s, float t,
                            struct rs_title_card *out);
float rs_director_flash_intensity(float t, int duration_secs);

bool rs_png_decode_rgba(const uint8_t *png, size_t len,
                        uint8_t **rgba_out, int *w_out, int *h_out);
bool rs_glb_load_cpu(const char *path, struct rs_model_cpu *out);
bool rs_cas_load_glb(const char *root, const char *sha3_hex, struct rs_model_cpu *out);
bool rs_vault_find_root(char *out, size_t cap);
bool rs_vault_load_glb(const char *collection, const char *asset_path,
                       struct rs_model_cpu *out);
bool rs_vault_load_glb_sha3(const char *collection, const char *asset_path,
                            const char *expected_sha3, struct rs_model_cpu *out);
bool rs_vault_load_wav_pcm(const char *collection, const char *asset_path,
                           float **stereo_out, int *frames_out, int *sample_rate_out);
void rs_glb_free_cpu(struct rs_model_cpu *m);
bool rs_build_fallback_pilot_cpu(struct rs_model_cpu *out);
bool rs_model_upload_gpu(const struct rs_model_cpu *cpu, struct rs_model_gpu *gpu,
                         bool keep_skin_src);
void rs_model_free_gpu(struct rs_model_gpu *gpu);
void rs_pilot_update_skin_gpu(struct rs_model_gpu *pilot_gpu,
                              float head_yaw, float head_pitch,
                              float stick_x, float stick_y, float throttle);
int rs_build_scarf_verts(float t, float airspeed, float *verts_out, int max_verts);
int rs_build_cockpit_verts(float speed, float alt, float rpm,
                           float stick_x, float stick_y,
                           float *verts_out, int max_verts);

bool rs_world_init_gpu(struct rs_world_gpu *w, struct rs_basis viaduct);
void rs_world_load_vault_assets(struct rs_world_gpu *w);
void rs_world_free_gpu(struct rs_world_gpu *w);
void rs_world_draw_terrain(const struct rs_world_gpu *w, unsigned int shader,
                           uint64_t *draws, uint64_t *tris);
void rs_world_draw_1940_props(const struct rs_world_gpu *w, unsigned int shader,
                              float time_sec, struct rs_basis viaduct,
                              uint64_t *draws, uint64_t *tris);
void rs_world_draw_rings(const struct rs_world_gpu *w, const struct rs_session *s,
                         unsigned int shader, float time_sec,
                         uint64_t *draws, uint64_t *tris);
void rs_world_draw_prop_blur(const struct rs_world_gpu *w, unsigned int shader,
                             struct rs_basis prop_basis, float prop_angle, float rpm_norm,
                             uint64_t *draws, uint64_t *tris);
void rs_world_draw_2087_city(const struct rs_world_gpu *w, unsigned int shader,
                             struct rs_basis anchor, uint64_t *draws, uint64_t *tris);
void rs_world_draw_river(const struct rs_world_gpu *w, unsigned int water_shader,
                         uint64_t *draws, uint64_t *tris);
void rs_world_draw_shadow_casters(const struct rs_world_gpu *w, unsigned int shadow_shader,
                                  float time_sec, struct rs_basis viaduct, bool future_era,
                                  struct rs_basis city_anchor, uint64_t *draws, uint64_t *tris);

bool rs_audio_render_wav(const struct rs_session *s, const char *wav_path, int duration_secs);
bool rs_audio_render_gameplay(const struct rs_session *s, const char *wav_path,
                              int duration_secs, const struct rs_audio_frame *frames);

bool rs_capture_detect_encoder(char *out_name, size_t cap);
bool rs_capture_begin(struct rs_capture *c, const char *mp4_path, const char *wav_path,
                      int width, int height, int fps, int first_frame);
bool rs_capture_submit_fbo(struct rs_capture *c, unsigned int fbo, double *overhead_ms);
bool rs_capture_end(struct rs_capture *c);
bool rs_capture_save_png_fbo(unsigned int fbo, int width, int height, const char *png_path);
void rs_perf_probe_gpu(struct rs_perf_stats *st, int width, int height);
void rs_perf_probe_vram(struct rs_perf_stats *st);
void rs_perf_finalize(struct rs_perf_stats *st,
                      const double *cpu_ms, const double *gpu_ms, int count);
bool rs_perf_write_report(const struct rs_perf_stats *st, const char *path);

int rs_run_app(const struct rs_launch_opts *opts);

#endif /* SKY_COMBAT_OPENWORLD_REDSHIFT_H */
