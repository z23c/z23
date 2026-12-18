/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
/* Purpose: shared types and interfaces for Z23 Sky War 256 multiplayer open world in Redshift. */
#ifndef SKY_COMBAT_OPENWORLD_REDSHIFT_MP_H
#define SKY_COMBAT_OPENWORLD_REDSHIFT_MP_H

#include "sky_combat/openworld_redshift.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    RS_MP_MAX_PLAYERS = 256,
    RS_MP_DRONES_PER_PLAYER = 4,
    RS_MP_MAX_DRONES = RS_MP_MAX_PLAYERS * RS_MP_DRONES_PER_PLAYER, /* 1024 */
    RS_MP_MAX_TRACERS = 512,
    RS_MP_MAX_KILL_FEED = 8,
    RS_MP_HIST_DEPTH = 16,
    RS_MP_PRED_DEPTH = 64,
    RS_MP_CELL_GRID = 4,
    RS_MP_CELL_COUNT = RS_MP_CELL_GRID * RS_MP_CELL_GRID, /* 16 spatial cells */
    RS_MP_CELL_SIZE_M = 1000,
    RS_MP_CALLSIGN_CAP = 20,
    RS_MP_MTU_BYTES = 1200,
    RS_MP_WIRE_MAGIC = 0x5A323536u, /* "Z256" */
    RS_MP_WIRE_VERSION = 1u,
    RS_MP_DEFAULT_PORT = 27256,
    RS_MP_SIM_HZ = 60,
    RS_MP_MATCH_SECS = 300,
};

enum rs_mp_team {
    RS_MP_TEAM_RED = 0,  /* Redshift Squadron (128 slots) */
    RS_MP_TEAM_BLUE = 1, /* Kestrel Squadron (128 slots) */
};

enum rs_mp_player_flags {
    RS_MP_PF_ALIVE = 1u << 0,
    RS_MP_PF_BOOSTING = 1u << 1,
    RS_MP_PF_FIRING = 1u << 2,
    RS_MP_PF_AUTOPILOT = 1u << 3,
    RS_MP_PF_BOT = 1u << 4,
    RS_MP_PF_DORMANT = 1u << 5,
    RS_MP_PF_GPU_CLIENT = 1u << 6,
};

enum rs_mp_drone_cmd {
    RS_DRONE_CMD_FOLLOW = 0,
    RS_DRONE_CMD_FORM_UP = 1,
    RS_DRONE_CMD_PROTECT = 2,
    RS_DRONE_CMD_DEFEND = 3,
    RS_DRONE_CMD_REGROUP = 4,
    RS_DRONE_CMD_RTB = 5,
    RS_DRONE_CMD_COUNT = 6,
};

enum rs_mp_conn_state {
    RS_MP_CONN_OFFLINE = 0,
    RS_MP_CONN_CONNECTING = 1,
    RS_MP_CONN_JOINED = 2,
    RS_MP_CONN_RECONNECTING = 3,
};

enum rs_mp_spec_mode {
    RS_MP_SPEC_NONE = 0,
    RS_MP_SPEC_FOLLOW = 1,
    RS_MP_SPEC_BATTLE_ORBIT = 2,
    RS_MP_SPEC_AUTO_SHOWCASE = 3,
};

/* Wire packet opcodes (versioned, little-endian, MTU <= 1200 bytes). */
enum rs_mp_pkt_kind {
    RS_MP_PKT_JOIN_REQ = 1,
    RS_MP_PKT_JOIN_ACK = 2,
    RS_MP_PKT_INPUT = 3,
    RS_MP_PKT_SNAPSHOT = 4,
    RS_MP_PKT_EVENT = 5,
    RS_MP_PKT_WORLD_ENV = 6,
    RS_MP_PKT_HEARTBEAT = 7,
    RS_MP_PKT_LEAVE = 8,
    RS_MP_PKT_DRONE_BATCH = 9,
};

/* Quantized network aircraft state (32 bytes packed on wire). */
struct rs_mp_wire_entity {
    uint16_t slot;
    uint16_t generation;
    int32_t pos_dm[3];     /* decimeters (0.1 m precision, +/-214,000 km) */
    int16_t vel_dmps[3];   /* decimeters/s (+/-3276 m/s) */
    uint16_t yaw_u16;      /* 0..65535 -> [-pi, pi) */
    int16_t pitch_i16;     /* -32767..32767 -> [-pi/2, pi/2] */
    int16_t roll_i16;      /* -32767..32767 -> [-pi, pi] */
    uint8_t team_aircraft; /* bit0: team, bit1: aircraft_kind, bits2..7: flags>>0 */
    uint8_t hp;            /* 0..100 */
    uint8_t flags;
    uint8_t cell_id;       /* 0..15 spatial cell */
    uint16_t score_lo;
};

/* Quantized drone state (16 bytes packed on wire). */
struct rs_mp_wire_drone {
    uint16_t drone_idx;    /* 0..1023 */
    uint16_t owner_slot;   /* 0..255 */
    int16_t rel_dm[3];     /* offset from owner in decimeters (+/-3276 m) */
    uint16_t yaw_u16;
    uint8_t team_cmd;      /* bit0: team, bits1..4: cmd, bit5: active */
    uint8_t hp;
    uint16_t pad;
};

struct rs_mp_input_cmd {
    uint32_t seq;
    uint32_t client_tick;
    uint32_t ack_server_tick;
    int16_t roll_i16;      /* -32767..32767 */
    int16_t pitch_i16;     /* -32767..32767 */
    uint16_t throttle_u16; /* 0..65535 */
    uint8_t buttons;       /* bit0:boost, bit1:fire, bit2:autopilot, bit3:respawn */
    uint8_t drone_cmd;     /* enum rs_mp_drone_cmd */
    float defend_x;
    float defend_z;
};

/* Synchronized live world-environment & mission event state. */
struct rs_mp_world_env {
    uint32_t version;
    uint32_t activate_tick;
    uint32_t match_tick;
    uint32_t match_duration_ticks;
    float sun_warmth;      /* -1..+1 (live sunset transformation!) */
    float haze_scale;      /* 0.3..3.0 */
    float cloud_density;   /* 0.0..2.0 */
    float bloom_scale;     /* 0.4..2.2 */
    int32_t team_score[2];
    uint16_t red_alive;
    uint16_t blue_alive;
    uint16_t active_players;
    uint16_t active_drones;
    uint8_t match_over;
    uint8_t winning_team;
    uint8_t weather_preset;
    uint8_t pad;
};

struct rs_mp_sample {
    uint32_t server_tick;
    double recv_time_s;
    struct rs_vec3 pos;
    struct rs_vec3 vel;
    float yaw;
    float pitch;
    float roll;
    float speed;
    uint8_t flags;
    uint8_t hp;
    uint8_t cell_id;
    bool valid;
};

struct rs_mp_player {
    bool occupied;
    uint16_t slot;
    uint16_t generation;
    uint32_t player_id;
    uint64_t session_token;
    uint8_t team;
    uint8_t aircraft_kind; /* 0 = Redshift, 1 = Kestrel */
    uint8_t hp;
    uint8_t flags;
    uint8_t cell_id;
    uint8_t drone_cmd;
    uint32_t owner_epoch;
    int32_t score;
    uint16_t kills;
    uint16_t deaths;
    float respawn_timer;
    float fire_cooldown;
    char callsign[RS_MP_CALLSIGN_CAP];
    struct rs_vec3 defend_pos;

    /* Interpolated / authoritative render pose */
    struct rs_vec3 pos;
    struct rs_vec3 vel;
    float yaw;
    float pitch;
    float roll;
    float speed;
    float prop_angle;

    /* Client-side remote interpolation ring */
    struct rs_mp_sample hist[RS_MP_HIST_DEPTH];
    int hist_head;
    int hist_count;
    uint32_t last_seen_tick;
    double last_rx_s;
};

struct rs_mp_drone {
    bool active;
    uint16_t drone_idx;
    uint16_t owner_slot;
    uint8_t wing_idx; /* 0..3 */
    uint8_t team;
    uint8_t cmd;
    uint8_t hp;
    struct rs_vec3 pos;
    struct rs_vec3 vel;
    float yaw;
    float pitch;
    float roll;
};

struct rs_mp_tracer {
    bool active;
    uint8_t team;
    uint16_t owner_slot;
    struct rs_vec3 pos;
    struct rs_vec3 vel;
    float life;
    float max_life;
};

struct rs_mp_kill_event {
    uint32_t seq;
    uint32_t server_tick;
    uint16_t killer_slot;
    uint16_t victim_slot;
    uint8_t killer_team;
    uint8_t victim_team;
    uint8_t kind; /* 0 = kill, 1 = ring, 2 = arch, 3 = cell handoff, 4 = world env */
    float age_s;
    char text[72];
};

struct rs_mp_pred_entry {
    uint32_t seq;
    uint32_t tick;
    struct rs_mp_input_cmd cmd;
    struct rs_vec3 pos;
    struct rs_vec3 vel;
    float yaw;
    float pitch;
    float roll;
    float speed;
    bool valid;
};

struct rs_mp_net_stats {
    double rtt_ms;
    double jitter_ms;
    double packet_loss_pct;
    double tx_kbps;
    double rx_kbps;
    double avg_snapshot_bytes;
    uint64_t packets_tx;
    uint64_t packets_rx;
    uint64_t bytes_tx;
    uint64_t bytes_rx;
    uint64_t corrections;
    double max_correction_m;
    double last_correction_m;
    uint32_t cell_handoffs;
    uint32_t reconnect_count;
    uint32_t duplicate_awards;
    int visible_aircraft;
    int visible_drones;
    int lod_near_count;
    int lod_mid_count;
    int lod_far_count;
};

struct rs_mp_client {
    bool enabled;
    enum rs_mp_conn_state state;
    intptr_t sock_fd;
    char server_host[128];
    uint16_t server_port;
    char callsign[RS_MP_CALLSIGN_CAP];
    uint8_t preferred_team;
    uint8_t local_aircraft_kind;
    bool local_is_gpu;

    uint16_t local_slot;
    uint16_t local_generation;
    uint32_t local_player_id;
    uint64_t session_token;
    uint32_t input_seq;
    uint32_t server_tick;
    double last_snapshot_s;
    double last_send_s;
    double last_join_tx_s;
    double connect_start_s;
    double first_join_latency_ms;
    double last_reconnect_latency_ms;

    struct rs_mp_world_env env;
    struct rs_mp_player players[RS_MP_MAX_PLAYERS];
    struct rs_mp_drone drones[RS_MP_MAX_DRONES];
    struct rs_mp_tracer tracers[RS_MP_MAX_TRACERS];
    struct rs_mp_kill_event kill_feed[RS_MP_MAX_KILL_FEED];
    int kill_feed_count;
    uint32_t last_event_seq;

    struct rs_mp_pred_entry pred[RS_MP_PRED_DEPTH];
    int pred_head;

    uint8_t active_drone_cmd;
    float hit_marker_timer;
    float damage_flash_timer;
    bool scoreboard_open;
    enum rs_mp_spec_mode spec_mode;
    uint16_t spec_target_slot;
    float showcase_time_s;

    /* Counts distinguishing participant kinds honestly */
    int human_players;
    int gpu_clients;
    int headless_clients;
    int local_sim_bots;

    struct rs_mp_net_stats stats;

    /* Optional embedded local authoritative server (when hosting in-process) */
    void *embedded_server;
};

struct rs_mp_server_cfg {
    const char *bind_host;
    uint16_t port;
    int max_players;       /* 2..256 */
    int ai_bot_fill;       /* optional AI fleet bots 0..254 */
    int drones_per_player; /* 0..4 */
    int match_secs;        /* default 300 */
    bool converge_battle;  /* steer bots into concentrated viaduct battle */
    bool enable_live_sunset;
    double sim_loss_pct;   /* optional test fault injection 0..10 */
    double sim_rtt_ms;     /* optional test fault injection 0..300 */
};

struct rs_mp_server_metrics {
    uint64_t ticks_completed;
    double tick_p50_ms;
    double tick_p95_ms;
    double tick_p99_ms;
    double tick_max_ms;
    double tx_mbps;
    double rx_mbps;
    int peak_players;
    int active_players;
    int active_drones;
    int active_cells;
    uint64_t total_kills;
    uint64_t total_cell_handoffs;
    uint64_t duplicate_ownerships;
    uint64_t duplicate_awards;
    uint64_t reconnects_ok;
    double rss_mb;
};

/* Cross-platform UDP socket + wire codec (openworld_redshift_mp_net.c) */
bool rs_mp_net_init(void);
void rs_mp_net_shutdown(void);
intptr_t rs_mp_udp_open(const char *bind_ip, uint16_t port, uint16_t *bound_port_out);
void rs_mp_udp_close(intptr_t fd);
int rs_mp_udp_send_to(intptr_t fd, const char *host, uint16_t port,
                      const uint8_t *data, size_t len);
int rs_mp_udp_recv_from(intptr_t fd, uint8_t *buf, size_t cap,
                        char *peer_ip_out, size_t ip_cap, uint16_t *peer_port_out);
double rs_mp_now_s(void);
uint8_t rs_mp_cell_for_pos(struct rs_vec3 pos);
uint16_t rs_mp_pack_angle_u16(float rad);
float rs_mp_unpack_angle_u16(uint16_t v);
int16_t rs_mp_pack_signed_angle(float rad, float max_abs);
float rs_mp_unpack_signed_angle(int16_t v, float max_abs);

size_t rs_mp_encode_join_req(uint8_t *out, size_t cap, uint64_t token,
                             uint8_t team, uint8_t aircraft_kind, uint8_t flags,
                             const char *callsign);
bool rs_mp_decode_join_req(const uint8_t *in, size_t len, uint64_t *token_out,
                           uint8_t *team_out, uint8_t *aircraft_out, uint8_t *flags_out,
                           char callsign_out[RS_MP_CALLSIGN_CAP]);

size_t rs_mp_encode_join_ack(uint8_t *out, size_t cap, uint16_t slot, uint16_t gen,
                             uint32_t player_id, uint64_t token, uint8_t team,
                             uint32_t server_tick, uint8_t cell_id);
bool rs_mp_decode_join_ack(const uint8_t *in, size_t len, uint16_t *slot_out,
                           uint16_t *gen_out, uint32_t *player_id_out, uint64_t *token_out,
                           uint8_t *team_out, uint32_t *server_tick_out, uint8_t *cell_id_out);

size_t rs_mp_encode_input(uint8_t *out, size_t cap, uint16_t slot, uint64_t token,
                          const struct rs_mp_input_cmd *cmd);
bool rs_mp_decode_input(const uint8_t *in, size_t len, uint16_t *slot_out,
                        uint64_t *token_out, struct rs_mp_input_cmd *cmd_out);

size_t rs_mp_encode_snapshot(uint8_t *out, size_t cap, uint32_t server_tick,
                             uint32_t ack_input_seq, uint8_t page_idx, uint8_t page_count,
                             const struct rs_mp_world_env *env,
                             const struct rs_mp_wire_entity *ents, size_t ent_count);
bool rs_mp_decode_snapshot(const uint8_t *in, size_t len, uint32_t *server_tick_out,
                           uint32_t *ack_input_seq_out, uint8_t *page_idx_out,
                           uint8_t *page_count_out, struct rs_mp_world_env *env_out,
                           struct rs_mp_wire_entity *ents_out, size_t ents_cap,
                           size_t *ent_count_out);

size_t rs_mp_encode_drone_batch(uint8_t *out, size_t cap, uint32_t server_tick,
                                const struct rs_mp_wire_drone *drones, size_t count);
bool rs_mp_decode_drone_batch(const uint8_t *in, size_t len, uint32_t *server_tick_out,
                              struct rs_mp_wire_drone *drones_out, size_t cap,
                              size_t *count_out);

size_t rs_mp_encode_event(uint8_t *out, size_t cap, const struct rs_mp_kill_event *ev);
bool rs_mp_decode_event(const uint8_t *in, size_t len, struct rs_mp_kill_event *ev_out);

size_t rs_mp_encode_world_env(uint8_t *out, size_t cap, const struct rs_mp_world_env *env);
bool rs_mp_decode_world_env(const uint8_t *in, size_t len, struct rs_mp_world_env *env_out);

/* Authoritative 256-player + 1024-drone world server (openworld_redshift_mp_server.c) */
struct rs_mp_server;
struct rs_mp_server *rs_mp_server_create(const struct rs_mp_server_cfg *cfg);
void rs_mp_server_destroy(struct rs_mp_server *srv);
uint16_t rs_mp_server_port(const struct rs_mp_server *srv);
void rs_mp_server_poll_and_step(struct rs_mp_server *srv, double now_s);
void rs_mp_server_set_world_env(struct rs_mp_server *srv, float sun_warmth,
                                float haze_scale, float cloud_density, float bloom_scale);
void rs_mp_server_get_metrics(const struct rs_mp_server *srv,
                              struct rs_mp_server_metrics *out);
int rs_mp_server_run_standalone(const struct rs_mp_server_cfg *cfg, double duration_s,
                                const char *report_json_path);

/* Production-protocol headless client swarm generator (openworld_redshift_mp_bots.c) */
struct rs_mp_swarm_cfg {
    const char *server_host;
    uint16_t server_port;
    int client_count;        /* 1..1000 */
    double duration_s;
    bool converge_battle;
    bool test_reconnect;     /* drop & reconnect 10% of clients mid-run */
    double sim_loss_pct;
    double sim_rtt_ms;
    const char *report_json_path;
};

struct rs_mp_swarm_report {
    int clients_requested;
    int clients_joined;
    int clients_active_end;
    int reconnects_attempted;
    int reconnects_succeeded;
    uint64_t total_inputs_tx;
    uint64_t total_snapshots_rx;
    uint64_t total_events_rx;
    double join_p50_ms;
    double join_p95_ms;
    double rtt_p50_ms;
    double rtt_p95_ms;
    double max_divergence_m;
    double avg_rx_kbps_per_client;
    double avg_tx_kbps_per_client;
    double rss_start_mb;
    double rss_end_mb;
    bool all_passed;
};

bool rs_mp_run_headless_swarm(const struct rs_mp_swarm_cfg *cfg,
                              struct rs_mp_swarm_report *report_out);

/* GPU Client networking, prediction, interpolation & showcase (openworld_redshift_mp_client.c) */
bool rs_mp_client_init(struct rs_mp_client *c, const char *host, uint16_t port,
                       const char *callsign, uint8_t preferred_team, bool is_gpu);
bool rs_mp_client_host_local(struct rs_mp_client *c, const struct rs_mp_server_cfg *cfg,
                             const char *callsign);
void rs_mp_client_shutdown(struct rs_mp_client *c);
void rs_mp_client_update(struct rs_mp_client *c, struct rs_session *s,
                         float roll_in, float pitch_in, float power_in,
                         bool boost_in, bool fire_in, double now_s);
void rs_mp_client_issue_drone_cmd(struct rs_mp_client *c, enum rs_mp_drone_cmd cmd,
                                  struct rs_vec3 anchor_pos);
void rs_mp_client_broadcast_env(struct rs_mp_client *c, float sun_warmth,
                                float haze_scale, float cloud_density, float bloom_scale);
void rs_mp_client_eval_showcase_cam(const struct rs_mp_client *c, const struct rs_session *s,
                                    struct rs_camera_state *cam_out);
const char *rs_mp_drone_cmd_name(enum rs_mp_drone_cmd cmd);

/* GPU Instanced 256-aircraft + 1024-drone renderer (openworld_redshift_mp_gpu.c) */
struct rs_mp_gpu {
    bool initialized;
    unsigned int inst_program;
    unsigned int drone_program;
    unsigned int tracer_program;
    unsigned int inst_vbo;
    unsigned int drone_vao;
    unsigned int drone_vbo;
    unsigned int drone_inst_vbo;
    unsigned int far_vao;
    unsigned int far_vbo;
    unsigned int tracer_vao;
    unsigned int tracer_vbo;
    int drone_vert_count;
    int far_vert_count;
};

bool rs_mp_gpu_init(struct rs_mp_gpu *g);
void rs_mp_gpu_free(struct rs_mp_gpu *g);
void rs_mp_gpu_draw_fleet(struct rs_mp_gpu *g, struct rs_mp_client *c,
                          const struct rs_model_gpu *red_model,
                          const struct rs_model_gpu *blue_model,
                          const float view_proj[16], struct rs_vec3 cam_pos,
                          struct rs_vec3 cam_fwd, struct rs_vec3 sun_dir,
                          struct rs_vec3 sun_color, float t, float haze_scale,
                          uint64_t *draw_calls_io, uint64_t *triangles_io);
void rs_mp_gpu_draw_tracers(struct rs_mp_gpu *g, const struct rs_mp_client *c,
                            const float view_proj[16], uint64_t *draw_calls_io);

/* Sky War 256 UI, IFF nameplates, scoreboard, drone wheel (openworld_redshift_mp_ui.c) */
void rs_mp_ui_draw(int width, int height, const struct rs_mp_client *c,
                   const struct rs_session *s, const float view_proj[16],
                   struct rs_vec3 cam_pos);

#endif /* SKY_COMBAT_OPENWORLD_REDSHIFT_MP_H */
