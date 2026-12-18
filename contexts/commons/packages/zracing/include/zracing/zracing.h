/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZRACING_H
#define ZRACING_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    ZRACING_HZ = 60,
    ZRACING_MAX_RACERS = 64,
    ZRACING_CP = 12,
    ZRACING_WINDOW = 5,
    ZRACING_GEARS = 6,
    ZRACING_HIST = 96,
    ZRACING_REDUNDANCY = 8,
    ZRACING_DELAY_TICKS = 5,
    ZRACING_LOSS_PERCENT = 10,
    ZRACING_PKT_Q = 48,
    ZRACING_GHOST_CAP = 512,
    ZRACING_SAVE_BYTES = 24,
    ZRACING_HALF_WIDTH_MM = 8000,
    ZRACING_CORR_MAX_MM = 400,
    ZRACING_AERO_MIN = 50,
    ZRACING_AERO_MAX = 1500,
    ZRACING_GRIP_MIN = 100,
    ZRACING_GRIP_MAX = 1500,
    ZRACING_POWER_MIN = 50,
    ZRACING_POWER_MAX = 800,
    ZRACING_STIFF_MIN = 100,
    ZRACING_STIFF_MAX = 2000,
    ZRACING_MASS_MIN = 400,
    ZRACING_MASS_MAX = 3000,
    ZRACING_INSPECT_CAP = 2048
};

typedef struct zracing_tune {
    int32_t aero;
    int32_t grip;
    int32_t engine_power;
    int32_t suspension_stiffness;
    int32_t mass;
} zracing_tune;

typedef struct zracing_input {
    int16_t throttle;
    int16_t steer;
    int16_t brake;
} zracing_input;

typedef struct zracing_cp {
    int32_t x;
    int32_t y;
    int32_t z;
} zracing_cp;

typedef struct zracing_car {
    int32_t x;
    int32_t y;
    int32_t z;
    int32_t heading;
    int32_t speed;
    int32_t rpm;
    int32_t slip;
    int32_t lateral;
    int32_t progress;
    int32_t steer_inner;
    int32_t steer_outer;
    int32_t wheel[4];
    int32_t accel;
    uint32_t lap_ticks;
    uint32_t best_lap;
    uint32_t penalty;
    uint16_t lap;
    uint16_t checkpoint;
    uint16_t shortcut_rejects;
    uint16_t off_track;
    uint16_t visited;
    uint8_t gear;
    uint8_t pad;
} zracing_car;

typedef struct zracing_sector {
    int index;
    int32_t x;
    int32_t y;
    int32_t z;
    int32_t curvature;
    int32_t banking;
    int32_t elevation;
    int32_t half_width;
    int checkpoint;
} zracing_sector;

typedef struct zracing_progress {
    uint32_t best_lap;
    uint32_t xp;
    uint16_t tier;
    uint16_t races;
} zracing_progress;

typedef struct zracing_world {
    uint32_t seed;
    uint32_t tick;
    int racer_count;
    int authoritative_nudge;
    zracing_tune tunes[ZRACING_MAX_RACERS];
    zracing_input inputs[ZRACING_MAX_RACERS];
    zracing_car cars[ZRACING_MAX_RACERS];
    zracing_cp cp[ZRACING_CP];
    int32_t sector_len[ZRACING_CP];
    zracing_progress career;
    uint64_t digest_acc;
} zracing_world;

typedef struct zracing_ghost {
    uint32_t seed;
    uint32_t count;
    zracing_tune tune;
    zracing_input frames[ZRACING_GHOST_CAP];
} zracing_ghost;

typedef struct zracing_input_pkt {
    uint32_t due_tick;
    uint32_t end_tick;
    int count;
    int live;
    zracing_input recent[ZRACING_REDUNDANCY];
} zracing_input_pkt;

typedef struct zracing_state_pkt {
    uint32_t due_tick;
    uint32_t tick;
    int live;
    zracing_car car;
    zracing_progress career;
    uint64_t digest_acc;
} zracing_state_pkt;

typedef struct zracing_net {
    zracing_world server;
    zracing_world client;
    zracing_car hist[ZRACING_HIST];
    zracing_progress hist_career[ZRACING_HIST];
    uint64_t hist_digest[ZRACING_HIST];
    uint32_t hist_tick[ZRACING_HIST];
    uint8_t hist_valid[ZRACING_HIST];
    zracing_input in_hist[ZRACING_HIST];
    uint32_t in_tick[ZRACING_HIST];
    uint8_t in_valid[ZRACING_HIST];
    zracing_input_pkt in_q[ZRACING_PKT_Q];
    zracing_state_pkt st_q[ZRACING_PKT_Q];
    uint8_t srv_have[ZRACING_HIST];
    uint32_t srv_tick[ZRACING_HIST];
    zracing_input srv_in[ZRACING_HIST];
    uint32_t rng;
    uint32_t wall;
    int32_t render_x;
    int32_t render_y;
    int32_t err_x;
    int32_t err_y;
    int32_t max_render_step;
    int32_t last_render_step;
    int dropped;
    int sent;
    int rollbacks;
    int loss_percent;
    int delay_ticks;
    uint32_t last_auth_tick;
    uint8_t have_auth;
} zracing_net;

void zracing_tune_default(zracing_tune *tune);
int zracing_tune_valid(const zracing_tune *tune);

int zracing_world_init(zracing_world *world, uint32_t seed, int racers);
int zracing_set_input(zracing_world *world, int car, zracing_input input);
int zracing_set_tune(zracing_world *world, int car, const zracing_tune *tune);
int zracing_follow_input(const zracing_world *world, int car, zracing_input *out);
void zracing_step(zracing_world *world);
void zracing_step_car(zracing_world *world, int car);

int zracing_stream_window(const zracing_world *world, int car,
                          zracing_sector *out, int cap);
int zracing_sample_sector(const zracing_world *world, int sector,
                          zracing_sector *out);

void zracing_progress_note_lap(zracing_progress *prog, uint32_t lap_ticks);
int zracing_save_write(const zracing_progress *prog, uint8_t *out, size_t out_cap);
int zracing_save_read(const uint8_t *in, size_t in_len, zracing_progress *prog);

uint64_t zracing_digest(const zracing_world *world);
int zracing_ghost_begin(zracing_ghost *ghost, const zracing_world *world, int car);
int zracing_ghost_push(zracing_ghost *ghost, zracing_input input);
uint64_t zracing_ghost_play(const zracing_ghost *ghost, zracing_world *scratch);

int zracing_inspect_json(const zracing_world *world, char *buf, size_t cap);

int zracing_net_init(zracing_net *net, uint32_t seed);
void zracing_net_tick(zracing_net *net, zracing_input input);
int zracing_net_caught_up(const zracing_net *net);

#ifdef __cplusplus
}
#endif

#endif
