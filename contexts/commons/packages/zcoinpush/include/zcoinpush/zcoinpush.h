/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCOINPUSH_H
#define ZCOINPUSH_H

#include <stdint.h>

/*
 * Deterministic 3D coin pusher physics. Metres, seconds, Y up, +Z toward the
 * player. The machine is caller-owned plain data: a renderer reads it directly.
 *
 *   lower deck    y = 0,     x in [-0.30, 0.30], front lip at z = 0.56
 *   pusher shelf  y = 0.065, z in [0, pusher_z], pusher_z in [0.10, 0.30]
 *   drop chute    y = 0.42,  z = 0.04, two staggered peg rows below it
 *   side gutters  side walls end at z = 0.46
 *
 * Failure: zcp_init and zcp_seed_bed zero the whole machine. zcp_insert_coin
 * and zcp_step leave it unchanged (and zero their outputs).
 */

#define ZCP_MAX_COINS 128u
#define ZCP_SEED_MIN 40u
#define ZCP_SEED_MAX 64u

#define ZCP_HALF_WIDTH 0.30f
#define ZCP_LIP_Z 0.56f
#define ZCP_GUTTER_Z 0.46f
#define ZCP_SHELF_Y 0.065f
#define ZCP_PUSHER_MIN_Z 0.10f
#define ZCP_PUSHER_MAX_Z 0.30f
#define ZCP_CHUTE_Y 0.42f
#define ZCP_CHUTE_Z 0.04f
#define ZCP_SLOT_LIMIT 0.24f
#define ZCP_COIN_RADIUS 0.024f
#define ZCP_COIN_THICKNESS 0.0055f
#define ZCP_MAX_DT (1.0f / 60.0f)
#define ZCP_MIN_HZ 0.05f
#define ZCP_MAX_HZ 1.0f
#define ZCP_WIN_SCORE 10u

enum zcp_state {
    ZCP_FALLING = 0,
    ZCP_RESTING = 1,
    ZCP_CHUTE_WON = 2,
    ZCP_SIDE_LOST = 3
};

struct zcp_coin {
    float pos[3];       /* centre of the disc */
    float vel[3];
    float tilt_pitch;   /* radians about X */
    float tilt_roll;    /* radians about Z */
    float spin_yaw;     /* radians about Y, in [-pi, pi] */
    float radius;
    float thickness;
    uint8_t active;     /* 0 once won or lost; the slot is then reusable */
    uint8_t state;      /* enum zcp_state */
};

struct zcp_machine {
    struct zcp_coin coins[ZCP_MAX_COINS];
    float pusher_z;     /* front face of the pusher and lip of the shelf */
    float pusher_vel;
    float pusher_hz;
    float phase;        /* [0, 1) within one pusher cycle */
    uint32_t coins_won;
    uint32_t coins_lost;
    uint32_t score;
    uint32_t ready;
};

/* pusher_hz in [ZCP_MIN_HZ, ZCP_MAX_HZ]. Returns 1 on success, 0 otherwise. */
int zcp_init(struct zcp_machine *m, float pusher_hz);

/* Replace all coins with `count` settled coins on the shelf and lower deck. */
int zcp_seed_bed(struct zcp_machine *m, uint64_t seed, uint32_t count);

/* Drop at |slot_x| <= ZCP_SLOT_LIMIT, queuing above occupied chute space.
 * out_index (optional) receives the coin slot. */
int zcp_insert_coin(struct zcp_machine *m, float slot_x, uint32_t *out_index);

/* Advance by dt, 0 < dt <= ZCP_MAX_DT. */
int zcp_step(struct zcp_machine *m, float dt);

/* FNV-1a-64 of the outcome, positions quantised to 0.1 mm. 0 if not ready. */
uint64_t zcp_digest(const struct zcp_machine *m);

#endif
