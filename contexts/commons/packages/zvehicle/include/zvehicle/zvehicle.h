/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * zvehicle — kinematic character, ground vehicle, fixed-wing flight,
 * integer shop ledger, and a caller-owned deterministic replay log.
 *
 * Every struct is a value the caller owns. The library allocates nothing,
 * reads no globals, and leaves outputs unchanged when it returns false.
 * Sky Combat can call the aircraft step; Racing can call the car step.
 */
#ifndef ZVEHICLE_H
#define ZVEHICLE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---------- character controller ---------- */

struct zchar_cfg {
    double slope_limit_cos; /* walkable when ground normal Y is at least this */
    double max_speed;
    double accel;
    double air_accel;
    double gravity; /* positive downward acceleration */
    double jump_speed;
    double coyote_time;
    double jump_buffer_time;
};

struct zchar_input {
    double wish_x;
    double wish_z;
    int jump; /* non-zero requests a jump this step */
};

struct zchar_state {
    double pos[3];
    double vel[3];
    int grounded;
    double coyote_timer;
    double jump_buffer;
};

/* Fixed-step kinematic move. ground_y is the floor under the body.
 * ground_normal is a unit-ish world vector, Y up. dt must be finite and
 * in (0, 1]. False leaves *st untouched. */
bool zchar_step(struct zchar_state *st, const struct zchar_cfg *cfg,
                const struct zchar_input *input, double ground_y,
                const double ground_normal[3], double dt);

/* ---------- four-wheel ground vehicle ---------- */

struct zveh_car_cfg {
    double mass;
    double wheelbase;
    double track;
    double max_steer; /* radians at low speed */
    double steer_ref; /* speed (m/s) where steer authority halves */
    double engine_force;
    double brake_force;
    double cornering; /* lateral stiffness, N per (m/s) */
    double drag;      /* quadratic coefficient on forward speed */
    double max_speed;
    double spring; /* N/m, per wheel */
    double damper;
    double gravity;
    double travel; /* maximum suspension compression, meters */
};

struct zveh_car_input {
    double throttle; /* clamped to [-1, 1] */
    double steer;    /* clamped to [-1, 1] */
    double brake;    /* clamped to [0, 1] */
};

struct zveh_car {
    double pos[3];
    double vel[3];
    double yaw;
    double comp[4];
    double comp_v[4];
};

/* Bicycle + Ackermann yaw, longitudinal drive/brake, lateral slip,
 * and four identical spring-damper wheels. Speed and position stay
 * finite. False on a bad mass, dt, or non-finite input; *car unchanged. */
bool zveh_car_step(struct zveh_car *car, const struct zveh_car_cfg *cfg,
                   const struct zveh_car_input *input, double dt);

/* ---------- fixed-wing aircraft ---------- */

struct zveh_aircraft_cfg {
    double mass;
    double wing_area;
    double lift_slope; /* CL per radian of angle of attack */
    double drag_coeff;
    double stall_speed;
    double stall_aoa;
    double stall_scale; /* CL multiplier in stall, (0, 1] */
    double rho;
    double thrust_max;
    double gravity;
    double pitch_gain;
    double roll_gain;
    double yaw_gain;
    double ang_damp;
    double max_speed;
};

struct zveh_aircraft_input {
    double throttle; /* clamped to [0, 1] */
    double elevator; /* clamped to [-1, 1] */
    double aileron;
    double rudder;
};

struct zveh_aircraft {
    double pos[3];
    double vel[3];
    double pitch;
    double roll;
    double yaw;
    double pitch_rate;
    double roll_rate;
    double yaw_rate;
};

/* Lift, drag, thrust, gravity, and damped pitch/roll/yaw rates.
 * False leaves *craft untouched. */
bool zveh_aircraft_step(struct zveh_aircraft *craft,
                        const struct zveh_aircraft_cfg *cfg,
                        const struct zveh_aircraft_input *input, double dt);

/* ---------- integer simulated economy ---------- */

enum {
    ZECON_MAX_ACCOUNTS = 16,
    ZECON_MAX_CCY = 8,
    ZECON_PRODUCT = 0,
    ZECON_LINEAR = 1
};

struct zecon_ledger {
    int64_t bal[ZECON_MAX_ACCOUNTS][ZECON_MAX_CCY];
    int32_t n_accounts;
    int32_t n_ccy;
};

struct zecon_pool {
    int64_t reserve_out; /* units the shop sells */
    int64_t reserve_in;  /* payment currency the shop holds */
    int32_t mode;        /* ZECON_PRODUCT or ZECON_LINEAR */
    int64_t linear_price;
};

/* Zero balances. False when the shape is outside the fixed tables. */
bool zecon_init(struct zecon_ledger *book, int32_t n_accounts, int32_t n_ccy);

bool zecon_set(struct zecon_ledger *book, int32_t account, int32_t ccy,
               int64_t amount);
bool zecon_get(const struct zecon_ledger *book, int32_t account, int32_t ccy,
               int64_t *amount);

/* Move a positive amount. Sum of that currency is unchanged.
 * False (no write) on a short balance, a bad index, or int64 overflow. */
bool zecon_transfer(struct zecon_ledger *book, int32_t from_acc, int32_t to_acc,
                    int32_t ccy, int64_t amount);

/* Gold cost to buy `qty` units from the pool. False on qty <= 0,
 * an empty reserve, or a product that would overflow int64. */
bool zecon_quote_buy(const struct zecon_pool *pool, int64_t qty, int64_t *cost);

/* Debit payment currency, credit goods, update pool reserves.
 * Sum of each currency across the ledger plus the matching reserve
 * stays exact. False leaves both objects unchanged. */
bool zecon_execute_trade(struct zecon_ledger *book, struct zecon_pool *pool,
                         int32_t buyer, int32_t pay_ccy, int32_t good_ccy,
                         int64_t qty);

/* ---------- deterministic replay ---------- */

enum { ZREPLAY_BYTES = 24 };

struct zreplay_input {
    uint64_t tick;
    uint8_t data[ZREPLAY_BYTES];
};

struct zreplay_checkpoint {
    uint64_t tick;
    uint64_t state_hash;
};

/* Caller owns both arrays for the life of the stream. Record fills a
 * ring and then overwrites the oldest slot. Ticks must strictly increase. */
struct zreplay_stream {
    struct zreplay_input *inputs;
    uint32_t input_cap;
    uint32_t input_head;
    uint32_t input_count;
    struct zreplay_checkpoint *checks;
    uint32_t check_cap;
    uint32_t check_head;
    uint32_t check_count;
    uint64_t last_tick;
    int has_tick;
};

bool zreplay_init(struct zreplay_stream *stream, struct zreplay_input *inputs,
                  uint32_t input_cap, struct zreplay_checkpoint *checks,
                  uint32_t check_cap);

/* Append one input. When with_check is non-zero, also append state_hash.
 * False leaves the stream unchanged. */
bool zreplay_record(struct zreplay_stream *stream, const struct zreplay_input *in,
                    int with_check, uint64_t state_hash);

/* Logical index of the frame whose tick equals `tick`. */
bool zreplay_seek_tick(const struct zreplay_stream *stream, uint64_t tick,
                       uint32_t *index);

bool zreplay_at(const struct zreplay_stream *stream, uint32_t index,
                struct zreplay_input *out);

bool zreplay_checkpoint_at(const struct zreplay_stream *stream, uint64_t tick,
                           uint64_t *state_hash);

uint64_t zreplay_fnv(uint64_t hash, const void *bytes, size_t n);

/* FNV-1a over frames and checkpoints in chronological order. */
uint64_t zreplay_digest(const struct zreplay_stream *stream);

/* True when digest(stream) equals expect. */
bool zreplay_verify_digest(const struct zreplay_stream *stream, uint64_t expect);

#ifdef __cplusplus
}
#endif

#endif /* ZVEHICLE_H */
