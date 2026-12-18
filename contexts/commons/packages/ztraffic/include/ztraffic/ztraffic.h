/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZTRAFFIC_H
#define ZTRAFFIC_H

#include <stddef.h>
#include <stdint.h>

/*
 * Deterministic single-lane traffic flow, lane changing and signals.
 * Metres, seconds. All storage is caller-owned; nothing allocates. A call
 * that returns an error writes nothing.
 */

#define ZTRF_MAX_CARS 1024u
#define ZTRF_MAX_DT 0.25
#define ZTRF_MAX_SPEED 150.0
#define ZTRF_MAX_POS 1.0e7
#define ZTRF_MAX_LENGTH 40.0
#define ZTRF_NO_GAP 1.0e9
#define ZTRF_ZONE_MAX 16u
#define ZTRF_MIN_PHASE_S 1.0
#define ZTRF_MAX_PHASE_S 3600.0

enum ztrf_status {
    ZTRF_OK = 0,
    ZTRF_E_NULL = -1,
    ZTRF_E_RANGE = -2, /* out of bounds, NaN or infinite */
    ZTRF_E_ALIAS = -3, /* an output overlaps another argument */
    ZTRF_E_ORDER = -4, /* lane not front first, or cars overlap */
    ZTRF_E_BUSY = -5,  /* reservation refused */
    ZTRF_E_FULL = -6
};

struct ztrf_idm_params {
    double v0;      /* desired speed */
    double a_max;   /* maximum acceleration */
    double b_comf;  /* comfortable deceleration */
    double b_max;   /* emergency deceleration limit, >= b_comf */
    double s0;      /* minimum bumper gap */
    double headway; /* safe time headway */
};

struct ztrf_car {
    double pos;    /* front bumper */
    double speed;  /* never negative */
    double length;
};

struct ztrf_leader {
    double gap; /* bumper to bumper; 0 brakes fully, negative is refused */
    double speed;
};

struct ztrf_report {
    double min_gap;   /* smallest gap after the step, or ZTRF_NO_GAP */
    double max_decel; /* strongest deceleration the model commanded */
    uint32_t clamps;  /* cars held back over 1 mm at a gap or stop line */
};

enum ztrf_axis { ZTRF_NS = 0, ZTRF_EW = 1 };
enum ztrf_light { ZTRF_RED = 0, ZTRF_YELLOW = 1, ZTRF_GREEN = 2 };

enum ztrf_phase {
    ZTRF_NS_GREEN = 0,
    ZTRF_NS_YELLOW = 1,
    ZTRF_ALL_RED_BEFORE_EW = 2,
    ZTRF_EW_GREEN = 3,
    ZTRF_EW_YELLOW = 4,
    ZTRF_ALL_RED_BEFORE_NS = 5
};

struct ztrf_signal_cfg {
    double green_s;
    double yellow_s;
    double all_red_s;
};

struct ztrf_signal {
    struct ztrf_signal_cfg cfg;
    double elapsed; /* seconds in the current phase */
    uint32_t phase;
};

/* The box where the two axes cross; one axis may hold it at a time. */
struct ztrf_zone {
    uint32_t axis;
    uint32_t count;
    uint32_t ids[ZTRF_ZONE_MAX];
};

/* What one approach sees at its stop line. */
struct ztrf_gate {
    double stop_pos;
    uint32_t light;    /* enum ztrf_light */
    uint32_t occupied; /* 1 while the crosswalk or the box is taken */
};

struct ztrf_mobil_params {
    double politeness; /* 0..1 weight of other drivers' gain */
    double b_safe;     /* largest braking imposed on anyone */
    double a_thr;      /* gain required to bother changing */
};

/* Any neighbour but ego may be null. Positions share one longitudinal axis. */
struct ztrf_mobil_view {
    const struct ztrf_car *ego;
    const struct ztrf_car *old_leader;
    const struct ztrf_car *old_follower;
    const struct ztrf_car *new_leader;
    const struct ztrf_car *new_follower;
};

enum ztrf_lane_reason {
    ZTRF_LANE_APPROVED = 0,
    ZTRF_LANE_NO_GAP = 1,
    ZTRF_LANE_UNSAFE_FOLLOWER = 2,
    ZTRF_LANE_UNSAFE_EGO = 3,
    ZTRF_LANE_NO_GAIN = 4
};

struct ztrf_lane_decision {
    double incentive;          /* zero when refused for safety */
    double new_follower_accel; /* zero without a new follower or gap */
    uint32_t reason;           /* enum ztrf_lane_reason */
};

/* IDM acceleration, clamped to [-b_max, a_max]. Null leader: open road. */
int ztrf_idm_accel(const struct ztrf_idm_params *p, double speed,
                   const struct ztrf_leader *leader, double *accel);

/* Advance a front-first lane by dt. gate and report may be null. */
int ztrf_lane_step(const struct ztrf_idm_params *p, struct ztrf_car *cars,
                   size_t n, const struct ztrf_gate *gate, double dt,
                   struct ztrf_report *report);

/*
 * *holds = 1 when the car must stop at the gate. A car at or behind the stop
 * line always holds on red or while occupied, even too close and fast to brake
 * in time: ztrf_lane_step brakes at up to b_max, holds it at the line and
 * counts a clamp. Unoccupied yellow holds only if b_comf suffices. Unoccupied
 * green, and a car already past the line, never hold.
 */
int ztrf_gate_holds(const struct ztrf_idm_params *p,
                    const struct ztrf_car *car, const struct ztrf_gate *gate,
                    int *holds);

int ztrf_mobil_evaluate(const struct ztrf_idm_params *p,
                        const struct ztrf_mobil_params *m,
                        const struct ztrf_mobil_view *view,
                        struct ztrf_lane_decision *out);

int ztrf_signal_init(struct ztrf_signal *sig,
                     const struct ztrf_signal_cfg *cfg);
int ztrf_signal_step(struct ztrf_signal *sig, double dt);
int ztrf_signal_light(const struct ztrf_signal *sig, uint32_t axis,
                      uint32_t *light);

int ztrf_zone_init(struct ztrf_zone *zone);
/* Granted on a non-red light while the other axis holds nothing. */
int ztrf_zone_reserve(struct ztrf_zone *zone, const struct ztrf_signal *sig,
                      uint32_t axis, uint32_t id);
/* ZTRF_E_RANGE when id holds no reservation. */
int ztrf_zone_release(struct ztrf_zone *zone, uint32_t id);

/* Build one approach's gate. zone may be null. */
int ztrf_gate_from_signal(const struct ztrf_signal *sig,
                          const struct ztrf_zone *zone, uint32_t axis,
                          double stop_pos, int pedestrians,
                          struct ztrf_gate *gate);

/* FNV-1a over the exact bits of the cars and, if given, the signal. */
int ztrf_digest(const struct ztrf_car *cars, size_t n,
                const struct ztrf_signal *sig, uint64_t *digest);

#endif
