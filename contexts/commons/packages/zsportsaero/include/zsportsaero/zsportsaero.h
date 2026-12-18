/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSPORTSAERO_H
#define ZSPORTSAERO_H

typedef enum {
    ZSA_GOLF, ZSA_TENNIS, ZSA_SOCCER, ZSA_BASEBALL, ZSA_BASKETBALL
} zsa_sport;

typedef struct { double x, y, z; } zsa_vec;
typedef struct { zsa_vec position, velocity, omega; } zsa_state;

typedef struct {
    double mass, radius, inertia_factor; /* I = factor m r² */
    double cd_low_re, cd_high_re, critical_re;
    double lift_limit, torque_coefficient;
} zsa_ball;

typedef struct {
    double gravity, elevation;
    double density; /* -1 selects ISA, 0 selects vacuum */
    zsa_vec wind, shear; /* ground wind and gradient per metre */
} zsa_air;

typedef struct {
    double normal, tangent, friction;
} zsa_turf;

/* SI units, positive z up. Distinct objects required. Failure leaves output intact. */
bool zsa_preset(zsa_sport sport, zsa_ball *out);
bool zsa_step(const zsa_ball *ball, const zsa_air *air, const zsa_state *in,
              double seconds, zsa_state *out);
/* Apply at ground contact with downward velocity. */
bool zsa_bounce(const zsa_ball *ball, const zsa_turf *turf,
                const zsa_state *in, zsa_state *out);

#endif
