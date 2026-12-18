/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZTIRE_H
#define ZTIRE_H

#include <stddef.h>

typedef struct {
    double b, c, d, e; /* d is peak friction at reference load */
} ztire_curve;

typedef struct {
    ztire_curve x, y;
    double reference_n, sensitivity, camber_gain;
    double sigma_x_m, sigma_y_m, trail_m, residual_m;
    double optimum_c, width_c, hydro_coefficient;
} ztire_model;

typedef struct {
    double kappa, alpha_rad;
} ztire_state;

typedef struct {
    double kappa, alpha_rad, gamma_rad, load_n, speed_m_s, dt_s;
    double tread_c, pressure_kpa, wet_fraction;
} ztire_input;

typedef struct {
    double fx, fy, mz, fx_max, fy_max;
    double trail_m, residual_nm, hydro_m_s;
} ztire_output;

ztire_model ztire_default(void);

/* Process count consecutive samples. All four regions must be disjoint.
   Returns false on invalid arguments without changing state or output. */
bool ztire_run(const ztire_model *model, ztire_state *state,
               const ztire_input *inputs, size_t count,
               ztire_output *outputs, size_t capacity);

#endif
