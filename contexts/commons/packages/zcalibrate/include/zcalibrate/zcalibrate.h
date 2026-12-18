/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCALIBRATE_H
#define ZCALIBRATE_H

#include <stddef.h>

enum { ZCAL_LINEAR_MAX = 16, ZCAL_LM_MAX = 8, ZCAL_DEGREE_MAX = 6 };

typedef struct {
    size_t n;
    const double *x, *y, *weights; /* NULL weights mean unit weights. */
} zcal_data;

typedef struct {
    double x_min, x_max, residual_min, residual_max, max_abs_error;
} zcal_envelope;

typedef struct {
    double params[ZCAL_LINEAR_MAX];
    size_t n_params, iterations;
    double rss, rms, r_squared;
    zcal_envelope evidence;
    bool converged;
    bool polynomial;
} zcal_fit;

typedef struct {
    bool extrapolated;
    double value; /* Filled by ROM evaluation. */
} zcal_point;

typedef double (*zcal_model)(double x, const double *params, void *context);

/* Disjoint caller-owned buffers. False clears the supplied result.
 * Design and sensitivity matrices are row-major with n_params columns. */
bool zcal_fit_linear(zcal_data data, const double *design, size_t n_params, zcal_fit *out);
bool zcal_fit_lm(zcal_data data, zcal_model model, void *context,
                 const double *initial, size_t n_params, size_t max_iterations, zcal_fit *out);
bool zcal_sensitivity(const zcal_fit *fit, zcal_model model, void *context,
                      const double *x, size_t n, double *out, size_t capacity);
bool zcal_validate_point(const zcal_fit *fit, double x, zcal_point *out);
bool zcal_rom_poly_fit(zcal_data data, size_t degree, zcal_fit *out);
bool zcal_rom_poly_eval(const zcal_fit *rom, double x, zcal_point *out);

#endif
