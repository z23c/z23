// SPDX-License-Identifier: Apache-2.0
#ifndef ZATM_INTERNAL_H
#define ZATM_INTERNAL_H

#include "zatmo/zatmo.h"
#include <math.h>

#define ZATM_PI 3.14159265358979323846

typedef struct { zatm_rgb r, m, extinction; } zatm_medium;
typedef struct { double radius, mu, sun, cosine; } zatm_ray;
typedef struct { zatm_sample light; zatm_rgb feedback; } zatm_state;

double zatm_clamp(double x, double low, double high);
double zatm_horizon(double r, double ground);
double zatm_exit(zatm_profile p, double r, double mu);
zatm_medium zatm_density(zatm_profile p, double altitude);
zatm_rgb zatm_bilerp(zatm_grid grid, double u, double v);
zatm_rgb zatm_solar(zatm_model m, double r, double mu);
void zatm_fill_transmission(zatm_model m);
void zatm_fill_multiple(zatm_model m);
zatm_ray zatm_direction(zatm_camera camera, double mu, double azimuth);
zatm_state zatm_initial(void);
void zatm_march(zatm_model m, zatm_ray ray, double start, double end,
                bool multiple, bool isotropic, zatm_state *state);
bool zatm_valid(zatm_model m);
bool zatm_output(zatm_model m, void *out, size_t bytes);
bool zatm_shape(size_t w, size_t h, size_t d, size_t capacity);
#endif
