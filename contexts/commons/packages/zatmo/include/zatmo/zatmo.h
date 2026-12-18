// SPDX-License-Identifier: Apache-2.0
#ifndef ZATMO_H
#define ZATMO_H

#include <stddef.h>
#include <stdint.h>

typedef struct { double c[3]; } zatm_rgb;
typedef struct {
    double ground, top;
    zatm_rgb rayleigh, mie, absorption, ozone;
} zatm_profile;

typedef struct {
    zatm_rgb *data;
    size_t width, height, capacity;
} zatm_grid;

typedef struct {
    zatm_profile profile;
    zatm_grid transmission, psi, factor;
} zatm_model;

typedef struct {
    double radius, sun_mu;
    bool multiple;
} zatm_camera;

typedef struct {
    zatm_rgb inscatter, transmittance;
} zatm_sample;

typedef struct {
    zatm_sample *data;
    size_t width, height, depth, capacity;
    double distance;
} zatm_volume;

zatm_profile zatm_standard(void);
bool zatm_vertical(zatm_profile profile, zatm_rgb *result);
bool zatm_precompute(zatm_model model);
bool zatm_transmittance(zatm_model model, double radius, double mu, zatm_rgb *result);
bool zatm_skyview(zatm_model model, zatm_camera camera, zatm_grid sky);
bool zatm_aerial(zatm_model model, zatm_camera camera, zatm_volume fog);
// Relative azimuth in radians. Distance is measured from the camera in km.
bool zatm_trace(zatm_model model, zatm_camera camera, double mu, double azimuth,
                double distance, zatm_sample *result);
bool zatm_digest(const zatm_rgb *data, size_t count, uint8_t digest[32]);

#endif
