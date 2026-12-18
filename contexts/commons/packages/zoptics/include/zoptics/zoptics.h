// SPDX-License-Identifier: Apache-2.0
#ifndef ZOPTICS_H
#define ZOPTICS_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    float v[3];
} zopt_rgb;

enum { ZOPT_BINS = 64 };

typedef struct {
    size_t bins[ZOPT_BINS];
    double mean_log2;
    double target_ev100;
    double ev100;
    double multiplier;
} zopt_meter;

typedef struct {
    double low_pct, high_pct;    // retained rank interval in [0, 100]
    double speed_up, speed_down;  // rising and falling EV, inverse seconds
} zopt_settings;

bool zopt_ev100(float f_stop, float shutter_s, float iso, double *ev);
bool zopt_multiplier(double ev, double *multiplier);
bool zopt_adapt(const zopt_rgb *frame, size_t pixels, zopt_settings settings,
                double previous_ev, double seconds, zopt_meter *out);

// Levels count reductions. Zero workspace size signals an invalid shape.
// Input, full-size bloom output and scratch are disjoint arrays of RGB pixels.
size_t zopt_workspace(uint32_t width, uint32_t height, unsigned levels);
bool zopt_bloom(const zopt_rgb *frame, uint32_t width, uint32_t height,
                unsigned levels, zopt_rgb *scratch, size_t capacity, zopt_rgb *out);

// Red varies fastest. Input must be in the closed unit cube.
bool zopt_grade(const zopt_rgb *lut, size_t entries, unsigned n,
                zopt_rgb input, zopt_rgb *out);
bool zopt_coc(float focal_mm, float f_stop, float focus_m, float depth_m,
              float sensor_mm, uint32_t viewport_w, double *diameter_px);

// Non-cryptographic regression checksum over RGB float bit patterns.
bool zopt_digest(const zopt_rgb *pixels, size_t count, uint64_t *out);
bool zopt_reference(uint64_t *digest);

#endif
