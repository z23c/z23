// SPDX-License-Identifier: Apache-2.0
#ifndef ZRESTIR_H
#define ZRESTIR_H
#include <stdint.h>

enum { ZRS_MAX_LIGHTS = 16384, ZRS_HISTORY = 20, ZRS_TAPS = 5 };
typedef struct { double x, y, z; } zrs_vec;
typedef struct {
    zrs_vec pos, normal, reflection;
    double depth, diffuse, glossy;
} zrs_surface;
typedef struct { zrs_vec pos; double emission; } zrs_light;
typedef struct {
    uint32_t id;
    zrs_vec visible_pos, sample_pos, sample_normal;
    double radiance;
} zrs_sample;
typedef struct zrs_reservoir {
    zrs_sample y;
    double w_sum, W, target;
    uint32_t M;
} zrs_reservoir;

double zrs_random(uint64_t *state);
void zrs_reservoir_update(zrs_reservoir *r, zrs_sample y, double weight, double u);
void zrs_finish(zrs_reservoir *r, double target);
void zrs_reservoir_merge(zrs_reservoir *r, const zrs_reservoir *src,
                         double target, double u);
uint64_t zrs_digest(const zrs_reservoir *r);

typedef struct { const zrs_light *lights; uint32_t count; } zrs_scene;
typedef struct { zrs_surface surface; zrs_reservoir res; } zrs_pixel;
typedef struct {
    const zrs_pixel *pixels;
    uint32_t width, height;
    zrs_scene scene;
} zrs_frame;
typedef struct {
    uint64_t epoch;
    zrs_vec from, to;
    bool known, visible;
} zrs_visibility;
typedef bool (*zrs_trace)(void *context, zrs_vec from, zrs_vec to);
double zrs_di_shade(const zrs_reservoir *r, zrs_visibility *cache,
                    uint64_t epoch, zrs_trace trace, void *context);
double zrs_di_target(zrs_surface s, zrs_light light);
zrs_reservoir zrs_di_initial(zrs_surface s, zrs_scene scene, uint32_t k, uint64_t *rng);
void zrs_di_temporal(zrs_pixel *p, zrs_scene scene, zrs_frame previous,
                     double previous_x, double previous_y, uint64_t *rng);
void zrs_di_spatial(zrs_pixel *p, zrs_frame input, int x, int y, int radius, uint64_t *rng);

double zrs_jacobian(zrs_sample y, zrs_vec receiver);
double zrs_gi_target(zrs_surface s, zrs_sample y);
zrs_reservoir zrs_gi_initial(zrs_surface s, zrs_sample hit, double pdf);
void zrs_gi_reuse(zrs_pixel *p, const zrs_pixel *source, double u,
                  zrs_trace trace, void *context);

// Shared geometric and pairwise resampling primitives.
double zrs_response(zrs_surface s, zrs_vec point, double *distance_squared);
bool zrs_similar(zrs_surface a, zrs_surface b);
void zrs_pair(zrs_reservoir *a, const zrs_reservoir *b, zrs_sample shifted,
              double a_at_b, double back, double b_at_a, double jacobian, double u);
#endif
