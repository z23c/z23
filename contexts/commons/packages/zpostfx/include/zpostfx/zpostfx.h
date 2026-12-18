// SPDX-License-Identifier: Apache-2.0
#ifndef ZPOSTFX_H
#define ZPOSTFX_H

#include <stddef.h>
#include <stdint.h>

typedef struct { double r, g, b; } zpfx_rgb;
typedef enum { ZPFX_TONE_FILMIC, ZPFX_TONE_NEUTRAL, ZPFX_TONE_REINHARD } zpfx_tone;
typedef enum { ZPFX_SRGB, ZPFX_HDR10 } zpfx_display;

typedef struct {
    const float *depth;
    const float (*normal)[3];
    size_t width, height;
    double pitch;
    unsigned directions, steps;
} zpfx_view;

/* All calls return false without writing on invalid input. Storage must be
 * disjoint. Depth increases away from the eye. Normal +Z faces the eye. */
bool zpfx_gtao(const zpfx_view *view, size_t x, size_t y, double *visibility);
bool zpfx_multibounce(double visibility, double albedo, double *result);

/* Linear RGB input, common gain for all components. White is in exposed units. */
bool zpfx_tonemap(zpfx_rgb input, double exposure, double white,
                  zpfx_tone tone, zpfx_rgb *result);
bool zpfx_pq_encode(double nits, double *code);
bool zpfx_pq_decode(double code, double *nits);

/* Single normalized channel. Apply independently to each linear color plane. */
bool zpfx_sharpen_adaptive(const float *src, float *dst, size_t width,
                           size_t height, double strength);

/* Linear, normalized standard RGB primaries to nonlinear display RGB.
 * Peak in nits is used for HDR10. Both arrays contain count triples. */
bool zpfx_output(const zpfx_rgb *src, zpfx_rgb *dst, size_t count,
                 zpfx_display display, double peak);
bool zpfx_digest(const zpfx_rgb *src, size_t count, uint64_t *digest);

#endif
