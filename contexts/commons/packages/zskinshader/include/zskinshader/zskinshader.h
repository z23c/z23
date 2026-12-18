/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSKINSHADER_H
#define ZSKINSHADER_H

#include <stddef.h>
#include <stdint.h>

/* Character surface shading in linear light: skin subsurface, wet eye,
 * anisotropic hair and fabric sheen, plus screen bounce light.
 *
 * Every evaluator is pure, allocation-free and fail-closed: invalid input
 * writes a zeroed result and returns false. Direction vectors must be finite
 * with component magnitudes at most 1e8 and squared length above 1e-12,
 * except for the disabled bounce direction. Outputs are clamped to
 * [0, 1] after the energy-bounded sum; the clamp can hide an overshoot, so
 * the test suite checks linearity in light radiance to detect one. */

#define ZSHD_LUT_WIDTH 64u
#define ZSHD_LUT_HEIGHT 16u
#define ZSHD_LUT_BYTES (ZSHD_LUT_WIDTH * ZSHD_LUT_HEIGHT * 4u)

typedef struct { float x, y, z; } zshd_vec3;
typedef struct { float r, g, b; } zshd_rgb;

struct zshd_surface {
    zshd_vec3 n;      /* shading normal; nonzero, components at most 1e8 */
    zshd_vec3 v;      /* direction toward the viewer; nonzero */
    zshd_vec3 l;      /* direction toward the key light; nonzero */
    zshd_vec3 t;      /* hair fiber tangent; hair only, nonzero */
    zshd_vec3 b;      /* direction toward a bounce source; zero disables bounce */
    zshd_rgb albedo;  /* linear reflectance, [0, 1] */
    zshd_rgb light;   /* linear key radiance, >= 0 */
    zshd_rgb bounce;  /* linear bounce radiance, >= 0 */
    float roughness;  /* [0, 1]; drives lobe width */
    float f0;         /* dielectric Fresnel reflectance at normal incidence, [0, 1] */
    float sss;        /* skin subsurface weight, [0, 1] */
    float curvature;  /* skin curvature, [0, 1]; widens or narrows scatter */
};

/* Skin: wrap diffuse, warm subsurface tint at the terminator, dual-lobe
 * Fresnel specular for oil and pore sheen, and bounce light. */
bool zshd_eval_skin(const struct zshd_surface *s, zshd_rgb *out);

/* Eye: sharp wet-cornea pinpoint (roughness 0.04) over a soft iris diffuse. */
bool zshd_eval_eye(const struct zshd_surface *s, zshd_rgb *out);

/* Hair: tangent-shifted dual-lobe anisotropic sheen; the secondary lobe is
 * tinted warm. Uses s->t. */
bool zshd_eval_hair(const struct zshd_surface *s, zshd_rgb *out);

/* Cloth: inverted-Gaussian grazing sheen tinted by albedo over Lambert. */
bool zshd_eval_cloth(const struct zshd_surface *s, zshd_rgb *out);

/* Pre-integrated skin LUT, RGBA8, 64 columns over N.L in [-1, 1] and 16 rows
 * over curvature in [0, 1]. Each texel is the sss = 1, albedo = 1 diffuse
 * response, matching unit key light, no bounce, V == L and f0 = 0 to 8-bit
 * precision. Returns false and zeroes the written prefix when capacity is
 * below ZSHD_LUT_BYTES. */
bool zshd_bake_skin_lut(uint8_t *rgba, size_t capacity);

/* Compatibility identity kept from the original package surface. */
unsigned zskinshader_value(unsigned x);

#endif
