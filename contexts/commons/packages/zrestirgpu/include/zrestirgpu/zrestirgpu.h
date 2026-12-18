/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZRESTIRGPU_H
#define ZRESTIRGPU_H
#include <stdint.h>
#include <stddef.h>
typedef struct {
    float r, g, b, visibility;
} zrestir_light;
typedef struct {
    uint32_t id, count;
    double weight;
} zrestir_reservoir;
typedef struct {
    zrestir_reservoir reservoir;
    const zrestir_light *lights;
} zrestir_source;
typedef struct {
    double r, g, b;
} zrestir_rgb;
/* Start with a zero reservoir. Probability is the discrete proposal mass.
 * A zero-target draw still contributes one to count. */
bool zrestir_draw(zrestir_reservoir *r, uint32_t id, const zrestir_light *lights,
                  uint32_t length, double probability, double uniform);
bool zrestir_generate(zrestir_reservoir *out, const zrestir_light *lights, uint32_t length,
                      uint32_t draws, uint32_t *rng);
/* Current, then optional reprojected history and compatible spatial neighbors.
 * Every table has length entries in the same discrete light/path domain.
 * Geometry rejection and reprojection precede this call. */
bool zrestir_reuse(zrestir_reservoir *out, const zrestir_source *sources, size_t count,
                   uint32_t length, uint32_t *rng);
zrestir_rgb zrestir_resolve(zrestir_reservoir r, const zrestir_light *lights, uint32_t length);
extern const char zrestir_glsl450[];
#endif
