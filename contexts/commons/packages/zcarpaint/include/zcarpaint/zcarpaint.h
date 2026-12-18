/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCARPAINT_H
#define ZCARPAINT_H

#include <stdbool.h>
#include <stdalign.h>
#include <stdint.h>

typedef struct { double x, y, z; } zcarpaint_vec;
typedef struct { double r, g, b; } zcarpaint_rgb;

typedef struct {
    zcarpaint_rgb color, sigma_a;
    double metallic, roughness, flake_weight, flake_roughness, flake_spread;
    double clearcoat, coat_ior, coat_roughness, thickness;
    uint64_t seed;
} zcarpaint_material;

/* Directions point away from the surface in a frame with normal +Z.
   The result may share storage with either material color. */
bool zcarpaint_eval(const zcarpaint_material *paint, zcarpaint_vec wi,
                    zcarpaint_vec wo, zcarpaint_rgb *result);

typedef enum {
    ZCP_CANDY_RED,
    ZCP_MIDNIGHT_METALLIC_BLUE,
    ZCP_PEARL_WHITE,
    ZCP_MATTE_GRAPHITE,
    ZCP_CHAMELEON_TEAL_VIOLET,
    ZCP_PRESET_COUNT
} zcp_preset;

typedef struct {
    zcarpaint_rgb color_facing, color_grazing, sigma_a;
    double metallic, roughness, flake_weight, flake_roughness, flake_spread;
    double flake_scale; /* Cells per UV unit in [1, 65536]. */
    double clearcoat, coat_ior, coat_roughness, thickness, orange_peel;
    uint64_t seed;
} zcp_material;

typedef struct {
    zcarpaint_vec wi, wo; /* Outward directions in the UV tangent frame (+Z). */
    double u, v, footprint; /* UV coordinates and isotropic UV filter radius. */
} zcp_surface;

typedef struct {
    zcarpaint_vec normal;
    double coverage; /* Local flake coverage in [0, 1]. */
    double attenuation; /* Weight of the spatial sample versus its mean. */
} zcp_flake;

/* Each row occupies one std140 vec4 slot, with a final uvec4 slot. */
typedef struct {
    alignas(16) float facing_roughness[4];
    float grazing_metallic[4];
    float absorption_thickness[4];
    float flakes[4]; /* weight, GGX alpha, maximum slope, cells per UV unit */
    float coat[4]; /* coverage, IOR, GGX alpha, orange-peel slope */
    uint32_t seed[4]; /* low and high words, followed by two zero words */
} zcp_ubo;

/* These functions write their caller-owned output only on success. */
bool zcp_get_preset(zcp_preset id, zcp_material *out);
bool zcp_sample_flake(const zcp_material *paint, double u, double v,
                      double footprint, zcp_flake *out);
bool zcp_clearcoat_fresnel(double ior, double cosine, double *out);
bool zcp_pack_ubo(const zcp_material *paint, zcp_ubo *out);
bool zcp_eval_surface(const zcp_material *paint, const zcp_surface *surface,
                      zcarpaint_rgb *out);

#endif
