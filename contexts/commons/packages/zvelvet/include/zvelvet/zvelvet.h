/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZVELVET_H
#define ZVELVET_H

typedef struct { double x, y, z; } zvelvet_vec;
typedef enum { ZVELVET_CHARLIE, ZVELVET_ASHIKHMIN } zvelvet_lobe;

typedef struct {
    zvelvet_vec diffuse, warp, weft, sheen;
    double alpha_u, alpha_v, warp_fraction, yarn_fraction;
} zvelvet_cloth;

enum { ZVELVET_STEPS = 128 };
typedef struct {
    zvelvet_lobe lobe;
    double roughness;
    double integral[ZVELVET_STEPS + 1];
} zvelvet_layer;

double zvelvet_charlie(double sin_h, double roughness);
double zvelvet_ashikhmin(double sin_h, double roughness);
double zvelvet_lambda(double cosine, double roughness);
bool zvelvet_prepare(zvelvet_layer *layer, zvelvet_lobe lobe, double roughness);
double zvelvet_albedo_bound(const zvelvet_layer *layer, double cosine);
bool zvelvet_eval(const zvelvet_layer *layer, const zvelvet_cloth *cloth,
                  const zvelvet_vec *wi, const zvelvet_vec *wo, zvelvet_vec *rgb);
#endif
