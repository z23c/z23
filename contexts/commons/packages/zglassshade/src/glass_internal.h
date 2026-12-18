/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZGLASSSHADE_INTERNAL_H
#define ZGLASSSHADE_INTERNAL_H

#include "zglassshade/zglassshade.h"

enum { GLASS_AUDIT_RADIAL = 64, GLASS_AUDIT_AZIMUTH = 128 };
#define GLASS_PI 3.14159265358979323846

typedef struct {
    zrc_vec3 n, v, indices, filter;
    double alpha;
    bool inside, thin;
} glass_surface;

double glass_dot(zrc_vec3 a, zrc_vec3 b);
zrc_vec3 glass_add_scaled(zrc_vec3 a, zrc_vec3 b, double scale);
zrc_vec3 glass_scale(zrc_vec3 v, double scale);
bool glass_normalize(zrc_vec3 *v);
double glass_clamp(double value);
double glass_channel(zrc_vec3 color, int channel);
zrc_vec3 glass_rgb(const double channels[ZGLASSSHADE_RGB]);
void glass_media(const glass_surface *surface, int channel, double *eta_i, double *eta_t);
enum zcontract_err glass_prepare(const zglassshade_material *material, zrc_vec3 normal,
                                 zrc_vec3 view, double path_m, glass_surface *out);
zglassshade_fresnel_result glass_fresnel(double cos_i, double eta_i, double eta_t);
zrc_vec3 glass_refract(zrc_vec3 view, zrc_vec3 normal, double cos_i, double cos_t,
                       double eta);
void glass_weights(bool thin, double fresnel, double filter, double *r, double *t);
double glass_smith_over_cos(double cosine, double alpha_squared);
double glass_smith(double cosine, double alpha_squared);

#endif
