/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZHAIRSHADE_INTERNAL_H
#define ZHAIRSHADE_INTERNAL_H

#include "zhairshade/zhairshade.h"

#define ZHS_PI 3.14159265358979323846

typedef struct {
    double theta, radial;
    zrc_vec3 transverse;
} zhs_direction;

typedef struct {
    double shift, scale;
} zhs_profile;

typedef struct {
    double ior, azimuth_scale;
    zhs_profile longitudinal[3];
    zrc_vec3 sigma_a;
} zhs_model;

typedef struct {
    double fresnel, transmission, distance;
} zhs_path;

bool zhs_unit(const zrc_vec3 *in, zrc_vec3 *out);
zhs_direction zhs_project(zrc_vec3 unit_tangent, zrc_vec3 unit_direction);
double zhs_azimuth(zhs_direction incoming, zhs_direction outgoing);
enum zcontract_err zhs_build_model(const zhs_material *material, zhs_model *out);
zhs_path zhs_trace(double radial, double ior);
zhs_scattering zhs_evaluate(const zhs_model *model, zhs_direction incoming,
                            zhs_direction outgoing, zhs_path first, bool integrate_azimuth);

#endif
