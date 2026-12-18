/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZLIGHTPROBE_H
#define ZLIGHTPROBE_H

typedef struct { double x, y, z; } zlp_vec;
typedef struct { double c[9][3]; } zlp_sh;
typedef struct { double m[3][3]; } zlp_rotation;
typedef struct {
    zlp_sh light;
    double mean, variance;
} zlp_probe;

bool zlp_basis(zlp_vec direction, double out[9]);
bool zlp_eval(const zlp_sh *light, zlp_vec direction, double rgb[3]);
bool zlp_project(zlp_sh *sum, zlp_vec direction, const double rgb[3], double weight);
bool zlp_texel(zlp_sh *sum, unsigned face, unsigned x, unsigned y, unsigned size,
               const double rgb[3]);
bool zlp_irradiance(const zlp_sh *light, zlp_sh *out);
bool zlp_dering(const zlp_sh *light, zlp_sh *out);
bool zlp_rotate(const zlp_sh *light, const zlp_rotation *rotation, zlp_sh *out);
bool zlp_blend(const zlp_probe cell[8], zlp_vec extent, zlp_vec position,
               zlp_vec normal, zlp_sh *out);

#endif
