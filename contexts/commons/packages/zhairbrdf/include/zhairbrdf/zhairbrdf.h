/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZHAIRBRDF_H
#define ZHAIRBRDF_H

typedef struct { double c[3]; } zhair_rgb;
typedef struct { double sine, phi; } zhair_dir;
typedef struct {
    double h, eta, alpha, beta_m, beta_n;
    zhair_rgb sigma;
} zhair_params;

enum { ZHAIR_R, ZHAIR_TT, ZHAIR_TRT, ZHAIR_TAIL, ZHAIR_N = 256 };
typedef struct {
    zhair_params params;
    double variance[4], tilt[4], scale, balance[ZHAIR_N + 1];
} zhair_model;

typedef struct { zhair_rgb value; double pdf; } zhair_result;
typedef struct { int p; zhair_dir wo; zhair_result result; } zhair_sample;

bool zhair_melanin(double eu, double pheo, zhair_rgb *sigma);
bool zhair_albedo(zhair_rgb albedo, double beta_n, zhair_rgb *sigma);
double zhair_i0e(double x);
double zhair_m(double sin_i, double sin_o, double variance);
double zhair_logistic(double phi, double scale);
bool zhair_init(zhair_model *model, zhair_params params);
bool zhair_attenuation(const zhair_model *model, double sine, zhair_rgb out[4]);
bool zhair_eval(const zhair_model *model, zhair_dir wi, zhair_dir wo, zhair_result *out);
bool zhair_draw(const zhair_model *model, zhair_dir wi, const double u[4], zhair_sample *out);

#endif
