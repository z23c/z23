/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZCG_INTERNAL_H
#define ZCG_INTERNAL_H

#include <zcolorgrade/zcolorgrade.h>

struct zcg_curve {
    float exposure;
    float wb[9];
    float lift[3];
    float inv_gamma[3];
    float gain[3];
    float contrast;
    float pivot;
    float saturation;
    float shadow[3];
    float highlight[3];
    float balance;
    float strength;
    int identity;
    int wb_on;
    int lgg_on;
    int contrast_on;
    int sat_on;
    int split_on;
};

int zcg_params_valid(const struct zcg_params *params);
int zcg_wb_prepare(float temperature_k, float tint, float out[9]);
void zcg_curve_build(const struct zcg_params *params, struct zcg_curve *curve);
void zcg_grade_pixel(const struct zcg_curve *curve, float r, float g, float b, float out[3]);
int zcg_overlap(const void *a, size_t a_bytes, const void *b, size_t b_bytes);
double zcg_d_exp2(double x);
double zcg_d_pow(double x, double y);

#endif
