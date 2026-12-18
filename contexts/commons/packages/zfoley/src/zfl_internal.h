/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZFL_INTERNAL_H
#define ZFL_INTERNAL_H

#include "zfoley/zfoley.h"

struct zfl_click_spec {
    float burst_ms;
    float lp_coef;
    float click_gain;
};

enum zfl_err zfl_click_for(enum zfl_material material, struct zfl_click_spec *out);

int zfl_pcm_bytes(uint32_t frames, size_t *out);
int zfl_overlap(const void *a, size_t a_bytes, const void *b, size_t b_bytes);
int zfl_finite_f(float x);
float zfl_flush(float x);
float zfl_soft(float x);
uint64_t zfl_splitmix(uint64_t *state);
float zfl_unit_signed(uint64_t *state);
float zfl_sine_cycle(float phase);
void zfl_sincos(double radians, double *sin_out, double *cos_out);
double zfl_exp_neg(double magnitude);
double zfl_sqrt(double x);

#endif
