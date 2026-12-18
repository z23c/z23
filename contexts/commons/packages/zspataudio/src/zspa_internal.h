/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSPA_INTERNAL_H
#define ZSPA_INTERNAL_H

#include "zspataudio/zspataudio.h"

double zspa_pi(void);
double zspa_add(double a, double b);
double zspa_sub(double a, double b);
double zspa_mul(double a, double b);
double zspa_div(double a, double b);
double zspa_abs(double a);
int zspa_finite(double x);
double zspa_clamp(double x, double lo, double hi);
double zspa_sqrt(double x);
double zspa_cos(double x);
double zspa_log10(double x);
double zspa_exp(double x);
int zspa_v3_ok(zspa_v3 v);
double zspa_dot(zspa_v3 a, zspa_v3 b);
zspa_v3 zspa_cross(zspa_v3 a, zspa_v3 b);
zspa_v3 zspa_sub3(zspa_v3 a, zspa_v3 b);
double zspa_length(zspa_v3 v);
int zspa_unit(zspa_v3 v, zspa_v3 *out);

#endif
