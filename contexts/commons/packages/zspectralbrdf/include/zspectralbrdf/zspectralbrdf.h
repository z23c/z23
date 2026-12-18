/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSPECTRALBRDF_H
#define ZSPECTRALBRDF_H

#include <stddef.h>

enum { ZSB_COUNT = 401, ZSB_LANES = 4 };
typedef struct { double x, y, z; } zsb_vec;
typedef struct { double a, b, c; } zsb_curve;
typedef struct { double nm[4], weight[4]; } zsb_packet;

bool zsb_observer(double nm, zsb_vec *xyz);
double zsb_d65(double nm);
double zsb_planck(double nm, double kelvin);
bool zsb_xyz(const double *power, size_t count, zsb_vec *xyz);
zsb_vec zsb_srgb(zsb_vec xyz);
zsb_vec zsb_rec2020(zsb_vec xyz);
bool zsb_fit(zsb_vec rgb, zsb_curve *curve);
double zsb_eval(zsb_curve curve, double nm);
bool zsb_hero(double u, const double pdf[4], zsb_packet *packet);
bool zsb_estimate(const zsb_packet *packet, const double power[4], zsb_vec *xyz);

#endif
