/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSKYLUT_H
#define ZSKYLUT_H

#include <stdbool.h>
#include <stddef.h>

enum { ZSKY_TW = 129, ZSKY_TH = 65, ZSKY_MW = 33, ZSKY_MH = 17 };
typedef struct { double rgb[3]; } zsky_color;
typedef struct { zsky_color t[ZSKY_TH][ZSKY_TW]; } zsky_trans;
typedef struct { zsky_color psi, f; } zsky_factor;
typedef struct { zsky_factor ms[ZSKY_MH][ZSKY_MW]; } zsky_multi;
typedef struct { zsky_color light, trans; } zsky_pixel;
typedef struct {
    double altitude_km, sun_cos;
    size_t width, height;
} zsky_view;

bool zsky_transmittance(zsky_trans *out);
bool zsky_sample(const zsky_trans *table, double altitude_km, double mu,
                 zsky_color *out);
bool zsky_scattering(const zsky_trans *table, zsky_multi *out);
bool zsky_panorama(const zsky_trans *table, const zsky_multi *multi,
                   zsky_view view, zsky_pixel *out, size_t capacity);
bool zsky_aerial(const zsky_trans *table, const zsky_multi *multi,
                 zsky_view view, double far_km, size_t depth,
                 zsky_pixel *out, size_t capacity);

#endif
