/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZDIFFRACT_H
#define ZDIFFRACT_H

#include <stddef.h>

typedef struct { double re, im; } zd_field;
typedef enum { ZD_SOFT, ZD_RIGID } zd_face;
typedef enum { ZD_MAEKAWA, ZD_KURZE_ANDERSON } zd_model;

bool zd_fresnel(double x, double *c, double *s);
bool zd_knife(double v, zd_field *field, double *intensity);
bool zd_transition(double x, zd_field *field);
bool zd_wedge(double exterior, double incident, double observer,
              double k, double distance, zd_face face, zd_field *coefficient);
bool zd_barrier(const double *detours, size_t edges, double speed,
                const double *hz, size_t bands, zd_model model, double *db);
bool zd_slits(double offset, double width, double spacing, double wavelength,
              double distance, double *intensity);
bool zd_far_slits(double sine, double width, double spacing, double wavelength,
                  double *intensity);

#endif
