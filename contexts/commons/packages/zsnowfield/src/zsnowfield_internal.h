/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZSNOWFIELD_INTERNAL_H
#define ZSNOWFIELD_INTERNAL_H

#include "zsnowfield/zsnowfield.h"

double zsnf_clamp(double v, double lo, double hi);
bool zsnf_finite_in(double v, double lo, double hi);
bool zsnf_field_valid(const struct zsnf_field *field);
double zsnf_cell_area(const struct zsnf_field *field);
void zsnf_refresh_cell_flags(const struct zsnf_field *field, struct zsnf_cell *cell);

#endif
