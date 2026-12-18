#ifndef ZSHW_INTERNAL_H
#define ZSHW_INTERNAL_H
#include "zshallow/zshallow.h"
#include <math.h>

bool zshw_valid_cell(zshw_cell q);
bool zshw_inside(const zshw_grid *g, double x, double z);
bool zshw_interpolate(const zshw_grid *g, double x, double z, zshw_surface *out,
                      double *bed);
#endif
