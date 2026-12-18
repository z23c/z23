/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsurfacegrip_internal.h"

/* Columns follow zsg_surface: asphalt, concrete, cobble, gravel, dirt,
 * grass, mud, sand, packed snow, ice.
 */
static const struct zsg_row k_rows[ZSG_SURFACE_COUNT] = {
    {1.05, 0.82, 0.12, 0.012, 0.00, 0.00040, 0.42, 0.96},
    {0.98, 0.76, 0.11, 0.013, 0.00, 0.00060, 0.40, 0.95},
    {0.74, 0.58, 0.14, 0.022, 0.02, 0.00400, 0.28, 0.90},
    {0.58, 0.44, 0.18, 0.040, 0.10, 0.00800, 0.18, 0.88},
    {0.50, 0.38, 0.20, 0.055, 0.16, 0.00500, 0.16, 0.88},
    {0.38, 0.28, 0.22, 0.070, 0.12, 0.00600, 0.12, 0.86},
    {0.34, 0.22, 0.24, 0.090, 0.42, 0.00200, 0.10, 0.84},
    {0.42, 0.30, 0.22, 0.130, 0.55, 0.00150, 0.08, 0.86},
    {0.28, 0.20, 0.15, 0.048, 0.10, 0.00120, 0.06, 0.90},
    {0.13, 0.08, 0.05, 0.015, 0.00, 0.00005, 0.02, 0.88}
};

static const double k_scale[ZSG_COMPOUND_COUNT][ZSG_SURFACE_COUNT] = {
    {1.00, 1.00, 0.96, 0.88, 0.85, 0.75, 0.72, 0.80, 0.82, 0.62},
    {1.12, 1.10, 0.90, 0.70, 0.62, 0.50, 0.48, 0.55, 0.58, 0.40},
    {0.84, 0.82, 1.05, 1.32, 1.28, 1.15, 1.48, 1.36, 0.92, 0.58},
    {0.76, 0.74, 0.80, 0.78, 0.74, 0.70, 0.60, 0.66, 1.58, 1.85},
    {1.30, 1.22, 0.70, 0.48, 0.42, 0.36, 0.34, 0.40, 0.28, 0.18}
};

static const double k_slip_scale[ZSG_COMPOUND_COUNT] = {
    1.00, 0.92, 1.22, 0.96, 0.84
};

static const struct zsg_therm k_therm[ZSG_COMPOUND_COUNT] = {
    {70.0, 36.0, 0.50},
    {78.0, 30.0, 0.45},
    {32.0, 48.0, 0.62},
    {-2.0, 30.0, 0.55},
    {85.0, 34.0, 0.42}
};

const struct zsg_row *zsg_row_at(int surface)
{
    return &k_rows[surface];
}

double zsg_compound_scale(int compound, int surface)
{
    return k_scale[compound][surface];
}

double zsg_slip_scale(int compound)
{
    return k_slip_scale[compound];
}

const struct zsg_therm *zsg_therm_at(int compound)
{
    return &k_therm[compound];
}
