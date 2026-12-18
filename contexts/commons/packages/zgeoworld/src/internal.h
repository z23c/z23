/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZGW_INTERNAL_H
#define ZGW_INTERNAL_H

#include "zgeoworld/zgeoworld.h"

#include <math.h>

#define ZGW_PI 3.1415926535897932384626433832795
#define ZGW_RAD (ZGW_PI / 180.0)
#define ZGW_A 6378137.0
#define ZGW_F (1.0 / 298.257223563)
#define ZGW_B (ZGW_A * (1.0 - ZGW_F))
#define ZGW_E2 (ZGW_F * (2.0 - ZGW_F))

static inline bool zgw_valid_geodetic(struct zgw_geodetic p)
{
    return fabs(p.lat_deg) <= 90.0 && fabs(p.lon_deg) <= 180.0 && isfinite(p.alt_m);
}

#endif
