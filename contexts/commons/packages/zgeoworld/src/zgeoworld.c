/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include "zskyframe/zskyframe.h"

bool zgw_geodetic_to_ecef(struct zgw_geodetic point, struct zcontract_vec3d *out)
{
    if (!out || !zgw_valid_geodetic(point))
        return false;
    struct zsf_geodetic radians = {point.lat_deg * ZGW_RAD, point.lon_deg * ZGW_RAD,
                                   point.alt_m};
    return zsf_geodetic_to_ecef(radians, out);
}

bool zgw_ecef_to_geodetic(struct zcontract_vec3d point, struct zgw_geodetic *out)
{
    struct zsf_geodetic radians;
    if (!out || !isfinite(point.x) || !isfinite(point.y) || !isfinite(point.z) ||
        !zsf_ecef_to_geodetic(point, &radians))
        return false;
    *out = (struct zgw_geodetic){radians.latitude_rad / ZGW_RAD,
                                radians.longitude_rad / ZGW_RAD, radians.height_m};
    return true;
}
