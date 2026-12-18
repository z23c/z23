/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zgeoworld/zgeoworld.h"

#include <stdio.h>

int main(void)
{
    const struct zgw_geodetic start = {51.5074, -0.1278, 0.0};
    const struct zgw_geodetic end = {40.7128, -74.0060, 0.0};
    struct zgw_geodesic route;
    struct zgw_tile key;
    if (!zgw_geodesic_inverse(start, end, &route) ||
        !zgw_tile_for_geodetic(ZGW_PLATE_CARREE, end.lat_deg, end.lon_deg, 8, &key))
        return 1;
    printf("Distance %.3f m, initial azimuth %.7f rad, final azimuth %.7f rad\n",
           route.distance_m, route.forward_azimuth_rad, route.final_azimuth_rad);
    printf("Destination tile %u/%u/%u\n", key.level, key.tx, key.ty);
    return 0;
}
