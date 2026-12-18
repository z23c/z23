/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zcitydistrict/zcitydistrict.h"
#include <stdio.h>

static double grade(double x, double z, void *context)
{
    (void)x;
    (void)z;
    (void)context;
    return 0.0;
}

int main(void)
{
    const char *zones[] = {"Downtown", "Commercial", "Residential", "Industrial", "Park"};
    const char *levels[] = {"Interiors", "Exteriors", "Skyline", "Unloaded"};
    zcd_stream_district catalog[5] = {0};
    zcd_parcel parcels[128];
    for (unsigned i = 0; i < 5; ++i) {
        double x = i * 256.0;
        enum zcontract_err err = zcd_generate_district(23, i, (zcd_bounds){x, 0, x + 256, 256},
                                                       (zcd_zone)i, grade, NULL, parcels, 128,
                                                       &catalog[i].district);
        if (err != ZCONTRACT_OK) {
            fprintf(stderr, "%s district generation failed (%d)\n", zones[i], err);
            return 1;
        }
        catalog[i].previous = ZCD_UNLOADED;
    }
    zcd_residency rows[5];
    zcd_stream_summary sum;
    if (zcd_plan_streaming(catalog, 5, (struct zcontract_vec3d){128, 0, 128},
                           (zcd_stream_limits){160, 380, 820, 4}, rows, 5, &sum) != ZCONTRACT_OK) {
        fputs("District streaming plan failed\n", stderr);
        return 1;
    }
    for (unsigned i = 0; i < 5; ++i) {
        const zcd_district *district = &catalog[i].district;
        printf("%-12s %-9s %3zu parcels %3zu buildings %5.1f m mean height\n",
               zones[i], levels[rows[i].lod], district->parcel_count, district->building_count,
               district->mean_building_height_m);
    }
    printf("Resident total %zu districts, %zu parcels, %zu buildings, %zu skyline impostors\n",
           sum.resident_districts, sum.resident_parcels, sum.resident_buildings, sum.resident_impostors);
    return 0;
}
