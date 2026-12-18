/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "../tests/scenario.h"

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    ztr_trip trip;
    uint64_t digest;
    if (!ztr_city_demo(&digest, &trip)) {
        fputs("Transit simulation failed\n", stderr);
        return 1;
    }
    printf("Residential to Airport via Central Station\n"
           "Bus %.0f to %.0f s, rail %.0f to %.0f s, total %.0f s\n"
           "Run digest %016" PRIx64 "\n",
           trip.legs[0].board_s, trip.legs[0].arrive_s, trip.legs[1].board_s,
           trip.legs[1].arrive_s, trip.total_time_s, digest);
    return 0;
}
