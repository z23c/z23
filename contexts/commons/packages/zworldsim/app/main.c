/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include <zworldsim/zworldsim.h>
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    zws_report r;
    if (!zws_qualify_60hz(&r)) {
        fputs("World failed 60 Hz qualification\n", stderr);
        return 1;
    }
    printf("%" PRIu64 " ticks, ground=%" PRIu64 " building=%" PRIu64
           " energy=%.3f -> %.3f worst=%.3f ms audio=%016" PRIx64
           " fnv=%016" PRIx64 "\n", r.ticks, r.ground_hits, r.building_hits,
           r.initial_energy, r.final_energy, 1000*r.worst_seconds,
           r.audio_digest, r.digest);
    return 0;
}
