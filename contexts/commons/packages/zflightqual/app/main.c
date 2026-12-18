/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zflightqual/zflightqual.h"

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    static const char *const names[] = {"cruise", "climb", "gust", "stall"};
    struct zfq_report r;
    if (!zfq_qualify_all(&r)) {
        fputs("Flight simulation failed\n", stderr);
        return 2;
    }
    for (int i = 0; i < 4; ++i) {
        const struct zfq_metrics *m = &r.missions[i];
        printf("%s %s peak error %.4f m, settled %.2f s, minimum speed %.3f m/s, "
               "digest %016" PRIx64 "\n", names[i], m->passed ? "PASS" : "FAIL",
               m->max_alt_err_m, m->settling_s, m->min_airspeed_mps, m->digest);
    }
    const struct zfq_metrics *g = &r.missions[ZFQ_GUST - 1];
    printf("Gust recovery %.4f m, fixed trim %.4f m\n", g->gust_recovery_m,
           g->open_loop_err_m);
    printf("FNV-1a-64 %016" PRIx64 "\n", r.digest);
    struct zfq_route_cfg route;
    struct zfq_route_report flight;
    zfq_default_mountain_route(&route);
    if (!zfq_run_airport_to_airport(&route, &flight)) {
        fputs("Airport route simulation failed\n", stderr);
        return 2;
    }
    printf("Airport route %s, faults 0x%x, %u states, %.2f s, digest %016" PRIx64 "\n",
           flight.passed ? "PASS" : "FAIL", flight.faults, flight.phase_count,
           flight.duration_s, flight.digest);
    printf("Takeoff %.1f m, ridge clearance %.1f m, touchdown sink %.2f m/s, "
           "rollout %.1f m, fuel remaining %.3f kg\n",
           flight.takeoff_roll_m, flight.min_terrain_clearance_m, flight.touchdown_sink_mps,
           flight.landing_roll_m, flight.fuel_remaining_kg);
    return r.passed && flight.passed ? 0 : 1;
}
