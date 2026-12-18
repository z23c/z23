/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcontrol/zcontrol.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>

/* Track a one-metre step with acceleration commands at 100 Hz. */
int main(void)
{
    struct zct_pid pid = {.kp=9, .ki=1, .kd=6, .derivative_hz=12, .tracking_rate=5,
                          .out_min=-3, .out_max=3, .integral_min=-1, .integral_max=1};
    struct zct_ss plant = {.n=2, .m=1, .p=1, .A={{1,.01},{0,1}},
                           .B={{.00005},{.01}}, .C={{1,0}}};
    struct zct_lpf sensor = {20,0};
    struct zct_kf k = {.n=2, .m=1, .F={{1,.01},{0,1}}, .P={{1,0},{0,1}},
                       .Q={{1e-6,0},{0,.01}}, .H={{1,0}}, .R={{.0001}}};
    uint64_t hash = UINT64_C(14695981039346656037);
    for (unsigned i = 0; i < 6000; ++i) {
        double z[4] = {}, v[4], u[4] = {}, y[4];
        if (!zct_lpf_step(&sensor, plant.x[0], .01, z) ||
            !zct_kf_predict(&k) || !zct_kf_update(&k, z, v) ||
            !zct_pid_step(&pid, 1, k.x[0], .01, u) || !zct_ss_step(&plant, u, y)) {
            fprintf(stderr, "Control step %u rejected\n", i);
            return 1;
        }
        uint64_t sample = (uint64_t)llround(y[0] * 1e6);
        for (unsigned b = 0; b < 8; ++b) {
            hash = (hash ^ (sample & 255)) * UINT64_C(1099511628211);
            sample >>= 8;
        }
    }
    printf("position %.6f m, FNV-1a-64 %016" PRIx64 "\n", plant.x[0], hash);
    return fabs(plant.x[0] - 1) >= .001;
}
