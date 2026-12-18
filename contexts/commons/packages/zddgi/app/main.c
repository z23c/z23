/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zddgi/zddgi.h"
#include <math.h>
#include <stdio.h>
#include <time.h>
int main(void)
{
    zddgi_probe cell[8] = {0};
    zddgi_ray rays[128];
    for (int i = 0; i < 128; i++) {
        float z = 1 - (i + 0.5f) / 64, r = sqrtf(1 - z * z), a = i * 2.39996323f;
        rays[i] = (zddgi_ray){{r * cosf(a), r * sinf(a), z}, {1 + z, 1, 1 - z}, 10, false};
    }
    clock_t start = clock();
    for (int j = 0; j < 100; j++)
        for (int i = 0; i < 8; i++)
            if (!zddgi_update(cell + i, rays, 128, 1, 0.95f))
                return 1;
    clock_t end = clock();
    double sum = 0;
    for (int i = 0; i < 100000; i++) {
        zddgi_vec p = {(i % 1000) * 0.001f, 0.5f, 0.5f};
        sum += zddgi_sample(cell, p, (zddgi_vec){0, 0, 1}, 1).x;
    }
    printf("800 probe updates (128 rays) %.3f ms, 100000 samples %.3f ms, mean red %.5f\n",
           1000.0 * (end - start) / CLOCKS_PER_SEC, 1000.0 * (clock() - end) / CLOCKS_PER_SEC,
           sum / 100000);
    return fabs(sum / 100000 - 5.2) > 0.2;
}
