/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zheterovol/zheterovol.h"
#include <stdio.h>

static double fog(zh_vec point, const void *context)
{
    (void)context;
    return 0.2 + 0.3 * point.v[2];
}

int main(void)
{
    double bounds[] = {0.5, 0.8};
    zh_grid grid = {{1, 1, 2}, 2, bounds, fog, NULL};
    zh_ray ray = {{{0.5, 0.5, 0}}, {{0, 0, 1}}, 4};
    double sum = 0;
    for (unsigned i = 0; i < 10000; ++i) {
        zh_sample s = zh_ratio(&grid, ray, i);
        if (s.status == ZH_ERROR) return 1;
        sum += s.weight;
    }
    printf("Mean transmittance %.6f\n", sum / 10000);
    zh_path path = {.ray = ray, .throughput = {{1, 1, 1}}, .seed = 3};
    do {
        path = zh_step(&grid, path, (zh_vec){{0.9, 0.8, 0.7}}, 0.4, 3);
    } while (path.status == ZH_HIT);
    if (path.status == ZH_ERROR) return 1;
    printf("%zu bounces, RGB %.3f %.3f %.3f\n", path.depth,
           path.throughput.v[0], path.throughput.v[1], path.throughput.v[2]);
    return 0;
}
