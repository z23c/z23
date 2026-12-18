/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zdebris/zdebris.h"

#include <stdio.h>

int main(void)
{
    struct zdb_poisson2 disk = {9, {0.f, 0.f, 4.f, 4.f}, 0.5f, 12};
    struct zdb_fracture crack = {9, {0.f, 0.f, 0.f}, {0.f, 1.f, 0.f}, 3.f, 0.2f,
                                 0.5f, 2.f, 16};
    struct zdb_foliage_cfg plants = {9, 0.6f, 0.f, 10.f, 0.2f, 1.f, 0.8f, 1.4f,
                                     0.4f};
    struct zdb_site sites[3] = {
        {{0.f, 0.f, 0.f}, {0.f, 1.f, 0.f}, 2.f, 0.6f},
        {{0.2f, 0.f, 0.f}, {0.f, 1.f, 0.f}, 2.f, 0.6f},
        {{2.f, 0.f, 2.f}, {1.f, 0.1f, 0.f}, 2.f, 0.6f}};
    struct zdb_v2 points[24];
    struct zdb_rubble rocks[12];
    struct zdb_foliage leaves[3];
    uint32_t active[24], head[64], next[24];
    struct zdb_grid2 g2;
    struct zdb_grid3 g3;
    uint32_t n2 = 0, nr = 0, nf = 0;
    g2.head = head;
    g2.next = next;
    g2.cells = 64;
    g2.slot_cap = 24;
    g3.head = head;
    g3.next = next;
    g3.cells = 64;
    g3.slot_cap = 12;
    if (!zdb_poisson_disk2(&disk, points, 24, active, &g2, &n2)) return 1;
    if (!zdb_scatter_rubble(&crack, rocks, 12, &g3, &nr)) return 1;
    g2.slot_cap = 3;
    if (!zdb_place_foliage(&plants, sites, 3, leaves, 3, &g2, &nf)) return 1;
    printf("%u %u %u\n", n2, nr, nf);
    return 0;
}
