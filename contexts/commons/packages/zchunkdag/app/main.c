/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zchunkdag/zchunkdag.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    const char *names[] = {"Atmosphere", "Airframe", "Controls", "Sensors", "Circuit",
                           "Power", "Review", "M3 flight", "M5 electronics", "Z23 World"};
    struct zcd_spec world[] = {
        {ZCD_LEAF, ZCD_MATH, 800, 10, 0, 0, {0}},
        {ZCD_LEAF, ZCD_SYSTEMS, 900, 12, 0, 0, {0}},
        {ZCD_LEAF, ZCD_OPT, 700, 8, 0, 0, {0}},
        {ZCD_LEAF, ZCD_INFRA, 650, 5, 0, 0, {0}},
        {ZCD_LEAF, ZCD_SYSTEMS, 1500, 8, 0, 0, {0}},
        {ZCD_LEAF, ZCD_MATH, 900, 7, 0, 0, {0}},
        {ZCD_LEAF, ZCD_REVIEW, 300, 4, 1, 0, {0}},
        {ZCD_T3, ZCD_SYSTEMS, 0, 6, 0, 3, {0,1,2}},
        {ZCD_T3, ZCD_SYSTEMS, 0, 7, 0, 4, {3,4,5,6}},
        {ZCD_T4, ZCD_SYSTEMS, 0, 9, 0, 2, {7,8}}
    };
    const struct zcd_family models[] = {
        {1, 20, 1, 0, 80, 200}, {2, 2, 8, 5, 600, 10}, {3, 10, 1, 1, 90, 120}
    };
    struct zcd_dag dag;
    struct zcd_queue q;
    struct zcd_path path;
    world[0].dep_count = 1;
    if (zcd_plan(world, 10, &dag))
        return 1;
    world[0].dep_count = 0;
    if (!zcd_plan(world, 10, &dag))
        return 1;
    const unsigned widths[] = {7, 2, 1};
    unsigned next = 0;
    for (unsigned wave = 0; wave < 3; ++wave) {
        if (!zcd_ready_queue(&dag, &q) || q.count != widths[wave] ||
            !zcd_critical_path(&dag, 30, &path))
            return 1;
        printf("Remaining %" PRIu64 " s\n", path.remaining_s);
        for (unsigned i = 0; i < q.count; ++i) {
            unsigned id = q.ids[i];
            uint32_t family;
            uint8_t root[ZCD_ROOT] = {(uint8_t)(id + 1)};
            if (id != next++ || !zcd_route_node(&dag, id, models, 3, &family) ||
                family != (id == 6 ? 3u : 1u) || !zcd_mark_accepted(&dag, id, root))
                return 1;
            printf("  %s accepted by family %" PRIu32 "\n", names[id], family);
        }
    }
    return !zcd_critical_path(&dag, 30, &path) || path.remaining_s != 0;
}
