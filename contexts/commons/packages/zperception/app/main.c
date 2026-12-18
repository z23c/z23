/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zperception/zperception.h"

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    const zper_observer eye = {{0}, {1}, 10, 0.5235987755982989, 0.5235987755982989, 40, 1, 15};
    const zper_aabb walls[] = {
        {{5, -1, -1}, {6, 1, 1}, true}, {{8, -1, -1}, {9, 1, 1}, true},
        {{15, -1, -1}, {16, 1, 1}, true}
    };
    enum { TAG_VEHICLE = 1, TAG_HAZARD = 2 };
    const zper_stimulus world[] = {
        {7, TAG_VEHICLE, {10}, 80}, {3, TAG_HAZARD, {2}, 60}, {1, 4, {0, 2}, 55}
    };
    const float *target = world[0].pos;
    zper_match nearest[3];
    size_t count = zper_query_semantic(&eye, world, 3, NULL, 0, TAG_VEHICLE | TAG_HAZARD,
                                       10, 0, nearest, 3);
    zper_memory memory = {};
    zper_observation obs = {7, {10}, ZPER_SIGHT, 1, 0};
    if (!zper_mem_record(&memory, obs) || !zper_mem_tick(&memory, 2, 2, 0.4) ||
        !zper_mem_query(&memory, 7, &obs)) return 1;
    double confidence = obs.confidence;
    if (!zper_mem_tick(&memory, 2, 2, 0.4)) return 1;

    /* Hash canonical bytes, independent of padding and endianness. */
    const unsigned char results[] = {
        zper_can_see(&eye, target, NULL, 0), zper_can_see(&eye, world[2].pos, NULL, 0),
        zper_can_see(&eye, target, walls, 1), zper_can_see(&eye, target, walls + 2, 1),
        zper_can_hear(&eye, target, 80, NULL, 0), zper_can_hear(&eye, target, 80, walls, 2),
        (unsigned char)count, (unsigned char)nearest[0].entity_id,
        (unsigned char)nearest[1].entity_id, confidence == 0.5, (unsigned char)memory.count
    };
    const unsigned char expected[] = {1, 0, 0, 1, 1, 0, 2, 3, 7, 1, 0};
    static_assert(sizeof results == sizeof expected);
    uint64_t digest = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < sizeof results; ++i) {
        if (results[i] != expected[i]) return 1;
        digest = (digest ^ results[i]) * UINT64_C(1099511628211);
    }
    printf("zperception FNV-1a-64 %016" PRIx64 "\n", digest);
    return 0;
}
