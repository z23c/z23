/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zchunkcache/zchunkcache.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static uint64_t digest(uint64_t hash, const uint8_t *bytes, size_t n)
{
    for (size_t i = 0; i < n; ++i)
        hash = (hash ^ bytes[i]) * UINT64_C(1099511628211);
    return hash;
}

static int selftest(void)
{
    struct zcc_cache c;
    struct zcc_slot slots[8];
    uint8_t slab[128];
    if (zcc_init(&c, slab, sizeof slab, slots, 8, 16) != ZCC_OK)
        return 1;
    uint64_t hash = UINT64_C(14695981039346656037);
    for (uint8_t i = 1; i <= 16; ++i) {
        zcc_id id = {i};
        uint8_t payload[16];
        memset(payload, i, sizeof payload);
        if (zcc_put(&c, id, payload, i <= 8 ? 16 : 4, i, i <= 2, i <= 8) != ZCC_OK)
            return 1;
        hash = digest(hash, slab, sizeof slab);
    }
    const zcc_id ids[] = {{1}, {2}, {9}, {16}, {9}};
    zcc_id queue[1];
    struct zcc_plan plan;
    if (zcc_plan_prefetch(&c, ids, 5, queue, 1, &plan) != ZCC_OK ||
        plan.hits != 3 || plan.bytes_saved != 36 || plan.missing != 1 ||
        memcmp(queue[0], ids[2], sizeof(zcc_id)))
        return 1;
    hash = digest(hash, queue[0], sizeof(zcc_id));
    if (zcc_flush_private(&c) != ZCC_OK || memcmp(slab, (uint8_t[32]){0}, 32))
        return 1;
    hash = digest(hash, slab, sizeof slab);
    if (hash != UINT64_C(0xaeae03f7c96e63e0))
        return 1;
    printf("zchunkcache FNV-1a-64 %016" PRIx64 "\n", hash);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 1 || (argc == 2 && !strcmp(argv[1], "selftest")))
        return selftest();
    fprintf(stderr, "usage: zchunkcache selftest\n");
    return 2;
}
