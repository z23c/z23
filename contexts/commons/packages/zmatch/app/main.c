/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zmatch/zmatch.h"

#include <inttypes.h>
#include <stdio.h>

static uint64_t mix(uint64_t hash, uint32_t value)
{
    for (unsigned i = 0; i < 4; ++i) {
        hash ^= value & 255u;
        hash *= UINT64_C(1099511628211);
        value >>= 8;
    }
    return hash;
}

int main(void)
{
    const struct zmt_cfg cfg = {2, 3, 10, 5, 100, 60};
    struct zmt_ticket storage[4];
    struct zmt_queue q;
    struct zmt_match m;
    bool found;
    const uint32_t ratings[] = {1500, 1540, 1520, 1500};
    if (!zmt_queue_init(&q, &cfg, storage, 4))
        return 1;
    for (uint32_t i = 0; i < 4; ++i) {
        struct zmt_ticket t = {i + 1, ratings[i], i % 2 ? 1u : 2u, 3, 60, 0, {95, 32}};
        if (!zmt_queue_enqueue(&q, &t))
            return 1;
    }
    if (!zmt_queue_matchmake(&q, 5, &m, &found) || found ||
        !zmt_queue_matchmake(&q, 6, &m, &found) || !found)
        return 1;
    printf("At 6 s, region %" PRIu32 ", peak RTT %" PRIu32 " ms, "
           "spread %" PRIu32 ", team delta %" PRIu32 "\n",
           m.region_idx, m.max_pair_rtt_ms, m.mmr_spread, m.team_mmr_delta);
    uint64_t hash = mix(UINT64_C(14695981039346656037), m.region_idx);
    hash = mix(hash, m.max_pair_rtt_ms);
    hash = mix(hash, m.mmr_spread);
    hash = mix(hash, m.team_mmr_delta);
    hash = mix(hash, m.ticket_count);
    for (uint32_t i = 0; i < m.ticket_count; ++i) {
        printf("Ticket %" PRIu32 " joins team %u\n", m.ticket_ids[i],
               (unsigned)m.team_assignments[i]);
        hash = mix(mix(hash, m.ticket_ids[i]), m.team_assignments[i]);
    }
    if (hash != UINT64_C(0xad43a9e3d7cce7ac))
        return 1;
    printf("FNV-1a-64 %016" PRIx64 "\n", hash);
    return 0;
}
