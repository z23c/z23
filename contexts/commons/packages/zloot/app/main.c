/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zloot/zloot.h"

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    const struct zlt_entry table[] = {
        {1, 5, 1, 3, false}, {2, 3, 2, 4, false}, {3, 2, 1, 1, true}
    };
    uint64_t seed = 276;
    unsigned hits[3] = {0};
    uint64_t hash = UINT64_C(14695981039346656037);
    struct zlt_drop drop;
    for (unsigned i = 0; i < 10000; ++i) {
        if (!zlt_roll_table(table, 3, &seed, NULL, &drop))
            return 1;
        ++hits[drop.item_id - 1];
        hash = (hash ^ drop.item_id) * UINT64_C(1099511628211);
        hash = (hash ^ drop.qty) * UINT64_C(1099511628211);
    }
    printf("10000 rolls (expected 5000/3000/2000): %u/%u/%u  FNV-1a-64 %016" PRIx64 "\n",
           hits[0], hits[1], hits[2], hash);

    struct zlt_pity_state pity = {.hard_pity_threshold = 4};
    for (unsigned i = 1; i <= 4; ++i) {
        if (!zlt_roll_table(table, 3, &seed, &pity, &drop))
            return 1;
        printf("Roll %u: item %" PRIu32 " x%" PRIu32 "%s\n", i, drop.item_id,
               drop.qty, drop.pity_triggered ? " (hard pity)" : "");
    }
    struct zlt_bag bag;
    uint32_t items[] = {1, 2, 3};
    if (!zlt_bag_init(&bag, items, 3, seed) || !zlt_bag_refill_shuffle(&bag, items, 3))
        return 1;
    uint32_t id;
    printf("Bag:");
    while (zlt_bag_draw(&bag, &id))
        printf(" %" PRIu32, id);
    puts("");
    return 0;
}
