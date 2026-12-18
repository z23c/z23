/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zassetquery/zassetquery.h"

#include <inttypes.h>
#include <stdio.h>

static uint64_t digest_word(uint64_t hash, uint64_t word)
{
    for (unsigned i = 0; i < 8; ++i) {
        hash ^= word & 255;
        hash *= 1099511628211ULL;
        word >>= 8;
    }
    return hash;
}

int main(void)
{
    const struct zaq_asset assets[] = {
        {.id=40, .kind=1, .tag_mask=3, .byte_size=16, .ref_count=2, .refs={30,10}},
        {.id=30, .byte_size=32, .ref_count=1, .refs={20}},
        {.id=50, .byte_size=128},
        {.id=10, .byte_size=64, .ref_count=1, .refs={20}},
        {.id=20, .byte_size=256, .ref_count=1, .refs={40}}
    };
    struct zaq_asset storage[5];
    struct zaq_catalog cat;
    if (!zaq_catalog_init(&cat, storage, 5)) return 1;
    for (unsigned i = 0; i < 5; ++i)
        if (!zaq_catalog_upsert(&cat, &assets[i])) return 1;

    const struct zaq_filter filter = {.kind_match=1, .required_tags=3};
    uint32_t roots[5], ids[5], n, nr;
    uint64_t bytes;
    if (!zaq_query(&cat, &filter, roots, 5, &nr)) return 1;
    if (!zaq_closure_budget(&cat, roots, nr, ids, 5, &n, &bytes)) return 1;
    uint64_t hash = 14695981039346656037ULL;
    printf("closure");
    for (uint32_t i = 0; i < n; ++i) {
        printf(" %" PRIu32, ids[i]);
        hash = digest_word(hash, ids[i]);
    }
    printf(" (%" PRIu64 " bytes)\n", bytes);
    hash = digest_word(hash, bytes);
    if (!zaq_find_orphans(&cat, roots, nr, ids, 5, &n)) return 1;
    printf("orphans");
    for (uint32_t i = 0; i < n; ++i) {
        printf(" %" PRIu32, ids[i]);
        hash = digest_word(hash, ids[i]);
    }
    printf("\nFNV-1a-64 %016" PRIx64 "\n", hash);
    return 0;
}
