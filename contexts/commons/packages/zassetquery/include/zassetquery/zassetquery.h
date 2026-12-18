/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZASSETQUERY_H
#define ZASSETQUERY_H

#include <stdint.h>

/* Asset metadata, filtering and dependency traversal.
 * Keep storage alive and modify entries only through upsert.
 * Use disjoint inputs and outputs. Failure clears all supplied result buffers,
 * counts and totals. A null result array is permitted for zero capacity.
 * Results are ascending. */

struct zaq_asset {
    uint32_t id;
    uint32_t kind;
    uint64_t content_hash;
    uint64_t tag_mask;
    uint64_t byte_size;
    uint32_t ref_count;
    uint32_t refs[8];
};

struct zaq_catalog {
    struct zaq_asset *entries;
    uint32_t count;
    uint32_t cap;
};

struct zaq_filter {
    uint32_t kind_match; /* 0 = any */
    uint64_t required_tags;
    uint64_t forbidden_tags;
    uint64_t min_bytes;
    uint64_t max_bytes; /* 0 = unbounded */
};

bool zaq_catalog_init(struct zaq_catalog *cat, struct zaq_asset *storage, uint32_t cap);
bool zaq_catalog_upsert(struct zaq_catalog *cat, const struct zaq_asset *asset);

bool zaq_query(const struct zaq_catalog *cat, const struct zaq_filter *filter,
               uint32_t *out_ids, uint32_t out_cap, uint32_t *out_count);
bool zaq_reverse_refs(const struct zaq_catalog *cat, uint32_t target_id,
                      uint32_t *out_referrers, uint32_t out_cap, uint32_t *out_count);
bool zaq_closure_budget(const struct zaq_catalog *cat, const uint32_t *root_ids,
                        uint32_t root_count, uint32_t *out_ids, uint32_t out_cap,
                        uint32_t *out_count, uint64_t *out_total_bytes);
/* Supply cat->count slots for the traversal and its complement. */
bool zaq_find_orphans(const struct zaq_catalog *cat, const uint32_t *root_ids,
                      uint32_t root_count, uint32_t *out_orphans, uint32_t out_cap,
                      uint32_t *out_count);

#endif
