/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZRP_INTERNAL_H
#define ZRP_INTERNAL_H

#include "zresourcepool/zresourcepool.h"

#define ZRP_MAGIC UINT32_C(0x5a525031)

static inline bool zrp_pool_valid(const struct zrp_pool *pool)
{
    return pool && pool->magic == ZRP_MAGIC;
}

bool zrp_kind_valid(enum zrp_kind kind);
bool zrp_key_valid(const struct zrp_key *key);
uint32_t zrp_key_bucket(const struct zrp_pool *pool, const struct zrp_key *key);
uint32_t zrp_find_key(const struct zrp_pool *pool, const struct zrp_key *key);
enum zrp_err zrp_lookup(const struct zrp_pool *pool, zrp_handle handle,
                        uint32_t *out_index);
zrp_handle zrp_slot_handle(const struct zrp_pool *pool, uint32_t index);

void zrp_queue_link(struct zrp_pool *pool, uint32_t index);
void zrp_queue_unlink(struct zrp_pool *pool, uint32_t index);
void zrp_reclaim_slot(struct zrp_pool *pool, uint32_t index);
enum zrp_err zrp_reference(struct zrp_pool *pool, uint32_t index, bool dedup);

#endif
