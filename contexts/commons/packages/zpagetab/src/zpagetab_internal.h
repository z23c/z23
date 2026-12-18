/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZPAGETAB_INTERNAL_H
#define ZPAGETAB_INTERNAL_H

#include "zpagetab/zpagetab.h"

/* Index reported when no entry or frame exists. */
#define ZPT_NONE SIZE_MAX

/* FNV-1a-64 mixing of a byte range and of a little-endian uint64_t. */
uint64_t zpti_hash_bytes(uint64_t hash, const void *bytes, size_t count);
uint64_t zpti_hash_u64(uint64_t hash, uint64_t value);

/* Entry index for a page, or ZPT_NONE for a null table or an unknown page. */
size_t zpti_index(const struct zpt_table *table, uint32_t resource_id,
                  uint32_t page_index);
struct zpt_pte *zpti_entry(struct zpt_table *table, uint32_t resource_id,
                           uint32_t page_index);
/* Resolves a token to its entry and frame: ZPT_OK, ZPT_INVALID for an
 * unknown page, or ZPT_STALE when the entry no longer holds the token. */
enum zpt_status zpti_resolve(const struct zpt_table *table, struct zpt_token token,
                             struct zpt_pte **out_entry, size_t *out_frame);
/* False when out is null or, for a live table, overlaps its storage. */
bool zpti_out_ok(const struct zpt_table *table, const void *out, size_t bytes);
/* True once zpt_init succeeded; a cleared table rejects every call. */
bool zpti_live(const struct zpt_table *table);

/* Frame pool. */
size_t zpti_free_frame(const struct zpt_table *table);
size_t zpti_alloc_frame(struct zpt_table *table);
size_t zpti_victim(const struct zpt_table *table);
void zpti_touch(struct zpt_table *table, size_t frame);
/* Returns a used frame to the pool and unmaps its entry. */
void zpti_release(struct zpt_table *table, size_t frame);
/* Gives a free frame to an UNMAPPED or REQUESTED entry and issues its token. */
void zpti_take(struct zpt_table *table, struct zpt_pte *entry, uint32_t resource_id,
               uint32_t page_index, size_t frame, uint64_t bytes,
               struct zpt_token *out);

/* Removes a page's queued request, preserving the order of the others. */
void zpti_queue_remove(struct zpt_table *table, uint32_t resource_id,
                       uint32_t page_index);

#endif
