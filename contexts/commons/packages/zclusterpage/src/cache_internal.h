/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCP_CACHE_INTERNAL_H
#define ZCP_CACHE_INTERNAL_H

#include "page_internal.h"

#define ZCP_NO_SLOT SIZE_MAX

size_t zcp_find(const struct zcp_cache *cache, uint64_t id, size_t count);
enum zgs_status zcp_lookup(const struct zcp_cache *cache, uint64_t id, size_t *i);
bool zcp_cache_overlap(const struct zcp_cache *cache, const void *p, size_t bytes);
bool zcp_ready(const struct zcp_cache *cache, size_t i);
void zcp_child_change(struct zcp_cache *cache, size_t child, bool add, bool planning);
void zcp_remove(struct zcp_cache *cache, size_t i);
void zcp_ratio(struct zcp_cache *cache);

#endif
