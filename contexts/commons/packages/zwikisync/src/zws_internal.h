/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZWS_INTERNAL_H
#define ZWS_INTERNAL_H

#include "zwikisync/zwikisync.h"

bool zws_array_bytes(const void *ptr, size_t count, size_t size, size_t *bytes);
bool zws_alias(const void *a, size_t a_bytes, const void *b, size_t b_bytes);
bool zws_index_aliases(const struct zws_index *index, const void *ptr, size_t bytes);
bool zws_chapter_fields_valid(const struct zws_chapter *chapter);
bool zws_file_fields_valid(const struct zws_file_entry *file);
bool zws_claim_fields_valid(const struct zws_claim *claim);
const struct zws_chapter *zws_find_chapter(const struct zws_index *index,
                                           uint64_t chapter_id);
const struct zws_file_entry *zws_find_file(const struct zws_index *index,
                                           uint64_t file_id);
double zws_file_attention(const struct zws_index *index,
                          const struct zws_file_entry *file);

#endif
