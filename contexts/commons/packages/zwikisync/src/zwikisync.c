/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zws_internal.h"

#include <stdint.h>

bool zws_array_bytes(const void *ptr, size_t count, size_t size, size_t *bytes)
{
    if (!bytes || !size || (count && !ptr) || count > SIZE_MAX / size)
        return false;
    size_t amount = count * size;
    if (amount && (uintptr_t)ptr > UINTPTR_MAX - amount)
        return false;
    *bytes = amount;
    return true;
}

bool zws_alias(const void *a, size_t a_bytes, const void *b, size_t b_bytes)
{
    if (!a_bytes || !b_bytes)
        return false;
    if (!a || !b)
        return true;
    uintptr_t a_start = (uintptr_t)a;
    uintptr_t b_start = (uintptr_t)b;
    if (a_start > UINTPTR_MAX - a_bytes || b_start > UINTPTR_MAX - b_bytes)
        return true;
    return a_start < b_start + b_bytes && b_start < a_start + a_bytes;
}

bool zws_index_aliases(const struct zws_index *index, const void *ptr, size_t bytes)
{
    return zws_alias(ptr, bytes, index, sizeof *index) ||
           zws_alias(ptr, bytes, index->chapters,
                     index->chapter_capacity * sizeof *index->chapters) ||
           zws_alias(ptr, bytes, index->files,
                     index->file_capacity * sizeof *index->files) ||
           zws_alias(ptr, bytes, index->claims,
                     index->claim_capacity * sizeof *index->claims);
}

bool zws_index_init(struct zws_index *index,
                    struct zws_chapter *chapters, size_t chapter_capacity,
                    struct zws_file_entry *files, size_t file_capacity,
                    struct zws_claim *claims, size_t claim_capacity)
{
    size_t chapter_bytes, file_bytes, claim_bytes;
    if (!index)
        return false;
    if (!zws_array_bytes(chapters, chapter_capacity, sizeof *chapters, &chapter_bytes) ||
        !zws_array_bytes(files, file_capacity, sizeof *files, &file_bytes) ||
        !zws_array_bytes(claims, claim_capacity, sizeof *claims, &claim_bytes))
        return false;
    if (zws_alias(index, sizeof *index, chapters, chapter_bytes) ||
        zws_alias(index, sizeof *index, files, file_bytes) ||
        zws_alias(index, sizeof *index, claims, claim_bytes) ||
        zws_alias(chapters, chapter_bytes, files, file_bytes) ||
        zws_alias(chapters, chapter_bytes, claims, claim_bytes) ||
        zws_alias(files, file_bytes, claims, claim_bytes))
        return false;
    *index = (struct zws_index){
        .chapters = chapters, .chapter_capacity = chapter_capacity,
        .files = files, .file_capacity = file_capacity,
        .claims = claims, .claim_capacity = claim_capacity
    };
    return true;
}
