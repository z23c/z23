/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zws_internal.h"

#include <math.h>
#include <string.h>

static bool zws_probability(double value)
{
    return isfinite(value) && value >= 0.0 && value <= 1.0;
}

bool zws_chapter_fields_valid(const struct zws_chapter *chapter)
{
    return chapter && chapter->chapter_id && chapter->target_loc &&
           memchr(chapter->name, '\0', sizeof chapter->name);
}

bool zws_file_fields_valid(const struct zws_file_entry *file)
{
    if (!file || !file->file_id || !file->chapter_id ||
        !memchr(file->path, '\0', sizeof file->path))
        return false;
    if (!zws_probability(file->survival_30d) ||
        !zws_probability(file->market_risk_prob))
        return false;
    if (!isfinite(file->mean_churn) || file->mean_churn < 0.0)
        return false;
    return isfinite(file->fixup_density) && file->fixup_density >= 0.0;
}

bool zws_claim_fields_valid(const struct zws_claim *claim)
{
    if (!claim || !claim->claim_id || !claim->file_id || !claim->line_start ||
        claim->line_start > claim->line_end)
        return false;
    if ((unsigned)claim->status > (unsigned)ZWS_CLAIM_BROKEN)
        return false;
    return memchr(claim->summary, '\0', sizeof claim->summary);
}

const struct zws_chapter *zws_find_chapter(const struct zws_index *index,
                                           uint64_t chapter_id)
{
    for (size_t i = 0; i < index->chapter_count; ++i) {
        if (index->chapters[i].chapter_id == chapter_id)
            return &index->chapters[i];
    }
    return NULL;
}

const struct zws_file_entry *zws_find_file(const struct zws_index *index,
                                           uint64_t file_id)
{
    for (size_t i = 0; i < index->file_count; ++i) {
        if (index->files[i].file_id == file_id)
            return &index->files[i];
    }
    return NULL;
}

static bool zws_shape_disjoint(const struct zws_index *index, size_t chapter_bytes,
                               size_t file_bytes, size_t claim_bytes)
{
    return !zws_alias(index, sizeof *index, index->chapters, chapter_bytes) &&
           !zws_alias(index, sizeof *index, index->files, file_bytes) &&
           !zws_alias(index, sizeof *index, index->claims, claim_bytes) &&
           !zws_alias(index->chapters, chapter_bytes, index->files, file_bytes) &&
           !zws_alias(index->chapters, chapter_bytes, index->claims, claim_bytes) &&
           !zws_alias(index->files, file_bytes, index->claims, claim_bytes);
}

static bool zws_shape_valid(const struct zws_index *index)
{
    size_t chapter_bytes, file_bytes, claim_bytes;
    if (index->chapter_count > index->chapter_capacity ||
        index->file_count > index->file_capacity ||
        index->claim_count > index->claim_capacity)
        return false;
    if (!zws_array_bytes(index->chapters, index->chapter_capacity,
                         sizeof *index->chapters, &chapter_bytes) ||
        !zws_array_bytes(index->files, index->file_capacity,
                         sizeof *index->files, &file_bytes) ||
        !zws_array_bytes(index->claims, index->claim_capacity,
                         sizeof *index->claims, &claim_bytes))
        return false;
    return zws_shape_disjoint(index, chapter_bytes, file_bytes, claim_bytes);
}

static bool zws_chapters_valid(const struct zws_index *index)
{
    for (size_t i = 0; i < index->chapter_count; ++i) {
        if (!zws_chapter_fields_valid(&index->chapters[i]))
            return false;
        for (size_t j = i + 1; j < index->chapter_count; ++j) {
            if (index->chapters[i].chapter_id == index->chapters[j].chapter_id)
                return false;
        }
    }
    return true;
}

static bool zws_files_valid(const struct zws_index *index)
{
    for (size_t i = 0; i < index->file_count; ++i) {
        if (!zws_file_fields_valid(&index->files[i]) ||
            !zws_find_chapter(index, index->files[i].chapter_id))
            return false;
        for (size_t j = i + 1; j < index->file_count; ++j) {
            if (index->files[i].file_id == index->files[j].file_id)
                return false;
        }
    }
    return true;
}

static bool zws_claims_valid(const struct zws_index *index)
{
    for (size_t i = 0; i < index->claim_count; ++i) {
        if (!zws_claim_fields_valid(&index->claims[i]) ||
            !zws_find_file(index, index->claims[i].file_id))
            return false;
        for (size_t j = i + 1; j < index->claim_count; ++j) {
            if (index->claims[i].claim_id == index->claims[j].claim_id)
                return false;
        }
    }
    return true;
}

bool zws_index_validate(const struct zws_index *index)
{
    return index && zws_shape_valid(index) && zws_chapters_valid(index) &&
           zws_files_valid(index) && zws_claims_valid(index);
}

bool zws_add_chapter(struct zws_index *index, const struct zws_chapter *chapter)
{
    if (!zws_index_validate(index) || !chapter ||
        zws_index_aliases(index, chapter, sizeof *chapter))
        return false;
    if (index->chapter_count == index->chapter_capacity ||
        !zws_chapter_fields_valid(chapter) ||
        zws_find_chapter(index, chapter->chapter_id))
        return false;
    index->chapters[index->chapter_count++] = *chapter;
    return true;
}

bool zws_add_file(struct zws_index *index, const struct zws_file_entry *file)
{
    if (!zws_index_validate(index) || !file ||
        zws_index_aliases(index, file, sizeof *file))
        return false;
    if (index->file_count == index->file_capacity || !zws_file_fields_valid(file) ||
        zws_find_file(index, file->file_id) || !zws_find_chapter(index, file->chapter_id))
        return false;
    index->files[index->file_count++] = *file;
    return true;
}

bool zws_add_claim(struct zws_index *index, const struct zws_claim *claim)
{
    if (!zws_index_validate(index) || !claim ||
        zws_index_aliases(index, claim, sizeof *claim))
        return false;
    if (index->claim_count == index->claim_capacity || !zws_claim_fields_valid(claim) ||
        !zws_find_file(index, claim->file_id))
        return false;
    for (size_t i = 0; i < index->claim_count; ++i) {
        if (index->claims[i].claim_id == claim->claim_id)
            return false;
    }
    index->claims[index->claim_count++] = *claim;
    return true;
}
