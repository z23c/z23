/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zws_internal.h"

static bool zws_lines_overlap(uint32_t start_a, uint32_t end_a,
                              uint32_t start_b, uint32_t end_b)
{
    return start_a <= end_b && start_b <= end_a;
}

static bool zws_edits_valid(const struct zws_edit_range *edits, size_t edit_count,
                            uint32_t old_line_count)
{
    for (size_t i = 0; i < edit_count; ++i) {
        if (!edits[i].edit_start || edits[i].edit_start > edits[i].edit_end ||
            edits[i].edit_end > old_line_count)
            return false;
        for (size_t j = i + 1; j < edit_count; ++j) {
            if (zws_lines_overlap(edits[i].edit_start, edits[i].edit_end,
                                  edits[j].edit_start, edits[j].edit_end))
                return false;
        }
    }
    return true;
}

static bool zws_add_delta(int64_t *total, int32_t delta)
{
    if ((delta > 0 && *total > INT64_MAX - delta) ||
        (delta < 0 && *total < INT64_MIN - delta))
        return false;
    *total += delta;
    return true;
}

static bool zws_shift_anchor(int64_t *start, int64_t *end, int64_t delta)
{
    if (delta > INT64_MAX - *end || delta < 1 - *start)
        return false;
    *start += delta;
    *end += delta;
    return *end <= UINT32_MAX;
}

static struct zws_claim zws_reconciled_claim(const struct zws_claim *claim,
                                             const struct zws_edit_range *edits,
                                             size_t edit_count, uint32_t new_line_count)
{
    struct zws_claim next = *claim;
    int64_t delta = 0;
    bool overlaps = false;
    for (size_t i = 0; i < edit_count; ++i) {
        if (zws_lines_overlap(claim->line_start, claim->line_end,
                              edits[i].edit_start, edits[i].edit_end)) {
            overlaps = true;
            continue;
        }
        if (claim->line_start > edits[i].edit_end &&
            !zws_add_delta(&delta, edits[i].line_delta)) {
            next.status = ZWS_CLAIM_BROKEN;
            return next;
        }
    }
    int64_t start = claim->line_start;
    int64_t end = claim->line_end;
    if (!zws_shift_anchor(&start, &end, delta)) {
        next.status = ZWS_CLAIM_BROKEN;
        return next;
    }
    next.line_start = (uint32_t)start;
    next.line_end = (uint32_t)end;
    if (next.line_end > new_line_count)
        next.status = ZWS_CLAIM_BROKEN;
    else if (overlaps && next.status != ZWS_CLAIM_BROKEN)
        next.status = ZWS_CLAIM_STALE;
    return next;
}

bool zws_reconcile_file(struct zws_index *index, uint64_t file_id,
                        uint64_t new_content_digest, uint32_t new_line_count,
                        const struct zws_edit_range *edits, size_t edit_count)
{
    if (!zws_index_validate(index))
        return false;
    const struct zws_file_entry *found = zws_find_file(index, file_id);
    size_t edit_bytes;
    if (!found || !zws_array_bytes(edits, edit_count, sizeof *edits, &edit_bytes) ||
        zws_index_aliases(index, edits, edit_bytes) ||
        !zws_edits_valid(edits, edit_count, found->alive_lines))
        return false;
    for (size_t i = 0; i < index->claim_count; ++i) {
        if (index->claims[i].file_id == file_id)
            index->claims[i] = zws_reconciled_claim(&index->claims[i], edits,
                                                    edit_count, new_line_count);
    }
    struct zws_file_entry *file = index->files + (found - index->files);
    file->alive_lines = new_line_count;
    file->content_digest = new_content_digest;
    return true;
}
