/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zws_internal.h"

#include <math.h>

double zws_file_attention(const struct zws_index *index,
                          const struct zws_file_entry *file)
{
    size_t total = 0, stale = 0;
    for (size_t i = 0; i < index->claim_count; ++i) {
        if (index->claims[i].file_id != file->file_id)
            continue;
        ++total;
        if (index->claims[i].status == ZWS_CLAIM_STALE)
            ++stale;
    }
    double stale_ratio = total ? (double)stale / (double)total : 0.0;
    double fixup = file->fixup_density >= 0.25 ? 1.0 : file->fixup_density * 4.0;
    return 0.45 * file->market_risk_prob +
           0.30 * (1.0 - file->survival_30d) + 0.15 * fixup + 0.10 * stale_ratio;
}

static char zws_health_grade(double score)
{
    if (score >= 0.90)
        return 'A';
    if (score >= 0.75)
        return 'B';
    if (score >= 0.60)
        return 'C';
    if (score >= 0.40)
        return 'D';
    return 'F';
}

static void zws_rollup_claims(const struct zws_index *index, uint64_t chapter_id,
                              size_t *stale, size_t *broken, size_t *total)
{
    for (size_t i = 0; i < index->claim_count; ++i) {
        const struct zws_file_entry *file = zws_find_file(index, index->claims[i].file_id);
        if (!file || file->chapter_id != chapter_id)
            continue;
        ++*total;
        if (index->claims[i].status == ZWS_CLAIM_STALE)
            ++*stale;
        if (index->claims[i].status == ZWS_CLAIM_BROKEN)
            ++*broken;
    }
}

bool zws_chapter_rollup(const struct zws_index *index, uint64_t chapter_id,
                        struct zws_chapter_rollup *out)
{
    if (!zws_index_validate(index) || !out ||
        zws_index_aliases(index, out, sizeof *out))
        return false;
    const struct zws_chapter *chapter = zws_find_chapter(index, chapter_id);
    if (!chapter)
        return false;
    struct zws_chapter_rollup result = {.chapter_id = chapter_id};
    double weight = 0.0, survival = 0.0, risk = 0.0;
    for (size_t i = 0; i < index->file_count; ++i) {
        const struct zws_file_entry *file = &index->files[i];
        if (file->chapter_id != chapter_id)
            continue;
        ++result.file_count;
        weight += file->alive_lines;
        survival += file->alive_lines * file->survival_30d;
        risk += file->alive_lines * file->market_risk_prob;
    }
    result.fill_ratio = chapter->current_loc >= chapter->target_loc ? 1.0 :
                        (double)chapter->current_loc / (double)chapter->target_loc;
    result.weighted_survival_30d = weight ? survival / weight : 0.0;
    result.weighted_market_risk = weight ? risk / weight : 0.0;
    size_t total_claims = 0;
    zws_rollup_claims(index, chapter_id, &result.stale_claims,
                      &result.broken_claims, &total_claims);
    double bad_ratio = total_claims ?
                       (double)(result.stale_claims + result.broken_claims) /
                       (double)total_claims : 0.0;
    double health = 0.40 * result.fill_ratio + 0.30 * result.weighted_survival_30d +
                    0.20 * (1.0 - result.weighted_market_risk) + 0.10 * (1.0 - bad_ratio);
    if (!isfinite(health))
        return false;
    result.grade = zws_health_grade(health);
    *out = result;
    return true;
}

bool zws_top_risk_files(const struct zws_index *index, uint64_t *out_file_ids,
                        size_t out_capacity, size_t *out_count)
{
    if (!zws_index_validate(index) || !out_count || out_capacity < index->file_count)
        return false;
    size_t out_bytes;
    if (!zws_array_bytes(out_file_ids, out_capacity, sizeof *out_file_ids, &out_bytes) ||
        zws_index_aliases(index, out_file_ids, out_bytes) ||
        zws_index_aliases(index, out_count, sizeof *out_count) ||
        zws_alias(out_file_ids, out_bytes, out_count, sizeof *out_count))
        return false;
    for (size_t i = 0; i < index->file_count; ++i) {
        double score = zws_file_attention(index, &index->files[i]);
        size_t rank = 0;
        for (size_t j = 0; j < index->file_count; ++j) {
            double other = zws_file_attention(index, &index->files[j]);
            if (other > score || (other == score && index->files[j].file_id <
                                  index->files[i].file_id))
                ++rank;
        }
        out_file_ids[rank] = index->files[i].file_id;
    }
    *out_count = index->file_count;
    return true;
}
