/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZWIKISYNC_H
#define ZWIKISYNC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum zws_claim_status {
    ZWS_CLAIM_FRESH = 0,
    ZWS_CLAIM_STALE = 1,
    ZWS_CLAIM_BROKEN = 2
};

struct zws_chapter {
    uint64_t chapter_id;
    uint64_t volume_id;
    uint64_t target_loc;
    uint64_t current_loc;
    uint32_t package_count;
    char name[48];
};

struct zws_file_entry {
    uint64_t file_id;
    uint64_t chapter_id;
    char path[96];
    uint32_t alive_lines;
    uint32_t dead_lines;
    double survival_30d;
    double mean_churn;
    double fixup_density;
    double market_risk_prob;
    uint32_t open_markets;
    uint64_t content_digest;
};

struct zws_claim {
    uint64_t claim_id;
    uint64_t file_id;
    uint32_t line_start;
    uint32_t line_end;
    uint64_t claim_hash;
    uint64_t verified_digest;
    enum zws_claim_status status;
    char summary[96];
};

struct zws_index {
    struct zws_chapter *chapters;
    size_t chapter_count;
    size_t chapter_capacity;
    struct zws_file_entry *files;
    size_t file_count;
    size_t file_capacity;
    struct zws_claim *claims;
    size_t claim_count;
    size_t claim_capacity;
};

struct zws_edit_range {
    uint32_t edit_start;
    uint32_t edit_end;
    int32_t line_delta;
};

struct zws_chapter_rollup {
    uint64_t chapter_id;
    size_t file_count;
    double fill_ratio;
    double weighted_survival_30d;
    double weighted_market_risk;
    size_t stale_claims;
    size_t broken_claims;
    char grade;
};

bool zws_index_init(struct zws_index *index,
                    struct zws_chapter *chapters, size_t chapter_capacity,
                    struct zws_file_entry *files, size_t file_capacity,
                    struct zws_claim *claims, size_t claim_capacity);
bool zws_index_validate(const struct zws_index *index);
bool zws_add_chapter(struct zws_index *index, const struct zws_chapter *chapter);
bool zws_add_file(struct zws_index *index, const struct zws_file_entry *file);
bool zws_add_claim(struct zws_index *index, const struct zws_claim *claim);

bool zws_reconcile_file(struct zws_index *index, uint64_t file_id,
                        uint64_t new_content_digest, uint32_t new_line_count,
                        const struct zws_edit_range *edits, size_t edit_count);
bool zws_chapter_rollup(const struct zws_index *index, uint64_t chapter_id,
                        struct zws_chapter_rollup *out);
bool zws_top_risk_files(const struct zws_index *index, uint64_t *out_file_ids,
                        size_t out_capacity, size_t *out_count);

bool zws_render_file_card_md(const struct zws_index *index, uint64_t file_id,
                             char *out, size_t cap, size_t *out_len);
bool zws_render_file_card_json(const struct zws_index *index, uint64_t file_id,
                               char *out, size_t cap, size_t *out_len);
uint64_t zws_index_digest(const struct zws_index *index);

#endif
