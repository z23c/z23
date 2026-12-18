/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Types for trustless contributor impact aggregation. */
#ifndef ZCL_NATIVE_CONTRIB_STATS_H
#define ZCL_NATIVE_CONTRIB_STATS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ZCL_CONTRIB_STATS_SCHEMA "zcl.contrib_stats.v1"
#define ZCL_CONTRIB_VERDICT_SCHEMA "zcl.contrib_verdict.v1"
#define ZCL_CS_MAX_EVENTS 128
#define ZCL_CS_MAX_ROWS 128

struct zcl_contrib_stat_event {
    char contributor_key[65];
    char handle[33];
    char card_id[65];
    char area[24];
    char driver[16]; /* optional; empty when the verdict line omits it */
    char landed_commit[41];
    int attempt;
    int64_t warnings_delta;
    int64_t landed_at;
    int64_t turnaround_s;
    int64_t assertions_added;
    int64_t defects_resolved;
    int64_t commons_repros;
};

struct zcl_contrib_stats_row {
    char contributor_key[65];
    char handle[33];
    char display_name[48];
    int landed_slices;
    int first_try_lands;
    int first_try_pct;
    int64_t assertions_added;
    int64_t defects_resolved;
    int64_t commons_repros;
    int64_t warnings_delta;
    int64_t median_turnaround_s;
    int64_t last_landed_at;
    unsigned area_mask;
    int distinct_areas;
    int active_weeks;
    int tier;
};

struct zcl_contrib_stats_ledger {
    struct zcl_contrib_stat_event events[ZCL_CS_MAX_EVENTS];
    int event_count;
    int skipped_invalid;
    struct zcl_contrib_stats_row rows[ZCL_CS_MAX_ROWS];
    int row_count;
    int total_landed;
    int64_t total_assertions;
    int64_t total_defects;
    int64_t total_repros;
};

void zcl_contrib_stats_ledger_reset(struct zcl_contrib_stats_ledger *ledger);
bool zcl_contrib_stats_ingest_jsonl(struct zcl_contrib_stats_ledger *ledger,
                                    const char *text, size_t len);
bool zcl_contrib_stats_ingest_git_trailers(struct zcl_contrib_stats_ledger *ledger,
                                           const char *text, size_t len);
bool zcl_contrib_stats_finalize(struct zcl_contrib_stats_ledger *ledger);
const char *zcl_contrib_stats_tier_name(int tier);
size_t zcl_contrib_stats_format_table(const struct zcl_contrib_stats_row *rows,
                                      int count, char *out, size_t cap);
bool zcl_contrib_stats_handle_ok(const char *text);
bool zcl_contrib_stats_key_prefix_ok(const char *text);
bool zcl_contrib_stats_key_copy(char *dst, size_t cap, const char *src);

#endif
