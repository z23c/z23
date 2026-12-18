/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: deterministic pure-C23 repo-signal card harvester types. */
#ifndef ZCL_NATIVE_DEV_CONTRIB_HARVEST_H
#define ZCL_NATIVE_DEV_CONTRIB_HARVEST_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct json_value;

enum zcl_harvest_signal_kind {
    ZCL_HARVEST_COMPLEXITY_SPLIT = 0,
    ZCL_HARVEST_DOC_CLAIM_DRIFT,
    ZCL_HARVEST_PORTABILITY_HYGIENE,
    ZCL_HARVEST_COVERAGE_GAP,
    ZCL_HARVEST_PACKAGE_REPRO
};

/* fingerprint is lowercase hex SHA3-256 of
 * signal_name || "\n" || owned_path || "\n" || symbol || "\n" || "v1"
 * where signal_name is zcl_harvest_signal_name(). */
struct zcl_harvest_card {
    char fingerprint[65];
    char card_id[64];
    char area[32];
    char difficulty[4];
    enum zcl_harvest_signal_kind signal;
    char owned_path[256];
    char symbol[64];
    char focus_range[128];
    char summary[192];
    char test_group[64];
    int est_tokens;
    int priority;
    bool offload_ok;
    int metric_value;
};

/* exclude_fingerprints holds exclude_count lowercase 64-hex strings.
 * A zero max_cards, min_complexity_m, max_complexity_m, or max_file_loc
 * selects 64, 13, 28, and 700. max_cards is clamped to 1..64. */
struct zcl_harvest_options {
    const char *repo_root;
    size_t max_cards;
    int min_complexity_m;
    int max_complexity_m;
    int max_file_loc;
    const char *const *exclude_fingerprints;
    size_t exclude_count;
};

/* Stable preimage token. Unknown values return the complexity token. */
const char *zcl_harvest_signal_name(enum zcl_harvest_signal_kind kind);

/* Short JSON token: complexity_split, doc_claim_drift, portability_hygiene,
 * coverage_gap, package_repro. Unknown values return "coverage_gap". */
const char *zcl_harvest_signal_key(enum zcl_harvest_signal_kind kind);

/* Writes at most max_cards cards, one per owned path, sorted by
 * priority ascending then card_id ascending. Returns the count written.
 * cards is zeroed for the returned prefix. A NULL argument yields 0. */
size_t zcl_harvest_scan(const struct zcl_harvest_options *opts,
                        struct zcl_harvest_card *cards, size_t cards_cap);

/* Emits {"schema":"zcl.contrib_backlog.v1","cards":[...]} into out.
 * Returns false when the buffer cannot hold the NUL-terminated document. */
bool zcl_harvest_format_backlog_json(const struct zcl_harvest_card *cards,
                                     size_t n, char *out, size_t cap);

/* Projects rich scanner bytes (zcl_harvest_format_backlog_json output) onto
 * the feeder's card keys and stamps lease_ttl_s, so the projected text loads
 * as a zcl.contrib_backlog.v1 catalog. Writes the NUL-terminated bytes into
 * text. When backlog is non-NULL it receives the parsed projected document
 * (the caller owns it after json_init). Returns false when either output
 * cannot be built. */
bool zcl_harvest_project_backlog(const char *rich, char *text, size_t cap,
                                 struct json_value *backlog);

#endif
