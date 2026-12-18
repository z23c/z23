/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: fail-closed schemas for volunteer job cards, claims, verdicts
 *          and worker policy. No store of its own: callers own the structs. */
#ifndef ZCL_NATIVE_CONTRIB_SCHEMA_H
#define ZCL_NATIVE_CONTRIB_SCHEMA_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct json_value;

enum zcl_contrib_area {
    ZCL_CONTRIB_AREA_CRYPTO_TESTS = 0,
    ZCL_CONTRIB_AREA_CODECS_PARSERS,
    ZCL_CONTRIB_AREA_COMMONS_PACKAGES,
    ZCL_CONTRIB_AREA_CLI_UX,
    ZCL_CONTRIB_AREA_REST_API,
    ZCL_CONTRIB_AREA_DOCS_CLAIMS,
    ZCL_CONTRIB_AREA_WIN32_PORTABILITY,
    ZCL_CONTRIB_AREA_REVIEW_AUDIT,
    ZCL_CONTRIB_AREA_COUNT
};

enum zcl_contrib_difficulty {
    ZCL_CONTRIB_DIFF_S = 0,
    ZCL_CONTRIB_DIFF_M,
    ZCL_CONTRIB_DIFF_L,
    ZCL_CONTRIB_DIFF_COUNT
};

/* Bitmask for worker policy. Omitted JSON means S|M|L. */
enum {
    ZCL_CONTRIB_DIFF_BIT_S = 1,
    ZCL_CONTRIB_DIFF_BIT_M = 2,
    ZCL_CONTRIB_DIFF_BIT_L = 4,
    ZCL_CONTRIB_DIFF_BITS_ALL = 7
};

enum zcl_contrib_exec {
    ZCL_CONTRIB_EXEC_OFFLOAD = 0,
    ZCL_CONTRIB_EXEC_FULL_LOCAL,
    ZCL_CONTRIB_EXEC_COUNT
};

enum zcl_contrib_status {
    ZCL_CONTRIB_STATUS_NEEDS_REPAIR = 0,
    ZCL_CONTRIB_STATUS_REJECTED,
    ZCL_CONTRIB_STATUS_LANDED,
    ZCL_CONTRIB_STATUS_COUNT
};

enum zcl_contrib_review {
    ZCL_CONTRIB_REVIEW_APPROVE = 0,
    ZCL_CONTRIB_REVIEW_REJECT,
    ZCL_CONTRIB_REVIEW_SKIPPED,
    ZCL_CONTRIB_REVIEW_COUNT
};

enum {
    ZCL_CONTRIB_PATH_MAX = 240,
    ZCL_CONTRIB_PATHS_MAX = 16,
    ZCL_CONTRIB_FOCUS_MAX = 8,
    ZCL_CONTRIB_FOCUS_LEN = 160,
    ZCL_CONTRIB_GLOB_MAX = ZCL_CONTRIB_PATH_MAX + 3,
    ZCL_CONTRIB_GLOBS_MAX = 16,
    ZCL_CONTRIB_MAINTAINERS_MAX = 8,
    ZCL_CONTRIB_AREAS_MAX = 8,
    ZCL_CONTRIB_SUMMARY_MAX = 240,
    ZCL_CONTRIB_ID_MAX = 64
};

/* Relative path a volunteer job may own. Rejects empty, absolute, '\\',
 * '.'/'..' components, controls, zcl_dev_intake_contrib_restricted paths,
 * and the job-card custody prefixes engine/reducer/ and contexts/wallet/. */
bool zcl_contrib_path_ok(const char *path);

/* Exact relative path, or a prefix followed by the suffix slash-star-star. */
bool zcl_contrib_glob_ok(const char *glob);

struct zcl_contrib_job {
    char card_id[ZCL_CONTRIB_ID_MAX + 1];
    enum zcl_contrib_area area;
    enum zcl_contrib_difficulty difficulty;
    char base_commit[41];
    char owned_paths[ZCL_CONTRIB_PATHS_MAX][ZCL_CONTRIB_PATH_MAX + 1];
    size_t owned_path_count;
    char test_group[ZCL_CONTRIB_ID_MAX + 1];
    bool offload_ok;
    int lease_ttl_s;
    int max_attempts;
    int est_tokens;
    char reserved_for[65];
    char summary[ZCL_CONTRIB_SUMMARY_MAX + 1];
    char focus_ranges[ZCL_CONTRIB_FOCUS_MAX][ZCL_CONTRIB_FOCUS_LEN + 1];
    size_t focus_count;
    int64_t expires_at;
};

struct zcl_contrib_claim {
    char card_id[ZCL_CONTRIB_ID_MAX + 1];
    char need_post_id[65];
    int claim_seq;
    char base_commit[41];
    enum zcl_contrib_exec execution_mode;
    char agent_family[ZCL_CONTRIB_ID_MAX + 1];
    char grant_sha256[65];
    char progress_diff_sha256[65];
    int64_t lease_until;
};

struct zcl_contrib_verdict {
    char card_id[ZCL_CONTRIB_ID_MAX + 1];
    char claimant_pubkey[65];
    char submission_sha256[65];
    int attempt;
    enum zcl_contrib_status status;
    int build_rc;
    int test_rc;
    int lint_fast_rc;
    int win32_rc;
    int64_t qual_elapsed_s;
    enum zcl_contrib_review review_verdict;
    char reviewer_model[ZCL_CONTRIB_ID_MAX + 1];
    char landed_commit[41];
    int64_t land_seq;
    int64_t turnaround_s;
    int64_t assertions_added;
    int64_t defects_resolved;
    int64_t commons_repros;
    int warnings_delta;
};

/* One preferred area. weight_bps is 1..10000. A spec percent N is stored as N*100. */
struct zcl_contrib_area_weight {
    char area[24];
    int weight_bps;
};

struct zcl_contrib_worker_policy {
    char pinned_maintainers[ZCL_CONTRIB_MAINTAINERS_MAX][65];
    size_t pinned_count;
    enum zcl_contrib_area allowed_areas[ZCL_CONTRIB_AREAS_MAX];
    size_t allowed_area_count;
    char allowed_path_globs[ZCL_CONTRIB_GLOBS_MAX][ZCL_CONTRIB_GLOB_MAX + 1];
    size_t allowed_glob_count;
    char denied_path_globs[ZCL_CONTRIB_GLOBS_MAX][ZCL_CONTRIB_GLOB_MAX + 1];
    size_t denied_glob_count;
    enum zcl_contrib_exec execution_mode;
    int max_concurrency;
    int64_t max_est_tokens_per_job;
    int64_t max_walltime_s;
    int64_t daily_jobs_max;
    char handle[33];
    bool include_coauthored_email;
    enum zcl_contrib_area denied_areas[ZCL_CONTRIB_AREAS_MAX];
    size_t denied_area_count;
    struct zcl_contrib_area_weight area_weights[ZCL_CONTRIB_AREAS_MAX];
    size_t area_weight_count;
    int allowed_difficulties;
    char quiet_hours_local[16];
    bool allow_on_battery;
    int max_host_load_pct;
};

struct zcl_contrib_claim_candidate {
    struct zcl_contrib_claim claim;
    char claimant_pubkey_hex[65];
    int64_t claim_created_at;
    int active_leases_for_key;
    int max_leases_for_key;
};

/* out is zeroed on failure. err receives a short token. out must be non-NULL.
 * to_json requires out already json_init'd; on failure out is left empty. */
bool zcl_contrib_job_parse(const struct json_value *obj,
                           struct zcl_contrib_job *out,
                           char *err, size_t err_cap);
bool zcl_contrib_job_to_json(const struct zcl_contrib_job *job,
                             struct json_value *out);

bool zcl_contrib_claim_parse(const struct json_value *obj,
                             struct zcl_contrib_claim *out,
                             char *err, size_t err_cap);
bool zcl_contrib_claim_to_json(const struct zcl_contrib_claim *claim,
                               struct json_value *out);

bool zcl_contrib_verdict_parse(const struct json_value *obj,
                               struct zcl_contrib_verdict *out,
                               char *err, size_t err_cap);
bool zcl_contrib_verdict_to_json(const struct zcl_contrib_verdict *verdict,
                                 struct json_value *out);

bool zcl_contrib_worker_policy_parse(const struct json_value *obj,
                                     struct zcl_contrib_worker_policy *out,
                                     char *err, size_t err_cap);
bool zcl_contrib_worker_policy_to_json(const struct zcl_contrib_worker_policy *p,
                                       struct json_value *out);

/* "area:percent,area:percent" or "area,area". Percent is 1..100 and is stored
 * as weight_bps = percent * 100. A list with no percents gets equal weights
 * that sum to 10000. Replaces allowed_areas and area_weights only. */
bool zcl_contrib_policy_parse_area_spec(const char *spec,
                                        struct zcl_contrib_worker_policy *policy,
                                        char *err, size_t err_cap);

/* True when the pinned maintainer, area, offload, token budget and every
 * owned path are admitted. reason receives a stable refusal token. */
bool zcl_contrib_policy_matches_job(const struct zcl_contrib_worker_policy *policy,
                                    const char *maintainer_pubkey_hex,
                                    const struct zcl_contrib_job *job,
                                    char *reason, size_t reason_cap);

/* Index of the single deterministic winner, or -1 when none is settled. */
int zcl_contrib_select_winner(const struct zcl_contrib_job *job,
                              const char *need_post_id_hex,
                              int64_t need_created_at, int64_t now_ts,
                              const struct zcl_contrib_claim_candidate *candidates,
                              size_t count);

#endif
