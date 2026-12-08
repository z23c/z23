/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: pure compile, policy-file codec, and next-10 ranker for the
 *          volunteer mission policy. No filesystem, network, or process. */
#ifndef ZCL_NATIVE_CONTRIB_POLICY_SIM_H
#define ZCL_NATIVE_CONTRIB_POLICY_SIM_H

#include "command/native_contrib_mission_catalog.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    ZCL_CONTRIB_POLICY_JOBS_MAX = 64,
    ZCL_CONTRIB_POLICY_TOP = 10,
    ZCL_CONTRIB_POLICY_ID_MAX = 64
};

/* On-disk policy.json fields. weights[] is area-enum order and is checked
 * against a fresh compile before a caller trusts the file. */
struct zcl_contrib_policy_doc {
    int paused;
    char preset[32];
    char mission[200];
    char deny[160];
    char role_tier[16];
    uint32_t role_mask;
    uint32_t daily_token_budget;
    uint8_t difficulty_mask;
    uint16_t weights[ZCL_CONTRIB_AREA_COUNT];
};

struct zcl_contrib_policy_job {
    char card_id[ZCL_CONTRIB_POLICY_ID_MAX + 1];
    enum zcl_contrib_area area;
    enum zcl_contrib_difficulty difficulty;
    uint32_t role_bit;
    uint32_t needle;
    uint32_t land_bps;
    uint32_t est_tokens;
    uint32_t contention_bps;
};

struct zcl_contrib_policy_pick {
    char card_id[ZCL_CONTRIB_POLICY_ID_MAX + 1];
    char area[24];
    char difficulty[2];
    uint32_t roi_score;
    char reason[64];
};

const char *zcl_contrib_policy_area_name(enum zcl_contrib_area area);

/* csv is area slugs. Empty accepts every area. err receives a short token. */
bool zcl_contrib_policy_parse_deny(const char *csv,
                                   uint8_t denied[ZCL_CONTRIB_AREA_COUNT],
                                   char *err, size_t err_cap);

/* tier is cpu, fast, frontier, or all. NULL and empty mean all. */
bool zcl_contrib_policy_role_tier(const char *tier, uint32_t *mask,
                                  uint32_t *budget, char *err, size_t err_cap);

bool zcl_contrib_policy_compile_preset(const char *preset, const char *deny,
                                       struct zcl_contrib_policy_doc *out,
                                       char *err, size_t err_cap);
bool zcl_contrib_policy_compile_mission(const char *mission, const char *deny,
                                        const char *role_tier,
                                        struct zcl_contrib_policy_doc *out,
                                        char *err, size_t err_cap);

/* Balanced preset, not paused. The default when policy.json is absent. */
bool zcl_contrib_policy_default_doc(struct zcl_contrib_policy_doc *out,
                                    char *err, size_t err_cap);

/* Format and parse the private policy file. out_n excludes the NUL. */
bool zcl_contrib_policy_format_doc(const struct zcl_contrib_policy_doc *doc,
                                   char *buf, size_t cap, size_t *out_n);
bool zcl_contrib_policy_parse_doc(const char *text, size_t n,
                                  struct zcl_contrib_policy_doc *out,
                                  char *err, size_t err_cap);

/* Recompile preset or mission and require the stored mask, budget, and
 * weights to match. paused is kept. */
bool zcl_contrib_policy_doc_check(const struct zcl_contrib_policy_doc *doc,
                                  char *err, size_t err_cap);

/* One JSON object per line. At most ZCL_CONTRIB_POLICY_JOBS_MAX jobs. */
bool zcl_contrib_policy_parse_jobs(const char *text, size_t n,
                                   struct zcl_contrib_policy_job *out,
                                   size_t max_out, size_t *out_n,
                                   char *err, size_t err_cap);

/* Highest ROI first. Ties break by card_id ascending. At most max_top. */
bool zcl_contrib_policy_rank(const struct zcl_contrib_compiled_mission_plan *plan,
                             const struct zcl_contrib_policy_job *jobs, size_t n,
                             struct zcl_contrib_policy_pick *top, size_t max_top,
                             size_t *out_n);

/* Pure ASCII, including newlines. Returns 0 when the buffer is too small. */
size_t zcl_contrib_policy_weight_summary(const struct zcl_contrib_policy_doc *doc,
                                         const char *source, char *buf,
                                         size_t cap);
size_t zcl_contrib_policy_card_summary(const struct zcl_contrib_policy_pick *picks,
                                       size_t n, char *buf, size_t cap);

#endif
