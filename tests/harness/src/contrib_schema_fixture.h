/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: shared JSON fixtures for volunteer contribution schema proofs. */
#ifndef ZCL_CONTRIB_SCHEMA_FIXTURE_H
#define ZCL_CONTRIB_SCHEMA_FIXTURE_H

#include <stdio.h>
#include <string.h>

#define H40 "0123456789abcdef0123456789abcdef01234567"
#define H40L "abcdef0123456789abcdef0123456789abcdef01"
#define H64A "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
#define H64B "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
#define H64C "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
#define H64N "1111111111111111111111111111111111111111111111111111111111111111"
#define H64G "2222222222222222222222222222222222222222222222222222222222222222"
#define H64S "3333333333333333333333333333333333333333333333333333333333333333"
#define H64P "4444444444444444444444444444444444444444444444444444444444444444"
#define H64U "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
#define PATH_OK "tools/command/native_contrib_schema.c"
static_assert(sizeof(H40) == 41, "base hex");
static_assert(sizeof(H40L) == 41, "land hex");
static_assert(sizeof(H64A) == 65, "pub a");
static_assert(sizeof(H64B) == 65, "pub b");
static_assert(sizeof(H64C) == 65, "pub c");
static_assert(sizeof(H64N) == 65, "need hex");
static_assert(sizeof(H64G) == 65, "grant hex");
static_assert(sizeof(H64S) == 65, "submission hex");
static_assert(sizeof(H64P) == 65, "progress hex");
static_assert(sizeof(H64U) == 65, "upper hex");

#define CK(name, expr)                                                         \
    do {                                                                       \
        int ck_ok_ = (expr) ? 1 : 0;                                           \
        if (!ck_ok_)                                                           \
            g_fail++;                                                          \
        printf("contrib_schema: %s %s\n", ck_ok_ ? "OK  " : "FAIL", (name));   \
    } while (0)

#define CKP(prefix, phase, expr)                                               \
    do {                                                                       \
        int ckp_ok_ = (expr) ? 1 : 0;                                          \
        if (!ckp_ok_)                                                          \
            g_fail++;                                                          \
        printf("contrib_schema: %s %s %s\n", ckp_ok_ ? "OK  " : "FAIL",        \
               (prefix), (phase));                                             \
    } while (0)

static inline void put_str(char *dst, size_t cap, const char *s)
{
    size_t n = strlen(s);
    if (n >= cap)
        n = cap - 1;
    memcpy(dst, s, n);
    dst[n] = '\0';
}

static inline int job_raw(char *dst, size_t cap, const char *area, const char *diff,
                   const char *base, const char *path, const char *off,
                   int ttl, int attempts, int tokens, const char *reserved)
{
    return snprintf(dst, cap,
        "{\"card_id\":\"card-1\",\"area\":\"%s\",\"difficulty\":\"%s\","
        "\"base_commit\":\"%s\",\"owned_paths\":[\"%s\"],"
        "\"test_group\":\"schema_round\",\"offload_ok\":%s,\"lease_ttl_s\":%d,"
        "\"max_attempts\":%d,\"est_tokens\":%d,\"reserved_for\":\"%s\","
        "\"summary\":\"Add the volunteer schema.\","
        "\"focus_ranges\":[\"schema.c:1-9\"],\"expires_at\":2000000000}",
        area, diff, base, path, off, ttl, attempts, tokens, reserved);
}

static inline int claim_raw(char *dst, size_t cap, int seq, const char *mode,
                     const char *progress)
{
    return snprintf(dst, cap,
        "{\"card_id\":\"card-1\",\"need_post_id\":\"" H64N "\","
        "\"claim_seq\":%d,\"base_commit\":\"" H40 "\","
        "\"execution_mode\":\"%s\",\"agent_family\":\"grok-4.7\","
        "\"grant_sha256\":\"" H64G "\",\"progress_diff_sha256\":\"%s\","
        "\"lease_until\":3000000000}",
        seq, mode, progress);
}

static inline int verdict_raw(char *dst, size_t cap, const char *status,
                       const char *review, const char *landed)
{
    return snprintf(dst, cap,
        "{\"card_id\":\"card-1\",\"claimant_pubkey\":\"" H64A "\","
        "\"submission_sha256\":\"" H64S "\",\"attempt\":2,\"status\":\"%s\","
        "\"build_rc\":0,\"test_rc\":1,\"lint_fast_rc\":0,\"win32_rc\":0,"
        "\"qual_elapsed_s\":12,\"review_verdict\":\"%s\","
        "\"reviewer_model\":\"grok-4.7\",\"landed_commit\":\"%s\","
        "\"land_seq\":4,\"turnaround_s\":30,\"assertions_added\":2,"
        "\"defects_resolved\":1,\"commons_repros\":0,\"warnings_delta\":-3}",
        status, review, landed);
}

static inline int policy_raw(char *dst, size_t cap, const char *pins,
                      const char *areas, const char *allow, const char *deny,
                      const char *mode, int conc, int tokens, const char *email)
{
    return snprintf(dst, cap,
        "{\"pinned_maintainers\":[%s],\"allowed_areas\":[%s],"
        "\"allowed_path_globs\":[%s],\"denied_path_globs\":[%s],"
        "\"execution_mode\":\"%s\",\"max_concurrency\":%d,"
        "\"max_est_tokens_per_job\":%d,\"max_walltime_s\":1800,"
        "\"daily_jobs_max\":10,\"handle\":\"worker.one\","
        "\"include_coauthored_email\":%s}",
        pins, areas, allow, deny, mode, conc, tokens, email);
}

#endif
