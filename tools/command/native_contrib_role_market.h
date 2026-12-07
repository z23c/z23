/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: pure fail-closed role market, verification quorum, and the
 * deterministic 5% canary. Caller owns every buffer. No store, no I/O. */
#ifndef ZCL_NATIVE_CONTRIB_ROLE_MARKET_H
#define ZCL_NATIVE_CONTRIB_ROLE_MARKET_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ZCL_RM_ROLE_VERIFY_ONLY (1u << 0)
#define ZCL_RM_ROLE_BUILD_VERIFY (1u << 1)
#define ZCL_RM_ROLE_FUZZ_SHARD (1u << 2)
#define ZCL_RM_ROLE_TRIAGE (1u << 3)
#define ZCL_RM_ROLE_BRIEF_ENRICH (1u << 4)
#define ZCL_RM_ROLE_FIRST_PASS_REVIEW (1u << 5)
#define ZCL_RM_ROLE_PATCH_MICRO (1u << 6)
#define ZCL_RM_ROLE_PATCH_S (1u << 7)
#define ZCL_RM_ROLE_PATCH_M (1u << 8)
#define ZCL_RM_ROLE_PATCH_L (1u << 9)
#define ZCL_RM_ROLE_PERF_BENCH (1u << 10)

enum zcl_rm_ai_tier {
    ZCL_RM_AI_NONE = 0,
    ZCL_RM_AI_FAST_LOCAL = 1,
    ZCL_RM_AI_FRONTIER = 2
};

struct zcl_rm_host_caps {
    enum zcl_rm_ai_tier ai_tier;
    uint32_t free_ram_mb;
    bool has_c23_toolchain;
    bool has_win32_toolchain;
    bool has_os_sandbox;
    bool patch_only_offload;
};

enum zcl_rm_candidate_stage {
    ZCL_RM_STAGE_HARVESTED = 0,
    ZCL_RM_STAGE_BRIEF_ENRICHED = 1,
    ZCL_RM_STAGE_PATCHED = 2,
    ZCL_RM_STAGE_CPU_VERIFIED = 3,
    ZCL_RM_STAGE_FIRST_PASS_REVIEWED = 4,
    ZCL_RM_STAGE_READY_TO_LAND = 5,
    ZCL_RM_STAGE_REJECTED = 6
};

struct zcl_rm_verify_receipt {
    char verifier_pubkey[65];
    char net_prefix[40];
    char base_commit_oid[41];
    char diff_sha3_hex[65];
    char test_group[64];
    uint32_t role_bit;
    int exit_code;
    bool verifier_quarantined;
};

struct zcl_rm_review_receipt {
    char reviewer_pubkey[65];
    char driver_family[32];
    char diff_sha3_hex[65];
    bool approved;
};

struct zcl_rm_quorum_eval {
    enum zcl_rm_candidate_stage stage;
    uint32_t valid_cpu_pass_count;
    uint32_t valid_build_pass_count;
    bool has_non_author_review_approve;
    bool distinct_model_family;
    char reason[64];
};

enum zcl_rm_canary_kind {
    ZCL_RM_CANARY_NONE = 0,
    ZCL_RM_CANARY_KNOWN_PASS = 1,
    ZCL_RM_CANARY_SEEDED_FAIL = 2
};

/* Admitted role bits for one host. NULL or an unknown tier yields 0.
 * Tier 0 without an OS sandbox is FUZZ_SHARD only. */
uint32_t zcl_rm_admitted_roles(const struct zcl_rm_host_caps *caps);

/* Fail-closed quorum. False means the inputs were unusable and *out is
 * REJECTED when out is non-NULL. A completed decision returns true,
 * including REJECTED. */
bool zcl_rm_evaluate_quorum(const char *author_pubkey,
                            const char *author_driver_family,
                            const char *base_commit_oid,
                            const char *diff_sha3_hex,
                            const char *test_group,
                            bool needs_win32_build,
                            const struct zcl_rm_verify_receipt *verifies,
                            size_t verify_count,
                            const struct zcl_rm_review_receipt *reviews,
                            size_t review_count,
                            struct zcl_rm_quorum_eval *out);

/* 1-in-20 selector. SHA3-256 over the 64-hex pubkey and the little-endian
 * dispatch_seq. digest[0] % 20 == 0 selects a canary; digest[1] bit 0
 * picks SEEDED_FAIL, otherwise KNOWN_PASS. */
enum zcl_rm_canary_kind zcl_rm_canary_schedule(const char *verifier_pubkey,
                                              uint64_t dispatch_seq);

/* A SEEDED_FAIL reported as exit 0, or a KNOWN_PASS reported as non-zero,
 * sets *should_quarantine_out. False when the out pointer is NULL or kind
 * is not one of the three defined kinds. */
bool zcl_rm_canary_audit_result(enum zcl_rm_canary_kind kind,
                                int observed_exit_code,
                                bool *should_quarantine_out);

#endif
