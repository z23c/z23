/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 * purpose: Parent verifier issuance, admission, and cold-test accounting. */
#ifndef ZCL_DEV_PROOF_ROOTLESS_VMMR_SKIP_H
#define ZCL_DEV_PROOF_ROOTLESS_VMMR_SKIP_H

#include "dev_proof_rootless_cache.h"

#define ZCL_DEV_VMMR_SKIP_ENV "ZCL_DEV_PROOF_VMMR_SKIP"
#define ZCL_DEV_VMMR_PARENT_DIR "parent-verifier-v1"

struct zcl_dev_rootless_vmmr_group {
    char name[ZCL_DEV_VERDICT_LEAF_GROUP_BYTES];
    uint8_t key[32];
    bool skipped;
    bool cold_only;
};

bool zcl_dev_rootless_vmmr_issue_parent_leaves(
    const struct zcl_dev_rootless_vmmr_group *groups, size_t count, bool accepted,
    bool confined, struct zcl_dev_rootless_vmmr_pin *head, char *why, size_t cap);

size_t zcl_dev_rootless_vmmr_select_skips(
    const char *source_id, struct zcl_dev_rootless_vmmr_group *groups,
    size_t count, struct zcl_dev_rootless_vmmr_pin *head, char *why, size_t cap);

/* Use a stable, parent-owned build tree through test execution and issuance.
 * The manifest contains one linked .o path per line, with a sibling .d file.
 * Closure output is valid only on success. */
bool zcl_dev_vmmr_subsystem_closure(const char *root_dir, const char *binary_rel_path,
    const char *inputs_manifest_rel_path, const uint8_t build_system_id[32],
    const uint8_t impact_policy_root[32], uint8_t out_closure_sha3[32],
    char *why, size_t why_cap);

bool zcl_dev_vmmr_subsystem_key(const char *subsystem_name, const char *group_name,
    const uint8_t subsystem_closure_sha3[32], const uint8_t impact_policy_root[32],
    uint8_t out_key[32]);

/* Batch admission preserves one cold audit per block of up to 32 hits.
 * Pass the current verified closure. Populates group keys for parent issuance. */
size_t zcl_dev_vmmr_subsystem_can_skip(const char *source_id, const char *subsystem_name,
    const uint8_t subsystem_closure_sha3[32], const uint8_t impact_policy_root[32],
    struct zcl_dev_rootless_vmmr_group *groups, size_t count,
    struct zcl_dev_rootless_vmmr_pin *head, char *why, size_t cap);

enum zcl_dev_vmmr_sub_outcome {
    SUB_SKIPPED_VERIFIED,
    SUB_RAN_PASSED_RECORDED,
    SUB_RAN_PASSED_AUDIT,
    SUB_RAN_FAILED,
    SUB_REFUSED_INVALID,
};

struct zcl_dev_vmmr_sub_run_result {
    enum zcl_dev_vmmr_sub_outcome outcome;
    int child_exit_code;
    uint64_t elapsed_us;
    uint8_t closure_root[32];
    uint8_t key[32];
    size_t inputs_hashed;
};

/* Run a trusted standalone subsystem in a stable, caller-owned build tree.
 * Both paths are relative to root_dir. The child runs there with an empty
 * environment. Use sequential nonces for one audit per 32 eligible calls
 * with the same key. The caller binds external runtime dependencies in
 * build_system_id. Platforms without descriptor execution refuse the run.
 * inputs_hashed counts the binary, objects and depfiles in the initial hash. */
enum zcl_dev_vmmr_sub_outcome zcl_dev_vmmr_run_subsystem(const char *store_dir,
    const char *root_dir, const char *subsystem_name, const char *binary_path,
    const char *inputs_manifest_path, const uint8_t build_system_id[32],
    const uint8_t impact_policy_root[32], uint64_t audit_nonce, bool force_cold,
    struct zcl_dev_vmmr_sub_run_result *out);

/* Only groups with independently bound inputs are eligible for issuance and reuse. */
/* Parent-owned state, populated before the test launch and accounted only
 * after the watched, confined child exits successfully. */
struct zcl_dev_rootless_vmmr_run {
    struct zcl_dev_rootless_vmmr_group *groups;
    struct zcl_dev_rootless_vmmr_pin head;
    size_t count;
    size_t reused;
    bool cold_passed;
};

void zcl_dev_rootless_vmmr_prepare(struct zcl_dev_rootless_vmmr_run *run,
    const char *source_id, const struct zcl_dev_acceptance_receipt_v1 *receipt,
    const uint8_t helper_root[32], char *selector, struct zcl_dev_proof_dimension *test,
    const char *phases);
bool zcl_dev_rootless_vmmr_account(struct zcl_dev_rootless_vmmr_run *run,
    struct zcl_dev_proof_dimension *test, const char *log, char *why, size_t cap);
void zcl_dev_rootless_vmmr_finish(struct zcl_dev_rootless_vmmr_run *run,
    bool accepted, const char *phases);

#define ZCL_DEV_VMMR_PKG_CONE_MAX 32u
#define ZCL_DEV_VMMR_PKG_GROUP_PREFIX "pkg/"

struct zcl_dev_vmmr_pkg_spec {
    const char *package_name;      /* [a-z][a-z0-9_]{0,62} */
    const char *package_rel_dir;   /* e.g. "contexts/commons/packages/zfoo" */
};

struct zcl_dev_vmmr_pkg_result {
    uint8_t closure_sha3[32];
    uint8_t key[32];
    uint32_t files_hashed;
    bool skipped;                  /* true ONLY for verified PASS not sampled for audit */
    bool cold_audit;               /* true when verified PASS was sampled for 1-in-32 cold audit */
};

struct zcl_dev_vmmr_pkg_cone_summary {
    size_t total;
    size_t reused;
    size_t cold_audit;
    size_t cold_miss;
};

/* Content-addressed race-safe closure over one canonical package tree.
 * Closure output and files_hashed are zeroed on failure. */
bool zcl_dev_vmmr_package_closure(const char *root_dir, const char *package_name,
    const char *package_rel_dir, const uint8_t build_system_id[32],
    const uint8_t impact_policy_root[32], uint8_t out_closure_sha3[32],
    uint32_t *out_files_hashed, char *why, size_t why_cap);

bool zcl_dev_vmmr_package_key(const char *package_name,
    const uint8_t package_closure_sha3[32], const uint8_t impact_policy_root[32],
    uint8_t out_key[32]);

/* Batch VMMR admission for a package cone (up to ZCL_DEV_VMMR_PKG_CONE_MAX).
 * Fails closed (returns false, zeroes outputs) on invalid inputs, duplicate
 * package names, or any package closure error. When VMMR history is absent,
 * disabled, or fails verification, every package falls back to cold_miss
 * with head zeroed and why populated. */
bool zcl_dev_vmmr_package_cone_admit(const char *source_id, const char *root_dir,
    const struct zcl_dev_vmmr_pkg_spec *pkgs, size_t count,
    const uint8_t build_system_id[32], const uint8_t impact_policy_root[32],
    struct zcl_dev_vmmr_pkg_result *results,
    struct zcl_dev_vmmr_pkg_cone_summary *summary,
    struct zcl_dev_rootless_vmmr_pin *head, char *why, size_t why_cap);

#endif
