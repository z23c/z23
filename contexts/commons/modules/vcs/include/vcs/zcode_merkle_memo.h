/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Zero-malloc pure-C23 cryptographic input-frontier memoization and
 *          signed cross-host proof-cache engine (SHA3-256 + Ed25519) turning
 *          O(N_repo) builds/lints/tests into O(1) verified proof reuse with
 *          K-of-N host quorums, divergence detection, and spot-check audits. */

#ifndef VCS_ZCODE_MERKLE_MEMO_H
#define VCS_ZCODE_MERKLE_MEMO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define VCS_ZCODE_MEMO_VERSION             1u
#define VCS_ZCODE_MEMO_HASH_BYTES          32u
#define VCS_ZCODE_MEMO_SIG_BYTES           64u
#define VCS_ZCODE_MEMO_PATH_MAX            256u
#define VCS_ZCODE_MEMO_TARGET_MAX          64u
#define VCS_ZCODE_MEMO_MAX_HOSTS           64u
#define VCS_ZCODE_MEMO_RECEIPT_BODY_BYTES  120u
#define VCS_ZCODE_MEMO_RECEIPT_WIRE_BYTES  184u
#define VCS_ZCODE_MEMO_AUDIT_BPS_MAX       10000u

enum vcs_zcode_memo_kind {
    VCS_ZCODE_MEMO_KIND_BUILD_TU = 1,
    VCS_ZCODE_MEMO_KIND_LINT_GATE = 2,
    VCS_ZCODE_MEMO_KIND_TEST_GROUP = 3,
    VCS_ZCODE_MEMO_KIND_PLUGIN_CAPSULE = 4,
    VCS_ZCODE_MEMO_KIND_RELEASE_PROOF = 5,
};

enum vcs_zcode_memo_verdict {
    VCS_ZCODE_MEMO_VERDICT_PASS = 1,
    VCS_ZCODE_MEMO_VERDICT_FAIL = 2,
    VCS_ZCODE_MEMO_VERDICT_UNOBSERVED = 3,
};

enum vcs_zcode_memo_result {
    VCS_ZCODE_MEMO_OK = 0,
    VCS_ZCODE_MEMO_ERR_BAD_INPUT,
    VCS_ZCODE_MEMO_ERR_UNSORTED,
    VCS_ZCODE_MEMO_ERR_BAD_PATH,
    VCS_ZCODE_MEMO_ERR_BAD_WIRE,
    VCS_ZCODE_MEMO_ERR_BAD_SIGNATURE,
    VCS_ZCODE_MEMO_ERR_CAPACITY,
};

enum vcs_zcode_memo_decision {
    VCS_ZCODE_MEMO_DECISION_MISS = 0,
    VCS_ZCODE_MEMO_DECISION_REUSE_OK,
    VCS_ZCODE_MEMO_DECISION_AUDIT_RECOMPUTE,
    VCS_ZCODE_MEMO_DECISION_FAIL_RECORDED,
    VCS_ZCODE_MEMO_DECISION_DIVERGENCE,
};

struct vcs_zcode_memo_input_v1 {
    const char *rel_path;
    uint8_t content_sha3[VCS_ZCODE_MEMO_HASH_BYTES];
};

struct vcs_zcode_memo_key_v1 {
    uint16_t schema_version;
    uint8_t kind; /* enum vcs_zcode_memo_kind */
    uint8_t tool_binary_sha3[VCS_ZCODE_MEMO_HASH_BYTES];
    uint8_t platform_abi_root[VCS_ZCODE_MEMO_HASH_BYTES];
    uint8_t input_frontier_root[VCS_ZCODE_MEMO_HASH_BYTES];
    char target_name[VCS_ZCODE_MEMO_TARGET_MAX];
};

struct vcs_zcode_memo_receipt_v1 {
    uint16_t schema_version;
    uint8_t verdict; /* enum vcs_zcode_memo_verdict */
    uint8_t memo_key[VCS_ZCODE_MEMO_HASH_BYTES];
    uint8_t output_artifact_root[VCS_ZCODE_MEMO_HASH_BYTES];
    uint64_t elapsed_us;
    int64_t observed_at_unix;
    uint8_t host_pubkey[VCS_ZCODE_MEMO_HASH_BYTES];
    uint8_t signature[VCS_ZCODE_MEMO_SIG_BYTES];
};

struct vcs_zcode_memo_policy_v1 {
    const uint8_t (*allowed_hosts)[VCS_ZCODE_MEMO_HASH_BYTES];
    size_t allowed_host_count;
    size_t quorum_k;
    int64_t now_unix;
    int64_t max_age_sec;
    int64_t max_future_skew_sec;
    uint16_t audit_bps; /* 0..10000 basis points */
    uint8_t audit_nonce[VCS_ZCODE_MEMO_HASH_BYTES];
};

struct vcs_zcode_memo_eval_v1 {
    enum vcs_zcode_memo_decision decision;
    uint8_t selected_artifact_root[VCS_ZCODE_MEMO_HASH_BYTES];
    size_t valid_pass_hosts;
    size_t valid_fail_hosts;
    size_t ignored_receipts;
    uint16_t audit_roll_bps;
};

const char *vcs_zcode_memo_result_string(enum vcs_zcode_memo_result result);
const char *vcs_zcode_memo_decision_string(enum vcs_zcode_memo_decision decision);

/* Compute the canonical SHA3-256 binary Merkle root of a strictly sorted list
 * of (rel_path, content_sha3) inputs using O(log N) fixed stack (zero heap). */
enum vcs_zcode_memo_result vcs_zcode_memo_frontier_root(
    const struct vcs_zcode_memo_input_v1 *inputs, size_t input_count,
    uint8_t root_out[VCS_ZCODE_MEMO_HASH_BYTES]);

/* Compute the 32-byte cryptographic memo key binding tool binary, platform ABI,
 * input frontier root, kind, and canonical target name. */
enum vcs_zcode_memo_result vcs_zcode_memo_key_compute(
    const struct vcs_zcode_memo_key_v1 *key,
    uint8_t memo_key_out[VCS_ZCODE_MEMO_HASH_BYTES]);

/* Sign a memo receipt with an Ed25519 seed (deriving host_pubkey & signature)
 * and serialize its canonical 184-byte wire representation if wire_out != NULL. */
enum vcs_zcode_memo_result vcs_zcode_memo_receipt_sign(
    struct vcs_zcode_memo_receipt_v1 *receipt,
    const uint8_t host_seed[32],
    uint8_t wire_out[VCS_ZCODE_MEMO_RECEIPT_WIRE_BYTES]);

/* Serialize a receipt into its canonical 184-byte little-endian wire format. */
enum vcs_zcode_memo_result vcs_zcode_memo_receipt_serialize(
    const struct vcs_zcode_memo_receipt_v1 *receipt,
    uint8_t wire_out[VCS_ZCODE_MEMO_RECEIPT_WIRE_BYTES]);

/* Parse a canonical 184-byte wire receipt and verify its Ed25519 signature. */
enum vcs_zcode_memo_result vcs_zcode_memo_receipt_parse_verify(
    const uint8_t *wire, size_t wire_len,
    struct vcs_zcode_memo_receipt_v1 *receipt_out);

/* Verify an in-memory receipt's canonical fields and Ed25519 signature. */
enum vcs_zcode_memo_result vcs_zcode_memo_receipt_verify(
    const struct vcs_zcode_memo_receipt_v1 *receipt);

/* Evaluate signed receipts against expected_memo_key under quorum, freshness,
 * divergence/equivocation, and deterministic spot-check audit policy. */
enum vcs_zcode_memo_result vcs_zcode_memo_evaluate(
    const uint8_t expected_memo_key[VCS_ZCODE_MEMO_HASH_BYTES],
    const struct vcs_zcode_memo_receipt_v1 *receipts, size_t receipt_count,
    const struct vcs_zcode_memo_policy_v1 *policy,
    struct vcs_zcode_memo_eval_v1 *eval_out);

#endif /* VCS_ZCODE_MERKLE_MEMO_H */
