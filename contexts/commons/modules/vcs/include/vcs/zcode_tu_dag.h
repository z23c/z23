/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Content-addressed distributed C23 translation-unit build DAG,
 *          sticky encrypted-worker HRW partitioning, Ed25519 TU receipts,
 *          commutative Merkle build proofs, and divergence detection. */

#ifndef ZCL_VCS_ZCODE_TU_DAG_H
#define ZCL_VCS_ZCODE_TU_DAG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define VCS_ZCODE_TU_DAG_VERSION 1u
#define VCS_ZCODE_TU_ACTION_DOMAIN "zcl.zcode.tu_action.v1"
#define VCS_ZCODE_TU_RECEIPT_DOMAIN "zcl.zcode.tu_receipt.v1"
#define VCS_ZCODE_TU_RECEIPT_ROOT_DOMAIN "zcl.zcode.tu_receipt_root.v1"
#define VCS_ZCODE_TU_HRW_DOMAIN "zcl.zcode.tu_hrw.v1"
#define VCS_ZCODE_TU_BUILD_PROOF_DOMAIN "zcl.zcode.tu_build_proof.v1"

#define VCS_ZCODE_TU_PATH_MAX 128u
#define VCS_ZCODE_TU_RECEIPT_BODY_BYTES 160u
#define VCS_ZCODE_TU_RECEIPT_WIRE_BYTES 224u
#define VCS_ZCODE_TU_DAG_MAX_ACTIONS 64u
#define VCS_ZCODE_TU_DAG_MAX_RECEIPTS 128u
#define VCS_ZCODE_TU_DAG_MAX_WORKERS 32u
#define VCS_ZCODE_TU_WORKER_WEIGHT_CAP 64u

enum vcs_zcode_tu_result {
    VCS_ZCODE_TU_OK = 0,
    VCS_ZCODE_TU_BAD_INPUT,
    VCS_ZCODE_TU_BAD_ACTION,
    VCS_ZCODE_TU_BAD_WIRE,
    VCS_ZCODE_TU_BAD_SIGNATURE,
    VCS_ZCODE_TU_DUPLICATE_ACTION,
    VCS_ZCODE_TU_NO_ENCRYPTED_WORKER,
    VCS_ZCODE_TU_UNAUTHORIZED_WORKER,
    VCS_ZCODE_TU_STALE_RECEIPT,
    VCS_ZCODE_TU_UNKNOWN_ACTION,
    VCS_ZCODE_TU_TOOLCHAIN_MISMATCH,
    VCS_ZCODE_TU_WORKER_EQUIVOCATION,
    VCS_ZCODE_TU_DIVERGENCE,
    VCS_ZCODE_TU_INCOMPLETE,
};

/* Content-addressed compilation input for one C23 translation unit (.c -> .o). */
struct vcs_zcode_tu_action_v1 {
    uint16_t schema_version;
    uint8_t toolchain_capsule_root[32];
    uint8_t flags_root[32];
    uint8_t source_sha3[32];
    uint8_t header_closure_root[32];
    char rel_path[VCS_ZCODE_TU_PATH_MAX];
};

/* Encrypted Noise XXhfs fleet worker descriptor for sticky HRW partitioning. */
struct vcs_zcode_tu_worker_v1 {
    uint8_t worker_pubkey[32];
    uint8_t noise_fingerprint[32];
    bool noise_established; /* fail-closed: unencrypted workers are ignored */
    bool via_tor;           /* direct Noise/TCP preferred over Tor */
    int64_t rtt_us;         /* measured RTT in us (<=0 unknown) */
    uint16_t weight;        /* CPU capacity weight, clamped [1..64] */
};

/* Fixed 224-byte Ed25519-signed compile receipt for one translation unit. */
struct vcs_zcode_tu_receipt_v1 {
    uint16_t schema_version;
    uint8_t tu_action_root[32];
    uint8_t toolchain_capsule_root[32];
    uint8_t obj_sha3[32];
    uint64_t obj_bytes;
    uint64_t compile_us;
    int64_t compiled_unix;
    uint8_t worker_pubkey[32];
    uint8_t signature[64];
};

struct vcs_zcode_tu_assembly_policy_v1 {
    uint16_t min_matching_workers; /* >= 1; 2+ enforces multi-node repro */
    uint32_t max_receipt_age_seconds; /* 0 = no age cap */
    bool require_allowlist;
    const uint8_t (*allowed_workers)[32];
    size_t allowed_worker_count;
};

/* Portable witness populated on VCS_ZCODE_TU_DIVERGENCE or EQUIVOCATION. */
struct vcs_zcode_tu_divergence_v1 {
    uint8_t tu_action_root[32];
    uint8_t worker_a_pubkey[32];
    uint8_t obj_a_sha3[32];
    uint64_t obj_a_bytes;
    uint8_t worker_b_pubkey[32];
    uint8_t obj_b_sha3[32];
    uint64_t obj_b_bytes;
};

struct vcs_zcode_tu_build_proof_v1 {
    uint32_t total_actions;
    uint32_t satisfied_actions;
    uint32_t missing_actions;
    uint32_t verified_receipts;
    uint8_t build_proof_root[32];
    struct vcs_zcode_tu_divergence_v1 divergence;
};

const char *vcs_zcode_tu_result_string(enum vcs_zcode_tu_result result);

enum vcs_zcode_tu_result vcs_zcode_tu_action_validate(
    const struct vcs_zcode_tu_action_v1 *action);

enum vcs_zcode_tu_result vcs_zcode_tu_action_root(
    const struct vcs_zcode_tu_action_v1 *action, uint8_t out_root[32]);

/* Assign each action to an encrypted (noise_established) worker using
 * sticky cache-affinity weighted SHA3-256 HRW hashing keyed by
 * (toolchain_capsule_root, rel_path, noise_fingerprint). Prefers direct
 * Noise/TCP over Tor and lower 10 ms RTT locality buckets. Writes the chosen
 * worker's index in `workers[]` into `assigned_worker_idx[i]`. */
enum vcs_zcode_tu_result vcs_zcode_tu_plan_assign(
    const struct vcs_zcode_tu_action_v1 *actions, size_t action_count,
    const struct vcs_zcode_tu_worker_v1 *workers, size_t worker_count,
    size_t *assigned_worker_idx);

enum vcs_zcode_tu_result vcs_zcode_tu_receipt_seal(
    struct vcs_zcode_tu_receipt_v1 *receipt,
    const uint8_t secret[32], const uint8_t pubkey[32]);

enum vcs_zcode_tu_result vcs_zcode_tu_receipt_serialize(
    const struct vcs_zcode_tu_receipt_v1 *receipt,
    uint8_t out[VCS_ZCODE_TU_RECEIPT_WIRE_BYTES]);

enum vcs_zcode_tu_result vcs_zcode_tu_receipt_parse(
    const uint8_t *wire, size_t wire_len,
    struct vcs_zcode_tu_receipt_v1 *out);

enum vcs_zcode_tu_result vcs_zcode_tu_receipt_verify(
    const struct vcs_zcode_tu_receipt_v1 *receipt);

enum vcs_zcode_tu_result vcs_zcode_tu_receipt_root(
    const struct vcs_zcode_tu_receipt_v1 *receipt, uint8_t out_root[32]);

/* Assemble signed TU receipts (in any arrival order) against a DAG of actions.
 * Verifies Ed25519 signatures, allowlist/freshness, detects single-worker
 * equivocation and cross-worker object divergence, and emits an order-invariant
 * canonical build_proof_root once every action meets min_matching_workers. */
enum vcs_zcode_tu_result vcs_zcode_tu_build_assemble(
    const struct vcs_zcode_tu_action_v1 *actions, size_t action_count,
    const struct vcs_zcode_tu_receipt_v1 *receipts, size_t receipt_count,
    const struct vcs_zcode_tu_assembly_policy_v1 *policy,
    int64_t now_unix,
    struct vcs_zcode_tu_build_proof_v1 *proof_out);

/* Optional trusted snapshot. One serial queue per worker, weight is relative
 * throughput. queue_delay_us includes outstanding work outside this plan.
 * Mark unreachable on disconnect or expired telemetry. */
struct vcs_zcode_tu_load_v1 {
    bool reachable;
    bool healthy;
    bool thermally_throttled;
    uint32_t available_ram_mib;
    uint32_t bytes_per_second;
    uint32_t queue_delay_us;
    uint32_t in_flight; /* outside this plan */
    uint32_t capacity; /* hard limit including planned jobs */
};

struct vcs_zcode_tu_cost_v1 {
    uint32_t cpu_us; /* at unit weight */
    uint32_t input_bytes;
    uint32_t result_bytes;
    uint32_t required_ram_mib;
    uint32_t warm_workers; /* bit i means all inputs present on worker i */
};

struct vcs_zcode_tu_batch_v1 {
    const struct vcs_zcode_tu_action_v1 *actions;
    const struct vcs_zcode_tu_cost_v1 *costs;
    size_t action_count;
    const struct vcs_zcode_tu_worker_v1 *workers;
    const struct vcs_zcode_tu_load_v1 *loads;
    size_t worker_count;
    const struct vcs_zcode_tu_assembly_policy_v1 *policy; /* explicit allowlist */
};

struct vcs_zcode_tu_placement_v1 {
    uint8_t action_root[32];
    uint32_t retired_workers;
    uint8_t ranked[VCS_ZCODE_TU_DAG_MAX_WORKERS]; /* primary first */
    size_t ranked_count;
    uint64_t predicted_completion_us;
    uint64_t service_us; /* outstanding reservation excluding queue delay */
    int64_t dispatched_unix;
    /* Verified observations survive retries. A conflict permanently fences acceptance. */
    struct vcs_zcode_tu_receipt_v1 observed;
    uint32_t observed_workers;
    enum vcs_zcode_tu_result conflict;
    struct vcs_zcode_tu_divergence_v1 conflict_witness;
    bool complete;
    struct vcs_zcode_tu_receipt_v1 accepted;
};

/* Zero-initialize once per batch and serialize updates. Keep actions and
 * worker identities in fixed order. On refresh only newly assigned indices
 * appear in order[]. INCOMPLETE leaves unplaced TUs pending for retry.
 * Never reissue a TU to a retired signer (v1 receipts have no attempt ID). */
struct vcs_zcode_tu_plan_v1 {
    size_t action_count;
    size_t worker_count;
    uint8_t keys[VCS_ZCODE_TU_DAG_MAX_WORKERS][32];
    struct vcs_zcode_tu_placement_v1 placements[VCS_ZCODE_TU_DAG_MAX_ACTIONS];
    size_t order[VCS_ZCODE_TU_DAG_MAX_ACTIONS];
    size_t order_count;
};

enum vcs_zcode_tu_result vcs_zcode_tu_dispatch(
    const struct vcs_zcode_tu_batch_v1 *batch, int64_t now_unix,
    struct vcs_zcode_tu_plan_v1 *plan);

/* OK only on first acceptance. Expired or revoked receipts from assigned
 * or previously observed TU signers still witness conflicts, never completion.
 * Discard a conflicted plan even if a
 * previously completed action diverges. Feed accepted receipts to build_assemble
 * for the final proof and any multi-worker quorum across independent plans. */
enum vcs_zcode_tu_result vcs_zcode_tu_accept(
    const struct vcs_zcode_tu_batch_v1 *batch, int64_t now_unix,
    struct vcs_zcode_tu_plan_v1 *plan, size_t action_idx,
    const struct vcs_zcode_tu_receipt_v1 *receipt,
    struct vcs_zcode_tu_divergence_v1 *witness);

#endif /* ZCL_VCS_ZCODE_TU_DAG_H */
