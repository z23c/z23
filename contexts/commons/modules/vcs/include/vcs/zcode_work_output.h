/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Action-bound fixed-work output over the existing content.v2 swarm. */

#ifndef ZCL_VCS_ZCODE_WORK_OUTPUT_H
#define ZCL_VCS_ZCODE_WORK_OUTPUT_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#define ZCODE_WORK_OUTPUT_PQ_DOMAIN "z23.zcode.work_output.pq.v1"
#define ZCODE_WORK_OUTPUT_PQ_PAYLOAD_BYTES 264u
#define ZCODE_WORK_OUTPUT_PQ_SIGNATURE_BYTES 16224u
#define ZCODE_WORK_OUTPUT_PQ_WIRE_BYTES 16488u
#define ZCODE_WORK_OUTPUT_PQ_FLAG_BUILD 1u
#define ZCODE_WORK_OUTPUT_PQ_FLAG_TEST 2u
#define ZCODE_WORK_OUTPUT_PQ_FLAG_ARTIFACT 4u
#define ZCODE_WORK_OUTPUT_PQ_FLAGS_KNOWN 7u

struct zcode_work_output_pq {
    uint8_t task_root[32], input_root[32], output_root[32], log_root[32];
    uint8_t worker_pk[48];
    uint64_t completed_at_unix;
    int32_t exit_code;
    uint32_t output_flags;
    char target_triple[64];
};

/* Wire: ZWOP, u16le version=1, u16le algorithm=1 (SHAKE-192s),
 * the four roots in declaration order, worker_pk, u64le timestamp,
 * u32le two's-complement exit_code, u32le flags, target, signature.
 * Target is lowercase ASCII a-z/0-9/_ with >=3 nonempty hyphen-separated
 * components, terminated by NUL and zero-padded to 64 bytes. Roots and
 * worker key are nonzero; output_root may be zero only for a failed exit.
 * Flags describe claimed build, test and artifact work; they grant no authority.
 *
 * All spans must be accessible, stable and pairwise disjoint, including
 * input/input pairs and the FULL output capacity. Failures leave every caller
 * byte untouched, including *out_len. The secret is exactly 96 bytes and must
 * bind pk at sk+48; callers cleanse it. Verify accepts an optional 48-byte worker
 * pin. Success authenticates claims, never executes or authorizes work. */
[[nodiscard]] bool zcode_work_output_pq_sign(
    const struct zcode_work_output_pq *record, const uint8_t pk[48],
    const uint8_t sk[96], uint8_t *out, size_t out_cap, size_t *out_len);
[[nodiscard]] bool zcode_work_output_pq_verify(
    const uint8_t *wire, size_t wire_len, const uint8_t worker_pin[48],
    struct zcode_work_output_pq *out);
/* Call on a successfully verified record: this predicate compares claims
 * and successful exit status; it cannot establish signature provenance. */
[[nodiscard]] bool zcode_work_output_pq_matches_task(
    const struct zcode_work_output_pq *record,
    const uint8_t task_root[32], const uint8_t input_root[32]);

#define VCS_ZCODE_WORK_OUTPUT_ACTION_PATH "action"
#define VCS_ZCODE_WORK_OUTPUT_BYTES_PATH "output"

struct vcs_package_store;

enum vcs_zcode_work_output_result {
    VCS_ZCODE_WORK_OUTPUT_OK = 0,
    VCS_ZCODE_WORK_OUTPUT_NULL,
    VCS_ZCODE_WORK_OUTPUT_EMPTY,
    VCS_ZCODE_WORK_OUTPUT_LIMIT,
    VCS_ZCODE_WORK_OUTPUT_STORE,
    VCS_ZCODE_WORK_OUTPUT_ABSENT,
    VCS_ZCODE_WORK_OUTPUT_SHAPE,
    VCS_ZCODE_WORK_OUTPUT_CORRUPT,
    VCS_ZCODE_WORK_OUTPUT_ALLOC,
};

const char *vcs_zcode_work_output_result_string(
    enum vcs_zcode_work_output_result result);

/* A work output is an ordinary content.v2 package with exactly two files:
 * the 32-byte immutable action root and the output bytes. The package root is
 * therefore both the transfer address and the receipt's action-bound output
 * commitment. No new store, cache authority, or swarm message is introduced. */
enum vcs_zcode_work_output_result vcs_zcode_work_output_put(
    struct vcs_package_store *store, const uint8_t action_root[32],
    const uint8_t *bytes, size_t len, uint8_t package_root[32]);

/* Reconstruct and re-verify a complete carrier. Allocates *out; caller frees.
 * The expected action root is mandatory and is checked before output bytes are
 * returned. */
enum vcs_zcode_work_output_result vcs_zcode_work_output_get_bounded(
    struct vcs_package_store *store, const uint8_t package_root[32],
    const uint8_t expected_action_root[32], size_t max_bytes,
    uint8_t **out, size_t *out_len);

enum vcs_zcode_work_output_result vcs_zcode_work_output_get(
    struct vcs_package_store *store, const uint8_t package_root[32],
    const uint8_t expected_action_root[32], uint8_t **out, size_t *out_len);

#endif /* ZCL_VCS_ZCODE_WORK_OUTPUT_H */
