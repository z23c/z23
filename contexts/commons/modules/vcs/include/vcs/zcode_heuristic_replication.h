/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: replication qualification for heuristics and signed PQ receipts. */
#ifndef ZCL_VCS_ZCODE_HEURISTIC_REPLICATION_H
#define ZCL_VCS_ZCODE_HEURISTIC_REPLICATION_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "vcs/build_action.h"
#include "vcs/zcode_attention_bid.h"

#define VCS_ZCODE_HEURISTIC_REPLICATION_MAX_STATEMENTS 64u
#define VCS_ZCODE_HEURISTIC_REPLICATION_SNAPSHOT_VERSION 1u
#define VCS_ZCODE_HEURISTIC_REPLICATION_SNAPSHOT_DOMAIN \
    "zcl.heuristic_replication_snapshot.v1"

enum vcs_zcode_heuristic_replication_reason {
    VCS_ZCODE_HEURISTIC_REPLICATION_REASON_NONE = 0,
    VCS_ZCODE_HEURISTIC_REPLICATION_REASON_BELOW_THRESHOLD = 1,
    VCS_ZCODE_HEURISTIC_REPLICATION_REASON_INCONCLUSIVE = 2,
    VCS_ZCODE_HEURISTIC_REPLICATION_REASON_CONTRADICTED = 3,
};

/* Output of caller-owned local acceptance policy. Roots are exact, sorted,
 * and unique. CAS presence, a signature, or a global index never inserts a
 * row. The policy root owns any stronger claim that distinct signing keys
 * correspond to independent people, operators, or machines. */
struct vcs_zcode_heuristic_replication_snapshot_v1 {
    uint16_t schema_version;
    uint16_t statement_count;
    uint8_t local_policy_root[32];
    uint8_t expected_evaluator_signer[32];
    uint8_t heuristic_root[32];
    uint8_t anchor_statement_root[32];
    uint8_t statement_roots
        [VCS_ZCODE_HEURISTIC_REPLICATION_MAX_STATEMENTS][32];
};

struct vcs_zcode_heuristic_replication_report {
    bool complete;
    bool qualified;
    uint8_t reason;
    uint16_t validated_count;
    uint16_t replicated_count;
    uint16_t contradicted_count;
    uint16_t inconclusive_count;
    uint16_t required_reproductions;
    uint8_t study_root[32];
    uint8_t original_result_root[32];
    uint8_t snapshot_root[32];
};

/* Verify an exact RESULT anchor and its benchmark_result.v1, study, task,
 * CAS candidate, and caller-supplied canonical fixed action, then fold the
 * caller-accepted signed REPLICATION statements. Distinct keys
 * are an exact cryptographic observation, not proof of distinct operators.
 * REPLICATED rows count; INCONCLUSIVE rows do not; CONTRADICTED rows prevent
 * qualification. Below-threshold evidence is a complete UNDETERMINED report,
 * never retirement. Missing, corrupt, replayed, or misbound accepted evidence
 * fails atomically. This read-only projection grants no lifecycle, acceptance,
 * execution, publication, consensus, wallet, or deployment authority. */
enum vcs_zcode_attention_error vcs_zcode_heuristic_replication_fold(
    const char *workspace,
    const struct vcs_zcode_heuristic_v1 *heuristic,
    const struct vcs_build_action_v1 *action,
    const struct vcs_zcode_heuristic_replication_snapshot_v1 *snapshot,
    int64_t now_unix,
    struct vcs_zcode_heuristic_replication_report *report);

/* ── Signed replication receipt, pq.v1 ─────────────────────────────────
 * One independent replicator's SLH-DSA-SHAKE-192s signature over one replay
 * of one heuristic's benchmark: which heuristic was replayed, against which
 * baseline result, on which dataset, by whom and for which author, and with
 * what outcome. Security rests on SHAKE256 alone. A receipt is its
 * replicator's attestation: it grants no acceptance, selection, execution or
 * publication authority, and nothing here judges the evidence it names or
 * the delta it carries.
 *
 * Wire: fixed 16513 bytes, little-endian integers, one canonical encoding.
 *     0   7  magic "Z23HRPQ"
 *     7   1  version = ZCODE_HEURISTIC_REPLICATION_PQ_VERSION
 *     8   1  alg     = ZCODE_HEURISTIC_REPLICATION_PQ_ALG
 *     9  32  heuristic_root  non-zero: the heuristic that was replayed
 *    41  32  baseline_root   non-zero: the result it was replayed against
 *    73  32  dataset_root    non-zero: the data it was replayed on
 *   105  48  replicator_pk   non-zero and different from author_pk
 *   153  48  author_pk       non-zero
 *   201   8  replicated_at_unix  i64, positive, carried and never judged
 *   209   8  sample_count    u64, non-zero
 *   217   4  delta_bps       i32, -10000..10000
 *   221   4  replication_flags u32, inside the KNOWN_FLAGS set below
 *   225  64  target_triple   1..63 bytes of [a-z0-9_-], NUL, zero tail,
 *                        and no empty hyphen-separated segment
 *   289 16224 signature      zcl_slhdsa_envelope over bytes 0..288 under
 *                            ZCODE_HEURISTIC_REPLICATION_PQ_DOMAIN
 * 16513 bytes in all; bytes 0..288 are the body. Freshness, replay and
 * replicator trust stay the caller's policy. */
#define ZCODE_HEURISTIC_REPLICATION_PQ_DOMAIN \
    "z23.zcode.heuristic_replication.pq.v1"
#define ZCODE_HEURISTIC_REPLICATION_PQ_MAGIC "Z23HRPQ"
#define ZCODE_HEURISTIC_REPLICATION_PQ_MAGIC_BYTES 7u
#define ZCODE_HEURISTIC_REPLICATION_PQ_VERSION 1u
#define ZCODE_HEURISTIC_REPLICATION_PQ_ALG 1u
#define ZCODE_HEURISTIC_REPLICATION_PQ_ROOT_BYTES 32u
#define ZCODE_HEURISTIC_REPLICATION_PQ_PK_BYTES 48u
#define ZCODE_HEURISTIC_REPLICATION_PQ_SK_BYTES 96u
#define ZCODE_HEURISTIC_REPLICATION_PQ_SIG_BYTES 16224u
#define ZCODE_HEURISTIC_REPLICATION_PQ_TARGET_BYTES 64u
#define ZCODE_HEURISTIC_REPLICATION_PQ_DELTA_BPS_MIN (-10000)
#define ZCODE_HEURISTIC_REPLICATION_PQ_DELTA_BPS_MAX 10000
#define ZCODE_HEURISTIC_REPLICATION_PQ_BODY_BYTES \
    (ZCODE_HEURISTIC_REPLICATION_PQ_MAGIC_BYTES + 2u + \
     3u * ZCODE_HEURISTIC_REPLICATION_PQ_ROOT_BYTES + \
     2u * ZCODE_HEURISTIC_REPLICATION_PQ_PK_BYTES + 8u + 8u + 4u + 4u + \
     ZCODE_HEURISTIC_REPLICATION_PQ_TARGET_BYTES)
#define ZCODE_HEURISTIC_REPLICATION_PQ_WIRE_BYTES \
    (ZCODE_HEURISTIC_REPLICATION_PQ_BODY_BYTES + \
     ZCODE_HEURISTIC_REPLICATION_PQ_SIG_BYTES)

/* What the replicator attests about how the replay was run. */
enum zcode_heuristic_replication_pq_flag {
    /* delta_bps was computed under a comparison policy fixed before the
     * replay, not chosen after seeing its outcome. */
    ZCODE_HEURISTIC_REPLICATION_PQ_FLAG_PREREGISTERED_PROTOCOL = 1u << 0,
    /* dataset_root names data the heuristic was not tuned on. */
    ZCODE_HEURISTIC_REPLICATION_PQ_FLAG_HELD_OUT_DATASET = 1u << 1,
};

/* The set is closed: any other bit is refused, so a receipt carrying a
 * meaning this code does not know never passes as a plain one. */
#define ZCODE_HEURISTIC_REPLICATION_PQ_KNOWN_FLAGS \
    (ZCODE_HEURISTIC_REPLICATION_PQ_FLAG_PREREGISTERED_PROTOCOL | \
     ZCODE_HEURISTIC_REPLICATION_PQ_FLAG_HELD_OUT_DATASET)

enum zcode_heuristic_replication_pq_error {
    ZCODE_HEURISTIC_REPLICATION_PQ_OK = 0,
    /* a required pointer is NULL */
    ZCODE_HEURISTIC_REPLICATION_PQ_ARGUMENT_ERROR,
    /* buffers share a byte, or a span wraps the address space */
    ZCODE_HEURISTIC_REPLICATION_PQ_OVERLAP_ERROR,
    /* out_cap is below the wire */
    ZCODE_HEURISTIC_REPLICATION_PQ_CAPACITY_ERROR,
    /* length or magic */
    ZCODE_HEURISTIC_REPLICATION_PQ_WIRE_ERROR,
    ZCODE_HEURISTIC_REPLICATION_PQ_VERSION_ERROR,
    ZCODE_HEURISTIC_REPLICATION_PQ_ALG_ERROR,
    /* a zero heuristic, baseline or dataset root */
    ZCODE_HEURISTIC_REPLICATION_PQ_ROOT_ERROR,
    /* a zero key, or a signing key that disagrees with its public key */
    ZCODE_HEURISTIC_REPLICATION_PQ_KEY_ERROR,
    /* the replicator is the author */
    ZCODE_HEURISTIC_REPLICATION_PQ_SELF_REPLICATION_ERROR,
    /* replicated_at_unix is not positive */
    ZCODE_HEURISTIC_REPLICATION_PQ_TIME_ERROR,
    /* a zero sample_count */
    ZCODE_HEURISTIC_REPLICATION_PQ_SAMPLE_ERROR,
    /* delta_bps outside -10000..10000 */
    ZCODE_HEURISTIC_REPLICATION_PQ_DELTA_ERROR,
    /* a bit outside the known flags */
    ZCODE_HEURISTIC_REPLICATION_PQ_FLAG_ERROR,
    /* target_triple is not a lowercase triple */
    ZCODE_HEURISTIC_REPLICATION_PQ_TARGET_ERROR,
    /* the replicator is not the pinned one */
    ZCODE_HEURISTIC_REPLICATION_PQ_PIN_ERROR,
    ZCODE_HEURISTIC_REPLICATION_PQ_SIGNATURE_ERROR,
};

/* Fields follow the wire. signature is filled only by verify; sign ignores
 * it. */
struct zcode_heuristic_replication_pq {
    uint8_t heuristic_root[ZCODE_HEURISTIC_REPLICATION_PQ_ROOT_BYTES];
    uint8_t baseline_root[ZCODE_HEURISTIC_REPLICATION_PQ_ROOT_BYTES];
    uint8_t dataset_root[ZCODE_HEURISTIC_REPLICATION_PQ_ROOT_BYTES];
    uint8_t replicator_pk[ZCODE_HEURISTIC_REPLICATION_PQ_PK_BYTES];
    uint8_t author_pk[ZCODE_HEURISTIC_REPLICATION_PQ_PK_BYTES];
    int64_t replicated_at_unix;
    uint64_t sample_count;
    int32_t delta_bps;
    uint32_t replication_flags;
    char target_triple[ZCODE_HEURISTIC_REPLICATION_PQ_TARGET_BYTES];
    uint8_t signature[ZCODE_HEURISTIC_REPLICATION_PQ_SIG_BYTES];
};

/* Sign receipt as replicator_pk and write the wire to out. Refuses a NULL
 * argument; any two of receipt, replicator_pk, replicator_sk,
 * out[0..out_cap) and out_len that share a byte or run past the top of the
 * address space; an out_cap below the wire size; a receipt that breaks the
 * wire rules; a replicator_pk other than receipt->replicator_pk; and a
 * secret key whose last 48 bytes differ from replicator_pk. The signature
 * is verified under replicator_pk before out is written, so on refusal out
 * and *out_len keep their bytes. Signing is deterministic: one receipt and
 * key give one wire. Nothing is allocated. The caller owns replicator_sk
 * and cleanses it. */
[[nodiscard]] enum zcode_heuristic_replication_pq_error
zcode_heuristic_replication_pq_sign(
    const struct zcode_heuristic_replication_pq *receipt,
    const uint8_t replicator_pk[ZCODE_HEURISTIC_REPLICATION_PQ_PK_BYTES],
    const uint8_t replicator_sk[ZCODE_HEURISTIC_REPLICATION_PQ_SK_BYTES],
    uint8_t *out, size_t out_cap, size_t *out_len);

/* Verify wire: its exact size, header and field rules, then the signature
 * under the wire's own replicator_pk. A non-NULL pinned_replicator_pk_opt
 * must equal that key and is compared before the signature is checked;
 * without one the wire proves only that the replicator it names signed it.
 * out receives the receipt, signature included, only when everything
 * passes, and may be NULL to verify alone. wire, the pin and out must not
 * share a byte. Nothing is allocated. */
[[nodiscard]] enum zcode_heuristic_replication_pq_error
zcode_heuristic_replication_pq_verify(
    const uint8_t *wire, size_t wire_len,
    const uint8_t pinned_replicator_pk_opt[
        ZCODE_HEURISTIC_REPLICATION_PQ_PK_BYTES],
    struct zcode_heuristic_replication_pq *out);

/* True when receipt replays exactly expected_heuristic_root against
 * expected_baseline_root; the dataset, the keys and the outcome are free to
 * differ. A pure comparison of two fields: no signature is checked, so
 * apply it to a receipt that verify accepted. A NULL argument or an all-zero
 * expected root never matches. */
[[nodiscard]] bool zcode_heuristic_replication_pq_matches(
    const struct zcode_heuristic_replication_pq *receipt,
    const uint8_t expected_heuristic_root[
        ZCODE_HEURISTIC_REPLICATION_PQ_ROOT_BYTES],
    const uint8_t expected_baseline_root[
        ZCODE_HEURISTIC_REPLICATION_PQ_ROOT_BYTES]);

#endif /* ZCL_VCS_ZCODE_HEURISTIC_REPLICATION_H */
