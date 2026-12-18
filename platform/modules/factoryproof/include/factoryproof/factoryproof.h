/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: canonical S72 signed objects and deterministic factory admission. */
#ifndef ZCL_FACTORYPROOF_FACTORYPROOF_H
#define ZCL_FACTORYPROOF_FACTORYPROOF_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum {
    FPROOF_ID_MAX = 64,
    FPROOF_HASH = 32,
    FPROOF_PK = 48,
    FPROOF_SK = 96,
    FPROOF_SIG = 16224,
    FPROOF_MAX_KEYS = 64,
    FPROOF_MAX_ITEMS = 64,
    /* Header, root, three prefixed IDs, verdict, digest, key, signature. */
    FPROOF_WIRE_MAX = 7 + FPROOF_HASH + 3 * (2 + FPROOF_ID_MAX) + 1 + FPROOF_HASH
                  + FPROOF_PK + FPROOF_SIG
};

enum fproof_kind { FPROOF_CANDIDATE = 1, FPROOF_RECEIPT = 2, FPROOF_AUDIT = 3 };
enum fproof_role { FPROOF_AUTHOR = 1, FPROOF_RUNNER = 2, FPROOF_AUDITOR = 4 };

enum fproof_result {
    FPROOF_OK, FPROOF_POLICY, FPROOF_LIMIT, FPROOF_WIRE, FPROOF_SIGNATURE, FPROOF_UNAUTHORIZED,
    FPROOF_BINDING, FPROOF_SELF_AUDIT, FPROOF_FAMILY, FPROOF_FAIL, FPROOF_PLATFORM, FPROOF_QUORUM
};

struct fproof_id {
    uint16_t len;
    uint8_t bytes[FPROOF_ID_MAX];
};

struct fproof_object {
    uint8_t kind;
    uint8_t candidate_root[FPROOF_HASH];
    uint8_t pk[FPROOF_PK]; /* Author, runner, or auditor according to kind. */
    union {
        struct {
            uint8_t base_commit[FPROOF_HASH];
            struct fproof_id author_model;
        } candidate;
        struct {
            struct fproof_id host_os, host_arch, gate_name;
            uint8_t verdict;
            uint8_t output_digest[FPROOF_HASH];
        } receipt;
        struct {
            struct fproof_id auditor_model;
            uint8_t exact_blob_merkle[FPROOF_HASH];
            uint8_t verdict;
        } audit;
    };
};

struct fproof_wire {
    const uint8_t *data;
    size_t len;
};

struct fproof_pin {
    uint8_t pk[FPROOF_PK];
    uint8_t roles;
    struct fproof_id model, family;
};

/* All three thresholds count distinct contributions. A runner's smallest
 * complete receipt (bytewise lexicographic order) selects its (OS, arch).
 * Every supplied signed FAIL is considered, including duplicate votes. */
struct fproof_policy {
    uint8_t candidate_root[FPROOF_HASH], base_commit[FPROOF_HASH];
    uint8_t exact_blob_merkle[FPROOF_HASH];
    struct fproof_id gate_name;
    const struct fproof_pin *pins;
    size_t pin_count;
    size_t min_runners, min_auditors, min_platforms;
    bool distinct_audit_family;
};

/* Caller owns all storage. Output must be disjoint from inputs.
 * fproof_sign rejects overlapping inputs/outputs before writing either output.
 * With valid disjoint outputs, failure sets *written to zero. If signing
 * or signature verification fails, the attempted envelope is also wiped.
 * The caller retains responsibility for cleansing the secret key. */
bool fproof_sign(const struct fproof_object *object, const uint8_t sk[FPROOF_SK],
             uint8_t *out, size_t capacity, size_t *written);

/* Decode and authenticate one canonical envelope. Failure leaves *out
 * untouched, including when it overlaps the wire. */
enum fproof_result fproof_verify(struct fproof_wire wire, struct fproof_object *out);

/* Evidence may be NULL at count zero. All inputs remain immutable during
 * admission. Earlier refusal codes take priority regardless of input order.
 * FPROOF_OK authenticates the pinned signers' assertions about this candidate. */
enum fproof_result fproof_admit(const struct fproof_policy *policy,
                        struct fproof_wire candidate,
                        const struct fproof_wire *evidence, size_t count);

enum { FACTORY_DAG_MAX_NODES = 64 };
enum factory_dag_kind {
    FACTORY_DAG_FETCH = 1, FACTORY_DAG_COMPILE, FACTORY_DAG_LINK,
    FACTORY_DAG_TEST, FACTORY_DAG_ATTEST
};

struct factory_dag_node {
    struct fproof_id id;
    uint8_t kind;
    /* Nonzero externally asserted content commitments. A multi-input root
     * is opaque: this API does not invent an aggregation or execution rule. */
    uint8_t input_root[FPROOF_HASH], recipe_hash[FPROOF_HASH];
    uint8_t output_root[FPROOF_HASH];
    size_t dep_count;
    uint8_t deps[FACTORY_DAG_MAX_NODES]; /* Indices in the supplied nodes. */
};

struct factory_dag {
    size_t count;
    struct factory_dag_node nodes[FACTORY_DAG_MAX_NODES];
};

/* Accept nonempty, weakly connected DAGs with unique canonical IDs and
 * edges. Kahn selection chooses the lexicographically smallest ready ID.
 * order contains original indices; only count bytes are written.
 * Root framing: "z23.factory.dag.v1" including NUL, u8(count), then nodes
 * in canonical order: u8(id.len), id bytes, u8(kind), input_root,
 * recipe_hash, output_root, u8(dep_count), ascending u8 canonical dependency
 * positions. SHA3-256 hashes these bytes, never C structure representations.
 * Outputs must be disjoint from inputs; invalid calls leave them unchanged. */
bool factory_dag_order(const struct factory_dag *dag,
                       uint8_t order[FACTORY_DAG_MAX_NODES]);
bool factory_dag_root(const struct factory_dag *dag, uint8_t root[FPROOF_HASH]);

/* Proofs additionally require one sink, completed_steps == count and a
 * final_root equal to that sink's output_root. Target is a canonical ID.
 * Payload: DAG root, u8(target.len), target bytes, u8(completed_steps),
 * final_root. SHAKE_192S envelope domain: z23.factory.dag.proof.v1.
 * Verification uses the caller's pinned pk. This authenticates assertions,
 * not execution. Seal verifies its new signature against pk before success.
 * Outputs must be disjoint from each other and all inputs. Alias rejection
 * changes nothing. Other seal failures set *written=0; validation failures
 * leave sig untouched, cryptographic failures clear FPROOF_SIG bytes.
 * Caller owns storage and cleansing of sk; no allocation is performed. */
bool factory_dag_seal(const struct factory_dag *dag, const struct fproof_id *target,
    size_t completed_steps, const uint8_t final_root[FPROOF_HASH],
    const uint8_t sk[FPROOF_SK], const uint8_t pk[FPROOF_PK],
    uint8_t *sig, size_t sig_cap, size_t *written);
bool factory_dag_verify(const struct factory_dag *dag, const struct fproof_id *target,
    size_t completed_steps, const uint8_t final_root[FPROOF_HASH],
    const uint8_t pk[FPROOF_PK], const uint8_t *sig, size_t sig_len);

enum { FPROOF_BATCH_MAX = 64 };

struct fproof_batch_member {
    uint8_t candidate_root[FPROOF_HASH];
    uint8_t base_commit[FPROOF_HASH];
    uint8_t exact_blob_merkle[FPROOF_HASH];
    struct fproof_wire candidate;
    const struct fproof_wire *evidence;
    size_t evidence_count;
};

struct fproof_batch_entry {
    uint8_t candidate_root[FPROOF_HASH];
    uint8_t base_commit[FPROOF_HASH];
    uint8_t exact_blob_merkle[FPROOF_HASH];
};

struct fproof_batch_policy {
    struct fproof_id gate_name;
    const struct fproof_pin *pins;
    size_t pin_count;
    size_t min_runners, min_auditors, min_platforms;
    bool distinct_audit_family;
    bool require_same_base;
};

/* Order-independent batch commitment root. Rejects empty, >FPROOF_BATCH_MAX,
 * zero hashes, duplicate candidate_root, or output overlapping entries.
 * Root framing: "z23.factory.batch.v1" including NUL, u8(count), then sorted
 * (candidate_root, base_commit, exact_blob_merkle) triples via SHA3-256.
 * Failure leaves root_out untouched. */
bool fproof_batch_root(const struct fproof_batch_entry *entries, size_t count,
                       uint8_t root_out[FPROOF_HASH]);

/* Multi-package batch admission. Admits every member against policy with
 * order-independent earliest refusal priority. On FPROOF_OK writes canonical
 * batch_root_out; on any failure leaves batch_root_out untouched. */
enum fproof_result fproof_admit_batch(const struct fproof_batch_policy *policy,
    const struct fproof_batch_member *members, size_t member_count,
    uint8_t batch_root_out[FPROOF_HASH]);

/* Post-quantum SLH-DSA batch closure sealing and verification.
 * Payload: batch_root[32] || u8(member_count). Domain: z23.factory.batch.proof.v1.
 * Mirrors factory_dag_seal/factory_dag_verify alias and cleansing semantics. */
bool fproof_batch_seal(const uint8_t batch_root[FPROOF_HASH], size_t member_count,
    const uint8_t sk[FPROOF_SK], const uint8_t pk[FPROOF_PK],
    uint8_t *sig, size_t sig_cap, size_t *written);
bool fproof_batch_verify(const uint8_t batch_root[FPROOF_HASH], size_t member_count,
    const uint8_t pk[FPROOF_PK], const uint8_t *sig, size_t sig_len);

/* Incremental delta admission. Verifies prior_entries hashes to prior_batch_root,
 * runs full SLH-DSA fproof_admit only on updated_members, merges additions and
 * candidate_root replacements, enforces require_same_base across merged entries,
 * and writes next_batch_root_out on FPROOF_OK. Failure leaves output untouched. */
enum fproof_result fproof_admit_batch_delta(
    const struct fproof_batch_policy *policy,
    const struct fproof_batch_entry *prior_entries, size_t prior_count,
    const uint8_t prior_batch_root[FPROOF_HASH],
    const struct fproof_batch_member *updated_members, size_t updated_count,
    uint8_t next_batch_root_out[FPROOF_HASH]);

#endif
