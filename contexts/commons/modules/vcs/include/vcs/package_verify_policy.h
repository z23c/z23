/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * package_verify_policy — the approved-verifier allowlist and the quorum
 * rule for ZCODE external-verifier attestations. A release counts
 * as VERIFIED only when >= VCS_VERIFY_QUORUM_REQUIRED (2) APPROVED,
 * INDEPENDENT verifier keys sign MATCHING attestations (same package root,
 * same release id, same recipe root, same result class — the codec's
 * vcs_package_attest_matches tuple). Anonymous peers are not a quorum:
 * approved keys come from EXPLICIT LOCAL CONFIGURATION, never from the
 * network. Self-verification (verifier key == the release's publisher key)
 * is rejected, as is a duplicate signer.
 *
 * Approved-key configuration format (a local text file; the operator-facing
 * path is <datadir>/zcode/approved_verifiers):
 *   - one 66-hex compressed secp256k1 pubkey per line
 *   - blank lines and lines whose first byte is '#' are ignored
 *   - at most VCS_VERIFIER_POLICY_MAX_KEYS keys; a duplicate or malformed
 *     line is a load failure naming the line number
 *
 * This layer parses text and evaluates arrays of parsed attestations; it
 * has no network, wallet, compiler, execution, or node-state authority.
 * Filesystem access is limited to the optional load() helper reading the
 * one named policy file. */

#ifndef ZCL_VCS_PACKAGE_VERIFY_POLICY_H
#define ZCL_VCS_PACKAGE_VERIFY_POLICY_H

#include "vcs/package_attest.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define VCS_VERIFIER_POLICY_MAX_KEYS 64u
#define VCS_VERIFY_QUORUM_REQUIRED 2u
/* Rows the report carries; candidates beyond the row cap still evaluate. */
#define VCS_VERIFY_MAX_ROWS 64u
/* Bound on the policy file bytes load() will read (64 keys + comments). */
#define VCS_VERIFIER_POLICY_MAX_FILE_BYTES (64u * 1024u)

enum vcs_verifier_policy_error {
    VCS_VERIFIER_POLICY_OK = 0,
    VCS_VERIFIER_POLICY_ERR_NULL,        /* null argument */
    VCS_VERIFIER_POLICY_ERR_IO,          /* file unreadable/oversize */
    VCS_VERIFIER_POLICY_ERR_KEY_GRAMMAR, /* line not exactly 66 hex */
    VCS_VERIFIER_POLICY_ERR_KEY_OFFCURVE,/* not a compressed curve point */
    VCS_VERIFIER_POLICY_ERR_DUPLICATE,   /* key listed twice */
    VCS_VERIFIER_POLICY_ERR_TOO_MANY,    /* more than MAX_KEYS keys */
};

const char *vcs_verifier_policy_error_string(
    enum vcs_verifier_policy_error error);

struct vcs_verifier_policy {
    uint8_t keys[VCS_VERIFIER_POLICY_MAX_KEYS]
                [VCS_PACKAGE_ATTEST_PUBKEY_BYTES];
    size_t count;
};

void vcs_verifier_policy_init(struct vcs_verifier_policy *policy);

/* Add one compressed pubkey. False with *err_out set on an off-curve point,
 * a duplicate, or a full list. */
bool vcs_verifier_policy_add(struct vcs_verifier_policy *policy,
                             const uint8_t pubkey[33],
                             enum vcs_verifier_policy_error *err_out);

bool vcs_verifier_policy_contains(const struct vcs_verifier_policy *policy,
                                  const uint8_t pubkey[33]);

/* Parse the whole policy text (the format above). False with *err_out set
 * and *line_out naming the 1-based offending line on any rejection; the
 * policy is left with every key parsed before the failure (callers treat
 * ANY parse failure as "no policy"). */
bool vcs_verifier_policy_parse_text(struct vcs_verifier_policy *policy,
                                    const char *text, size_t text_len,
                                    enum vcs_verifier_policy_error *err_out,
                                    size_t *line_out);

/* Load + parse the policy file at `path` (bounded read). False with
 * *err_out set: ERR_IO names a missing/unreadable/oversize file. */
bool vcs_verifier_policy_load(struct vcs_verifier_policy *policy,
                              const char *path,
                              enum vcs_verifier_policy_error *err_out);

/* ── quorum evaluation ──────────────────────────────────────────────── */

/* The named per-attestation outcome. The enum order is frozen: it appears
 * in typed JSON. */
enum vcs_verify_row_rule {
    VCS_VERIFY_ROW_COUNTED = 0,          /* reaches the class cluster */
    VCS_VERIFY_ROW_ATTESTATION_INVALID,  /* parse or signature failure */
    VCS_VERIFY_ROW_PACKAGE_ROOT_MISMATCH,/* names a different package */
    VCS_VERIFY_ROW_RECIPE_ROOT_MISMATCH, /* not the envelope's recipe */
    VCS_VERIFY_ROW_SIGNER_NOT_APPROVED,  /* not on the local allowlist */
    VCS_VERIFY_ROW_SELF_VERIFICATION,    /* signer == release publisher */
    VCS_VERIFY_ROW_DUPLICATE_SIGNER,     /* this signer already counted */
    VCS_VERIFY_ROW_RELEASE_ID_MISMATCH,  /* not the selected release */
};

const char *vcs_verify_row_rule_string(enum vcs_verify_row_rule rule);

struct vcs_verify_candidate {
    struct vcs_package_attest attestation; /* valid when parsed */
    bool parsed; /* false: the wire did not parse canonically */
};

struct vcs_verify_row {
    uint8_t verifier_pubkey[VCS_PACKAGE_ATTEST_PUBKEY_BYTES];
    bool has_pubkey;      /* false when the wire never parsed */
    uint8_t result_class; /* 0 when unparseable */
    enum vcs_verify_row_rule rule;
};

struct vcs_verify_quorum {
    uint32_t candidates;    /* every candidate evaluated */
    uint32_t counted;       /* rows that reached the class cluster */
    bool quorum_reached;    /* some class has >= QUORUM_REQUIRED signers */
    uint8_t quorum_class;   /* that class (0 when no quorum); the class
                               with the MOST distinct signers wins, ties
                               break to the lowest class byte */
    uint32_t quorum_signers;/* distinct approved signers in quorum_class */
    bool verified;          /* quorum_reached && a PASS class */
    struct vcs_verify_row rows[VCS_VERIFY_MAX_ROWS];
    size_t row_count;
    bool rows_truncated;
};

/* Evaluate the candidates for ONE package: the target package root, the
 * selected release id, recipe root the envelope commits, and its publisher
 * key (the self-verification reference). Candidates are expected verified
 * or not here — signature verification runs INSIDE so the invalid-
 * signature row is named uniformly. Deterministic: rows follow candidate
 * order; the quorum class tie-break is by class byte. */
void vcs_verify_evaluate(const struct vcs_verify_candidate *candidates,
                         size_t candidate_count,
                         const uint8_t package_root[32],
                         const uint8_t release_id[32],
                         const uint8_t recipe_root[32],
                         const uint8_t publisher_pubkey[33],
                         const struct vcs_verifier_policy *policy,
                         struct vcs_verify_quorum *out);

/* ── FIPS 205 SLH-DSA-SHAKE-192s signed verify policy ─────────────────
 *
 * A build-verification policy that an AUTHORITY signs, so a peer that
 * holds only the authority's public key admits or refuses a build tuple
 * with no registry and no one to ask. The signature is pure FIPS 205
 * SLH-DSA-SHAKE-192s through slhdsa_envelope with SHA3-256 envelope framing.
 * This layer signs, verifies and evaluates bytes: it reads no attestation,
 * no file and no clock (callers pass now_unix) and it grants no build,
 * install or execution authority.
 *
 * Canonical wire (little-endian integers, one legal encoding, 16,444 bytes):
 *   body (220 bytes)
 *     0    6  magic "Z23VPQ"
 *     6    1  version = VCS_VERIFY_POLICY_PQ_VERSION
 *     7    1  alg = VCS_VERIFY_POLICY_PQ_ALG_SLHDSA_SHAKE_192S
 *     8   32  policy_root             content root of the policy text;
 *                                      non-zero
 *    40   32  allowed_toolchain_root  non-zero
 *    72   48  authority_pk            non-zero; the key that signs
 *   120    4  min_reproducers         >= 1
 *   124    4  min_reviewers           >= 1
 *   128    8  max_artifact_bytes      > 0
 *   136    8  effective_at_unix
 *   144    8  expires_at_unix         >= effective_at_unix
 *   152    4  policy_flags            VCS_VERIFY_POLICY_PQ_FLAG_KNOWN bits
 *                                      only
 *   156   64  policy_name             non-empty [a-z0-9._-], NUL-terminated,
 *                                      every byte after the NUL zero
 *   220 16224 signature over the body: zcl_slhdsa_envelope_sign under
 *                VCS_VERIFY_POLICY_PQ_DOMAIN
 *
 * policy_name is a display label, never a path or a command-line token.
 * A policy is fresh at now_unix when
 * effective_at_unix <= now_unix <= expires_at_unix (both ends inclusive).
 */

#define VCS_VERIFY_POLICY_PQ_DOMAIN "z23.commons.verify_policy.pq.v1"
#define VCS_VERIFY_POLICY_PQ_MAGIC "Z23VPQ"
#define VCS_VERIFY_POLICY_PQ_MAGIC_BYTES \
    (sizeof(VCS_VERIFY_POLICY_PQ_MAGIC) - 1u)
#define VCS_VERIFY_POLICY_PQ_VERSION 1u
#define VCS_VERIFY_POLICY_PQ_ALG_SLHDSA_SHAKE_192S 1u
#define VCS_VERIFY_POLICY_PQ_ROOT_BYTES 32u
#define VCS_VERIFY_POLICY_PQ_PK_BYTES 48u
#define VCS_VERIFY_POLICY_PQ_SK_BYTES 96u
#define VCS_VERIFY_POLICY_PQ_SIG_BYTES 16224u
#define VCS_VERIFY_POLICY_PQ_NAME_BYTES 64u
#define VCS_VERIFY_POLICY_PQ_BODY_BYTES 220u
#define VCS_VERIFY_POLICY_PQ_WIRE_BYTES \
    (VCS_VERIFY_POLICY_PQ_BODY_BYTES + VCS_VERIFY_POLICY_PQ_SIG_BYTES)

/* policy_flags. This layer carries the bits and refuses unknown ones; the
 * caller that evaluates a build applies what each bit demands. */
#define VCS_VERIFY_POLICY_PQ_FLAG_REQUIRE_SANITIZERS     (1u << 0)
#define VCS_VERIFY_POLICY_PQ_FLAG_REQUIRE_FULL_ISOLATION (1u << 1)
#define VCS_VERIFY_POLICY_PQ_FLAG_REQUIRE_REPRODUCTION   (1u << 2)
#define VCS_VERIFY_POLICY_PQ_FLAG_REQUIRE_TEST_PASS      (1u << 3)
#define VCS_VERIFY_POLICY_PQ_FLAG_KNOWN \
    (VCS_VERIFY_POLICY_PQ_FLAG_REQUIRE_SANITIZERS | \
     VCS_VERIFY_POLICY_PQ_FLAG_REQUIRE_FULL_ISOLATION | \
     VCS_VERIFY_POLICY_PQ_FLAG_REQUIRE_REPRODUCTION | \
     VCS_VERIFY_POLICY_PQ_FLAG_REQUIRE_TEST_PASS)

enum vcs_verify_policy_pq_error {
    VCS_VERIFY_POLICY_PQ_OK = 0,
    VCS_VERIFY_POLICY_PQ_ERR_NULL,      /* a required argument is NULL */
    VCS_VERIFY_POLICY_PQ_ERR_ALIAS,     /* an extent wraps or overlaps */
    VCS_VERIFY_POLICY_PQ_ERR_CAPACITY,  /* out_cap is below the wire size */
    VCS_VERIFY_POLICY_PQ_ERR_KEY,       /* wrong length, or another key */
    VCS_VERIFY_POLICY_PQ_ERR_WIRE,      /* length, magic, version or alg */
    VCS_VERIFY_POLICY_PQ_ERR_FIELD,     /* a zero root or a bad bound */
    VCS_VERIFY_POLICY_PQ_ERR_FLAGS,     /* policy_flags has an unknown bit */
    VCS_VERIFY_POLICY_PQ_ERR_NAME,      /* policy_name breaks its grammar */
    VCS_VERIFY_POLICY_PQ_ERR_PIN,       /* not the expected authority key */
    VCS_VERIFY_POLICY_PQ_ERR_FRESHNESS, /* not yet effective, or expired */
    VCS_VERIFY_POLICY_PQ_ERR_SIGNATURE, /* the signature does not verify */
};

const char *vcs_verify_policy_pq_error_string(
    enum vcs_verify_policy_pq_error error);

/* The body fields, without magic, version, alg or signature. */
struct vcs_verify_policy_pq {
    uint8_t policy_root[VCS_VERIFY_POLICY_PQ_ROOT_BYTES];
    uint8_t allowed_toolchain_root[VCS_VERIFY_POLICY_PQ_ROOT_BYTES];
    uint8_t authority_pk[VCS_VERIFY_POLICY_PQ_PK_BYTES];
    uint32_t min_reproducers;
    uint32_t min_reviewers;
    uint64_t max_artifact_bytes;
    uint64_t effective_at_unix;
    uint64_t expires_at_unix;
    uint32_t policy_flags;
    char policy_name[VCS_VERIFY_POLICY_PQ_NAME_BYTES];
};

/* Sign `policy` with an SLH-DSA-SHAKE-192s key pair and write the canonical
 * wire to out; *out_len receives VCS_VERIFY_POLICY_PQ_WIRE_BYTES. Every
 * field is validated first. pk must equal the policy's authority_pk and
 * the public key embedded in sk (its last VCS_VERIFY_POLICY_PQ_PK_BYTES),
 * and the signature is verified under pk before anything is written.
 *
 * Buffer rule, checked before any field is read: policy, pk[0..pk_len),
 * sk[0..sk_len), out[0..out_cap) and out_len are pairwise disjoint and no
 * extent wraps the address space.
 *
 * On any refusal out and *out_len are untouched. The caller owns sk and
 * wipes it with memory_cleanse() when finished. */
[[nodiscard]] enum vcs_verify_policy_pq_error vcs_verify_policy_pq_sign(
    const struct vcs_verify_policy_pq *policy,
    const uint8_t *pk, size_t pk_len,
    const uint8_t *sk, size_t sk_len,
    uint8_t *out, size_t out_cap, size_t *out_len);

/* Verify a canonical wire and, only on success, publish its fields to
 * *out. Checks run cheapest first and each names its refusal: wire_len
 * must equal VCS_VERIFY_POLICY_PQ_WIRE_BYTES exactly (no truncation, no
 * trailing bytes); magic, version and alg must match; every field must
 * satisfy its rule; a non-NULL expected_authority_pk_opt must equal the
 * wire's authority_pk; the policy must be fresh at now_unix; and only then
 * is the signature verified. The pin and the window are decided before
 * that verification, so a foreign or stale envelope never pays for it.
 *
 * wire[0..wire_len), expected_authority_pk_opt (VCS_VERIFY_POLICY_PQ_PK_BYTES
 * when non-NULL) and *out obey the buffer rule of
 * vcs_verify_policy_pq_sign.
 *
 * On any refusal *out is untouched. */
[[nodiscard]] enum vcs_verify_policy_pq_error vcs_verify_policy_pq_verify(
    const uint8_t *wire, size_t wire_len, uint64_t now_unix,
    const uint8_t *expected_authority_pk_opt,
    struct vcs_verify_policy_pq *out);

/* Pure predicate: does the policy admit this build tuple at now_unix?
 * True only for a policy whose own fields satisfy the wire rules, that is
 * fresh, whose allowed_toolchain_root equals toolchain_root, and whose
 * reproducers and reviewers meet the minimums with artifact_bytes no
 * larger than max_artifact_bytes. The re-check of the struct means a
 * zeroed or hand-corrupted one admits nothing. */
[[nodiscard]] bool vcs_verify_policy_pq_allows_build(
    const struct vcs_verify_policy_pq *policy,
    const uint8_t toolchain_root[VCS_VERIFY_POLICY_PQ_ROOT_BYTES],
    uint32_t reproducers, uint32_t reviewers, uint64_t artifact_bytes,
    uint64_t now_unix);

#endif /* ZCL_VCS_PACKAGE_VERIFY_POLICY_H */
