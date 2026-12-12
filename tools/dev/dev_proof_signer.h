/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Per-box Ed25519 identity and signer allowlist for push-proof
 *          receipts.
 *
 * A development acceptance receipt used to be sealed with a keyless SHA3-256
 * digest, so every process that could write .cache/zcl-dev-proof/ could write
 * an admitting one, and no other box could ever hand this box evidence it
 * could attribute. This module gives the receipt an identity:
 *
 *   - one Ed25519 keypair per box, stored outside every worktree under
 *     platform_state_root()/proof-signer/signer.ed25519, mode 0600, created
 *     on first use by the producer and never by the verifier;
 *   - one allowlist, platform_state_root()/proof-signer/signers.allow, a
 *     64-hex public key per line with `#` comments, this box's own key always
 *     trusted whether it is listed or not;
 *   - four named refusals and no crash on any input.
 *
 * It is deliberately the same shape as the fleet's worker identity
 * (engine/services/src/build_fabric_worker_identity.c plus the
 * signer_pubkey allowlist in build_fabric_worker.c): operator-local trust,
 * Ed25519, hex on the wire, no chain fee and no network.
 */

#ifndef ZCL_TOOLS_DEV_PROOF_SIGNER_H
#define ZCL_TOOLS_DEV_PROOF_SIGNER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ZCL_DEV_PROOF_SIGNER_PUBKEY_BYTES 32u
#define ZCL_DEV_PROOF_SIGNER_SIGNATURE_BYTES 64u
#define ZCL_DEV_PROOF_SIGNER_PUBKEY_HEX 65u /* 64 hex digits + NUL */
#define ZCL_DEV_PROOF_SIGNER_PATH_MAX 4096u

/* Refusal tokens. These are the exact strings written into a receipt
 * validation `why` buffer and printed by the pre-push hook, so a reader —
 * human or small model — can act on the line without reading this file. */
#define ZCL_DEV_PROOF_SIGNER_WHY_UNSIGNED "receipt_unsigned"
#define ZCL_DEV_PROOF_SIGNER_WHY_SIGNATURE_INVALID "signature_invalid"
#define ZCL_DEV_PROOF_SIGNER_WHY_SIGNER_UNKNOWN "signer_unknown"
#define ZCL_DEV_PROOF_SIGNER_WHY_KEY_UNREADABLE "signer_key_unreadable"
/* Caller error rather than trust judgement: a NULL buffer or a message with
 * no bytes behind it. Named too, so no path returns an anonymous false. */
#define ZCL_DEV_PROOF_SIGNER_WHY_ARGUMENTS_INVALID "signer_arguments_invalid"

/* Where this box keeps its signing identity and its trust list. Both are
 * absolute and both live under the state root, never inside a checkout.
 * Either output may be NULL when the caller wants only the other. This
 * setup operation creates/repairs the private directories, never a key. */
bool zcl_dev_proof_signer_paths(char *key_path, size_t key_cap,
                                char *allow_path, size_t allow_cap);

/* Sign `message` with this box's key, creating the keypair on first use.
 * Key creation emits one typed line to the log; it is never silent. On
 * failure returns false and, when `why` is non-NULL, points it at
 * ZCL_DEV_PROOF_SIGNER_WHY_KEY_UNREADABLE. Never falls back to no signature. */
bool zcl_dev_proof_signer_sign(
    const uint8_t *message, size_t message_len,
    uint8_t pubkey[ZCL_DEV_PROOF_SIGNER_PUBKEY_BYTES],
    uint8_t signature[ZCL_DEV_PROOF_SIGNER_SIGNATURE_BYTES],
    const char **why);

/* Recheck already verified producers against one current local key and
 * allowlist read. Membership alone never authenticates a signature.
 * Retire the local key explicitly to end its automatic trust. */
#define ZCL_DEV_PROOF_SIGNER_MAX_CHECKS 16u
struct zcl_dev_proof_signer_check {
    uint8_t pubkey[ZCL_DEV_PROOF_SIGNER_PUBKEY_BYTES];
    bool trusted;
};

/* Bind the checks to the exact bytes parsed for foreign trust. */
struct zcl_dev_proof_allowlist_snapshot {
    bool present;
    uint8_t sha3[32];
};
bool zcl_dev_proof_signer_snapshot(struct zcl_dev_proof_signer_check *checks,
                                   size_t count,
                                   struct zcl_dev_proof_allowlist_snapshot *snapshot,
                                   const char **why);
/* Deterministic test seam between capture and validation. */
bool zcl_dev_proof_signer_snapshot_with_hook(
    struct zcl_dev_proof_signer_check *checks, size_t count,
    struct zcl_dev_proof_allowlist_snapshot *snapshot, const char **why,
    void (*after_read)(void *), void *context);
bool zcl_dev_proof_signer_recheck(struct zcl_dev_proof_signer_check *checks,
                                  size_t count, const char **why);

/* Reject noncanonical and small-order compressed Edwards points before
 * using them as proof identities. Signature verification is still required. */
bool zcl_dev_proof_signer_key_allowed(const uint8_t key[32]);

/* Verify `signature` over `message` by `pubkey`, and only accept `pubkey`
 * when this box trusts it: it is this box's own key, or it is listed in
 * signers.allow. Refuses by name — signer_key_unreadable when this box has a
 * key it cannot read or a required allowlist it cannot read or parse,
 * signer_unknown when the key is trusted by nobody
 * here, signature_invalid when the bytes do not verify. Reading no allowlist
 * at all is not an error; it means only this box's own key is trusted. */
bool zcl_dev_proof_signer_verify(
    const uint8_t *message, size_t message_len,
    const uint8_t pubkey[ZCL_DEV_PROOF_SIGNER_PUBKEY_BYTES],
    const uint8_t signature[ZCL_DEV_PROOF_SIGNER_SIGNATURE_BYTES],
    const char **why);

/* This box's public key, without creating files/directories or repairing
 * permissions. An absent or invalid state root refuses rather than setting
 * up a new one. Under an existing private root, `present` is false when
 * no key file exists yet — the normal state of a box that has only ever
 * verified. Returns false (and names why) when a key file exists but cannot
 * be read as a private 32-byte seed. */
bool zcl_dev_proof_signer_public(
    uint8_t pubkey[ZCL_DEV_PROOF_SIGNER_PUBKEY_BYTES], bool *present,
    const char **why);

/* Lend this box's seed to `use` for the duration of one call, then cleanse
 * it. The seed never leaves the callee's stack frame and is never
 * returned, logged or stored; `use` must not keep a pointer to it. This
 * exists so a checkpoint signer (the verdict MMR) can sign in the same
 * identity that signs receipts and verdict leaves without this module
 * linking that signer. `use` returns whether it succeeded. */
typedef bool (*zcl_dev_proof_signer_seed_user)(
    const uint8_t seed[32], const uint8_t pubkey[32], void *ctx);
bool zcl_dev_proof_signer_lend_seed(
    zcl_dev_proof_signer_seed_user use, void *ctx, const char **why);

struct zcl_dev_proof_allowlist_state {
    bool present;        /* signers.allow exists and was read */
    uint32_t trusted;    /* well-formed 64-hex keys accepted from the file */
    uint32_t malformed;  /* reported for diagnosis, fatal to foreign trust */
    bool self_listed;    /* this box's own key also appears in the file */
};

/* Read the allowlist for reporting. A missing file is a state, not a
 * failure: `present` false, zero counts. Never initializes or repairs state.
 * Returns false when the existing private state cannot be validated. */
bool zcl_dev_proof_signer_allowlist_state(
    struct zcl_dev_proof_allowlist_state *out, const char **why);

/* Constant-time byte-slice equality using volatile XOR accumulation. */
static inline bool zcl_dev_proof_ct_equal(const uint8_t *left, const uint8_t *right, size_t len)
{
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < len; i++)
        diff = (uint8_t)(diff | (uint8_t)(left[i] ^ right[i]));
    return diff == 0;
}

#endif
