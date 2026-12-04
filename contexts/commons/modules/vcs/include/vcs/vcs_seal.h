/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * vcs_seal — the ZVCS sealed-path guard. "code fearlessly, not recklessly":
 * a defined set of paths (the consensus core and its neighbours) is pinned by
 * a SHA3 commitment; a snapshot that would change any sealed file is REFUSED
 * unless a one-shot unseal token authorizing exactly that new sealset is
 * present. An agent cannot silently mutate consensus.
 *
 * sealset_hash = SHA3(0x24 || concat over the BYTEWISE-SORTED entry hashes of
 * every manifest entry whose path matches a sealed glob). Sorting the entry
 * hashes makes it order-independent and stable.
 *
 * v1 unseal = a one-shot token (this file). v1.1 upgrades the token to an
 * ed25519 owner signature (in-tree crypto) so consent cannot be forged. */

#ifndef ZCL_VCS_SEAL_H
#define ZCL_VCS_SEAL_H

#include "vcs/vcs_index.h"
#include "vcs/vcs_manifest.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum vcs_seal_result {
    VCS_SEAL_OK      = 0,   /* unchanged, or a valid one-shot token was consumed */
    VCS_SEAL_REFUSED = 3,   /* changed with no valid token — maps to CLI exit 3 */
    VCS_SEAL_ERROR   = -1,  /* internal error */
};

/* Load the sealed glob set. From <repo>/.zvcs/sealed_paths (one glob per line,
 * '#' comments and blank lines skipped) if present, else the compiled default
 * set {core/, domain/consensus/, lib/consensus/, core/modules/validation/, core/modules/chain/,
 * core/modules/mining/, engine/jobs/}. *out_globs is a heap array of heap strings. */
bool vcs_seal_load_globs(const char *repo_root, char ***out_globs, size_t *out_n);
void vcs_seal_free_globs(char **globs, size_t n);

/* True iff `path` matches a sealed glob. A glob ending in '/' is a directory
 * prefix; otherwise it is an fnmatch pattern (FNM_PATHNAME). */
bool vcs_seal_path_matches(const char *path, char *const *globs, size_t nglobs);

/* sealset_hash over the entries of m matching any glob. */
bool vcs_sealset_hash(const struct vcs_manifest *m, char *const *globs,
                      size_t nglobs, uint8_t out[32]);

/* Grant a one-shot token authorizing exactly `authorized_sealset`. Own txn. */
bool vcs_seal_grant_unseal(struct vcs_index *idx,
                           const uint8_t authorized_sealset[32]);

/* Check a proposed sealset against the pin. OK when new==pin, or when a token
 * authorizing exactly new_sealset exists (which is then CONSUMED). REFUSED
 * otherwise. When no pin exists yet (first snapshot) returns OK. */
enum vcs_seal_result vcs_seal_check(struct vcs_index *idx,
                                    const uint8_t new_sealset[32]);

/* Read-only variant of vcs_seal_check: identical OK/REFUSED decision (same
 * pin-vs-new_sealset comparison, same token-match rule) but NEVER consumes a
 * matching one-shot token, and never mutates the index. Intended for a
 * caller that must decide whether an operation WOULD be refused before it
 * has done anything irreversible (vcs_revert uses this to refuse a
 * sealed-path change before touching a single worktree file, leaving the
 * later, authoritative — and consuming — vcs_seal_check() inside
 * vcs_snapshot() to actually spend the token once the change really lands).
 * Calling vcs_seal_peek() any number of times has no side effects. */
enum vcs_seal_result vcs_seal_peek(struct vcs_index *idx,
                                   const uint8_t new_sealset[32]);

#define VCS_SEAL_TOKEN_KEY "vcs_unseal_token"

#define VCS_SEAL_PQ_DOMAIN "z23.commons.vcs_seal.pq.v1"
#define VCS_SEAL_PQ_METADATA_BYTES 228u
#define VCS_SEAL_PQ_SIGNATURE_BYTES 16224u
#define VCS_SEAL_PQ_WIRE_BYTES 16452u
#define VCS_SEAL_PQ_PUBLIC_KEY_BYTES 48u
#define VCS_SEAL_PQ_SECRET_KEY_BYTES 96u

struct vcs_seal_pq {
    uint8_t tree_root[32];
    uint8_t commit_root[32];
    uint8_t policy_root[32];
    uint8_t sealer_pk[48];
    uint64_t sealed_at_unix;
    uint64_t file_count;
    uint32_t seal_flags;
    char seal_label[64];
};

/* Canonical wire: the fields above in declaration order, integers little
 * endian, without padding (228 bytes), then a SHAKE-192s envelope signature.
 * Labels are nonempty [a-z0-9._/-], NUL terminated and zero padded; counts
 * must be positive. All supplied argument regions must be pairwise disjoint
 * (including read-only inputs, full out_cap and out_len), with no address
 * wrap. Failures preserve all caller outputs. Signing self-verifies before
 * publishing. A NULL verify pin means no external signer restriction.
 * These functions neither grant unseal authority nor mutate an index. */
bool vcs_seal_pq_sign(const struct vcs_seal_pq *seal, const uint8_t *sk,
                      size_t sk_len, uint8_t *out, size_t out_cap,
                      size_t *out_len);
bool vcs_seal_pq_verify(const uint8_t *wire, size_t wire_len,
                        const uint8_t *sealer_pin, struct vcs_seal_pq *out);
bool vcs_seal_pq_matches_seal(const struct vcs_seal_pq *a,
                              const struct vcs_seal_pq *b);

#endif /* ZCL_VCS_SEAL_H */
