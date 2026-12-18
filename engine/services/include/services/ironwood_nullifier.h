/* purpose: Derive Orchard/Ironwood note nullifiers via Poseidon P128Pow5T3 and Sinsemilla witnesses. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCL_IRONWOOD_NULLIFIER_H
#define ZCL_IRONWOOD_NULLIFIER_H
#include "services/ironwood_note_commitment.h"
#include "services/ironwood_note_frontier.h"
#include "base/result.h"
#include <stdint.h>

/* Incremental 32-level Sinsemilla Merkle witness for one owned Ironwood note. */
struct ironwood_note_witness {
    uint64_t position;
    uint8_t leaf[32];
    uint8_t auth_path[IRONWOOD_NOTE_TREE_DEPTH][32];
    struct ironwood_note_frontier frontier;
};

/* Evaluate Orchard Poseidon P128Pow5T3 ConstantLength<2> over Pallas Fp. */
struct zcl_result ironwood_poseidon_hash2(const uint8_t left[32],
                                          const uint8_t right[32],
                                          uint8_t out[32]);

/* Derive the exact Orchard/Ironwood nullifier for an owned note:
 * nf = Extract_P([(Poseidon(nk, rho) + psi) mod p] * K + NoteCommit(note)). */
struct zcl_result ironwood_derive_nullifier(const uint8_t nk[32],
                                            const struct ironwood_note_commitment_public *note,
                                            uint8_t nf_out[32]);

/* Initialize a note witness at the moment leaf cmx is appended to frontier_before. */
struct zcl_result ironwood_witness_init(struct ironwood_note_witness *w,
                                        const struct ironwood_note_frontier *frontier_before,
                                        const uint8_t cmx[32]);

/* Advance a note witness as each subsequent Ironwood cmx is appended to the tree. */
struct zcl_result ironwood_witness_append(struct ironwood_note_witness *w,
                                          const uint8_t cmx[32]);

/* Compute the 32-byte Sinsemilla Merkle root attested by this witness. */
struct zcl_result ironwood_witness_root(const struct ironwood_note_witness *w,
                                        uint8_t root_out[32]);
/* Max canonical byte length of a serialized 32-level Ironwood witness. */
enum { IRONWOOD_WITNESS_SERIALIZED_MAX = 1 + 8 + 32 + IRONWOOD_NOTE_TREE_DEPTH * 32 + IRONWOOD_FRONTIER_STORAGE_MAX };

/* Encode a note witness in canonical little-endian format (version 1). */
struct zcl_result ironwood_witness_serialize(const struct ironwood_note_witness *w,
                                             uint8_t *out, size_t cap, size_t *written);

/* Decode a version-1 serialized note witness; out is unchanged on failure. */
struct zcl_result ironwood_witness_deserialize(const uint8_t *data, size_t len,
                                               struct ironwood_note_witness *out);
#endif
