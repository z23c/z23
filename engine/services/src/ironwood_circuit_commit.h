/* purpose: Pure C23 PostNu6_3 Merkle, CommitIvk, and NoteCommit circuit witness synthesis. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCL_IRONWOOD_CIRCUIT_COMMIT_H
#define ZCL_IRONWOOD_CIRCUIT_COMMIT_H

#include "ironwood_circuit_gadgets.h"

struct zcl_result iw_synth_merkle(struct iw_grid *g, struct pallas_fp leaf,
                                  const struct pallas_fp path[32], uint32_t pos,
                                  struct pallas_fp *root_out);

struct zcl_result iw_synth_commit_ivk(struct iw_grid *g, struct pallas_fp ak,
                                      struct pallas_fp nk, const struct pallas_fq *rivk,
                                      struct pallas_fp *ivk_out);

struct zcl_result iw_synth_note_commit(struct iw_grid *g, size_t chip,
                                       struct pallas_affine gd, struct pallas_affine pkd,
                                       struct pallas_fp val, struct pallas_fp rho,
                                       struct pallas_fp psi, const struct pallas_fq *rcm,
                                       struct pallas_affine *cm_out);

#endif
