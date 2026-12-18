/* purpose: Verify a bounded private Ironwood authorization subset. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCL_IRONWOOD_CONTEXT_AUTH_H
#define ZCL_IRONWOOD_CONTEXT_AUTH_H
#include "jobs/utxo_apply_stage.h"
#include <stdint.h>
struct transaction;
/* All results other than COMPONENTS_OK require a hold; none establishes a
 * consensus rejection. Even COMPONENTS_OK is not transaction acceptance: the
 * caller must separately bind the authenticated release and branch, verify
 * block auth-data commitment, anchors, nullifiers, values and all other
 * contextual rules. The live resolver must be a stable, authenticated coin
 * view of the candidate parent for the duration of this call. */
enum ironwood_context_auth_result {
    IRONWOOD_CONTEXT_COMPONENTS_OK,
    IRONWOOD_CONTEXT_UNSUPPORTED,
    IRONWOOD_CONTEXT_PREVOUT_UNAVAILABLE,
    IRONWOOD_CONTEXT_CHECK_UNAVAILABLE,
};
/* expected_branch comes from trusted chain context, never from wire bytes.
 * Supports non-coinbase private-profile v6 transactions with zero or one
 * transparent input and an Ironwood bundle. A Sapling bundle is authorized
 * only when its spend, output, and binding proofs verify. Orchard and Sprout
 * JoinSplits hold. The trusted caller must supply the applicable script flags,
 * including P2SH and CHECKLOCKTIMEVERIFY; omitted required flags hold. A
 * transparent input must spend an exact P2PKH output. Other shapes hold;
 * they are not rejected. Input transaction and coin view remain unchanged. */
enum ironwood_context_auth_result ironwood_context_authenticate(
    const struct transaction *tx, uint32_t expected_branch, unsigned int script_flags,
    utxo_apply_lookup_fn resolve, void *resolve_user);
/* Rehearsal signing branch for the candidate whose parent is `parent`.
 * Zero at height 0, on any other chain, and when the selected profile is not
 * the rehearsal chain. Uses a local binding, not the process-global install. */
uint32_t ironwood_context_signing_branch(const struct block_index *parent);
/* NULL when every v6 transaction in the block is COMPONENTS_OK. Otherwise a
 * stable hold detail. Coverage is the caller's job. A v6 coinbase holds. */
const char *ironwood_context_block_hold(const struct block *block,
    const struct block_index *parent, utxo_apply_lookup_fn resolve, void *resolve_user);
#endif
