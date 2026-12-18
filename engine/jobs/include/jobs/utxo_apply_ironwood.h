/* purpose: Prepare an authenticated Ironwood checkpoint without publishing it. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCL_JOBS_UTXO_APPLY_IRONWOOD_H
#define ZCL_JOBS_UTXO_APPLY_IRONWOOD_H
#include "storage/ironwood_frontier_store.h"
#include "chain/chainparams.h"
/* Every non-NULL research profile enters the guarded reducer path.
 * Unknown, forged or mismatched descriptors must hold before any fold. */
enum utxo_ironwood_profile_route {
    UTXO_IRONWOOD_PROFILE_PUBLIC,
    UTXO_IRONWOOD_PROFILE_REHEARSAL,
    UTXO_IRONWOOD_PROFILE_HOLD
};
static inline bool utxo_ironwood_profile_supported(enum chain_research_profile id)
{
    return id == CHAIN_RESEARCH_IRONWOOD ||
           id == CHAIN_RESEARCH_IRONWOOD_RELEASE2;
}
static inline const struct chain_research_descriptor *utxo_ironwood_active_profile(
    const struct chain_params *params)
{
    const struct chain_research_descriptor *p = chain_research_profile_current();
    if (!p || !utxo_ironwood_profile_supported(p->id)) return NULL;
    if (p != chain_research_profile_get(p->id) || !p->chain || p->chain != params)
        return NULL;
    return p;
}
static inline enum utxo_ironwood_profile_route utxo_ironwood_profile_route(
    const struct chain_research_descriptor *selected,
    const struct chain_research_descriptor *registered,
    const struct chain_params *params)
{
    if (!selected) return UTXO_IRONWOOD_PROFILE_PUBLIC;
    if (!utxo_ironwood_profile_supported(selected->id) || selected != registered ||
        !selected->chain || selected->chain != params)
        return UTXO_IRONWOOD_PROFILE_HOLD;
    return UTXO_IRONWOOD_PROFILE_REHEARSAL;
}

struct block;
struct block_index;
/* The parent expectation must be carried from a previously committed fold,
 * or independently rebuilt by replay from the authenticated private genesis.
 * Neither a checkpoint row nor its audit alone authenticates root or count. */
struct utxo_ironwood_parent {
    uint8_t root[32];
    uint64_t count;
};
struct utxo_ironwood_pending {
    struct ironwood_checkpoint checkpoint;
    uint8_t parent_hash[32];
    bool changed;
};
enum utxo_ironwood_result {
    UTXO_IRONWOOD_OK,
    UTXO_IRONWOOD_MALFORMED,
    UTXO_IRONWOOD_ANCHOR_MISSING,
    UTXO_IRONWOOD_HISTORY_INCOMPLETE,
    UTXO_IRONWOOD_LOCAL_ERROR,
};
/* Caller authenticates the candidate body against bi, binds every v6 wire
 * to its parsed transaction model, and supplies a live,
 * audited, branch-replayed session in its transaction. No writes are made.
 * Genesis initialization is separate. On refusal, out is unchanged. */
enum utxo_ironwood_result utxo_apply_ironwood_prepare(
    struct ironwood_checkpoint_session *session, const struct block_index *bi,
    const struct block *block, const struct utxo_ironwood_parent *parent,
    const uint8_t *parameters, size_t parameters_size,
    struct utxo_ironwood_pending *out);
#endif
