/* Copyright (c) 2009-2014 The Bitcoin Core developers
 * Copyright 2026 Rhett Creighton - Apache License 2.0
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php. */

#ifndef ZCL_RPC_BLOCKCHAIN_H
#define ZCL_RPC_BLOCKCHAIN_H

#include "rpc/server.h"
#include "validation/main_state.h"
#include "validation/txmempool.h"
#include <stdbool.h>
#include <stdint.h>

struct coins_view_db;
struct coins_view_cache;
struct node_db;
struct miner_signal_catalog_pin;
/* Pin storage is owned by the boot context and outlives the RPC frontend. */
void rpc_blockchain_set_ballot_catalog_pin(const struct miner_signal_catalog_pin *pin);
const struct miner_signal_catalog_pin *rpc_blockchain_ballot_catalog_pin(void);
void rpc_blockchain_set_state(struct main_state *ms, struct tx_mempool *mp,
                               const char *datadir);
void rpc_blockchain_set_coins_db(struct coins_view_db *cvdb,
                                  struct coins_view_cache *coins_tip);
void rpc_blockchain_set_node_db(struct node_db *ndb);
void register_blockchain_rpc_commands(struct rpc_table *t);

/* MMR (Merkle Mountain Range) — append block hashes for power node sync */
struct mmr;
void rpc_blockchain_mmr_append(const uint8_t block_hash[32]);
/* Append 16 consecutive block hashes into `m` using 4-way sha3_256_x4 when
 * `m->num_leaves` is 16-aligned; falls back to scalar mmr_append otherwise.
 * Produces peaks and root byte-identical to 16 calls to mmr_append(). */
void rpc_blockchain_mmr_append_batch16(struct mmr *m,
                                       const uint8_t block_hashes[16][32]);
void rpc_blockchain_mmr_init_from_state(struct node_db *ndb);
void rpc_blockchain_mmr_catchup(struct main_state *ms);
void rpc_blockchain_mmr_save(struct node_db *ndb);
bool rpc_blockchain_mmr_snapshot(uint8_t root[32], uint64_t *num_leaves,
                                 uint32_t *num_peaks);

/* MMB (Merkle Mountain Belt) — O(1) append, rich FlyClient leaves.
 * Runs alongside MMR during transition. */
struct mmb;
struct mmb_leaf;
/* Height of the provable chain tip getchaintip reports, or -1 when the chain
 * is not initialized or the tip is unresolved. In-node callers use this
 * instead of an RPC call to themselves. */
int64_t rpc_blockchain_provable_tip_height(void);

/* Height and hash (64 hex chars and a NUL) of the provable tip, the same best
 * block getbestblockhash reports. False when none is resolved. */
bool rpc_blockchain_provable_tip(int64_t *height, char hex[65]);

/* Hash of the block at `height` on this node's active chain, for heights up
 * to the provable tip. False above it or when the block is unknown. */
bool rpc_blockchain_provable_hash_at(int64_t height, char hex[65]);

void rpc_blockchain_mmb_append(const struct mmb_leaf *leaf);
void rpc_blockchain_mmb_init_from_state(struct node_db *ndb);
void rpc_blockchain_mmb_catchup(struct main_state *ms);
void rpc_blockchain_mmb_catchup_from_hashes(struct main_state *ms,
                                            const uint8_t (*hashes)[32],
                                            uint64_t num_hashes);
void rpc_blockchain_mmb_save(struct node_db *ndb);
bool rpc_blockchain_mmb_snapshot(uint8_t root[32], uint64_t *num_leaves,
                                 uint32_t *num_mountains);
#ifdef ZCL_TESTING
void rpc_blockchain_mmb_reset_for_test(void);
#endif

/* Advisory commitment MMR — associates locally recorded UTXO roots with the
 * node's header history every 100 blocks. ZClassic headers do not commit these
 * roots, so peer-provided values are not consensus/PoW-bound state.
 * Each leaf: SHA3(height || block_hash || utxo_root).
 * Used to verify imported UTXO snapshots without replaying history. */
void rpc_blockchain_commitment_mmr_init_from_state(struct node_db *ndb);
void rpc_blockchain_commitment_mmr_save(struct node_db *ndb);
bool rpc_blockchain_commitment_mmr_snapshot(uint8_t root[32],
                                            uint64_t *num_leaves,
                                            uint32_t *num_peaks);

/* Append commitment at current height if it's a commitment interval.
 * Called from connect_block after UTXO set is updated.
 * Uses the incremental XOR accumulator (O(1)) instead of full SHA3 scan. */
void rpc_blockchain_maybe_commit(int32_t height,
                                  const uint8_t block_hash[32],
                                  const uint8_t xor_accumulator[32],
                                  uint64_t utxo_count);

#endif
