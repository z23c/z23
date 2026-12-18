/* purpose: Native Ironwood shielded wallet custody, address derivation, scanning and balances. */
/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZCL_SERVICES_WALLET_IRONWOOD_SERVICE_H
#define ZCL_SERVICES_WALLET_IRONWOOD_SERVICE_H

#include "models/database.h"
#include "models/ironwood_note.h"
#include "services/ironwood_note_frontier.h"
#include "util/result.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct wallet;
struct transaction;
struct block;
struct active_chain;

/* Optional chain-level spent-nullifier predicate (mirrors node_db_ironwood_nullifier_is_spent). */
typedef bool (*wallet_ironwood_nf_spent_fn)(const uint8_t nullifier[32], bool *spent);

struct wallet_ironwood_balance {
    int64_t spendable_zat;
    int64_t pending_zat;
    int unspent_count;
    int pending_count;
    int reconciling_count;
};

/* True when the currently selected chain enables native Ironwood addresses. */
bool wallet_ironwood_chain_active(void);

/* Ensure account 0 exists in wallet_ironwood_keys (deriving deterministically
 * from the wallet seed when unlocked). Populates out (with sk cleansed). */
struct zcl_result wallet_ironwood_ensure_account(struct node_db *ndb,
                                                 struct wallet *w,
                                                 struct db_ironwood_key *out);

/* Issue a fresh diversified native Ironwood address (ziron1...), honoring
 * wallet_lock_spend_guard() and persisting the account + diversifier index. */
struct zcl_result wallet_ironwood_new_address(struct node_db *ndb,
                                              struct wallet *w,
                                              char *addr_out, size_t addr_cap);

/* Issue the next diversified native Ironwood receive address. Works while the
 * wallet is locked once account 0 exists in wallet_ironwood_keys. */
struct zcl_result wallet_ironwood_receive_address(struct node_db *ndb,
                                                  struct wallet *w,
                                                  char *addr_out, size_t addr_cap);

/* Enumerate all issued diversified Ironwood addresses across wallet accounts.
 * Caller frees *addrs_out with free(). */
struct zcl_result wallet_ironwood_list_addresses(struct node_db *ndb,
                                                 char (**addrs_out)[DB_IRONWOOD_ADDR_MAX],
                                                 size_t *count_out);

/* Load the highest stored Ironwood note witness frontier (or empty frontier if none). */
void wallet_ironwood_load_tip_frontier(struct node_db *ndb,
                                       struct ironwood_note_frontier *out);

/* Trial-decrypt one transaction's Ironwood actions against stored keys,
 * persist owned notes with 32-level Sinsemilla witnesses, advance existing
 * unspent note witnesses, and mark any spent nullifiers. */
struct zcl_result wallet_ironwood_scan_tx(struct node_db *ndb,
                                          const struct transaction *tx,
                                          int block_height,
                                          struct ironwood_note_frontier *frontier_opt,
                                          size_t *found_out);

/* Scan all transactions in one block for Ironwood ownership and witness updates. */
struct zcl_result wallet_ironwood_scan_block(struct node_db *ndb,
                                             const struct block *blk,
                                             int block_height,
                                             struct ironwood_note_frontier *frontier_opt,
                                             size_t *found_out);

/* Scan blocks [start_height, stop_height] from disk for Ironwood ownership. */
struct zcl_result wallet_ironwood_scan_chain_range(struct node_db *ndb,
                                                   const struct active_chain *chain,
                                                   const char *datadir,
                                                   int start_height,
                                                   int stop_height,
                                                   size_t *found_out);

/* Compute Ironwood unspent balances (excluding on-chain spent nullifiers). */
struct zcl_result wallet_ironwood_balances(struct node_db *ndb,
                                           int tip_height,
                                           int minconf,
                                           wallet_ironwood_nf_spent_fn nf_spent_fn,
                                           struct wallet_ironwood_balance *out);

/* Compute confirmed balance for a single native Ironwood address. */
struct zcl_result wallet_ironwood_address_balance(struct node_db *ndb,
                                                  const char *address,
                                                  int tip_height,
                                                  int minconf,
                                                  wallet_ironwood_nf_spent_fn nf_spent_fn,
                                                  int64_t *balance_out);

struct zcl_result wallet_ironwood_unseal_key(struct node_db *ndb, const uint8_t note_ivk[32], uint8_t sk_out[32], bool *is_internal_out);
struct zcl_result wallet_ironwood_internal_change(struct node_db *ndb, struct wallet *w, uint8_t d_out[11], uint8_t pk_d_out[32], uint8_t ovk_out[32]);
#endif /* ZCL_SERVICES_WALLET_IRONWOOD_SERVICE_H */
