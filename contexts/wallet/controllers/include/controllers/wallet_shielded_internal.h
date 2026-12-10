/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Internal shared includes + handler declarations for the Sapling
 * shielded wallet RPC controller. Included by wallet_shielded_*.c
 * files only — not part of the public API. The public registration
 * entry point stays in controllers/wallet_shielded_controller.h. */

#ifndef ZCL_CONTROLLERS_WALLET_SHIELDED_INTERNAL_H
#define ZCL_CONTROLLERS_WALLET_SHIELDED_INTERNAL_H

#include "platform/time_compat.h"
#include "controllers/wallet_shielded_controller.h"
#include "controllers/wallet_helpers.h"
#include "controllers/strong_params.h"
#include "views/format_helpers.h"
#include "wallet/wallet.h"
#include "wallet/sapling_keys.h"
#include "chain/chainparams.h"
#include "encoding/utilmoneystr.h"
#include "encoding/utilstrencodings.h"
#include "json/json.h"
#include "keys/key_io.h"
#include "script/standard.h"
#include "support/cleanse.h"
#include "core/utiltime.h"
#include "core/random.h"
#include "core/serialize.h"
#include "validation/main_state.h"
#include "validation/sighash.h"
#include "validation/txmempool.h"
#include "wallet/wallet_sqlite.h"
#include "net/connman.h"
#include "sapling/sapling.h"
#include "sapling/fr.h"
#include "sapling/incremental_merkle_tree.h"
#include "sapling/sapling_prover.h"
#include "sapling/params_init.h"
#include "consensus/upgrades.h"
#include "services/wallet_backup_service.h"
#include "models/database.h"
#include "models/block.h"
#include "models/utxo.h"
#include "models/wallet_key.h"
#include "models/wallet_tx.h"
#include "models/mempool_entry.h"
#include "models/peer.h"
#include "controllers/sovereignty_controller.h"
#include "controllers/sync_controller.h"
#include "controllers/wallet_scan.h"
#include "coins/coins.h"
#include "coins/coins_view.h"
#include "util/ar_step_readonly.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* Shared accessor for the current wallet RPC context. */
static inline struct wallet_rpc_context *wallet_ctx(void)
{
    return wallet_rpc_context_current();
}

/* ── Handlers (each grouped into a sibling .c file) ───────── */

/* wallet_shielded_controller.c — addresses / balances / listing */
bool rpc_z_getnewaddress(const struct json_value *params, bool help,
                         struct json_value *result);
bool rpc_z_getreceiveaddress(const struct json_value *params, bool help,
                              struct json_value *result);
#ifdef ZCL_TESTING
/* Test-only: fail z_getreceiveaddress after the index is durable and before
 * the address is returned, as a crash at that point would. */
void wallet_receive_fault_after_reserve_for_test(bool on);
#endif
bool rpc_z_listaddresses(const struct json_value *params, bool help,
                         struct json_value *result);
bool rpc_z_getbalance(const struct json_value *params, bool help,
                      struct json_value *result);
bool rpc_z_listunspent(const struct json_value *params, bool help,
                       struct json_value *result);
bool rpc_z_gettotalbalance(const struct json_value *params, bool help,
                           struct json_value *result);
bool rpc_z_listreceivedbyaddress(const struct json_value *params, bool help,
                                 struct json_value *result);
bool rpc_z_listallnotes(const struct json_value *params, bool help,
                        struct json_value *result);

/* Memo projection shared with the wallet history detail (defined in
 * wallet_shielded_controller.c). */
void wallet_memo_to_json(struct json_value *entry, const uint8_t *memo,
                         size_t memo_len);

/* wallet_shielded_send.c — z_sendmany (t/z spend + build + broadcast) and
 * wallet_addr_is_sapling() (chain-aware Sapling prefix test) are BOTH
 * declared in the public controllers/wallet_shielded_controller.h, included
 * above: z_sendmany because the store buyer calls it in-process, the prefix
 * test because its owning test group asserts it across all three networks. */

/* The witness test z_sendmany applies to each selected note; see the
 * definition for the return codes. `out` may be NULL. */
int wallet_note_witness_status(struct node_db *ndb, const uint8_t txid[32],
                               uint32_t output_index, int authoritative_tip,
                               struct incremental_witness *out, int *height);

/* wallet_shielded_send_shielded.c — z_sendmany shielded-spend branch.
 * Recipients are pre-parsed into the transparent/shielded output
 * arrays by rpc_z_sendmany. */
struct chain_params;
struct sapling_key_entry;
struct tx_destination;
bool z_sendmany_shielded(
    struct wallet_rpc_context *ctx,
    const struct chain_params *cp,
    const struct sapling_key_entry *from_z_key,
    int64_t total_amount,
    const struct tx_destination *t_dests, const int64_t *t_amounts,
    size_t num_t_out,
    const uint8_t (*z_diversifiers)[11], const uint8_t (*z_pk_ds)[32],
    const int64_t *z_amounts, const uint8_t (*z_memos)[512],
    const bool *z_has_memo, size_t num_z_out, int min_conf,
    struct wallet_tx *prepared, struct json_value *result,
    int32_t spend_floor);

/* Witness stage of a shielded send: loads the selected notes witnesses at
 * the authoritative tip and checks the anchor they produce against the
 * chain Sapling root at that tip. Returns the refusal text, or NULL with
 * *witnesses_out (caller frees) and anchor set. Allocates nothing before a
 * refusal on the boot blocker, and nothing is marked spent here. Under the phone
 * rule (spend_floor set) a witness root must equal the header root. */
struct incremental_witness;
struct db_sapling_note;
const char *z_sendmany_shielded_witness_gate(
    struct wallet_rpc_context *ctx, const struct db_sapling_note *selected,
    size_t num, int authoritative_tip,
    struct incremental_witness **witnesses_out, uint8_t anchor[32],
    size_t *fail_i, int *fail_height, int32_t spend_floor);

bool z_sendmany_minconf(const struct json_value *params, int *min_conf);

/* Transparent-spend build steps shared by z_sendmany (t->t, t->z) and
 * z_shieldaddress; defined in wallet_shielded_send.c. */
enum z_sendmany_sign_status {
    Z_SENDMANY_SIGN_OK = 0,
    Z_SENDMANY_SIGN_NO_DEST,
    Z_SENDMANY_SIGN_NO_KEY,
    Z_SENDMANY_SIGN_SIGHASH,
    Z_SENDMANY_SIGN_SIGN
};

/* OVK of the first shielded key, or random bytes when the wallet holds none. */
void z_sendmany_get_ovk(struct wallet_rpc_context *ctx, uint8_t *ovk);

/* One Sapling output description per recipient; *fail_idx names the output
 * that failed (set only when false is returned). */
bool z_sendmany_build_outputs(void *proving_ctx, struct wallet_tx *wtx,
                              const uint8_t *ovk,
                              uint8_t (*z_diversifiers)[11],
                              uint8_t (*z_pk_ds)[32], const int64_t *z_amounts,
                              uint8_t (*z_memos)[512], const bool *z_has_memo,
                              size_t num_z_out, size_t *fail_idx);

/* Copy the selected coins into wtx->tx.vin as unsigned inputs. */
void z_sendmany_fill_inputs(struct wallet_tx *wtx,
                            const struct db_wallet_utxo *db_selected,
                            size_t num_selected);

/* Sign every selected input under wallet->cs, wiping each private key after
 * use; *fail_idx names the failing input (set only on a failure status). */
int z_sendmany_sign_inputs(struct wallet_rpc_context *ctx,
                           const struct chain_params *cp,
                           struct wallet_tx *wtx,
                           const struct db_wallet_utxo *db_selected,
                           size_t num_selected, int height, size_t *fail_idx);

/* Admit a finished transaction to the wallet and pool, make it durable, sync
 * it into node.db, relay it and answer its txid in `result`. Frees wtx->tx on
 * every return. */
bool z_sendmany_admit_relay(struct wallet_rpc_context *ctx,
                            struct wallet_tx *wtx, struct json_value *result);

/* wallet_shielded_keys.c — key/viewing-key import/export + memo */
bool rpc_z_exportkey(const struct json_value *params, bool help,
                     struct json_value *result);
/* Answer a z_importkey whose keystore import was refused. Returns true when
 * the RPC succeeds because the key is already held and duplicates are
 * ignored; otherwise sets `result` to the true reason (lock, full keystore
 * or duplicate) and returns false. A key that is not held is never reported
 * as imported. */
bool wallet_shielded_import_refused(const struct wallet_rpc_context *ctx,
                                    const struct zip32_xsk *xsk,
                                    bool ignore_existing,
                                    struct json_value *result);
#ifdef ZCL_TESTING
void wallet_import_set_published_hook(void (*hook)(void *), void *arg);
#endif

bool rpc_z_importkey(const struct json_value *params, bool help,
                     struct json_value *result);
bool rpc_z_exportviewingkey(const struct json_value *params, bool help,
                            struct json_value *result);
bool rpc_z_getmemo(const struct json_value *params, bool help,
                   struct json_value *result);

/* wallet_shielded_ironwood.c — native Ironwood shielded RPC helpers */
struct wallet_summary;
bool wallet_ironwood_pool_requested(const struct json_value *params,
                                    bool *use_ironwood_out,
                                    struct json_value *result);
bool wallet_ironwood_rpc_getnewaddress(struct wallet_rpc_context *ctx,
                                       struct json_value *result);
bool wallet_ironwood_rpc_getreceiveaddress(struct wallet_rpc_context *ctx,
                                           struct json_value *result);
void wallet_ironwood_rpc_append_addresses(struct wallet_rpc_context *ctx,
                                          struct json_value *result);
bool wallet_ironwood_rpc_try_balance(struct wallet_rpc_context *ctx,
                                     const char *addr_str, int minconf,
                                     bool *handled_out,
                                     struct json_value *result);
void wallet_ironwood_rpc_append_unspent(struct wallet_rpc_context *ctx,
                                        int minconf, int verified_height,
                                        struct json_value *result);
bool wallet_ironwood_rpc_add_total_balance(struct wallet_rpc_context *ctx,
                                           int minconf, int64_t *z_balance);
bool wallet_ironwood_rpc_try_received(struct wallet_rpc_context *ctx,
                                      const char *addr_str, int minconf,
                                      int tip, bool *handled_out,
                                      struct json_value *result);
struct db_wallet_note_fact;
bool wallet_ironwood_summary_fold(struct wallet_rpc_context *ctx,
                                  int tip_height, struct wallet_summary *sum,
                                  bool *observed_out);
bool wallet_ironwood_rescan_from_context(struct wallet_rpc_context *ctx, int tip);
bool wallet_ironwood_append_history_facts(struct node_db *ndb,
                                          struct db_wallet_note_fact **notes,
                                          int *nn, uint8_t (*ivks)[32],
                                          size_t *n_ivks, size_t max_ivks);
bool wallet_ironwood_append_detail_memo(struct node_db *ndb,
                                        const uint8_t txid[32],
                                        bool *have_addr, bool *have_memo,
                                        struct json_value *entry);

bool wallet_ironwood_should_handle_send(struct wallet_rpc_context *ctx, const char *from_addr, const struct json_value *recipients);
bool wallet_ironwood_z_sendmany(struct wallet_rpc_context *ctx, const struct chain_params *cp, const char *from_addr, const struct json_value *recipients, const struct json_value *params, struct wallet_tx *prepared, struct json_value *result, int32_t spend_floor);
#endif /* ZCL_CONTROLLERS_WALLET_SHIELDED_INTERNAL_H */
