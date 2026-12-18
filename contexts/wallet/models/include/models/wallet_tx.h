/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php. */

#ifndef ZCL_DB_MODEL_WALLET_TX_H
#define ZCL_DB_MODEL_WALLET_TX_H

#include "models/database.h"
#include "models/activerecord.h"
#include <stdbool.h>
#include <stdint.h>

struct db_wallet_tx {
    uint8_t txid[32];
    uint8_t *raw_tx;
    size_t raw_tx_len;
    uint8_t block_hash[32];
    bool has_block;
    int block_height;
    int64_t time_received;
    bool from_me;
    int64_t fee;
};

struct db_wallet_projection_summary {
    int chain_tip_height;
    int effective_tip_height;
    int utxo_count;
    int note_count;
    int64_t transparent_balance;
    int64_t shielded_balance;
    int64_t speed_balance;
};

struct db_wallet_txid_ref {
    uint8_t txid[32];
};

struct db_wallet_tx_raw_view {
    uint8_t *raw_tx;
    size_t raw_tx_len;
    int block_height;
};

/* Caller holds the SQLite connection mutex and passes its autocommit state. */
bool wallet_snapshot_access_allowed(struct node_db *ndb, bool autocommit);

/* Callbacks and validation */
struct ar_callbacks *db_wallet_tx_callbacks(void);
bool db_wallet_tx_validate(const struct db_wallet_tx *t, struct ar_errors *errors);

bool db_wallet_tx_save(struct node_db *ndb, const struct db_wallet_tx *t);
enum db_wallet_tx_presence {
    DB_WALLET_TX_ERROR, DB_WALLET_TX_ABSENT, DB_WALLET_TX_PRESENT
};
/* Caller serializes this read with other users of the node connection. */
enum db_wallet_tx_presence db_wallet_tx_presence_checked(struct node_db *ndb,
                                                       const uint8_t txid[32]);

/* Where the wallet transaction row of a transaction in a disconnected block
 * stands towards that block.  A row without a block is a transaction an
 * earlier retract already unconfirmed: it is neither absent nor recorded at
 * another block, because a release pass may still have to end it. */
enum db_wallet_tx_place {
    DB_WALLET_TX_PLACE_ERROR, DB_WALLET_TX_PLACE_ABSENT,
    DB_WALLET_TX_PLACE_OTHER_BLOCK, DB_WALLET_TX_PLACE_THIS_BLOCK,
    DB_WALLET_TX_PLACE_UNCONFIRMED
};
/* Caller serializes this read with other users of the node connection. */
enum db_wallet_tx_place db_wallet_tx_place_at_block(
    struct node_db *ndb, const uint8_t txid[32], const uint8_t block_hash[32]);

bool db_wallet_tx_find(struct node_db *ndb, const uint8_t txid[32],
                       struct db_wallet_tx *out);
bool db_wallet_tx_delete(struct node_db *ndb, const uint8_t txid[32]);
bool db_wallet_tx_mark_unconfirmed(struct node_db *ndb,
                                   const uint8_t txid[32], bool *found_out);
int db_wallet_tx_count(struct node_db *ndb);
/* Number of wallet transactions whose durable projection names a confirmed
 * block hash. Used to detect when the in-memory wallet publication trails
 * confirmed history even though its coarse scan height reached the tip. */
/* Returns -1 on read failure; a valid empty count is zero. */
int db_wallet_tx_confirmed_count(struct node_db *ndb);
void db_wallet_tx_free(struct db_wallet_tx *t);

/* Sum of fees over from-me transactions with a positive fee, and the
 * count of such fee-paying transactions (via fee_paying_count, if non-NULL).
 * Returns 0 / sets count 0 on a closed db. */
int64_t db_wallet_tx_total_fees(struct node_db *ndb, int *fee_paying_count);

/* Read-only projection for raw wallet transactions ordered by height desc.
 * Intended for controller/service scans that need deserializable tx blobs
 * without owning SQL directly. Caller must free rows with
 * db_wallet_tx_raw_view_free(). */
int db_wallet_tx_recent_raw(struct node_db *ndb,
                            struct db_wallet_tx_raw_view *out,
                            size_t max);
void db_wallet_tx_raw_view_free(struct db_wallet_tx_raw_view *row);
int db_wallet_tx_list_unconfirmed(struct node_db *ndb,
                                  struct db_wallet_txid_ref *out,
                                  size_t max);
bool db_wallet_tx_update_block_height(struct node_db *ndb,
                                      const uint8_t txid[32],
                                      int block_height);

/* List wallet transactions in descending time order with offset paging. */
int db_wallet_tx_list(struct node_db *ndb, struct db_wallet_tx *out,
                      size_t max, size_t offset);

/* Wallet UTXOs (transparent outputs belonging to the wallet) */
struct db_wallet_utxo {
    uint8_t txid[32];
    uint32_t vout;
    int64_t value;
    uint8_t address_hash[20];
    uint8_t *script;
    size_t script_len;
    int height;
    uint8_t spent_txid[32];
    int spent_vin;
    bool is_spent;
    bool is_coinbase;
};

/* Validation */
bool db_wallet_utxo_validate(const struct db_wallet_utxo *u,
                              struct ar_errors *errors);

/* Cutover writes require an owned write transaction. Existing spend fields are
 * never cleared by output replay; conflicts refuse without changing the row. */
enum db_wallet_utxo_cutover_result {
    DB_UTXO_CUTOVER_ERROR, DB_UTXO_CUTOVER_OK, DB_UTXO_CUTOVER_CONFLICT
};
struct db_wallet_utxo_cutover_event {
    uint8_t txid[32], address_hash[20];
    uint32_t vout;
    int64_t value;
    int height;
    bool is_coinbase;
};
struct db_wallet_utxo_cutover_delivery {
    struct db_wallet_utxo_cutover_event *events;
    size_t count, capacity;
    bool armed, committed;
};
enum db_wallet_utxo_cutover_result db_wallet_utxo_cutover_merge(
    struct node_db *ndb, const struct db_wallet_utxo *u,
    struct db_wallet_utxo_cutover_delivery *delivery);
enum db_wallet_utxo_cutover_result db_wallet_utxo_cutover_spend(
    struct node_db *ndb, const uint8_t txid[32], uint32_t vout,
    const uint8_t spent_by[32], int vin);
struct wallet;
struct wallet_cutover_v2_plan;
enum db_wallet_cutover_tx_class {
    DB_CUTOVER_TX_ACTIVE, DB_CUTOVER_TX_INACTIVE, DB_CUTOVER_TX_UNKNOWN
};
typedef enum db_wallet_cutover_tx_class (*db_wallet_cutover_classify)(void *ctx, const uint8_t txid[32]);
struct tx_out;
enum db_cutover_coin_verdict {
    DB_CUTOVER_COIN_UNSPENT, DB_CUTOVER_COIN_SPENT, DB_CUTOVER_COIN_UNKNOWN
};
/* UNSPENT means the pinned reference row exactly matches all expected fields;
 * SPENT means a successful authoritative absence, UNKNOWN includes all errors
 * and mismatches. Callback must be stable and nonblocking under caller locks. */
typedef enum db_cutover_coin_verdict (*db_cutover_reference_coin)(void *ctx,
    const uint8_t txid[32], uint32_t vout, const struct tx_out *expected,
    int height, bool coinbase);
struct db_wallet_utxo_cutover_projection {
    struct db_wallet_utxo_cutover_delivery *delivery;
    db_wallet_cutover_classify classify_unconfirmed;
    void *classify_ctx;
    db_cutover_reference_coin reference_coin;
    void *reference_coin_ctx;
};
/* Caller holds the prepared plan wallet/key locks and tracked write transaction.
 * The classifier is stable, nonblocking, read-only and covers unconfirmed txs.
 * Unknown history or an unexplained existing output/reservation refuses. */
bool db_wallet_utxo_cutover_project(void *ctx, struct node_db *ndb,
    struct wallet *wallet, struct wallet_cutover_v2_plan *plan);

/* The node_db transaction must be tracked by AR; keep the delivery and event
 * sink alive through commit and flush. Flush refuses until after-commit acknowledgment.
 * Clear only after commit or rollback. Failed delivery is retryable from
 * committed rows and is not a spendability authority. */
bool db_wallet_utxo_cutover_delivery_flush(struct db_wallet_utxo_cutover_delivery *delivery);
void db_wallet_utxo_cutover_delivery_clear(struct db_wallet_utxo_cutover_delivery *delivery);

/* Startup-only: re-emit historical seen rows with wallet writes quiescent and sink alive. */
bool db_wallet_utxo_reemit_all(struct node_db *ndb);

bool db_wallet_utxo_save(struct node_db *ndb, const struct db_wallet_utxo *u);
bool db_wallet_utxo_mark_spent(struct node_db *ndb,
                               const uint8_t txid[32], uint32_t vout,
                               const uint8_t spent_by[32], int vin);
bool db_wallet_utxo_find(struct node_db *ndb,
                         const uint8_t txid[32], uint32_t vout,
                         struct db_wallet_utxo *out);
/* Balance readers return -1 and set optional counts to -1 on read failure;
 * a valid empty balance and count are zero. Height readers return -1 on failure. */
int64_t db_wallet_utxo_balance(struct node_db *ndb);
int64_t db_wallet_utxo_balance_with_count(struct node_db *ndb, int *utxo_count);
/* Value held by inputs reserved by wallet transactions that are currently
 * unconfirmed. It is not spendable, but remains wallet-owned/encumbered. */
int64_t db_wallet_utxo_encumbered_balance(struct node_db *ndb);

/* SPENDABLE transparent balance: the SUM over unspent UTXOs that EXCLUDES
 * immature coinbase (a coinbase output is spendable only once it is buried
 * COINBASE_MATURITY=100 blocks deep), mirroring the spend coin-selector
 * (db_wallet_utxo_select_coins) and rpc_listunspent. Use this for any balance
 * a user can actually spend; the plain db_wallet_utxo_balance is the raw total
 * of all unspent UTXOs (immature coinbase included) and is for diagnostics.
 * The chain tip height is read internally from the blocks table; pass NULL for
 * utxo_count if not needed. */
int64_t db_wallet_utxo_spendable_balance(struct node_db *ndb, int *utxo_count);
int db_wallet_chain_tip_height(struct node_db *ndb);
int db_wallet_effective_tip_height(struct node_db *ndb);
bool db_wallet_projection_summary(struct node_db *ndb,
                                  struct db_wallet_projection_summary *out);

/* List unspent wallet UTXOs. Returns count. */
int db_wallet_utxo_list_unspent(struct node_db *ndb,
                                struct db_wallet_utxo *out, size_t max);

enum db_wallet_utxo_iter_result {
    DB_WALLET_UTXO_ITER_OK,
    DB_WALLET_UTXO_ITER_READ_ERROR,
    DB_WALLET_UTXO_ITER_RESOURCE,
    DB_WALLET_UTXO_ITER_VISITOR_ERROR,
};
/* Copy one ordered SELECT under the connection mutex, then invoke visitors
 * after unlocking. scratch_limit bounds owned row structs and script bytes;
 * Read and scratch-resource failures are reported before any visitor runs.
 * A visitor failure stops traversal. Row fields may be changed locally; the
 * script is borrowed for the callback. */
enum db_wallet_utxo_iter_result db_wallet_utxo_each_unspent(
    struct node_db *ndb, size_t scratch_limit,
    bool (*visit)(struct db_wallet_utxo *, void *), void *ctx);

/* List all wallet UTXOs (spent + unspent). Returns count. */
int db_wallet_utxo_list_all(struct node_db *ndb,
                            struct db_wallet_utxo *out, size_t max);

/* Recent wallet activity row: the value/height of an unspent wallet UTXO
 * joined with its block time (0 when the block row is absent). Powers the
 * API wallet panel's "activity" list. */
struct db_wallet_activity {
    int64_t value;
    int height;
    int64_t time;
};

/* List the most-recent unspent wallet UTXOs (height DESC) with block time,
 * up to max rows. Returns count written to out. */
int db_wallet_utxo_recent_activity(struct node_db *ndb,
                                   struct db_wallet_activity *out, size_t max);

/* Coin selection: unspent, non-coinbase (or mature coinbase). */
int db_wallet_utxo_select_coins(struct node_db *ndb, int64_t target,
                                int current_height,
                                struct db_wallet_utxo *out, size_t max);

/* Coin selection restricted to a single 20-byte address hash: unspent,
 * mature-coinbase-only, value DESC, accumulating until the running total
 * reaches `target`. Pushing the address into the SQL WHERE (rather than
 * selecting globally then post-filtering) ensures a fully funded from-address
 * is never falsely rejected with "Insufficient funds" because higher-value
 * coins on OTHER addresses crowded out the selection window. Returns count. */
int db_wallet_utxo_select_coins_for_address(struct node_db *ndb, int64_t target,
                                            int current_height,
                                            const uint8_t address_hash[20],
                                            struct db_wallet_utxo *out,
                                            size_t max);

/* Same selection, excluding every coin received at or below `floor_height`
 * (height > floor_height only). A floor of -1 excludes nothing. Used by the
 * phone spend rule (controllers/wallet_spend_gate.h). */
int db_wallet_utxo_select_coins_for_address_above(
    struct node_db *ndb, int64_t target, int current_height,
    const uint8_t address_hash[20], int32_t floor_height,
    struct db_wallet_utxo *out, size_t max);

/* Every mature coin of one address: unspent, mature coinbase only, above
 * `floor_height` (-1 excludes nothing), value DESC then outpoint. At most `max`
 * rows are written to `out`; `*remaining` counts the qualifying rows beyond
 * them. Returns the rows written (caller frees each with db_wallet_utxo_free),
 * or -1 with nothing written when a row could not be read. */
int db_wallet_utxo_select_all_for_address(
    struct node_db *ndb, int current_height, const uint8_t address_hash[20],
    int32_t floor_height, struct db_wallet_utxo *out, size_t max,
    size_t *remaining);

/* Sum of the address's coinbase value that is not yet mature (above the
 * floor). False on a query failure. */
bool db_wallet_utxo_immature_for_address(struct node_db *ndb,
                                         int current_height,
                                         const uint8_t address_hash[20],
                                         int32_t floor_height, int64_t *value);

/* The address holding the largest mature total (ties: lower hash). False when
 * no address holds a mature coin. */
bool db_wallet_utxo_largest_address(struct node_db *ndb, int current_height,
                                    int32_t floor_height,
                                    uint8_t address_hash[20]);

/* Delete a single wallet UTXO by outpoint. */
bool db_wallet_utxo_delete(struct node_db *ndb,
                            const uint8_t txid[32], uint32_t vout);
bool db_wallet_utxo_delete_for_tx(struct node_db *ndb,
                                  const uint8_t txid[32]);
bool db_wallet_utxo_delete_for_tx_at_height(struct node_db *ndb,
                                            const uint8_t txid[32], int height);
bool db_wallet_utxo_release_spent_by(struct node_db *ndb,
                                     const uint8_t spent_by[32]);

/* Count wallet UTXOs for a given txid. */
int db_wallet_utxo_count_for_tx(struct node_db *ndb,
                                 const uint8_t txid[32]);

/* Free malloc'd fields (script) after db_wallet_utxo_find(). */
void db_wallet_utxo_free(struct db_wallet_utxo *u);

/* Delete all wallet UTXOs. */
bool db_wallet_utxo_delete_all(struct node_db *ndb);
bool db_wallet_utxo_replace_all(struct node_db *ndb,
                                const struct db_wallet_utxo *rows,
                                size_t count);

/* Delete all wallet transactions. */
bool db_wallet_tx_delete_all(struct node_db *ndb);

/* Sapling notes */
#define DB_SAPLING_NOTE_SOURCE_LOCAL "local"
#define DB_SAPLING_NOTE_SOURCE_VIEW  "view"

struct db_sapling_note {
    uint8_t txid[32];
    uint32_t output_index;
    int64_t value;
    uint8_t rcm[32];
    uint8_t memo[512];
    size_t memo_len;
    uint8_t ivk[32];
    uint8_t diversifier[11];
    uint8_t pk_d[32];
    uint8_t cm[32];
    uint8_t nullifier[32];
    int block_height;
    uint8_t spent_txid[32];
    bool is_spent;
    uint8_t *witness_data;
    size_t witness_data_len;
    int witness_height;
    char address[128]; /* bech32 z-address derived from diversifier+pk_d */
    char source[16];   /* local catchup/decrypt note, or view-only placeholder */
};

bool db_sapling_note_validate(const struct db_sapling_note *n,
                               struct ar_errors *errors);
bool db_sapling_note_save(struct node_db *ndb, const struct db_sapling_note *n);

/* Caller owns a tracked serialized node.db transaction and must roll it back
 * on error. The delivery context must live through commit or rollback and be
 * cleared afterward. Height changes require an explicit reorg unwind. */
struct sapling_replay_event;
struct sapling_replay_delivery {
    struct sapling_replay_event *events;
    size_t count, capacity, committed;
    bool failed;
};
bool db_sapling_replay_delivery_flush(struct sapling_replay_delivery *delivery);
void db_sapling_replay_delivery_clear(struct sapling_replay_delivery *delivery);
enum sapling_replay_merge_result {
    SAPLING_REPLAY_MERGE_ERROR, SAPLING_REPLAY_MERGE_CONFLICT,
    SAPLING_REPLAY_MERGE_INSERTED, SAPLING_REPLAY_MERGE_EXISTING
};
enum sapling_replay_merge_result db_sapling_note_merge_replayed(
    struct node_db *ndb, const struct db_sapling_note *note,
    struct sapling_replay_delivery *delivery);
/* Preserve an identical existing note. New rows emit after commit. */
enum sapling_replay_merge_result db_sapling_note_merge_rescan(
    struct node_db *ndb, const struct db_sapling_note *note);

/* Tri-state result for marking a sapling note spent.
 *
 * The node.db index only tracks wallet/indexed sapling notes, NOT every
 * note on the chain. During projection catchup we replay EVERY on-chain
 * sapling spend; the vast majority reference notes we never indexed. That
 * is a BENIGN miss, not an error — the caller must keep going. Only a real
 * SQLite write failure (busy/error/corrupt) is fatal. The legacy bool API
 * conflated the two (returned false for both), which wedged the whole
 * backfill on the first not-our-note spend. */
enum db_mark_spent_result {
    DB_MARK_SPENT_OK = 0,        /* matched an indexed note and updated it   */
    DB_MARK_SPENT_NOT_FOUND = 1, /* nullifier not in our index (benign skip) */
    DB_MARK_SPENT_ERROR = 2,     /* real DB write error (fatal)              */
};

/* Canonical tri-state API. Distinguishes benign-miss from real write error
 * so the projection catchup can skip not-our-note spends without aborting. */
enum db_mark_spent_result db_sapling_note_mark_spent(
                                struct node_db *ndb,
                                const uint8_t nullifier[32],
                                const uint8_t spent_by[32]);

/* Wallet-author reservation variant: claim only an unspent note, or accept
 * an exact retry by the same transaction.  A different spending txid is a
 * conflict and returns NOT_FOUND without replacing the first reservation. */
enum db_mark_spent_result db_sapling_note_reserve_spend(
                                struct node_db *ndb,
                                const uint8_t nullifier[32],
                                const uint8_t spent_by[32]);

/* Release every wallet-note reservation owned by one transaction. Used only
 * after exact bytes are consensus-expired or an unrelayed commit rolls back. */
bool db_sapling_note_release_reservation(struct node_db *ndb,
                                         const uint8_t spent_by[32]);

enum db_sapling_note_reservation_state {
    DB_NOTE_RESERVATION_ERROR = 0,
    DB_NOTE_RESERVATION_MISSING,
    DB_NOTE_RESERVATION_AVAILABLE,
    DB_NOTE_RESERVATION_SAME_TX,
    DB_NOTE_RESERVATION_CONFLICT,
};

/* Read-only preflight for durable prepared-byte recovery. It distinguishes a
 * temporarily unreadable database from a permanently stale nullifier and an
 * idempotent same-transaction reservation. */
enum db_sapling_note_reservation_state db_sapling_note_reservation_probe(
                                struct node_db *ndb,
                                const uint8_t nullifier[32],
                                const uint8_t spending_txid[32]);

/* Legacy bool wrapper: true only when an indexed note was updated.
 * Treats both NOT_FOUND and ERROR as false — do NOT use this in catchup. */
bool db_sapling_note_mark_spent_bool_compat(struct node_db *ndb,
                                const uint8_t nullifier[32],
                                const uint8_t spent_by[32]);
/* Balance readers return -1 on read failure; valid empty results are zero.
 * A missing key, address, or nonpositive exact value selects no notes. */
int64_t db_sapling_note_balance(struct node_db *ndb);
int64_t db_sapling_note_encumbered_balance(struct node_db *ndb);
int64_t db_sapling_note_balance_for_ivk(struct node_db *ndb,
                                        const uint8_t ivk[32]);

/* minconf-aware shielded balance for an ivk: sums only notes confirmed at
 * least `minconf` deep relative to the chain tip (notes with NULL block_height
 * or fewer than minconf confirmations are excluded). `tip_height` is the
 * current chain tip; pass minconf<=0 to count every unspent note (including
 * unconfirmed). */
int64_t db_sapling_note_balance_for_ivk_minconf(struct node_db *ndb,
                                                const uint8_t ivk[32],
                                                int tip_height, int minconf);
/* As db_sapling_note_balance_for_ivk_minconf, restricted to notes received on
 * one diversifier: the balance held at one address of the account. */
int64_t db_sapling_note_balance_for_diversifier_minconf(
    struct node_db *ndb, const uint8_t ivk[32], const uint8_t diversifier[11],
    int tip_height, int minconf);
int64_t db_sapling_note_balance_with_count(struct node_db *ndb, int *note_count);
int64_t db_sapling_note_balance_for_address(struct node_db *ndb,
                                            const char *address);
int64_t db_sapling_note_balance_for_exact_value(struct node_db *ndb,
                                                int64_t value);

/* List unspent notes. Returns count. */
int db_sapling_note_list_unspent(struct node_db *ndb,
                                 struct db_sapling_note *out, size_t max);

/* Count of unspent notes (spent_txid IS NULL). 0 on error/empty. */
int db_sapling_note_count_unspent(struct node_db *ndb);

/* Count of every note row, spent or not. 0 on error/empty. */
int db_sapling_note_count_all(struct node_db *ndb);

struct db_sapling_witness_summary {
    int local_unspent_notes;
    int ready_notes;
    int missing_notes;
    int stale_notes;
    int tip_height;
};

/* Bounded scalar readiness for locally spendable notes. No note identity,
 * address, witness bytes, memo, or key crosses this API. */
bool db_sapling_note_witness_summary(
    struct node_db *ndb, int tip_height,
    struct db_sapling_witness_summary *out);

/* List ALL unspent notes, heap-allocating a buffer sized to the live count
 * (no fixed cap). On success returns a non-negative count and sets *out to a
 * malloc'd array the caller frees with free(); when the count is 0 *out is set
 * to NULL. Returns -1 on allocation/DB error. Use this instead of the fixed-
 * cap db_sapling_note_list_unspent for witness maintenance and listings that
 * must cover every note regardless of value rank. */
int db_sapling_note_list_unspent_alloc(struct node_db *ndb,
                                       struct db_sapling_note **out);

/* List unspent notes for a specific ivk. Returns count. */
int db_sapling_note_list_unspent_for_ivk(struct node_db *ndb,
                                          const uint8_t ivk[32],
                                          struct db_sapling_note *out, size_t max);

/* List all notes (spent + unspent). Returns count. */
/* With 0 < max <= INT_MAX and representable byte size, out is cleared before
 * reading, including on failure. Invalid capacities leave it untouched. */
int db_sapling_note_list_all_checked(struct node_db *ndb, struct db_sapling_note *out, size_t max);
int db_sapling_note_list_all(struct node_db *ndb,
                              struct db_sapling_note *out, size_t max);

/* List all notes for the coinanalysis RPC: a narrower projection
 * (txid, output_index, value, block_height, spent_txid, diversifier,
 * pk_d, witness_height) ordered by block_height ASC, with the z-address
 * derived (HRP "zs") only when diversifier+pk_d are present. The other
 * struct fields (rcm/memo/ivk/cm/nullifier) are left zeroed. Returns
 * count written to out. */
int db_sapling_note_list_all_analysis(struct node_db *ndb,
                                      struct db_sapling_note *out, size_t max);

/* Save/load witness data for a Sapling note */
bool db_sapling_note_save_witness(struct node_db *ndb,
                                   const uint8_t txid[32], uint32_t output_index,
                                   const uint8_t *witness_blob, size_t blob_len,
                                   int height);
/* A block without shielded outputs leaves every witness blob unchanged but
 * moves the tip: raise the witness height of unspent notes from from_height
 * to to_height so a witness current at the parent stays current at the child. */
bool db_sapling_note_advance_witness_height(struct node_db *ndb,
                                            int from_height, int to_height);

/* Drop the witness of every unspent note whose witness height is at or above
 * from_height: it contains outputs of a block that is no longer on the chain.
 * Returns false on a database error. */
bool db_sapling_note_clear_witnesses_from(struct node_db *ndb, int from_height);
/* Leave notes of the sorted txid set untouched; the caller owns the write
 * transaction and the stable set for the duration of this operation. */
bool db_sapling_note_clear_witnesses_from_except(
    struct node_db *ndb, int from_height,
    const struct db_wallet_txid_ref *excluded, size_t count);
/* Drop one note witness. */
bool db_sapling_note_clear_witness(struct node_db *ndb, const uint8_t txid[32],
                                   uint32_t output_index);

/* Witness creation reveals the note's exact commitment-tree position.  Persist
 * the position-derived nullifier in the SAME row update so subsequent atomic
 * reservation matches the SpendDescription rather than the decrypt-time
 * position-0 placeholder. */
bool db_sapling_note_save_witness_and_nullifier(
    struct node_db *ndb, const uint8_t txid[32], uint32_t output_index,
    const uint8_t *witness_blob, size_t blob_len, int height,
    const uint8_t nullifier[32]);
bool db_sapling_note_load_witness(struct node_db *ndb,
                                   const uint8_t txid[32], uint32_t output_index,
                                   uint8_t **witness_blob_out, size_t *blob_len_out,
                                   int *height_out);

/* 1 for a valid blob, 0 for a row without a witness, -1 on read failure. */
int db_sapling_note_load_witness_checked(struct node_db *ndb,
    const uint8_t txid[32], uint32_t output_index, uint8_t **witness_blob_out,
    size_t *blob_len_out, int *height_out);
bool db_sapling_note_delete_all(struct node_db *ndb);
bool db_sapling_note_delete(struct node_db *ndb, const uint8_t txid[32],
                            uint32_t output_index);
bool db_sapling_note_delete_for_tx(struct node_db *ndb,
                                   const uint8_t txid[32]);
bool db_sapling_note_delete_for_tx_at_height(struct node_db *ndb,
                                             const uint8_t txid[32], int height);
/* Caller frees the sorted output indices; false leaves both outputs empty. */
bool db_sapling_note_indices_at_height(struct node_db *ndb,
    const uint8_t txid[32], int height, uint32_t **indices, size_t *count);
bool db_sapling_note_replace_all(struct node_db *ndb,
                                 const struct db_sapling_note *rows,
                                 size_t count);
bool db_sapling_note_replace_view_rows(struct node_db *ndb,
                                       const struct db_sapling_note *rows,
                                       size_t count);
int db_sapling_note_count_unspent_view_for_address(struct node_db *ndb,
                                                   const char *address);

/* Free malloc'd fields (witness_data) after loading a sapling note. */
void db_sapling_note_free(struct db_sapling_note *n);

/* ── Relationships ─────────────────────────────────────────────── */

/* WalletTx has_many :wallet_utxos */
int db_wallet_tx_utxos(struct node_db *ndb, const uint8_t txid[32],
                        struct db_wallet_utxo *out, size_t max);

/* WalletTx has_many :sapling_notes */
int db_wallet_tx_notes(struct node_db *ndb, const uint8_t txid[32],
                        struct db_sapling_note *out, size_t max);

/* WalletUTXO belongs_to :wallet_key */
struct db_wallet_key;
bool db_wallet_utxo_key(struct node_db *ndb, const struct db_wallet_utxo *u,
                        struct db_wallet_key *out);

/* SaplingNote belongs_to :sapling_key */
struct db_sapling_key;
bool db_sapling_note_key(struct node_db *ndb, const struct db_sapling_note *n,
                         struct db_sapling_key *out);

/* Callbacks for wallet UTXO and sapling note */
struct ar_callbacks *db_wallet_utxo_callbacks(void);
/* Test-only: re-arm the wallet_tx + wallet_utxo before/after_save hooks (see .c). */
void wallet_tx_reset_hooks_for_testing(void);
struct ar_callbacks *db_sapling_note_callbacks(void);

/* Run read-only collection under one connection snapshot. Outputs are
 * provisional until true. The owning thread retains its transaction; foreign
 * owned transactions and untracked writes are refused. */
bool wallet_db_read_snapshot(struct node_db *ndb,
                             bool (*collect)(struct node_db *, void *), void *ctx);

/* Like wallet_db_read_snapshot, but when another thread holds an active write
 * transaction on the shared file-backed node.db, opens a transient read-only
 * WAL connection to read the last committed snapshot without blocking or
 * observing uncommitted writes. */
bool wallet_db_read_committed_snapshot(struct node_db *ndb,
                                       bool (*collect)(struct node_db *, void *),
                                       void *ctx);

/* Complete lists; return -1 on read failure or insufficient capacity.
 * With 0 < max <= INT_MAX and representable byte size, out is cleared before
 * reading, including on failure. Invalid capacities leave it untouched. Free successful rows with the
 * corresponding row-free function before reusing the buffer. */
int db_wallet_tx_list_checked(struct node_db *ndb, struct db_wallet_tx *out, size_t max);
int db_wallet_utxo_list_all_checked(struct node_db *ndb, struct db_wallet_utxo *out, size_t max);

#endif
