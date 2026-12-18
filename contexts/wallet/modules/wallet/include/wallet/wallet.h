/* Copyright (c) 2009-2010 Satoshi Nakamoto
 * Copyright (c) 2009-2014 The Bitcoin Core developers
 * Copyright 2026 Rhett Creighton - Apache License 2.0
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php. */

#ifndef ZCL_WALLET_WALLET_H
#define ZCL_WALLET_WALLET_H

#include "wallet/keystore.h"
#include "wallet/hd_keychain.h"
#include "wallet/sapling_keys.h"
#include "primitives/transaction.h"
#include "chain/chain.h"
#include "core/amount.h"
#include "util/result.h"
#include "util/sync.h"
#include <stdbool.h>

#define WALLET_BIRTHDAY_PENDING "WALLET_BIRTHDAY_PENDING"
#define WALLET_BIRTHDAY_SCAN_PENDING "WALLET_BIRTHDAY_SCAN_PENDING"
#define WALLET_BIRTHDAY_CHANGED_BLOCKER "WALLET_BIRTHDAY_CHAIN_CHANGED"
#include <stdint.h>

struct tx_mempool;
struct coins_view_cache;
struct main_state;
struct chain_params;

/* Explicit admission context for a locally-authored wallet transaction.
 *
 * Wallet-originated transactions are network inputs too: before they mutate
 * wallet state or reach relay they must pass the SAME accept_to_mempool gate
 * as P2P `tx` and sendrawtransaction. Keeping every dependency explicit
 * prevents unit scaffolding or a new controller from silently falling back to
 * tx_mempool_add_unchecked(). Production callers must provide all fields; a
 * missing field fails closed. */
struct wallet_tx_admission {
    struct tx_mempool *mempool;
    struct coins_view_cache *coins_tip;
    struct main_state *main_state;
    const struct chain_params *params;
};

#define MAX_WALLET_TX 65536
#define MAX_KEY_POOL 2000
#define DEFAULT_KEYPOOL_SIZE 100
#define DEFAULT_TX_CONFIRM_TARGET 2
#define WALLET_FEATURE_BASE 10500
#define WALLET_FEATURE_LATEST 60000
/* Flat default fee in zatoshis. Matches DEFAULT_MIN_RELAY_TX_FEE: the
 * lowest amount this node's mempool and miners will relay. */
#define WALLET_DEFAULT_FEE_ZAT 100
#define WALLET_MIN_FEE_ZAT WALLET_DEFAULT_FEE_ZAT

struct wallet_key_pool_entry {
    struct key_id keyid;
    int64_t generation;
    bool persisted;
};

struct key_pool {
    int64_t time;
    struct pubkey vchPubKey;
};

enum wallet_tx_status {
    WALLET_TX_UNKNOWN,
    WALLET_TX_INMEMPOOL,
    WALLET_TX_CONFLICTED,
    WALLET_TX_CONFIRMED
};

struct wallet_tx {
    struct transaction tx;
    struct uint256 hash_block;
    int64_t time_received;
    unsigned int time_received_is_tx_time;
    bool from_me;
    bool is_trusted;
    int64_t debit_cached;
    int64_t credit_cached;
    int64_t immature_credit_cached;
    int64_t available_credit_cached;
    bool debit_cached_valid;
    bool credit_cached_valid;
    bool immature_credit_cached_valid;
    bool available_credit_cached_valid;
    int confirms;
    bool used;
};

struct sapling_received_note {
    struct uint256 txid;
    uint32_t output_index;
    uint8_t diversifier[11];
    uint8_t pk_d[32];
    uint64_t value;
    uint8_t rcm[32];
    uint8_t memo[512];
    uint8_t ivk[32];       /* which ivk decrypted this note */
    uint8_t cm[32];        /* note commitment (for merkle tree) */
    uint8_t nf[32];        /* nullifier (to detect spends) */
    int confirms;
    bool spent;
    bool used;
};

#define MAX_SAPLING_NOTES 16384
#define SPENT_SET_BUCKETS 8192

struct spent_outpoint {
    struct uint256 txid;
    uint32_t vout;
    bool occupied;
};

struct coin_entry {
    const struct wallet_tx *wtx;
    unsigned int i;
    int depth;
    bool spendable;
    bool solvable;
};

typedef bool (*wallet_coin_reservation_probe)(
    const struct transaction *tx, uint32_t vout, void *ctx);

/* Higher-layer asset protocols register a conservative reservation probe at
 * startup. The wallet owns the selection policy but never depends upward on a
 * protocol parser. */
void wallet_set_coin_reservation_probe(wallet_coin_reservation_probe probe,
                                       void *ctx);

struct wallet;

/* The authoritative chain tip (0 when unknown). Boot registers the reducer's
 * tip so the wallet module never reads the reducer itself. */
typedef int (*wallet_chain_tip_source)(void *ctx);
void wallet_set_chain_tip_source(wallet_chain_tip_source source, void *ctx);

/* A send that finds the wallet exactly one block behind the tip waits up to
 * this long (default 3000 ms) for the cursor to advance; 0 disables. The
 * block post-step calls wallet_notify_height_advanced after moving the
 * cursor, which wakes any waiting send. */
void wallet_notify_height_advanced(void);
#ifdef ZCL_TESTING
void wallet_set_send_tip_wait_ms_for_test(int ms);
/* Count of sends that entered the one-block-lag wait since process start;
 * lets a test assert the wait ran (or did not) without reading a clock. */
int wallet_send_tip_waits_entered_for_test(void);
#endif

/* The height a send builds against, resolved BEFORE anything is built or a
 * key is drawn. Refuses (error "wallet is N blocks behind chain tip (scanned
 * X, tip Y)") when the wallet height cursor is below the tip; one block behind
 * waits briefly first, then says the wallet is catching up (a pending scan
 * gap marker is not lag); the text is
 * thread-local, valid until the next call on the thread. Otherwise it is the
 * chain tip height (the wallet cursor when no tip is registered); the
 * transaction is built for the block at height + 1. */
bool wallet_send_build_height(struct wallet *w, int *height_out,
                              const char **error);

enum wallet_readiness_state {
    WALLET_READINESS_UNKNOWN = 0, WALLET_READINESS_READY, WALLET_READINESS_PENDING
};

struct wallet_readiness {
    enum wallet_readiness_state state;
    bool generation_present;
    uint64_t generation;
    uint64_t epoch;
};

#define WALLET_TX_INDEX_SIZE (MAX_WALLET_TX * 2u)

/* txid -> slot entry (slot + 1, 0 = empty; low-entropy txid hash). */
struct wallet_tx_index_entry {
    uint32_t slot_plus;
    uint32_t hash;
};

struct wallet {
    zcl_mutex_t cs;
    struct wallet_readiness readiness;
    struct basic_keystore keystore;

    struct wallet_tx map_wallet[MAX_WALLET_TX];
    size_t num_wallet_tx;

    /* Lookup index over map_wallet (1 MiB, embedded, zero = empty), kept by
     * wallet_tx_index.c under cs. Code that writes a slot directly must call
     * wallet_tx_index_rebuild_locked. */
    struct wallet_tx_index_entry tx_index[WALLET_TX_INDEX_SIZE];
    size_t tx_index_count;

    struct wallet_key_pool_entry key_pool[MAX_KEY_POOL];
    size_t key_pool_size;
    int64_t next_key_pool_index;

    int64_t oldest_key_pool_time;
    int64_t time_first_key;

    struct ext_key master_key;
    bool has_master_key;
    uint32_t hd_external_counter;  /* next external (receiving) address index */
    uint32_t hd_internal_counter;  /* next internal (change) address index */
    uint32_t hd_account;           /* BIP44 account number (default 0) */

    int64_t default_fee;
    int64_t min_fee;
    bool spend_zero_conf_change;

    struct block_index *best_block;
    int best_block_height;
    uint32_t hd_coin_type;         /* 147 for legacy Z23 paths */

    /* Scan coverage, kept apart from best_block_height. Every stored
     * `confirms` is measured from best_block_height, so a rescan must move it
     * to its stop height even when it could not read every body; lowering it
     * afterwards would inflate the depth of the outputs the rescan did find.
     * When a boot catch-up could not read its range, scan_retry records the
     * lowest unverified height, the blocker and when it was first seen. The
     * flush then persists wallet_scanned_through_height() as the scan height,
     * never best_block_height, plus this marker with best_block_height as the
     * depth height; the next boot catch-up rescans from `from`. Zeroed means
     * nothing is pending. */
    struct wallet_scan_retry {
        bool pending;
        int from;                 /* lowest height not yet fully read */
        int64_t since;            /* unix time the marker was first set */
        char blocker[48];         /* WALLET_RESCAN_BLOCKER_* name */
    } scan_retry;

    /* First height the initial scan of a wallet created by `core wallet create`
     * may start at (its birthday less a margin, 0 = scan from genesis). Set
     * by boot from the verified birthday; used only while best_block_height
     * is 0 and no retry is pending. Never persisted. */
    int initial_scan_floor;

    struct sapling_keystore sapling_keys;

    struct sapling_received_note *sapling_notes;
    size_t num_sapling_notes;
    size_t sapling_notes_cap;

    struct spent_outpoint spent_set[SPENT_SET_BUCKETS];
    size_t num_spent;
};

void wallet_init(struct wallet *w);

/* Slot of the used transaction with this txid, or MAX_WALLET_TX. Indexed
 * lookup and the linear reference scan return identical results (the lowest
 * slot when a txid is duplicated). Caller holds w->cs. */
size_t wallet_find_slot_indexed(const struct wallet *w, const struct uint256 *hash);
size_t wallet_find_slot_scan(const struct wallet *w, const struct uint256 *hash);
/* Re-derive the index from the table; call after writing slots directly. */
void wallet_tx_index_rebuild_locked(struct wallet *w);
#ifdef ZCL_TESTING
/* Test builds compare every internal lookup with the scan (default on) and
 * return the scan answer on disagreement. */
void wallet_tx_index_set_check_for_test(bool on);
size_t wallet_tx_index_mismatches_for_test(void);
#endif

/* Public scan-set identity only; locked variant requires wallet, transparent
 * keystore and Sapling keystore mutexes in that order. */
bool wallet_scan_identity_locked(const struct wallet *w, uint8_t digest[32]);
bool wallet_scan_identity(struct wallet *w, uint8_t digest[32]);
/* Captured public scan bytes are process-local. The caller holds wallet.cs,
 * keystore.cs and sapling_keys.cs (in that order) for capture and match. */
struct wallet_scan_snapshot;
bool wallet_scan_snapshot_capture_locked(const struct wallet *w, const uint8_t expected[32],
                                         struct wallet_scan_snapshot **out);
bool wallet_scan_snapshot_matches_locked(const struct wallet *w, const struct wallet_scan_snapshot *snapshot);
void wallet_scan_snapshot_free(struct wallet_scan_snapshot *snapshot);

/* Both locked completion calls require w->cs held continuously. Call complete
 * only after can_complete returns true and durable replay has committed. */
bool wallet_readiness_can_complete_locked(const struct wallet *w, bool generation_present,
                                          uint64_t generation);
void wallet_readiness_complete_locked(struct wallet *w);
/* Initialize before services; ordinary initialize/complete acquire w->cs. */
bool wallet_readiness_initialize(struct wallet *w, enum wallet_readiness_state state,
                                 bool generation_present, uint64_t generation);
bool wallet_readiness_complete(struct wallet *w, bool generation_present,
                               uint64_t generation);
struct wallet_readiness wallet_readiness_get(const struct wallet *w);
struct wallet_readiness wallet_readiness_get_locked(const struct wallet *w);
/* Like wallet_init, but skips zero-filling map_wallet and key_pool (about
 * 65 MiB). Precondition: *w is freshly zeroed storage (static bss or
 * calloc/anonymous mmap). Never call on reused or malloc storage. */
void wallet_init_zeroed(struct wallet *w);
void wallet_rebuild_spent_set(struct wallet *w);
struct coins_view_cache;
void wallet_verify_utxos(struct wallet *w, struct coins_view_cache *coins_tip);
void wallet_free(struct wallet *w);

#ifdef ZCL_TESTING
/* Test-only: called with a Sapling note buffer after it is cleansed and just
 * before it is freed (wallet_free and buffer growth), so a test can read the
 * bytes while they are still valid. NULL removes it. */
typedef void (*wallet_note_buffer_observer)(const void *buf, size_t bytes);
void wallet_set_note_buffer_observer_for_test(wallet_note_buffer_observer fn);
#endif

bool wallet_generate_new_key(struct wallet *w, struct pubkey *pk_out);
/* Add a freshly generated legacy key under w->cs. Refuses once the wallet
 * is locked, so a lock that lands after the caller's own check cannot leave
 * an unsealed key behind. */
bool wallet_add_generated_key(struct wallet *w, const struct privkey *key);
bool wallet_get_new_address(struct wallet *w, char *addr_out, size_t addr_size);
/* Same operation, also returning the exact generated/consumed key id. The
 * token lets a durability failure remove its own HD key rather than guessing
 * from the mutable keystore tail. */
bool wallet_get_new_address_with_key_id(struct wallet *w, char *addr_out,
                               size_t addr_size, struct key_id *key_id_out);
bool wallet_top_up_key_pool(struct wallet *w, unsigned int target_size);
/* A top-up publishes new entries as unpersisted. They cannot be handed to a
 * caller until a successful wallet flush marks the pool durable. */
/* Capture after top-up, then mark only that generation after the flush. This
 * watermark prevents a concurrent post-snapshot top-up from being mislabeled
 * durable. */
int64_t wallet_key_pool_generation_ceiling(const struct wallet *w);
void wallet_key_pool_mark_persisted_through(struct wallet *w,
                                            int64_t generation);
size_t wallet_key_pool_persisted_size(const struct wallet *w);
/* Remove every pool entry that is not yet persisted, with its keystore key.
 * A refill whose flush was refused calls this so no unstored key stays
 * eligible to receive funds or change. */
void wallet_key_pool_discard_unpersisted(struct wallet *w);
bool wallet_get_key_from_pool(struct wallet *w, struct pubkey *pk_out);
/* Restore one DB-backed unused entry during boot. The key must already exist
 * in the keystore; duplicates, invalid generations, and over-capacity rows
 * are refused. */
bool wallet_key_pool_restore(struct wallet *w, const struct key_id *keyid,
                             int64_t generation);

bool wallet_add_to_wallet(struct wallet *w, const struct wallet_tx *wtx);
const struct wallet_tx *wallet_get_tx(const struct wallet *w,
                                       const struct uint256 *hash);
/* Take a deep, lock-safe snapshot of one wallet transaction. The caller owns
 * out->tx and must transaction_free() it. */
bool wallet_get_tx_copy(const struct wallet *w, const struct uint256 *hash,
                        struct wallet_tx *out);

void wallet_mark_dirty(struct wallet_tx *wtx);
bool wallet_is_mine(const struct wallet *w, const struct tx_out *txout);
bool wallet_is_watch_only(const struct wallet *w, const struct tx_out *txout);
bool wallet_is_change(const struct wallet *w, const struct tx_out *txout);

int64_t wallet_get_debit(const struct wallet *w, const struct transaction *tx);
int64_t wallet_get_balance(const struct wallet *w);
int64_t wallet_get_unconfirmed_balance(const struct wallet *w);
int64_t wallet_get_immature_balance(const struct wallet *w);

void wallet_available_coins(const struct wallet *w,
                             struct coin_entry *coins_out,
                             size_t *num_coins, size_t max_coins,
                             bool only_confirmed, bool include_zero_value);

/* Visit available coins in wallet order while holding the wallet mutex.
 * Return false to abort; borrowed coin pointers expire when the visit returns. */
typedef bool (*wallet_coin_visit_fn)(const struct coin_entry *coin, void *ctx);
bool wallet_available_coins_each(const struct wallet *w, bool only_confirmed,
                                 wallet_coin_visit_fn visit, void *ctx);

/* Sum all coins matching wallet_available_coins(w, ..., false, false),
 * without an output count limit. Returns false on overflow. */
bool wallet_available_coins_balance(const struct wallet *w, int64_t *balance_out);

/* Extended inventory for asset-aware builders. The ordinary wrapper above
 * always excludes ZSLP token and mint-baton outputs so a plain ZCL send cannot
 * silently burn them. Only a token builder should pass include_slp_reserved. */
void wallet_available_coins_ex(const struct wallet *w,
                               struct coin_entry *coins_out,
                               size_t *num_coins, size_t max_coins,
                               bool only_confirmed, bool include_zero_value,
                               bool include_slp_reserved);

bool wallet_select_coins(const struct wallet *w,
                          const struct coin_entry *available, size_t num_available,
                          int64_t target_value,
                          struct coin_entry *selected, size_t *num_selected,
                          size_t max_selected, int64_t *value_out);

/* Read-only concurrency plan over the same reservation-filtered coin inventory
 * the transaction builders consume. It never creates an address, reserves an
 * input, builds a transaction, or moves funds. `agent_available_zat` is the
 * identity-bound policy allowance from wallet_money_snapshot_build(); the
 * planner does not invent or persist a second balance. */
#define WALLET_LIQUIDITY_STATUS_MAX 40
#define WALLET_LIQUIDITY_REASON_MAX 160
struct wallet_liquidity_plan {
    char status[WALLET_LIQUIDITY_STATUS_MAX + 1];
    char reason[WALLET_LIQUIDITY_REASON_MAX + 1];
    int requested_concurrency;
    int current_independent_slots;
    int current_inputs_used;
    int recommended_fanout_outputs;
    int maximum_fanout_slots;
    int64_t recipient_value_zat;
    int64_t maximum_fee_zat;
    int64_t required_per_slot_zat;
    int64_t future_total_required_zat;
    int64_t transparent_available_zat;
    int64_t agent_available_zat;
    int64_t fanout_maximum_fee_zat;
    int64_t fanout_output_value_zat;
    int64_t fanout_outputs_total_zat;
    bool ready_now;
    bool fanout_recommended;
    bool fanout_possible;
};

bool wallet_liquidity_plan_compute(
    const struct coin_entry *available, size_t num_available,
    int64_t agent_available_zat, int64_t recipient_value_zat,
    int64_t maximum_fee_zat, int64_t fanout_maximum_fee_zat,
    int requested_concurrency, struct wallet_liquidity_plan *out);

bool wallet_create_transaction(struct wallet *w,
                                const struct tx_destination *dest,
                                int64_t value,
                                struct wallet_tx *wtx_out,
                                int64_t *fee_out,
                                const char **error);

bool wallet_create_transaction_multi(struct wallet *w,
                                      const struct tx_destination *dests,
                                      const int64_t *values,
                                      size_t num_outputs,
                                      struct wallet_tx *wtx_out,
                                      int64_t *fee_out,
                                      const char **error);

/* Build/sign from an explicit set of wallet coins and raw outputs. This is
 * the custody primitive overlay protocols need: their authoritative token or
 * baton inputs cannot be replaced by generic coin selection. A normal ZCL
 * change output is appended when needed. */
bool wallet_create_transaction_selected(struct wallet *w,
                                        const struct coin_entry *selected,
                                        size_t num_selected,
                                        const struct tx_out *outputs,
                                        size_t num_outputs,
                                        struct wallet_tx *wtx_out,
                                        int64_t *fee_out,
                                        const char **error);

int64_t wallet_default_fee(const struct wallet *w);

/* Internal composition seam used by wallet_coin_selection.c. */
bool wallet_sign_selected_inputs(struct wallet *w,
                                 struct wallet_tx *wtx_out,
                                 const struct coin_entry *selected,
                                 size_t num_selected, int height,
                                 const char **error);

/* Validate -> admit to mempool -> record in wallet -> mark inputs spent.
 * On any validation/admission failure the wallet is left unchanged. If the
 * wallet record cannot be installed after admission, the mempool insertion is
 * rolled back. */
struct zcl_result wallet_commit_transaction(
    struct wallet *w, struct wallet_tx *wtx,
    const struct wallet_tx_admission *admission);

/* Private wallet broadcast: while a pool is required, every wallet commit and
 * re-admission must target exactly that pool, so no wallet-originated
 * transaction can enter the main mempool whatever code path authored it.
 * NULL lifts the requirement. */
#define WALLET_ADMISSION_POOL_REFUSED_CODE (-9301)
void wallet_require_admission_pool(const struct tx_mempool *pool);
struct zcl_result wallet_admission_pool_check(
    const struct wallet_tx_admission *admission);
/* The pool requirement, then a complete validation context; `op` names the
 * caller in the message. `admission` must not be NULL. */
struct zcl_result wallet_admission_check(
    const struct wallet_tx_admission *admission, const char *op);

/* Re-admit exact bytes already durably recorded in the wallet. This is the
 * restart/rebroadcast seam: it performs full current mempool validation but
 * never adds a second wallet row or changes selected inputs. */
struct zcl_result wallet_reaccept_transaction(
    struct wallet_tx *wtx, const struct wallet_tx_admission *admission);

/* Undo an unrelayed commit after a durability step fails. Removes the
 * transaction from the mempool and wallet map and restores transparent and
 * shielded spent markers. This is only safe before relay. */
struct zcl_result wallet_rollback_transaction(
    struct wallet *w, const struct wallet_tx *wtx,
    struct tx_mempool *mempool);

/* Returns true when the transaction belongs to the wallet (owned output or
 * spend of a wallet transaction), including an existing row that was just
 * stamped confirmed. Callers may use that result to enqueue derived durable
 * projections without rescanning every transaction in the block. */
bool wallet_sync_transaction(struct wallet *w, const struct transaction *tx,
                             const struct block_index *pindex);

/* Advance every stored confirmation depth after the chain tip moved FORWARD,
 * and republish w->best_block_height as `new_best_height`.
 *
 * wallet_sync_transaction() stamps wtx->confirms once, when the transaction's
 * block is connected, and nothing ever raises it again — so a coinbase mined
 * at the tip keeps confirms=1 forever and
 * wallet_tx_get_blocks_to_maturity() never reaches 0: the coins can never be
 * spent by the in-RAM coin selector no matter how far the chain advances.
 * Call this on each forward tip advance, BEFORE syncing the new block's
 * transactions, so the freshly-connected ones are stamped against the correct
 * best height.
 *
 * Only a strictly forward move does anything: a lower or equal
 * `new_best_height` (a reorg, or a replayed height) leaves every depth
 * untouched, so a depth can never be inflated past the real chain. Returns the
 * number of transactions whose depth was raised, 0 when there was nothing to
 * do, or -1 on a NULL wallet. */
int wallet_advance_confirmations(struct wallet *w, int new_best_height);

/* Retract one exact block transaction from the live wallet after its block is
 * disconnected.  A non-coinbase transaction accepted back into the mempool
 * remains an owned, unconfirmed transaction (and keeps its input/nullifier
 * reservations); a rejected transaction and every coinbase are removed.
 * An entry recorded at another block is untouched, including its notes.
 * Otherwise its disconnected notes are removed for later reconnect. */
bool wallet_disconnect_transaction(struct wallet *w,
                                   const struct transaction *tx,
                                   bool keep_pending, const uint8_t displaced_hash[32]);
/* As above, but remove only the sorted Sapling output indices supplied. */
bool wallet_disconnect_transaction_selected(struct wallet *w,
    const struct transaction *tx, bool keep_pending, const uint8_t displaced_hash[32],
    const uint32_t *indices, size_t count);
/* End a durably released transaction by identity; an absent entry is a no-op. */
bool wallet_disconnect_transaction_by_id(struct wallet *w, const uint8_t txid[32],
                                         const uint8_t displaced_hash[32]);

/* Lower confirmation depths and publish the exact post-disconnect H*.  Call
 * after every transaction in the disconnected segment has been handled. */
int wallet_rewind_confirmations(struct wallet *w, int new_best_height);

/* HD wallet initialization */
bool wallet_init_hd(struct wallet *w, const unsigned char *seed, size_t seed_len);
bool wallet_init_hd_from_mnemonic(struct wallet *w, const char *mnemonic,
                                   const char *passphrase);
bool wallet_has_hd(const struct wallet *w);

/* Encode one public key as this chain's transparent address, using the
 * active chain_params base58 prefixes. The single place a pubkey becomes an
 * address string for this wallet — every new-address path and the recovery
 * preview below go through it, so a wallet and a restore of that wallet can
 * never disagree about how an address is spelled. */
bool wallet_pubkey_to_addr(const struct pubkey *pk, char *addr_out,
                           size_t addr_size);

/* ── Recovery phrase ──────────────────────────────────────────────
 *
 * One phrase, one seed, both key trees. `phrase` is a BIP39 mnemonic;
 * mnemonic_to_wallet_seed() turns it into the single 32-byte seed this
 * wallet persists, and that seed is installed into BOTH the Sapling
 * keystore (ZIP32 master) and the transparent HD chain (BIP32 master).
 * Nothing stores the phrase — the seed is the only thing that lands on
 * disk, and the phrase cannot be recovered from it.
 *
 * Call on a freshly wallet_init()'d wallet, BEFORE any key is minted, so
 * every key the wallet grows descends from the phrase. Returns false on a
 * phrase that fails BIP39 validation; the phrase is never logged, never
 * echoed into an error, and the derived seed is cleansed before return. */
bool wallet_init_from_recovery_phrase(struct wallet *w, const char *phrase);

/* Adopt a seed that was just loaded from disk as this wallet's transparent
 * HD master — but ONLY when this seed provably governs the keys already in
 * the keystore.
 *
 * The test is derivation, not a stored flag: a wallet whose external key 0
 * is the key this seed derives at m/44'/147'/0'/0/0 was grown from this
 * seed, so its later keys must keep coming from it. A wallet created before
 * recovery phrases has independently random transparent keys; index 0 will
 * not be among them, and this function then leaves the wallet exactly as it
 * found it — legacy random key generation, unchanged derivation, no
 * migration. That is deliberate: silently re-pointing an existing wallet's
 * key derivation is how money disappears.
 *
 * An empty keystore adopts unconditionally (a restore in progress).
 *
 * On adoption the external/internal counters are recovered by scanning
 * forward from 0 for the first index whose key is NOT in the keystore, so
 * the next address minted is the next unused one rather than a duplicate of
 * an existing address. The counters are DERIVED from the keystore on every
 * load; they are never a second stored copy of the same fact.
 *
 * Returns true when the seed was adopted, false when it was declined or on
 * a NULL/derivation error. */
bool wallet_hd_adopt_seed(struct wallet *w,
                          const unsigned char seed[32]);

/* Cleanse the HD master key while the wallet is locked. has_master_key stays
 * set so counters and the wallet kind are kept; key derivation refuses until
 * wallet_hd_restore_master reinstalls the master. */
void wallet_hd_wipe_master(struct wallet *w);

/* Reinstall the HD master from the unlocked Sapling seed. A no-op for a
 * wallet that has no HD master. Returns false on derivation failure. */
bool wallet_hd_restore_master(struct wallet *w, const unsigned char seed[32]);

/* Encode the transparent address at m/44'/147'/account'/change/index for
 * `seed`, without touching any wallet state. `change` is BIP44_EXTERNAL
 * (receiving) or BIP44_INTERNAL (change). This is how a caller shows the
 * user which address a recovery phrase brings back, and how a test proves
 * that a restored wallet's first address equals the created one's. */
bool wallet_seed_address_at(const unsigned char seed[32], uint32_t account,
                            uint32_t change, uint32_t index,
                            char *addr_out, size_t addr_size);

/* ── Gap-limit recovery scan ──────────────────────────────────────
 *
 * The problem this solves. A wallet created by this node mints
 * DEFAULT_KEYPOOL_SIZE keys at indices 0..99 and leaves its HD counter at
 * 100 — so the FIRST address it ever hands a user is index 100, one past
 * the end of that range. A recovery that re-mints the same fixed 100 keys
 * therefore rebuilds every index the user never saw and NOT the one they
 * published, and then recommends a rescan that structurally cannot find
 * their coins. Deriving to a gap limit instead of a fixed count is what
 * makes the addresses that were actually in use come back.
 *
 * The convention (BIP44 §"Address gap limit"): walk indices upward and
 * stop after WALLET_GAP_LIMIT consecutive addresses with no history. It
 * needs an oracle for "has history", which the caller supplies —
 * `used(key_id, ctx)`.
 *
 * The three bounds, and what happens at each:
 *
 *   FLOOR (WALLET_RECOVERY_MIN_LOOKAHEAD = 120). The scan never stops
 *   below this index, whatever the oracle says. It is DEFAULT_KEYPOOL_SIZE
 *   + WALLET_GAP_LIMIT, so the first address a created wallet hands out —
 *   index 100 — is always inside the recovered range even when there is no
 *   chain to consult at all (an offline restore into an empty datadir,
 *   where `used` is NULL and every index looks unused).
 *
 *   GAP (WALLET_GAP_LIMIT = 20). Past the floor, the scan stops once this
 *   many consecutive indices come back unused.
 *
 *   CEILING (WALLET_RECOVERY_MAX_LOOKAHEAD = 1000 per chain). A hostile
 *   or broken oracle that answers "used" forever cannot make this run
 *   without end or allocate without bound: the scan stops at the ceiling
 *   and sets `ceiling_hit`, and the caller MUST tell the user that the
 *   scan was truncated and that addresses beyond index 1000 on that chain
 *   were not rebuilt. 1000 external + 1000 internal is well inside
 *   MAX_KEYSTORE_KEYS (4096), so the keystore cannot overflow first.
 *
 * `used` may be NULL, which means "no usable history oracle here" — every
 * index counts as unused and the scan derives exactly the floor. That is
 * the honest offline answer, not a silent best guess.
 *
 * Call on a wallet whose HD master is installed and whose counters are at
 * 0 (i.e. straight after wallet_init_from_recovery_phrase). Keys are added
 * to the keystore and the HD counters end at the number derived, so the
 * next address handed out is the first one past the scan. */
#define WALLET_GAP_LIMIT 20
#define WALLET_RECOVERY_MIN_LOOKAHEAD (DEFAULT_KEYPOOL_SIZE + WALLET_GAP_LIMIT)
#define WALLET_RECOVERY_MAX_LOOKAHEAD 1000

/* The shielded side, stated honestly. ZIP32 children are recovered as a
 * FIXED lookahead of this many, not by a gap scan, because there is no
 * cheap oracle for "this shielded address was used": Sapling addresses are
 * unlinkable by design, and establishing use means trial-decrypting every
 * Sapling output on the chain with the wallet's incoming viewing key —
 * that is the rescan-witnesses job, not an offline restore's. So the rule
 * here is the same floor logic as the transparent side without the scan:
 * derive WALLET_GAP_LIMIT children, which covers every shielded address a
 * wallet handed out up to that count (children are issued from 0 upward,
 * so unlike the transparent chain the FIRST one is child 0). A wallet that
 * issued more shielded addresses than this needs them re-derived after the
 * restore; the recovery output says so rather than implying full coverage. */
#define WALLET_RECOVERY_SHIELDED_LOOKAHEAD WALLET_GAP_LIMIT

/* Mint the next key on one BIP44 chain (`change` is BIP44_EXTERNAL or
 * BIP44_INTERNAL): derive at that chain's HD counter, add it to the
 * keystore, and advance the counter — read, derive, add and increment as
 * one step under w->cs, so two callers can never take the same index and
 * hand out the same address twice. Requires w->has_master_key. `pk_out`
 * may be NULL. This is the single place a wallet's HD index advances;
 * wallet_generate_new_key and both new-address paths are callers. */
bool wallet_mint_next_hd_key(struct wallet *w, uint32_t change,
                             struct pubkey *pk_out);

/* Does this key have any history worth continuing the scan for? */
typedef bool (*wallet_address_used_fn)(const struct key_id *id, void *ctx);

struct wallet_gap_scan {
    uint32_t external_derived;   /* indices 0..n-1 minted, receiving chain */
    uint32_t internal_derived;   /* indices 0..n-1 minted, change chain */
    uint32_t external_used;      /* how many of them the oracle called used */
    uint32_t internal_used;
    bool     oracle_consulted;   /* false when `used` was NULL */
    bool     ceiling_hit;        /* a chain stopped at the ceiling, truncated */
};

bool wallet_derive_gap_limited(struct wallet *w, wallet_address_used_fn used,
                               void *ctx, struct wallet_gap_scan *out);

bool wallet_get_new_change_address(struct wallet *w, char *addr_out,
                                    size_t addr_size);

/* Add a private key to the wallet keystore. Returns true on success,
 * false if the key is invalid or the keystore add fails. */
bool wallet_import_key(struct wallet *w, const struct privkey *key);
/* Rollback a prior wallet_import_key(). Returns true if the key was
 * found and removed. Used by the controller when persistence fails
 * after keystore add, to keep in-memory and on-disk in sync. */
bool wallet_remove_key(struct wallet *w, const struct key_id *keyid);
/* Look up a private key by key id. Returns true and fills key_out if
 * the key is present in the keystore, false if it is not found. */
bool wallet_dump_key(const struct wallet *w, const struct key_id *keyid,
                      struct privkey *key_out);

struct active_chain;

/* Minimum share of the INDEXED heights in a rescan range whose bodies must
 * actually be read off disk before the scan's "found N" is allowed to mean
 * anything. Justification, from the three non-test sites that ever clear
 * BLOCK_HAVE_DATA — this codebase has no block-file pruning (no fPruneMode /
 * nPruneTarget anywhere), so a cleared flag is never a routine, expected
 * state:
 *   1. snapshot_controller_import.c (header_only) strips it across the WHOLE
 *      imported range — the fast-sync bootstrap, i.e. no bodies at all;
 *   2. boot.c clears it only ABOVE the tip (outside any rescan range);
 *   3. boot_services.c clears it for entries pointing at empty/missing
 *      block files — again a genuine "the body is not here".
 * All three mean the node cannot see those transactions. The one benign
 * cause of a small shortfall is a ragged tail of blocks still in flight
 * during body download, which is bounded and transient; 1% leaves room for
 * that while still catching a snapshot-bootstrapped node (~100% missing). */
#define WALLET_RESCAN_MIN_COVERAGE_PCT 99

/* Coverage + yield accounting for one rescan.
 *
 * This exists because wallet_scan_block() returns a bare 0 for BOTH "this
 * block holds nothing of yours" and "this node has no body for that block",
 * which let a rescan over a body-less range report "0 wallet outputs found"
 * and look like a definitive answer. Every counter below is filled by
 * wallet_rescan_report(); `blocker` is set to a typed, stable name whenever
 * the scan's result must NOT be read as "you have no funds". */
struct wallet_rescan_report {
    int      start_height;
    int      stop_height;
    int64_t  blocks_in_range;        /* stop - start + 1 */
    int64_t  blocks_indexed;         /* active_chain_at() returned an entry */
    int64_t  blocks_scanned;         /* body read off disk AND folded in */
    int64_t  blocks_no_index;        /* active_chain_at() returned NULL */
    int64_t  blocks_missing_data;    /* !(nStatus & BLOCK_HAVE_DATA) */
    int64_t  blocks_read_failed;     /* read_block_from_disk_index() failed */
    int64_t  outputs_found;          /* transparent outputs that are ours */
    int64_t  shielded_notes_found;   /* Sapling notes trial-decrypted */
    int64_t  ironwood_txs_observed;  /* read transactions with Ironwood actions */
    bool     ironwood_observation_failed; /* v6 frame could not be parsed */
    bool     ironwood_ownership_examined; /* Ironwood ownership scan ran over range */
    int64_t  shielded_txs_unscanned; /* txs with shielded outputs we could
                                      * not even try (no Sapling keys) */
    size_t   sapling_key_count;      /* Sapling keys held at scan time */
    bool     shielded_scan_skipped;  /* advisory: shielded outputs went
                                      * untried because the wallet holds no
                                      * Sapling key — the seed-only-restore
                                      * state. Never on its own a blocker: a
                                      * transparent-only wallet is a normal,
                                      * legitimate configuration. */
    bool     coverage_ok;            /* false whenever blocker[0] is set */
    char     blocker[48];            /* "" when coverage_ok */
    int64_t  sapling_notes_persisted; /* durable rows written by the store
                                       * (0 when no store was attached) */
};

/* Typed blocker names published in `blocker`. Stable strings — an operator
 * and an agent both key off these. */
#define WALLET_RESCAN_BLOCKER_NO_BLOCK_DATA   "RESCAN_NO_BLOCK_DATA"
#define WALLET_RESCAN_BLOCKER_INCOMPLETE      "RESCAN_INCOMPLETE_COVERAGE"
#define WALLET_RESCAN_BLOCKER_INCONCLUSIVE    "RESCAN_INCONCLUSIVE_ZERO"
/* A scan whose Sapling notes could not be made durable: the commitment
 * tree at the scan start could not be established, or a store write
 * failed mid-scan. RAM-only notes would silently vanish on restart, so
 * the whole scan result is refused. */
#define WALLET_RESCAN_BLOCKER_SAPLING_STORE   "RESCAN_SAPLING_STORE"
/* A restored wallet whose chain range has not been read yet. */
#define WALLET_RESTORE_BLOCKER_UNREAD         "WALLET_RESTORE_UNREAD"
/* A live tip finalize skipped a block, or met a block whose predecessor the
 * wallet never reached: the wallet did not advance over it. */
#define WALLET_TIP_GAP                        "WALLET_TIP_GAP"

int wallet_scan_block(struct wallet *w, const struct block_index *pindex,
                      const char *datadir);
/* Rescan [start_height, stop_height] and fill `out` with the coverage and
 * yield accounting. Returns the number of wallet outputs + shielded notes
 * found, identical to wallet_rescan(). `out` may be NULL. Inspect
 * out->coverage_ok / out->blocker before treating a 0 return as "no funds". */
int wallet_rescan_report(struct wallet *w, const struct active_chain *chain,
                         int start_height, int stop_height,
                         const char *datadir,
                         struct wallet_rescan_report *out);
/* wallet_rescan_report with a durable Sapling store attached: decrypted
 * notes are also saved as wallet_sapling_notes rows through the
 * ActiveRecord model, the commitment tree is replayed from the scan start
 * so every note gets its exact-position nullifier and a witness, and each
 * block's spends mark rows spent. `ndb` NULL (or a keyless wallet) keeps
 * the RAM-only behavior of wallet_rescan_report. Fail closed: when the
 * tree cannot be established or a store write fails, the report carries
 * WALLET_RESCAN_BLOCKER_SAPLING_STORE and coverage_ok is false. */
struct node_db;
int wallet_rescan_report_store(struct wallet *w,
                               const struct active_chain *chain,
                               int start_height, int stop_height,
                               const char *datadir,
                               struct node_db *ndb,
                               struct wallet_rescan_report *out);
/* Highest height through which every block's wallet effects were read: the
 * last fully scanned height. Equals best_block_height unless a boot catch-up
 * left a range unread, then scan_retry.from - 1. Caller holds w->cs or owns
 * the wallet exclusively. */
int wallet_scanned_through_height(const struct wallet *w);
/* wallet_scanned_through_height() read under w->cs, for a caller that does
 * not hold the lock. -1 when `w` is NULL. This, not best_block_height, is
 * the height a payment, order or delivery decision may treat as read: a
 * boot catch-up that left bodies unread keeps best_block_height at its stop
 * height while blocks below it were never scanned. */
int wallet_read_scanned_through_height(struct wallet *w);
/* Record that heights from `from` up were not read by a live tip, under the
 * WALLET_TIP_GAP blocker. A marker already pending is left unchanged: its
 * owner already reports the wallet incomplete. Returns true when this call
 * created the marker. Caller holds w->cs. */
bool wallet_note_scan_gap_locked(struct wallet *w, int from);
/* Thin wrapper over wallet_rescan_report() that discards the report. */
int wallet_rescan(struct wallet *w, const struct active_chain *chain,
                  int start_height, int stop_height, const char *datadir);
int wallet_scan_blockfiles(struct wallet *w, const char *datadir);

int wallet_tx_get_blocks_to_maturity(const struct wallet_tx *wtx);

/* Spent outpoint tracking */
void wallet_mark_outpoint_spent(struct wallet *w,
                                 const struct uint256 *txid, uint32_t vout);
void wallet_unmark_outpoint_spent(struct wallet *w,
                                   const struct uint256 *txid, uint32_t vout);
bool wallet_is_outpoint_spent(const struct wallet *w,
                               const struct uint256 *txid, uint32_t vout);

/* Sapling note trial decryption and balance */
struct output_description;
int wallet_try_sapling_decrypt(struct wallet *w,
                                const struct transaction *tx,
                                const struct uint256 *txid);
/* Receiver for one decrypted, commitment-verified note in output order.
 * The sink owns publication. False aborts the walk with -1. */
typedef bool (*wallet_sapling_note_sink)(void *ctx,
    const struct sapling_received_note *note);
int wallet_try_sapling_decrypt_sink(struct wallet *w,
                                    const struct transaction *tx,
                                    const struct uint256 *txid,
                                    uint64_t first_position,
                                    wallet_sapling_note_sink sink,
                                    void *sink_ctx);

/* Durable Sapling scan store.
 * One scanner-session object shared by the two wallet scanners (the
 * module rescan and the wallet-scan service): it owns the replayed
 * commitment tree, the per-block ActiveRecord writes, and the fail-closed
 * flag. Defined in wallet_rescan.c; opaque here. */
struct node_db;
struct block;
struct wallet_sapling_store;
/* Attach a store covering [start_height, ...]: seeds the tree from the
 * reducer's verified anchor frontier at start_height-1 when present, else
 * replays block bodies from Sapling activation. NULL when the tree cannot
 * be established (missing bodies; the caller must refuse to scan). */
struct wallet_sapling_store *wallet_sapling_store_open(
    struct node_db *ndb, const struct active_chain *chain,
    const char *datadir, int start_height);
void wallet_sapling_store_close(struct wallet_sapling_store *store);
/* One block's durable Sapling effects inside one node.db transaction:
 * trial-decrypt into wallet_sapling_notes rows, mark this block's
 * spend nullifiers spent, advance the tree, and persist witnesses with
 * their exact-position nullifiers. *notes_found (nullable) receives the
 * notes the decrypt matched. False = store failure (fail closed). */
bool wallet_sapling_store_block(struct wallet_sapling_store *store,
    struct wallet *w, const struct block *blk, int height,
    int *notes_found);
/* False once any durable step failed. */
bool wallet_sapling_store_ok(const struct wallet_sapling_store *store);
/* Notes the store has written this session. */
int64_t wallet_sapling_store_persisted(const struct wallet_sapling_store *st);
/* Merge the stored wallet_sapling_notes rows into the wallet's RAM note
 * array: add unspent rows that are missing, refresh nullifiers from the
 * exact-position values the store derived, and mirror the spent flag, so
 * z_getbalance (SQLite) and wallet_get_sapling_balance/mark nullifiers
 * spent (RAM) agree after a rescan and across a restart. False on a read
 * failure (RAM left as it was). */
bool wallet_sapling_notes_sync_from_store(struct wallet *w,
                                          struct node_db *ndb, bool replace);
bool wallet_sapling_nullifier_is_spent(const struct wallet *w,
                                        const uint8_t nf[32]);
void wallet_mark_sapling_nullifiers_spent(struct wallet *w,
                                           const struct transaction *tx);
int64_t wallet_get_sapling_balance(const struct wallet *w);

/* Return a heap-allocated point-in-time snapshot of all sapling notes,
 * copied under w->cs (caller owns the buffer and must free() it). Sets
 * *count to the number copied. Returns NULL when there are no notes or on
 * OOM (with *count == 0). This lets readers iterate the notes without
 * holding the wallet lock or racing a concurrent note-append realloc. */
struct sapling_received_note *wallet_copy_sapling_notes(const struct wallet *w,
                                                         size_t *count);

#endif
