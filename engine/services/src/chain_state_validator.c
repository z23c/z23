/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Chain State Validator: boot-time cross-check between coins_best_block and
 * active chain tip. */

// one-result-type-ok:single-boot-validation-result — E2 (one way out):
// the sole fallible entry point returns one domain type,
// struct boot_validation_result (carrying action + heights + coins hash).
// That is richer than zcl_result and is the domain contract its callers
// switch on; collapsing it to zcl_result would drop the decision
// payload. Failure context still travels via EV_BOOT_VALIDATION_FAILED /
// EV_RECOVERY_ACTION events emitted on every non-OK branch.

#include "services/chain_state_validator.h"
#include "validation/main_state.h"
#include "chain/chain.h"
#include "coins/coins_view.h"
#include "event/event.h"
#include "storage/progress_store.h"
#include "jobs/reducer_frontier.h"
#include "jobs/stage_helpers.h"
#include "jobs/tip_finalize_stage.h"

#include <sqlite3.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

#include "util/log_macros.h"

/* ActiveRecord-style validation for coins/chain agreement at boot.
 * Detects mismatch between coins_best_block and active chain tip,
 * returns the appropriate recovery action.
 * Emits EV_BOOT_VALIDATION_FAILED on mismatch. */

/* Constant-time 32-byte equality. Every byte is read and folded into one
 * volatile accumulator, so the running time does not depend on where two
 * block hashes first differ (memcmp stops at the first mismatch). The
 * per-byte XORs are OR-folded: XOR-folding would cancel two differences.
 * A NULL operand is "not equal", never a dereference. */
static bool hash32_equal(const void *a, const void *b)
{
    if (!a || !b)
        return false;
    const volatile uint8_t *x = a;
    const volatile uint8_t *y = b;
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < 32; i++)
        diff = (uint8_t)(diff | (uint8_t)(x[i] ^ y[i]));
    return diff == 0;
}

/* Stable action token for the failure events. */
static const char *boot_action_token(enum boot_recovery_action action)
{
    switch (action) {
    case BOOT_RECOVER_RESET_CHAIN: return "reset_chain";
    case BOOT_RECOVER_RESET_COINS_TO_CHAIN_TIP:
        return "reset_coins_to_chain_tip";
    case BOOT_RECOVER_RESET_COINS_TO_GENESIS:
        return "reset_coins_to_genesis";
    case BOOT_RECOVER_REIMPORT: return "reimport";
    case BOOT_RECOVER_WIPE_WAIT: return "wipe_wait";
    default: return "none";
    }
}

/* ── Legacy LevelDB chainstate probe ─────────────────────────────────── */

#define CS_PATH_CAP 1024

enum chainstate_probe {
    CHAINSTATE_ABSENT,   /* nothing to reimport there */
    CHAINSTATE_DIR,      /* a directory: a reimport source exists */
    CHAINSTATE_REFUSED,  /* unusable datadir: no path was probed */
};

/* Format "<datadir>/chainstate" and ask whether it is a directory. An
 * overlong datadir is REFUSED, never truncated: a truncated path can name
 * an unrelated directory and would manufacture a false REIMPORT. NULL and
 * empty datadirs are refused for the same reason ("" would probe
 * /chainstate). Each refusal says why. */
static enum chainstate_probe probe_legacy_chainstate(const char *datadir)
{
    if (!datadir || datadir[0] == '\0') {
        LOG_WARN("boot",
                 "[boot] legacy chainstate probe refused: datadir is %s",
                 datadir ? "empty" : "NULL");
        return CHAINSTATE_REFUSED;
    }
    char cs_path[CS_PATH_CAP];
    int n = snprintf(cs_path, sizeof(cs_path), "%s/chainstate", datadir);
    if (n < 0 || (size_t)n >= sizeof(cs_path)) {
        LOG_WARN("boot",
                 "[boot] legacy chainstate probe refused: <datadir>/chainstate "
                 "does not fit the %d-byte path buffer (snprintf returned "
                 "%d) — a truncated path is never probed",
                 (int)sizeof(cs_path), n);
        return CHAINSTATE_REFUSED;
    }
    struct stat st;
    if (stat(cs_path, &st) != 0)
        return CHAINSTATE_ABSENT;
    return S_ISDIR(st.st_mode) ? CHAINSTATE_DIR : CHAINSTATE_ABSENT;
}

/* Case 2 guard: the legacy coins.db view read null, but the DERIVED
 * coins-best (coins_kv authority, hash-verified) names the active tip.
 * Then the coins are not empty: the legacy key is a lagging projection.
 * Requires d_have (durable hash witness), the block in the index at that
 * height, and equality with the active chain tip's hash. Anything else
 * returns false and leaves the empty verdict untouched. */
static bool derived_best_is_active_tip(struct main_state *ms,
                                       const struct block_index *chain_tip)
{
    int32_t d_h = -1;
    uint8_t d_hash[32] = {0};
    bool d_have = false;
    if (!chain_tip || !chain_tip->phashBlock)
        return false;
    if (!reducer_frontier_derive_coins_best_now(&d_h, d_hash, &d_have) ||
        d_h <= 0 || !d_have)
        return false;
    struct uint256 dh;
    memcpy(dh.data, d_hash, sizeof(dh.data));
    struct block_index *db = block_map_find(&ms->map_block_index, &dh);
    return db && db->nHeight == d_h && chain_tip->nHeight == d_h &&
           hash32_equal(chain_tip->phashBlock, dh.data);
}

/* Case 2: legacy coins best read null while the chain has blocks. */
static struct boot_validation_result case_legacy_coins_empty(
    struct main_state *ms, const struct block_index *chain_tip,
    const char *datadir, struct boot_validation_result r)
{
    if (derived_best_is_active_tip(ms, chain_tip)) {
        LOG_INFO("boot",
                 "[boot] legacy coins.db best is unset but the DERIVED "
                 "coins-best matches the active tip h=%d (coins_kv "
                 "authority, hash-verified) — AGREE, coins not empty",
                 r.chain_height);
        /* Carry the derived (== tip) hash so the executor can commit it. */
        r.action = BOOT_OK_COMMIT_DERIVED_BEST;
        r.coins_height = r.chain_height;
        memcpy(&r.coins_hash, chain_tip->phashBlock, sizeof(r.coins_hash));
        return r;
    }
    /* Is there a LevelDB chainstate to reimport from? An unusable datadir
     * falls back to the conservative verdict instead of guessing. */
    enum chainstate_probe probe = probe_legacy_chainstate(datadir);
    r.action = probe == CHAINSTATE_DIR ? BOOT_RECOVER_REIMPORT
                                       : BOOT_RECOVER_WIPE_WAIT;
    if (probe == CHAINSTATE_REFUSED) {
        /* The probe logs the operator-facing reason; the event carries a
         * machine-readable token. */
        event_emitf(EV_BOOT_VALIDATION_FAILED, 0,
            "coins_empty chain_h=%d action=%s reason=datadir_path_refused",
            r.chain_height, boot_action_token(r.action));
    } else {
        event_emitf(EV_BOOT_VALIDATION_FAILED, 0,
            "coins_empty chain_h=%d action=%s",
            r.chain_height, boot_action_token(r.action));
    }
    return r;
}

/* Height of the active chain tip, or 0 when the chain is empty. */
static int32_t tip_height_or_zero(const struct block_index *chain_tip)
{
    if (!chain_tip)
        return 0;
    return chain_tip->nHeight;
}

/* True when the active chain is empty or its tip height is at or below
 * genesis (zero or negative). A negative height is corrupt and is refused
 * by the case handler before any genesis path. */
static bool chain_at_or_below_genesis(const struct block_index *chain_tip)
{
    return !chain_tip || chain_tip->nHeight <= 0;
}

/* DERIVED coins-best (positive height, durable hash witness) whose block
 * is in the index at that height; reports the derived height and hash. */
static bool derived_best_indexed_at_height(struct main_state *ms,
                                           int32_t *d_h,
                                           struct uint256 *d_hash)
{
    uint8_t d_bytes[32] = {0};
    bool d_have = false;
    *d_h = -1;
    if (!reducer_frontier_derive_coins_best_now(d_h, d_bytes, &d_have) ||
        *d_h <= 0 || !d_have)
        return false;
    memcpy(d_hash->data, d_bytes, sizeof(d_hash->data));
    struct block_index *db = block_map_find(&ms->map_block_index, d_hash);
    return db && db->nHeight == *d_h;
}

/* Case 1: chain at genesis or empty — resolve the coins side against the
 * DERIVED coins-best first, then the legacy coins.db paths. */
static struct boot_validation_result case_chain_at_genesis(
    struct main_state *ms, const struct block_index *chain_tip,
    struct uint256 coins_best, struct boot_validation_result r)
{
    /* The restore target is the DERIVED coins-best when the canonical
     * store is proven — the legacy coins.db view below is a lagging
     * rebuildable projection. Without this, a boot whose in-memory chain
     * reads as genesis at validation time restores to the stale legacy
     * height: committing the stale legacy height bulldozes the CSR's
     * correct derived tip. Requires the durable hash witness + the block
     * present in the index at the derived height; otherwise falls through
     * to the legacy paths. */
    {
        int32_t d_h = -1;
        struct uint256 dh;
        if (derived_best_indexed_at_height(ms, &d_h, &dh)) {
            printf("Chain at genesis but DERIVED coins-best at "
                   "h=%d (coins_kv authority, hash-verified) — "
                   "restoring chain tip to the derivation\n", d_h);
            event_emitf(EV_RECOVERY_ACTION, 0,
                "action=reset_chain reason=derived_coins_best "
                "coins_h=%d", d_h);
            r.action = BOOT_RECOVER_RESET_CHAIN;
            r.coins_height = d_h;
            memcpy(&r.coins_hash, &dh, sizeof(r.coins_hash));
            return r;
        }
    }
    if (!uint256_is_null(&coins_best)) {
        /* coins_best_block is set but chain tip is at genesis.
         * Two scenarios:
         * a) Fresh LDB import — coins_best_block references a block
         *    that IS in our index but hasn't been set as chain tip yet.
         *    -> Reset chain to that block (BOOT_RECOVER_RESET_CHAIN).
         * b) Stale state after OOM — coins_best_block references a
         *    block NOT in our index (corrupt/partial state).
         *    -> Wipe and resync (BOOT_RECOVER_WIPE_WAIT). */
        struct block_index *coins_block = block_map_find(
            &ms->map_block_index, &coins_best);
        if (coins_block && coins_block->nHeight > 0) {
            printf("Chain at genesis but coins at h=%d — "
                   "restoring chain tip\n", coins_block->nHeight);
            event_emitf(EV_RECOVERY_ACTION, 0,
                "action=reset_chain reason=coins_ahead_of_chain coins_h=%d",
                coins_block->nHeight);
            r.action = BOOT_RECOVER_RESET_CHAIN;
            r.coins_height = coins_block->nHeight;
            memcpy(&r.coins_hash, &coins_best, sizeof(r.coins_hash));
        } else if (coins_block && coins_block->nHeight == 0) {
            /* Genesis, or an entry whose height is still unresolved. Height
             * repair ran earlier in boot and owns that field; no height can
             * be derived here. Keep UTXOs, wait for P2P. */
            printf("Post-import: coins_best_block at h=0, no pprev "
                   "chain — will sync via P2P\n");
            r.action = BOOT_OK;
        } else if (coins_block) {
            /* Indexed, but its recorded height is negative: corrupt or
             * unresolved metadata, so no height can be trusted from it.
             * The coins set is no more placeable than an unknown best
             * block: same cursor reset, but the event names the cause. */
            printf("Chain at genesis, coins_best_block indexed at an "
                   "invalid height h=%d — requesting genesis cursor reset\n",
                   coins_block->nHeight);
            event_emitf(EV_RECOVERY_ACTION, 0,
                "action=reset_coins_to_genesis reason=coins_height_invalid "
                "chain_h=%d coins_h=%d",
                tip_height_or_zero(chain_tip), coins_block->nHeight);
            r.action = BOOT_RECOVER_RESET_COINS_TO_GENESIS;
            r.coins_height = 0;
        } else {
            /* coins_best_block not in block map. Ask the recovery
             * executor to move the cursor through CSR instead of
             * mutating the coins view in the validator. */
            printf("Chain at genesis, coins_best_block not in index "
                   "— requesting genesis cursor reset\n");
            event_emitf(EV_RECOVERY_ACTION, 0,
                "action=reset_coins_to_genesis reason=coins_not_in_index chain_h=%d",
                tip_height_or_zero(chain_tip));
            r.action = BOOT_RECOVER_RESET_COINS_TO_GENESIS;
            r.coins_height = 0;
        }
        return r;
    }
    r.action = BOOT_OK;
    return r;
}

/* Fail-closed verdict for a present tip whose recorded height is
 * negative: corrupt index metadata, never an empty chain or genesis.
 * Nothing else is read; the event names the cause. */
static struct boot_validation_result refuse_corrupt_tip_height(
    struct boot_validation_result r)
{
    r.action = BOOT_RECOVER_WIPE_WAIT;
    r.coins_height = -1;
    event_emitf(EV_BOOT_VALIDATION_FAILED, 0,
                "invalid_tip_height chain_h=%d action=wipe_wait "
                "reason=negative_height",
                r.chain_height);
    return r;
}

/* Case 0, then Case 1. A present tip with a negative height is corrupt
 * and is refused BEFORE the genesis case, whose null-coins path would
 * otherwise pass it as BOOT_OK. An empty chain (NULL tip) or a tip at
 * height 0 takes the genesis case unchanged. */
static struct boot_validation_result case_chain_at_or_below_genesis(
    struct main_state *ms, const struct block_index *chain_tip,
    struct uint256 coins_best, struct boot_validation_result r)
{
    if (chain_tip && chain_tip->nHeight < 0)
        return refuse_corrupt_tip_height(r);
    return case_chain_at_genesis(ms, chain_tip, coins_best, r);
}

/* True when the active tip's hash equals coins_best_block. */
static bool active_tip_hash_matches(const struct block_index *chain_tip,
                                    const struct uint256 *coins_best)
{
    return chain_tip->phashBlock &&
           hash32_equal(chain_tip->phashBlock, coins_best);
}

/* True when the active tip's height (and hash, when the derivation has a
 * durable witness) matches the DERIVED coins-best; reports the derived
 * height and whether a durable hash witness exists (not the hash). */
static bool tip_matches_derived_best(const struct block_index *chain_tip,
                                     int32_t *d_h, bool *d_have)
{
    uint8_t d_hash[32] = {0};
    *d_h = -1;
    *d_have = false;
    if (!chain_tip->phashBlock)
        return false;
    if (!reducer_frontier_derive_coins_best_now(d_h, d_hash, d_have) ||
        chain_tip->nHeight != *d_h)
        return false;
    return !*d_have ||
           hash32_equal(d_hash, chain_tip->phashBlock->data);
}

/* True when the durable reducer-finalized tip matches the active tip's
 * height and hash. */
static bool durable_tip_matches_active_tip(int fin_height,
                                           const uint8_t fin_hash[32],
                                           const struct block_index *chain_tip)
{
    /* A finalized tip is a real block: a negative height or a tip without
     * a hash is corrupt metadata, never a match. */
    if (!chain_tip || !chain_tip->phashBlock || fin_height < 0)
        return false;
    if (fin_height != chain_tip->nHeight)
        return false;
    return hash32_equal(fin_hash, chain_tip->phashBlock->data);
}

/* True when the coins_best block is indexed at or behind the active tip. */
static bool coins_block_at_or_behind_tip(const struct block_index *coins_block,
                                         const struct block_index *chain_tip)
{
    return coins_block && coins_block->nHeight <= chain_tip->nHeight;
}

/* Case 4: coins and chain disagree — pick the recovery action and emit
 * EV_BOOT_VALIDATION_FAILED. */
static struct boot_validation_result case_coins_chain_mismatch(
    struct main_state *ms, const struct block_index *chain_tip,
    struct uint256 coins_best, struct boot_validation_result r)
{
    /* Case 4: Coins and chain disagree — find coins block in index */
    struct block_index *coins_block = block_map_find(
        &ms->map_block_index, &coins_best);
    const char *detail = "";

    if (coins_block && coins_block->nHeight < 0) {
        /* Indexed, but its recorded height is invalid (corrupt or
         * unresolved metadata): "behind" or "ahead of" the tip cannot be
         * read from it, and a chain reset to it is refused downstream (CSR
         * rejects a negative height), which would leave the node running
         * on an unresolved coins/chain disagreement. Fail closed. */
        r.coins_height = coins_block->nHeight;
        r.action = BOOT_RECOVER_WIPE_WAIT;
        detail = " reason=coins_height_invalid";
    } else if (coins_block) {
        r.coins_height = coins_block->nHeight;
        if (coins_block->nHeight <= chain_tip->nHeight) {
            /* Coins behind chain — reset chain to coins tip */
            r.action = BOOT_RECOVER_RESET_CHAIN;
        } else {
            /* Coins ahead of chain — unusual, wipe and resync */
            r.action = BOOT_RECOVER_WIPE_WAIT;
        }
    } else {
        /* Coins best block not in our index. This typically happens
         * when the node received P2P blocks past the last flat file
         * save, then crashed. The coins_best_block points to a block
         * received via P2P that wasn't saved to block_index.bin.
         *
         * If the chain tip is at a reasonable height (e.g. 3M+),
         * the missing hash is likely just a few blocks ahead of our
         * flat file. Reset coins to the chain tip instead of wiping the entire
         * UTXO set and reconnecting from genesis. Reducer activation will
         * unwind the few extra blocks and reconnect. */
        if (chain_tip && chain_tip->nHeight > 1000 &&
            chain_tip->phashBlock) {
            printf("Coins DB best block not in index — resetting "
                   "coins_best_block to chain tip h=%d (crash "
                   "recovery)\n", chain_tip->nHeight);
            r.action = BOOT_RECOVER_RESET_COINS_TO_CHAIN_TIP;
            r.coins_height = chain_tip->nHeight;
            memcpy(&r.coins_hash, chain_tip->phashBlock,
                   sizeof(r.coins_hash));
        } else {
            /* Chain at genesis or empty — wipe and resync */
            r.action = BOOT_RECOVER_WIPE_WAIT;
        }
    }

    event_emitf(EV_BOOT_VALIDATION_FAILED, 0,
        "coins_chain_mismatch chain_h=%d coins_h=%d action=%s%s",
        r.chain_height, r.coins_height, boot_action_token(r.action), detail);

    return r;
}

/* Fail-closed verdict for a NULL main_state or coins view: nothing is
 * read, the result carries the conservative action and an unset hash, and
 * the event names the missing argument. */
static struct boot_validation_result refuse_missing_args(
    bool missing_state, struct boot_validation_result r)
{
    r.action = BOOT_RECOVER_WIPE_WAIT;
    r.coins_height = -1;
    event_emitf(EV_BOOT_VALIDATION_FAILED, 0,
                "invalid_args action=wipe_wait reason=%s",
                missing_state ? "null_main_state" : "null_coins_view");
    return r;
}

struct boot_validation_result validate_coins_chain_agreement(
    struct main_state *ms,
    struct coins_view_cache *cvtip,
    const char *datadir)
{
    struct boot_validation_result r = {0};

    if (!ms || !cvtip)
        return refuse_missing_args(!ms, r);

    struct block_index *chain_tip = active_chain_tip(&ms->chain_active);
    struct uint256 coins_best;
    coins_view_cache_get_best_block(cvtip, &coins_best);

    r.chain_height = tip_height_or_zero(chain_tip);
    memcpy(&r.coins_hash, &coins_best, sizeof(r.coins_hash));
    r.coins_height = -1;

    /* Case 0/1: a corrupt tip below genesis is refused first; an empty
     * chain or a tip at genesis takes Case 1. */
    if (chain_at_or_below_genesis(chain_tip)) {
        return case_chain_at_or_below_genesis(ms, chain_tip, coins_best, r);
    }

    /* Case 2: Coins DB empty but chain has blocks */
    if (uint256_is_null(&coins_best))
        return case_legacy_coins_empty(ms, chain_tip, datadir, r);

    /* Case 3: Coins and chain agree — all good */
    if (active_tip_hash_matches(chain_tip, &coins_best)) {
        r.action = BOOT_OK;
        r.coins_height = r.chain_height;
        return r;
    }

    /* Case 3a (the DERIVED coins-best is the runtime coins authority): if
     * the active tip equals the derivation (coins_kv proven authority +
     * durable-log hash witness), the legacy coins.db view read above is just
     * a LAGGING REBUILDABLE PROJECTION — AGREE and let it reconcile forward.
     * Without this, a stale legacy view below a freshly restored derived tip
     * drives Case-4 RESET_CHAIN every boot — a deterministic pull-down of the
     * seeded tip. Hash-checked when the derivation has a durable witness;
     * height-only otherwise (the derivation abstains entirely unless coins_kv
     * is proven). */
    int32_t d_h = -1;
    bool d_have = false;
    if (tip_matches_derived_best(chain_tip, &d_h, &d_have)) {
        LOG_INFO("boot",
                 "[boot] active tip h=%d matches the DERIVED coins-best "
                 "(coins_kv authority%s); legacy coins.db view (h=%d) is "
                 "a lagging projection — AGREE, no tip reset",
                 d_h, d_have ? ", hash-verified" : "", r.coins_height);
        r.action = BOOT_OK;
        r.coins_height = r.chain_height;
        return r;
    }

    /* Case 3b (reducer-finalized tip is the coins authority): coins_best
     * disagrees with the active chain tip, BUT the active chain tip IS the
     * durable reducer-finalized tip (tip_finalize_log, in progress.kv). The runtime
     * coins authority is the coins_kv read view (g_coins_read_view, a
     * coins_view_kv over progress.kv, bound at engine/composition/src/boot.c). coins_kv is
     * authored in-txn with the tip_finalize cursor, so it IS at this finalized
     * tip by atomic co-commit; a stale/behind coins.db coins_best_block is
     * benign lagging materialization the reducer reconciles forward — NOT a
     * chain disagreement. Returning BOOT_OK here stops the Case-4 RESET_CHAIN
     * that would discard finalized progress on every restart.
     *
     * STRICTLY guarded so it can never mask real corruption: AGREE only when
     * the active tip's (height,hash) BYTE-MATCHES the durable finalized tip,
     * resolved self-consistently by tip_finalize_stage_resolve_durable_tip
     * (the returned height always owns the returned hash, across BOTH log
     * conventions — anchor rows and finalized lookahead rows). Resolving the
     * tip self-consistently across both conventions is required: a raw
     * fin_cursor-1 read matches anchor rows only, so a clean shutdown whose
     * last row is a finalized row would fall through to the Case-4 reset this
     * branch exists to stop. No-resolve, coins.db AHEAD of the finalized tip,
     * or not in the index, falls through to the Case-4 reset/wipe path
     * unchanged. Read is safe here: progress_store_open precedes this
     * validator in boot ordering. */
    if (chain_tip->phashBlock) {
        sqlite3 *pdb = progress_store_db();
        int fin_height = -1;
        uint8_t fin_hash[32] = {0};
        if (pdb) {
            if (tip_finalize_stage_resolve_durable_tip(pdb, &fin_height,
                                                       fin_hash)) {
                if (durable_tip_matches_active_tip(fin_height, fin_hash,
                                                   chain_tip)) {
                    struct block_index *cb = block_map_find(
                        &ms->map_block_index, &coins_best);
                    if (coins_block_at_or_behind_tip(cb, chain_tip)) {
                        LOG_INFO("boot",
                                 "[boot] coins_best (h=%d) behind reducer-finalized "
                                 "tip (h=%d); active chain matches the finalized "
                                 "authority — AGREE (coins reconciles forward, no "
                                 "tip reset)",
                                 cb->nHeight, chain_tip->nHeight);
                        r.action = BOOT_OK;
                        r.coins_height = r.chain_height;
                        return r;
                    }
                    LOG_WARN("boot",
                             "[boot] Case-3b AGREE denied: durable tip matches "
                             "the active tip (h=%d) but coins_best is %s — "
                             "falling through to Case 4",
                             chain_tip->nHeight,
                             cb ? "AHEAD of the chain tip" : "not in the index");
                } else {
                    LOG_WARN("boot",
                             "[boot] Case-3b AGREE denied: durable finalized tip "
                             "(h=%d) does not match the active tip (h=%d, hash %s"
                             ") — falling through to Case 4",
                             fin_height, chain_tip->nHeight,
                             fin_height == chain_tip->nHeight ? "MISMATCH"
                                                              : "n/a");
                }
            } else {
                LOG_WARN("boot",
                         "[boot] Case-3b AGREE denied: no self-consistent durable "
                         "tip resolves from the tip_finalize cursor — falling "
                         "through to Case 4 (a reset here loses no proven "
                         "finality, but the cause should be named: empty cursor "
                         "or no witness row at cursor/cursor-1)");
            }
        }
    }

    /* Case 4 */
    return case_coins_chain_mismatch(ms, chain_tip, coins_best, r);
}
