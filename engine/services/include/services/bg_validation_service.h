/* Copyright (c) 2009-2014 The Bitcoin Core developers
 * Copyright (c) 2014-2017 The Zcash developers
 * Copyright 2026 Rhett Creighton - Apache License 2.0
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php.
 *
 * Background Full Validation Service
 * -----------------------------------
 * After fast sync (FlyClient + SHA3 snapshot), the node is operational at tip
 * within ~44 seconds. This background service then walks every locally-derived
 * block and fully validates every signature, script, zk-SNARK proof, and
 * Equihash solution in it. A fresh walk starts above the external-seed floor
 * (REDUCER_SEED_FLOOR_HEIGHT_KEY — the checkpoint-certified seeded extent,
 * which carries no undo data to script-verify against; written ONCE, only by
 * a genuine external-seed path — cold-import wedge heal / bundle install —
 * deliberately NOT the trusted base, which tip_finalize keeps raising toward
 * tip). A from-genesis or reindexed datadir declares no floor and is walked
 * from genesis — that full-history walk is the replay-canary --from=genesis
 * exact tier.
 *
 * Design:
 *   - Runs in a dedicated background thread, low priority
 *   - Uses a thread pool (checkqueue) for parallel script verification
 *   - Saves progress to SQLite every 1000 blocks for crash-resume
 *   - Resets g_deferred_proof_validation_below_height to -1 when complete (full verification)
 *   - Does NOT modify the UTXO set — read-only validation pass
 *   - Emits events for observability (EV_BG_VALIDATION_PROGRESS)
 */

#ifndef ZCL_BG_VALIDATION_SERVICE_H
#define ZCL_BG_VALIDATION_SERVICE_H

#include <stdbool.h>
#include <stdint.h>
#include <stdatomic.h>
#include <pthread.h>

#include "ports/bg_validation_store_port.h"

struct main_state;
struct coins_view_cache;
struct node_db;
struct active_chain;
struct chain_params;
struct block;
struct block_index;

/* Coverage contract of a persisted walk cursor. A cursor stamped with any
 * other version is refused and the walk restarts from its floor with a zero
 * skip census.
 *   1 — spent outputs came only from rev (undo) files.
 *   2 — blocks without a rev record take their spent outputs from the
 *       reducer's utxo_apply_delta row, so a v1 cursor's skips are stale. */
#define BG_VALIDATION_COVERAGE_VERSION 2
/* Required coverage version for a private genesis witness. */
#define BG_VALIDATION_PRIVATE_COVERAGE_VERSION 3
int64_t bg_validation_expected_coverage_version(const struct chain_params *params);

enum bg_validation_state {
    BG_VALIDATION_IDLE = 0,      /* not started */
    BG_VALIDATION_RUNNING,       /* actively verifying blocks */
    BG_VALIDATION_PAUSED,        /* paused (e.g. during reorg) */
    BG_VALIDATION_COMPLETE,      /* all blocks fully verified */
    BG_VALIDATION_FAILED,        /* validation failure detected */
};

enum bg_validation_block_outcome {
    BG_VALIDATION_BLOCK_VALID = 0,
    BG_VALIDATION_BLOCK_INVALID,
    BG_VALIDATION_BLOCK_ORPHAN,
    BG_VALIDATION_BLOCK_LOCAL_FAILURE, /* out of memory: no verdict, retry */
    BG_VALIDATION_BLOCK_DEFERRED, /* scan budget unavailable: no verdict */
};

/* What the sampled re-verify loop does after one outcome. */
enum bg_validation_reverify_next {
    BG_VALIDATION_REVERIFY_DRAW_AGAIN, /* the height left the chain */
    BG_VALIDATION_REVERIFY_IDLE,       /* wait, then draw another sample */
    BG_VALIDATION_REVERIFY_STOP,       /* a re-verify failed; loop ends */
};

struct bg_validation_progress {
    _Atomic int verified_height;       /* last fully-verified block */
    _Atomic int chain_height;          /* current chain tip height */
    _Atomic int64_t sigs_verified;     /* total ECDSA sigs checked */
    _Atomic int64_t proofs_verified;   /* total zk-SNARK proofs checked */
    _Atomic int64_t blocks_per_sec;    /* recent throughput */
    /* Non-coinbase txs whose script sigs could NOT be verified because the
     * block's undo (revXXXXX.dat) was missing/mismatched. These blocks still
     * advance verified_height (header/structure/shielded proofs checked) but
     * are NOT fully script-verified — keeps the "verified" claim honest.
     * Expected for post-snapshot blocks (no rev file), not a failure. */
    _Atomic int64_t script_verif_skipped_no_undo;
    _Atomic int state;                 /* enum bg_validation_state */
    /* ── Always-on sampled re-verify (after BG_VALIDATION_COMPLETE) ──
     * Once the genesis→tip walk completes, the thread does NOT exit; it enters
     * a low-rate loop that re-runs the proof/script verification over RANDOM
     * already-verified heights, so silent bit-rot / miscompile / memory
     * corruption of previously-verified work becomes a NAMED event. */
    _Atomic bool    reverify_active;   /* in the sampled re-verify loop */
    _Atomic int64_t reverify_passes;   /* sampled heights that re-verified OK */
    _Atomic int64_t reverify_fails;    /* sampled heights that FAILED re-verify */
    _Atomic int     reverify_height;   /* last height sampled */
    /* Sampled draws skipped because the node holds no body there by design
     * (snapshot-seeded history, pace-gated backfill): no read, no repair. */
    _Atomic int64_t reverify_skipped_no_data;
};

struct bg_validation_service {
    /* References (not owned). `datadir` points only into the owned storage
     * below: boot may resolve the network directory in a stack buffer before
     * this long-lived worker starts. */
    struct main_state *ms;
    struct node_db *ndb;
    const char *datadir;
    char datadir_storage[4096];
    const struct chain_params *params;

    /* Crash-resume cursor storage behind a port; bound from `ndb` in
     * bg_validation_init. The adapter is the only sqlite-aware code. */
    struct bg_validation_store_port progress_store;

    /* Thread management */
    pthread_t thread;
    bool thread_started;
    _Atomic bool stop_requested;

    /* Worker thread pool for parallel script verification */
    int num_workers;

    /* Maximum script check items per batch (0 = unlimited).
     * Caps per-block RAM usage on memory-constrained machines. */
    size_t max_script_batch;

    /* Progress tracking */
    struct bg_validation_progress progress;

    /* True only for a locally checked private genesis campaign. */
    bool private_genesis_lineage;

    /* The exact block the walk last booked as verified: its height and hash
     * words. Written only where a block body was read, hash-checked against
     * the index and fully validated (never on resume, reset or completion),
     * so the authority publisher can bind its evidence to the active tip by
     * HASH. Single writer (the walk thread); readers validate the height
     * before and after copying the words. See bg_validation_note_verified_tip. */
    _Atomic int verified_tip_height;
    _Atomic uint64_t verified_tip_words[4];

    /* The last publish pass's typed "checked from checkpoint to tip" outcome
     * (bg_validation_authority.h). checkpoint_check_tip 0 = none; it is
     * cleared first and written last, and every pass rewrites or clears it.
     * Single writer (the publisher); see bg_validation_checkpoint_check_get. */
    _Atomic int checkpoint_check_floor;
    _Atomic int checkpoint_check_tip;
    _Atomic uint64_t checkpoint_check_words[4];
};

/* Initialize the service (does not start the thread). */
void bg_validation_init(struct bg_validation_service *svc,
                        struct main_state *ms,
                        struct node_db *ndb,
                        const char *datadir,
                        const struct chain_params *params);

/* Start the background validation thread. Returns false on failure. */
bool bg_validation_start(struct bg_validation_service *svc);

/* Request graceful stop and join the thread. */
void bg_validation_stop(struct bg_validation_service *svc);

/* Get current progress snapshot (lock-free atomic reads). */
struct bg_validation_progress bg_validation_get_progress(
    const struct bg_validation_service *svc);

/* Get human-readable state name. */
const char *bg_validation_state_name(enum bg_validation_state state);

/* ── Undo-missing script-skip tallies (bg_validation_verify_block.c) ──
 *
 * Process-wide (not per-service) because the block verifier is a free
 * function with no service handle.
 *
 * What they actually count: ONE bg_validation_validate_block_proofs()
 * INVOCATION that left at least one non-coinbase tx unverified for want of
 * undo data bumps `blocks` by 1 and `txs` by that invocation's skip count.
 * Invocations, not distinct heights — the forward walk retries the same
 * height after a BG_VALIDATION_BLOCK_ORPHAN outcome, and the always-on
 * sampled re-verify loop draws a random already-verified height every
 * ~30 s forever. So on a chain with an undo gap these tallies keep RISING
 * while nothing new is being verified, and they are a monotone
 * "this process has seen undo-missing blocks" volume signal, not a census
 * of the chain.
 *
 * That also makes them a DIFFERENT quantity from the per-service
 * progress.script_verif_skipped_no_undo, which is the forward walk's
 * census: restored from the progress store at walk start, re-saved as the
 * walk advances, zeroed by bg_validation_reset(), and a term in
 * bg_validation_authority_claim_is_complete(). Neither is derivable from
 * the other; validationstatus reports both and treats either as a gap.
 *
 * `streak_active` is true while the suppression streak is running — the
 * per-block warning is emitted only on that streak's RISING EDGE, so these
 * tallies, not the log, are how the skip volume is read. The streak clears
 * only after an unbroken run of blocks whose undo record was present and
 * parsed (see bg_validation_note_undo_skips), so a gap whose missing and
 * present blocks interleave stays suppressed instead of re-announcing on
 * every sample. Once the forward walk is done that run advances only at the
 * sampler's pace, so a recurrence can be re-announced tens of minutes late
 * or later — read the volume off these counters, never off the log's
 * cadence. The counters are never cleared by
 * ordinary operation: only bg_validation_reset() / the explicit reset seam
 * below zero them. */
struct bg_validation_undo_skip_stats {
    uint64_t blocks;
    uint64_t txs;
    bool     streak_active;
};

/* Snapshot the tallies (lock-free atomic reads), like
 * bg_validation_get_progress. */
struct bg_validation_undo_skip_stats bg_validation_get_undo_skip_stats(void);

/* Zero the tallies and clear the streak, so the next undo-missing block
 * re-announces. Called by bg_validation_reset() alongside the persisted
 * skip counter; also the seam the bg-valid test group drives. */
void bg_validation_reset_undo_skip_stats(void);

/* Verifier invocations (not distinct heights) whose spent outputs came from
 * the reducer's utxo_apply_delta row because the block had no rev record.
 * Monotonic for the process; lock-free. */
uint64_t bg_validation_undo_from_delta_blocks(void);

/* Verifier invocations whose spent outputs came from a checksum-verified scan
 * of the zclassicd rev files (the block's undo position was cleared by a
 * seed). Monotonic for the process; lock-free. */
uint64_t bg_validation_undo_from_rev_scan_blocks(void);

/* Record the outcome of ONE sampled re-verify of an already-verified height.
 * On success bumps reverify_passes and returns true (keep sampling). On failure
 * bumps reverify_fails, flips state to BG_VALIDATION_FAILED, raises the PERMANENT
 * blocker `bg_validation.reverify_failed`, and returns false (stop the loop) —
 * previously-proven consensus history must never regress. Exposed for tests. */
bool bg_validation_record_reverify(struct bg_validation_service *svc,
                                   int height, bool verify_ok);

#ifdef ZCL_TESTING
/* Proves the restart shortcut accepts only the current coverage schema. */
bool bg_validation_test_coverage_version_current(int64_t version);
unsigned bg_validation_test_body_report_count(void);
typedef bool (*bg_validation_test_body_read_fn)(
    struct block *, const struct block_index *, const char *);
typedef void (*bg_validation_test_sleep_fn)(int);
void bg_validation_test_set_body_repair_stubs(
    bg_validation_test_body_read_fn read_fn,
    bg_validation_test_sleep_fn sleep_fn);
typedef bool (*bg_validation_test_validate_fn)(
    const struct block *, struct block_index *, const char *,
    const struct chain_params *, int, size_t,
    int64_t *, int64_t *, int64_t *, bool *);
void bg_validation_test_set_validate_stub(
    bg_validation_test_validate_fn validate_fn);
enum bg_validation_block_outcome bg_validation_validate_canonical_block(
    struct main_state *ms, int height, const struct block *block,
    struct block_index *index, const char *datadir,
    const struct chain_params *params, int num_workers,
    size_t max_script_batch, int64_t *sigs_out, int64_t *proofs_out,
    int64_t *skips_out);
/* `block` is caller-initialized in/out storage and remains caller-owned on
 * every return; see the sibling-private declaration for the retry contract. */
bool bg_validation_read_body_resilient(
    struct bg_validation_service *svc, int height, const char *datadir,
    enum bg_validation_state ready_state, struct block *block,
    struct block_index **index_out);
enum bg_validation_reverify_next bg_validation_reverify_take_outcome(
    struct bg_validation_service *svc, int h,
    enum bg_validation_block_outcome outcome);
/* Runs one publish catch-up round (verify verified+1..tip with the walk's own
 * block step). True when verified reached `tip`. */
bool bg_validation_test_catch_up_round(
    struct bg_validation_service *svc, int tip, const char *datadir,
    const struct chain_params *params, int num_workers);
/* Cheap (no body, no crypto) per-height row-branch probe run before every
 * full validation, and the sleep it backs off with. A test drives the
 * simulated reducer catch-up from the probe (not from a validate call), so
 * the count it asserts on is really "how many times did the walk poll the
 * row", not "how many full block validations ran while waiting" — which
 * this gate exists specifically to bound to one. */
typedef const char *(*bg_validation_test_row_probe_fn)(
    int height, const struct block_index *index);
void bg_validation_test_set_row_backoff_stubs(
    bg_validation_test_row_probe_fn probe_fn,
    bg_validation_test_sleep_fn sleep_fn);
#endif

/* Reset validation progress and restart from block 0. */
void bg_validation_reset(struct bg_validation_service *svc);

/* Global instance pointer — set by boot_services, read by RPC handlers. */
extern struct bg_validation_service *g_bg_validation;

/* `z23 dumpstate bg_validation` — verification progress snapshot.
 * See CLAUDE.md "Adding state introspection". Reentrant-safe. */
struct json_value;
bool bg_validation_dump_state_json(struct json_value *out, const char *key);

#endif
