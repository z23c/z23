/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * utxo_apply_stage_drain — the outer batched-drain driver for the utxo_apply
 * Job, split out of utxo_apply_stage.c (per docs/commons/FRAMEWORK.md §5's file-size
 * ceiling) alongside its existing dump/observe/lookup/accessors siblings.
 * Owns the one outer BEGIN IMMEDIATE .. COMMIT window a drain call opens
 * around up to max_steps single-height utxo_apply_stage_step_once() calls
 * (see util/stage.h's stage_batch_begin/stage_batch_end contract), plus the
 * H2 batch-commit telemetry (jobs/utxo_apply_batch_commit.h) that turns that
 * COMMIT's wall time into one greppable log line + rolling stats. */

#include "jobs/catchup_cadence.h"
#include "jobs/utxo_apply_batch_commit.h"
#include "jobs/utxo_apply_stage.h"
#include "jobs/utxo_reorg_reconcile.h"
#include "jobs/utxo_apply_turnstile_seed.h"
#include "jobs/utxo_apply_ironwood_bootstrap.h"
#include "jobs/reducer_commit_invariants.h"
#include "utxo_apply_created_outputs_prune.h"
#include "utxo_apply_log_store.h"
#include "utxo_apply_stage_internal.h"

#include "core/utiltime.h"
#include "platform/time_compat.h"
#include "storage/coins_ram.h"
#include "storage/progress_store.h"
#include "util/stage.h"

#include <sqlite3.h>
#include <stdatomic.h>
#include <stdint.h>

#define STAGE_NAME "utxo_apply"
/* Release progress_store_tx_lock between steps once this much monotonic
 * time has passed. One step may run longer; further heights wait for the
 * next drain so reducer_frontier and tip_finalize can take the lock.
 * ZCL_CATCHUP_DRAIN_BUDGET_MS still ends the batch sooner when it is set.
 * A zero catch-up budget leaves that env contract unchanged. */
#define UTXO_APPLY_DRAIN_LOCK_BUDGET_US 1000000LL

/* Opens the outer batch under progress_store_tx_lock and its commit
 * conservation window (invariants a/b/c). Returns true with the lock held
 * when a batch is open; false with the lock released otherwise, which leaves
 * the unbatched path untouched. Invariant (a) requires the production
 * coins_kv-backed lookup (found ⇔ a deletable coins_kv row); a synthetic test
 * lookup breaks that premise, so disable (a) — (b)/(c) still run — when it is
 * not installed. utxo_apply_stage_lookup_is_live never takes the stage lock,
 * which keeps progress_store_tx_lock ahead of it in the lock order. */
static bool utxo_apply_drain_batch_open(sqlite3 *batch_db)
{
    if (!batch_db)
        return false;
    progress_store_tx_lock();
    if (!stage_batch_begin(batch_db)) {
        progress_store_tx_unlock();
        return false;
    }
    reducer_commit_invariants_batch_begin(batch_db);
    utxo_apply_lookup_batch_begin(batch_db);
    if (!utxo_apply_stage_lookup_is_live())
        reducer_commit_invariants_disable_coins_check();
    return true;
}

static bool utxo_apply_drain_lock_spent(int64_t t0, int advanced)
{
    if (advanced <= 0)
        return false;
    int64_t now = platform_time_monotonic_us();
    return now > t0 && now - t0 >= UTXO_APPLY_DRAIN_LOCK_BUDGET_US;
}

static int utxo_apply_drain_steps(int max_steps)
{
    struct catchup_drain_budget budget = catchup_drain_budget_begin();
    int64_t t0 = platform_time_monotonic_us();
    int advanced = 0;
    for (int i = 0; i < max_steps; i++) {
        job_result_t r = utxo_apply_stage_step_once();
        if (r != JOB_ADVANCED) break;
        advanced++;
        if (catchup_drain_budget_due(&budget) ||
            utxo_apply_drain_lock_spent(t0, advanced))
            break;
    }
    return advanced;
}

int utxo_apply_stage_drain(int max_steps)
{
    /* Block intake can drain before boot finishes the stage's init; nothing
     * applies until init binds the stage, so open no batch until then. */
    if (max_steps <= 0 || !utxo_apply_stage_handle()) return 0;
    sqlite3 *batch_db = progress_store_db();
    bool batched = utxo_apply_drain_batch_open(batch_db);

    /* Read the durable pre-batch cursor directly. The observer atomic is an
     * advance event, so it is intentionally unset after a process restart. */
    int64_t h_before_batch =
        (int64_t)stage_cursor_persisted(batch_db, STAGE_NAME, STAGE_NAME) - 1;

    int advanced = utxo_apply_drain_steps(max_steps);

    bool committed = false;
    int64_t commit_us = 0;
    if (batched) {
        committed = advanced > 0 || stage_batch_dirty();
        /* Verify the conservation invariants BEFORE the outer COMMIT. A
         * violation REFUSES the commit (force ROLLBACK) after raising the
         * typed blocker naming the height + failed invariant — corruption
         * surfaces here, not at the next hour-long install verify. On the
         * no-commit path, drop the window without checking. */
        if (committed) {
            if (!reducer_commit_invariants_verify(batch_db))
                committed = false;
        } else {
            reducer_commit_invariants_reset();
        }
        /* Wall time of the outer COMMIT/ROLLBACK, including any pre-commit
         * fsync hook — the one IO cliff a batched drain still pays per
         * batch. Recorded below only on the successful-commit path. */
        int64_t commit_t0 = GetTimeMicros();
        if (!stage_batch_end(batch_db, committed)) {
            (void)stage_record_fatal(STAGE_NAME, "batch COMMIT/ROLLBACK failed");
            committed = false;
        }
        commit_us = GetTimeMicros() - commit_t0;
        utxo_apply_lookup_batch_end();
        utxo_apply_log_store_batch_reset();
        progress_store_tx_unlock();
    }

    if (batch_db)
        (void)utxo_reorg_reconcile_consume(batch_db, true);

    if (committed)
        utxo_apply_batch_commit_record(h_before_batch, advanced, commit_us);

    if (committed && !coins_ram_flush_due())
        (void)stage_record_fatal(STAGE_NAME, "coins_ram deferred flush failed");

    /* Post-commit, own-tx created_outputs prune — only after the
     * kernel batch durably committed at least one advance, and only once the
     * kernel tx lock has been released above (strictly sequential locks). */
    if (committed && advanced > 0) {
        int64_t prune_t0 = GetTimeMicros();
        bool prune_ran = utxo_apply_created_outputs_prune_post_commit();
        utxo_apply_batch_post_commit_record(GetTimeMicros() - prune_t0,
                                            prune_ran);
    }

    /* Lane 2b: fill the ZIP-209 pool-totals run from the bodies. Outside the
     * advance gate so it also runs idle at tip; never refuses a block. */
    (void)utxo_apply_turnstile_seed_post_commit();
    (void)utxo_ironwood_bootstrap_post_commit();

    return advanced;
}
