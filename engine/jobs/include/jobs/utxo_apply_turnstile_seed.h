/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * utxo_apply_turnstile_seed - background seeder for the ZIP-209 pool-totals
 * table (storage/shielded_pool_kv.h).
 *
 * The table is one contiguous run [0..M]; the stage writes row h only when
 * row h-1 exists, so a node that synced before the turnstile existed has no
 * rows and nothing is ever checked. After each drain (including idle ticks
 * at tip) this fills the run up to cursor-1 from the block bodies, at most
 * 1024 heights and ~100 ms of reads per call, then writes the slice in one
 * BEGIN IMMEDIATE txn capped at ~100 ms so progress_store_tx_lock is not
 * held for the whole slice. It never refuses, holds or delays a block and
 * touches no table but shielded_pool_totals. */

#ifndef ZCL_JOBS_UTXO_APPLY_TURNSTILE_SEED_H
#define ZCL_JOBS_UTXO_APPLY_TURNSTILE_SEED_H

#include <stdbool.h>
#include <stdint.h>

struct block;
struct block_index;
struct main_state;
struct sqlite3;

#define UA_TURNSTILE_SEED_MAX_ROWS 1024
#define UA_TURNSTILE_SEED_READ_BUDGET_US 100000
/* Phase B commits a prefix and drops progress_store_tx_lock once this much
 * monotonic time has passed, then the next slice continues. The first row
 * of a slice is always attempted so a slow clock cannot spin on zero writes. */
#define UA_TURNSTILE_SEED_WRITE_BUDGET_US 100000
/* Drain-hook re-probe ceiling while held on a missing or unreadable body.
 * Well under the transient blocker TTL, so the hold stays visible. */
#define UA_TURNSTILE_SEED_BODY_RETRY_US (60LL * 1000000)

struct utxo_apply_turnstile_seed_stats {
    int64_t seeded_through;   /* highest height this process wrote, -1 none */
    uint64_t rows_written;
    uint64_t slices;
    int64_t last_slice_us;    /* wall time of the last Phase B txn */
    uint64_t read_us_total;   /* Phase A body read + parse time */
    const char *hold;         /* "none", "body" or "negative_total" */
};

/* Body reader: same shape as the stage reader seam. NULL reads the block
 * file directly (never the parse cache). */
typedef bool (*utxo_apply_turnstile_seed_reader_fn)(
    struct block *out, const struct block_index *bi, const char *datadir,
    void *user);

/* One seeding slice on `db`. True when at least one row was written. */
bool utxo_apply_turnstile_seed_run(
    struct sqlite3 *db, struct main_state *ms, const char *datadir,
    utxo_apply_turnstile_seed_reader_fn reader, void *reader_user);

/* Drain hook: seeds from the stage's own main_state, datadir and reader.
 * Skips while the stage is unbound, catch-up cadence or a reducer drive is
 * active. Call with no progress_store lock held. */
bool utxo_apply_turnstile_seed_post_commit(void);

/* The drain hook's body-hold admission at monotonic time `now_us`: true
 * while a slice whose first height had no readable body is held, until the
 * active-chain entry or body-presence bit at that height changes or
 * UA_TURNSTILE_SEED_BODY_RETRY_US passes. utxo_apply_turnstile_seed_run()
 * never consults it. */
bool utxo_apply_turnstile_seed_body_wait_holds(struct main_state *ms,
                                               int64_t now_us);

void utxo_apply_turnstile_seed_stats_get(
    struct utxo_apply_turnstile_seed_stats *out);

/* Reset transient replay before its stage or database is destroyed. */
void utxo_apply_turnstile_seed_shutdown(void);

/* Test seams: a callback between Phase A and Phase B, and a state reset. */
void utxo_apply_turnstile_seed_set_gap_hook_for_test(void (*fn)(void *),
                                                     void *user);
void utxo_apply_turnstile_seed_reset_for_test(void);

#endif
