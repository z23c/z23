// one-result-type-ok:json-dump-bool — the sole non-zcl_result surfaces here
// are the CLAUDE.md-convention dump (txindex_dump_state_json, bool), the
// boolean supervisor-registration/rederive latches, and the read-classify enum;
// every fallible DB primitive lives in jobs/txindex_projection.c. There is no
// orchestration result to propagate.

/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * txindex_projection_service — supervised, bounded backfill for the txindex
 * projection. See services/txindex_projection_service.h for the design
 * contract.
 *
 * Crash-only / projection discipline: a firing DB error or a missing body stops
 * THIS batch and surfaces a coverage blocker in dumpstate; the process and every
 * other stage keep running. It never changes a validity predicate or the primary
 * derivation — it only folds verified persisted bodies (<= H*) into a rebuildable
 * secondary index. */

#include "services/txindex_projection_service.h"

#include "config/runtime.h"
#include "encoding/utilstrencodings.h"
#include "jobs/tip_finalize_stage.h"
#include "jobs/txindex_projection.h"
#include "services/index_fold_guard.h"
#include "json/json.h"
#include "platform/time_compat.h"
#include "primitives/block.h"
#include "storage/disk_block_io.h"
#include "storage/projection_store.h"
#include "supervisors/domains.h"
#include "util/log_macros.h"
#include "util/supervisor.h"
#include "util/util.h"
#include "validation/chainstate.h"
#include "validation/main_state.h"

#include <pthread.h>
#include <sqlite3.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ── observable state (atomics; snapshotted by the dumper) ──────────── */
static _Atomic bool    g_tx_registered      = false;
static _Atomic bool    g_tx_schema_ready    = false;
static _Atomic int64_t g_tx_cursor          = -1;
static _Atomic int64_t g_tx_hstar           = -1;
static _Atomic int64_t g_tx_rows            = -1;  /* -1 until known */
static _Atomic int64_t g_tx_blocks_folded   = 0;   /* lifetime */
static _Atomic int64_t g_tx_ticks           = 0;
static _Atomic int64_t g_tx_last_batch_blocks = 0;
static _Atomic int64_t g_tx_last_batch_us   = 0;
static _Atomic int64_t g_tx_resets          = 0;
static _Atomic bool    g_tx_blocked         = false;
static _Atomic int64_t g_tx_blocked_height  = -1;

static pthread_mutex_t g_tx_digest_lock = PTHREAD_MUTEX_INITIALIZER;
static char g_tx_digest_hex[65];

static struct liveness_contract g_tx_contract;
static _Atomic supervisor_child_id g_tx_id = SUPERVISOR_INVALID_ID;
static _Atomic int64_t g_tx_hstar_override = -1;

/* One-time bounded census for legacy stores that lack a persisted 'rows' key.
 * Touched only under projection_store_tx_trylock(). */
static struct {
    bool    active;
    int64_t folded;
    struct txindex_projection_census scan;
} g_tx_census;

void txindex_projection_service_set_hstar_for_test(int64_t height)
{
    atomic_store(&g_tx_hstar_override, height);
}

enum txindex_read_status txindex_projection_classify(bool found, int64_t cursor,
                                                     int64_t hstar)
{
    if (found)
        return TXINDEX_READ_FOUND;
    /* A miss is only definitive once the fold has caught up to the finalized
     * frontier; below it the tx may simply live above the cursor. */
    if (hstar >= 0 && cursor < hstar)
        return TXINDEX_READ_BEHIND;
    return TXINDEX_READ_ABSENT;
}

/* ── one bounded fold batch (tx lock held by caller) ────────────────── */

/* One batch's fold progress: how far it got, what stopped it, and the
 * monotonic clock used for its elapsed-time observation. */
struct tx_fold_state {
    int64_t start_us;
    int64_t last_good;
    int64_t blocked_h;
    int     folded;
    int     total_added;
    bool    blocked;
};

/* First-use schema bring-up: create the projection tables once without a
 * full-table COUNT(*) scan on the supervisor tick runner. Returns 0 when the
 * schema is ready (or already was), -1 when it cannot be ensured. */
static int tx_init_schema_once(sqlite3 *db)
{
    if (atomic_load(&g_tx_schema_ready))
        return 0;
    bool ok = txindex_projection_ensure_schema(db);
    if (ok)
        atomic_store(&g_tx_schema_ready, true);
    return ok ? 0 : -1;
}

static bool tx_census_advance(sqlite3 *db, int64_t cursor, int64_t *rows_out)
{
    *rows_out = -1;
    if (!g_tx_census.active) {
        txindex_projection_census_begin(&g_tx_census.scan, cursor);
        g_tx_census.folded = 0;
        g_tx_census.active = true;
    }
    int64_t deadline = platform_time_monotonic_us() + TXINDEX_BATCH_US;
    if (!txindex_projection_census_step(db, &g_tx_census.scan,
                                        TXINDEX_CENSUS_ROWS, deadline))
        return false; // raw-return-ok:census_step logged above
    if (!g_tx_census.scan.done)
        return true;
    int64_t total = g_tx_census.scan.counted + g_tx_census.folded;
    if (!txindex_projection_set_rows(db, total))
        return false; // raw-return-ok:set_rows logged above
    g_tx_census.active = false;
    *rows_out = total;
    return true;
}

static bool tx_rows_refresh(sqlite3 *db, int64_t cursor, int64_t *rows_out)
{
    *rows_out = -1;
    bool found = false;
    if (!txindex_projection_get_rows(db, rows_out, &found))
        return false; // raw-return-ok:get_rows logged above
    if (found) {
        g_tx_census.active = false;
        return true;
    }
    return tx_census_advance(db, cursor, rows_out);
}

static bool tx_reconcile_apply(sqlite3 *db, enum index_fold_reorg action,
                               int64_t cursor,
                               const struct index_fold_anchor *anchor,
                               int64_t *rows_out)
{
    if (action == INDEX_FOLD_RESET) {
        *rows_out = 0;
        return txindex_projection_drop(db) &&
               txindex_projection_ensure_schema(db);
    }
    int64_t removed = 0, rows = -1;
    bool found = false;
    bool ok = index_fold_delete_tail(db, false, cursor, anchor->height,
                                     &removed) &&
              txindex_projection_get_rows(db, &rows, &found) &&
              txindex_projection_set_cursor(db, anchor->height, anchor->digest);
    rows = found ? (rows > removed ? rows - removed : 0) : -1;
    if (ok && found)
        ok = txindex_projection_set_rows(db, rows);
    *rows_out = rows;
    return ok;
}

static bool tx_reconcile(sqlite3 *db, struct block_index *tip, int64_t cursor)
{
    struct index_fold_anchor anchor = { .height = -1 };
    enum index_fold_reorg action = index_fold_check(db, false, tip, cursor,
                                                   &anchor);
    if (action == INDEX_FOLD_CURRENT)
        return false;
    if (action == INDEX_FOLD_RETRY ||
        sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL) != SQLITE_OK)
        return true;

    int64_t rows = -1;
    bool ok = tx_reconcile_apply(db, action, cursor, &anchor, &rows);
    if (!ok || sqlite3_get_autocommit(db) ||
        sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK) {
        sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
        return true;
    }

    g_tx_census.active = false;
    atomic_store(&g_tx_rows, rows);
    atomic_store(&g_tx_cursor, anchor.height);
    pthread_mutex_lock(&g_tx_digest_lock);
    if (action == INDEX_FOLD_RESET) {
        atomic_fetch_add(&g_tx_resets, 1);
        g_tx_digest_hex[0] = '\0';
    } else {
        HexStr(anchor.digest, 32, false, g_tx_digest_hex,
               sizeof(g_tx_digest_hex));
    }
    pthread_mutex_unlock(&g_tx_digest_lock);
    return true;
}

/* Load the persisted fold digest. A projection that has folded nothing yet
 * chains on top of an all-zero seed digest. Returns 0 on success, -1 when
 * the digest row cannot be read. */
static int tx_load_fold_digest(sqlite3 *db, uint8_t digest[32])
{
    bool dfound = false;
    bool ok = txindex_projection_get_digest(db, digest, &dfound);
    if (ok && !dfound)
        memset(digest, 0, 32);
    return ok ? 0 : -1;
}

static void tx_note_absent_block(sqlite3 *db, const struct block_index *bi,
                                 int64_t h, struct tx_fold_state *fs)
{
    fs->blocked = true;
    fs->blocked_h = h;
    /* Name the floor: below the snapshot seed this is a structural
     * DEPENDENCY (bodies never downloaded), above it a transient gap. */
    index_fold_note_absent_body("txindex", "txindex", db, h);
    if (bi && bi->phashBlock)
        index_fold_note_absent_body_hash("txindex", h, bi->phashBlock->data);
}

/* Fold up to TXINDEX_BATCH_BLOCKS verified bodies above the cursor,
 * chaining each into the running digest. The block cap, not the wall clock,
 * is the commit boundary; elapsed time remains an observation. */
static struct tx_fold_state tx_fold_batch(struct block_index *tip, sqlite3 *db,
                                          const char *datadir, int64_t cursor,
                                          int64_t hstar, uint8_t digest[32])
{
    struct tx_fold_state fs = {
        .start_us = platform_time_monotonic_us(),
        .last_good = cursor,
        .blocked_h = -1,
        .folded = 0,
        .total_added = 0,
        .blocked = false,
    };
    if (hstar <= cursor)
        return fs;
    int64_t span = hstar - cursor;
    int count = span > TXINDEX_BATCH_BLOCKS
                    ? TXINDEX_BATCH_BLOCKS : (int)span;
    struct block_index *batch_bi[TXINDEX_BATCH_BLOCKS];
    index_fold_collect_batch(tip, cursor + 1, cursor + count, batch_bi);

    struct txindex_projection_writer writer = {0};
    struct index_fold_ckpt_writer ckpt = {0};
    if (!txindex_projection_writer_init(&writer, db) ||
        !index_fold_ckpt_writer_init(&ckpt, db, false)) {
        txindex_projection_writer_close(&writer);
        index_fold_ckpt_writer_close(&ckpt);
        fs.blocked = true;
        fs.blocked_h = cursor + 1;
        return fs;
    }

    disk_block_io_read_fd_cache_enter();
    for (int i = 0; i < count; i++) {
        int64_t h = cursor + 1 + i;
        struct block_index *bi = batch_bi[i];
        struct block blk;
        block_init(&blk);
        if (!bi || !bi->phashBlock || !index_fold_read_body(&blk, bi, h, datadir)) {
            block_free(&blk);
            tx_note_absent_block(db, bi, h, &fs);
            break;                          /* body absent — coverage floor */
        }
        /* The indexed hash, not the body header: genesis folds an empty
         * body (index_fold_read_body) whose header is blank. */
        struct uint256 bh = *bi->phashBlock;
        int added = 0;
        bool put_ok = txindex_projection_writer_put_block(&writer, &blk, (int)h,
                                                          bh.data, digest,
                                                          &added);
        block_free(&blk);
        if (!put_ok || !index_fold_ckpt_writer_save(&ckpt, bi, digest)) {
            fs.folded = 0;
            fs.blocked = true;
            fs.blocked_h = h;
            break;                          /* real DB error — surface + stop */
        }
        fs.total_added += added;
        fs.last_good = h;
        fs.folded++;
    }
    disk_block_io_read_fd_cache_exit();
    index_fold_ckpt_writer_close(&ckpt);
    txindex_projection_writer_close(&writer);
    return fs;
}

/* Persist the folded cursor and digest, then commit the batch. When nothing
 * folded, or the cursor write or the COMMIT fails, roll the whole batch
 * back. Returns 0 when committed, -1 when rolled back. */
static int tx_commit_fold(sqlite3 *db, const struct tx_fold_state *fs,
                          uint8_t digest[32], int64_t rows)
{
    bool ok = fs->folded > 0 && !sqlite3_get_autocommit(db) &&
              index_fold_trim(db, false, fs->last_good) &&
              txindex_projection_set_cursor(db, fs->last_good, digest) &&
              (rows < 0 || txindex_projection_set_rows(db, rows + fs->total_added)) &&
              sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_OK;
    if (!ok)
        sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
    return ok ? 0 : -1;
}

/* Publish the finished batch to the dumpstate snapshot: blocker state,
 * pacing stats and, on commit, the advanced cursor, lifetime counters and
 * the fold digest. Returns the batch's committed contribution. */
static int tx_publish_batch_outcome(bool commit, const struct tx_fold_state *fs,
                                    int64_t elapsed_us, uint8_t digest[32],
                                    int64_t rows)
{
    if (commit && !fs->blocked)
        index_fold_clear_seed_blocker("txindex");
    atomic_store(&g_tx_blocked, fs->blocked);
    atomic_store(&g_tx_blocked_height, fs->blocked ? fs->blocked_h : -1);
    atomic_store(&g_tx_last_batch_blocks, commit ? fs->folded : 0);
    atomic_store(&g_tx_last_batch_us, elapsed_us);
    if (commit) {
        atomic_store(&g_tx_cursor, fs->last_good);
        atomic_fetch_add(&g_tx_blocks_folded, fs->folded);
        if (rows >= 0)
            atomic_store(&g_tx_rows, rows + fs->total_added);
        else
            g_tx_census.folded += fs->total_added;
        char hex[65];
        HexStr(digest, 32, false, hex, sizeof(hex));
        pthread_mutex_lock(&g_tx_digest_lock);
        memcpy(g_tx_digest_hex, hex, sizeof(hex));
        pthread_mutex_unlock(&g_tx_digest_lock);
    }
    return commit ? fs->folded : 0;
}

static int64_t tx_finalized_height(void)
{
    int64_t hstar = atomic_load(&g_tx_hstar_override);
    return hstar >= 0 ? hstar : tip_finalize_stage_ready_cursor();
}

static const uint8_t *tx_active_block_hash(struct active_chain *chain, int64_t h)
{
    if (!chain || h < 0 || h > INT32_MAX)
        return NULL;
    const struct block_index *bi = active_chain_at(chain, (int)h);
    return (bi && bi->phashBlock) ? bi->phashBlock->data : NULL;
}

static int tx_do_batch(struct main_state *ms, const char *datadir, sqlite3 *db)
{
    if (tx_init_schema_once(db) != 0)
        return 0;

    int64_t cursor = -1;
    if (!txindex_projection_get_cursor(db, &cursor))
        return 0;
    int64_t hstar = tx_finalized_height();
    atomic_store(&g_tx_hstar, hstar);
    atomic_store(&g_tx_cursor, cursor);

    /* Unknown frontier (boot before tip_finalize binds, a re-anchor, or
     * shutdown): touch nothing. Reading that window as H* = 0 made the
     * deep-rewind net below drop the whole index and refold it from genesis,
     * a sustained progress.kv rewrite on the supervisor tick runner. */
    if (hstar < 0)
        return 0;

    struct block_index *tip = index_fold_tip(
        &ms->chain_active, cursor, hstar, TXINDEX_BATCH_BLOCKS);
    if (!tip || tx_reconcile(db, tip, cursor))
        return 0;
    if (index_fold_body_retry_blocked("txindex", cursor + 1,
                                      tx_active_block_hash(&ms->chain_active, cursor + 1)))
        return 0;
    int64_t rows = -1;
    bool rows_ok = tx_rows_refresh(db, cursor, &rows);
    atomic_store(&g_tx_rows, rows);
    if (!rows_ok)
        return 0;
    if (cursor >= hstar) {                  /* caught up to the finalized tip */
        atomic_store(&g_tx_blocked, false);
        atomic_store(&g_tx_last_batch_blocks, 0);
        index_fold_clear_seed_blocker("txindex");
        return 0;
    }

    /* Free-disk precheck: never start/continue the historical fold when disk
     * headroom is low — it raises a named txindex.disk_low blocker and yields,
     * so consensus writes keep their last bytes instead of the catalog filling
     * the disk. */
    if (!index_fold_disk_ok("txindex", "txindex", datadir))
        return 0;

    uint8_t digest[32];
    if (tx_load_fold_digest(db, digest) != 0)
        return 0;

    if (sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL) != SQLITE_OK) {
        LOG_WARN("txindex", "[txindex] BEGIN failed: %s", sqlite3_errmsg(db));
        return 0;
    }

    struct tx_fold_state fs = tx_fold_batch(tip, db, datadir, cursor, tip->nHeight,
                                            digest);
    bool commit = tx_commit_fold(db, &fs, digest, rows) == 0;
    int64_t elapsed = platform_time_monotonic_us() - fs.start_us;
    return tx_publish_batch_outcome(commit, &fs, elapsed, digest, rows);
}

int txindex_projection_service_tick_once(void)
{
    if (!txindex_projection_enabled())
        return 0;
    struct main_state *ms = app_runtime_main_state();
    if (ms && atomic_load(&g_tx_blocked)) {
        int64_t bh = atomic_load(&g_tx_blocked_height);
        if (index_fold_body_retry_blocked("txindex", bh,
                                          tx_active_block_hash(&ms->chain_active, bh)))
            return 0;
    }
    /* Fold on the projection handle + projection tx lock, so
     * this batch never serialises on the reducer drive's kernel tx lock. */
    sqlite3 *db = projection_store_db();
    if (!ms || !db)
        return 0;
    char datadir[1024];
    GetDataDir(true, datadir, sizeof(datadir));
    if (!datadir[0])
        return 0;

    /* Non-blocking: if another projection batch owns the store, skip this tick
     * and try again next period. Never blocks the supervisor thread; never
     * stalls the drive beyond one bounded batch we hold ourselves. */
    if (!projection_store_tx_trylock())
        return 0;
    int folded = tx_do_batch(ms, datadir, db);
    projection_store_tx_unlock();
    return folded;
}

static bool tx_location_is_active(int64_t height, const uint8_t block_hash[32])
{
    struct main_state *ms = app_runtime_main_state();
    if (!ms || height < 0 || height > INT32_MAX)
        return false;
    struct block_index *bi = active_chain_at(&ms->chain_active, (int)height);
    return bi && bi->nHeight == height && bi->phashBlock &&
           memcmp(bi->phashBlock->data, block_hash, 32) == 0;
}

enum txindex_read_status txindex_projection_read_locate(
    const uint8_t txid[32], int64_t *height_out, uint8_t block_hash_out[32],
    int64_t *tx_n_out, int64_t *cursor_out)
{
    if (cursor_out) *cursor_out = -1;
    if (!txid || !txindex_projection_enabled())
        return TXINDEX_READ_DISABLED;
    sqlite3 *db = projection_store_db();
    if (!db)
        return TXINDEX_READ_DISABLED;
    if (!projection_store_tx_trylock())
        return TXINDEX_READ_BUSY;
    int64_t cursor = -1, height = -1, tx_n = -1;
    uint8_t block_hash[32];
    (void)txindex_projection_get_cursor(db, &cursor);
    int r = txindex_projection_lookup(db, txid, &height, block_hash, &tx_n);
    projection_store_tx_unlock();
    if (cursor_out) *cursor_out = cursor;
    if (r < 0)
        return TXINDEX_READ_BUSY;           /* transient error — fail soft */
    if (r == 1 && !tx_location_is_active(height, block_hash))
        return TXINDEX_READ_BEHIND;
    if (r == 1) {
        if (height_out) *height_out = height;
        if (block_hash_out) memcpy(block_hash_out, block_hash, 32);
        if (tx_n_out) *tx_n_out = tx_n;
    }
    int64_t hstar = (int64_t)tip_finalize_stage_cursor();
    return txindex_projection_classify(r == 1, cursor, hstar);
}

/* ── supervisor child (chain domain, on_tick driven) ────────────────── */
static void tx_tick(struct liveness_contract *c)
{
    (void)c;
    (void)txindex_projection_service_tick_once();
    int64_t marker = atomic_fetch_add(&g_tx_ticks, 1) + 1;
    supervisor_progress(atomic_load(&g_tx_id), marker);
    supervisor_tick(atomic_load(&g_tx_id));
}

bool txindex_projection_service_register(void)
{
    if (!txindex_projection_enabled())
        return false; // raw-return-ok:opt-in-disabled-is-not-a-failure
    supervisor_domains_init();
    if (atomic_load(&g_tx_id) != SUPERVISOR_INVALID_ID)
        return true;                        /* idempotent */
    liveness_contract_init(&g_tx_contract, "chain.txindex");
    atomic_store(&g_tx_contract.period_secs, (int64_t)TXINDEX_TICK_SECONDS);
    atomic_store(&g_tx_contract.deadline_secs, (int64_t)0);
    atomic_store(&g_tx_contract.progress_max_quiet_us, (int64_t)0);
    g_tx_contract.on_tick = tx_tick;
    g_tx_contract.on_stall = NULL;
    supervisor_child_id id =
        supervisor_register_in_domain(g_chain_sup, &g_tx_contract);
    atomic_store(&g_tx_id, id);
    atomic_store(&g_tx_registered, id != SUPERVISOR_INVALID_ID);
    if (id == SUPERVISOR_INVALID_ID)
        LOG_WARN("txindex", "[txindex] Transaction search indexing could not start. "
                 "Restart Z23 to try again; if this continues, share this log with support.");
    return id != SUPERVISOR_INVALID_ID;
}

bool txindex_projection_service_registered(void)
{
    return atomic_load(&g_tx_registered);
}

/* ── dumpstate `txindex` ─────────────────────────────────────────────── */
static void tx_dump_status(struct json_value *out)
{
    int64_t cursor = atomic_load(&g_tx_cursor);
    int64_t hstar  = atomic_load(&g_tx_hstar);
    json_push_kv_int(out, "cursor", cursor);
    json_push_kv_int(out, "hstar", hstar);
    json_push_kv_int(out, "gap", (hstar > cursor) ? (hstar - cursor) : 0);
    json_push_kv_int(out, "rows", atomic_load(&g_tx_rows));
    json_push_kv_int(out, "blocks_folded_total",
                     atomic_load(&g_tx_blocks_folded));
    json_push_kv_int(out, "ticks", atomic_load(&g_tx_ticks));
    json_push_kv_int(out, "last_batch_blocks",
                     atomic_load(&g_tx_last_batch_blocks));
    json_push_kv_int(out, "last_batch_us", atomic_load(&g_tx_last_batch_us));
    json_push_kv_int(out, "resets", atomic_load(&g_tx_resets));
    json_push_kv_bool(out, "registered", atomic_load(&g_tx_registered));
    bool blocked = atomic_load(&g_tx_blocked);
    json_push_kv_bool(out, "coverage_blocked", blocked);
    if (blocked) {
        json_push_kv_int(out, "blocked_height",
                         atomic_load(&g_tx_blocked_height));
        json_push_kv_str(out, "blocked_reason", "body_absent");
    }
    pthread_mutex_lock(&g_tx_digest_lock);
    json_push_kv_str(out, "digest", g_tx_digest_hex[0] ? g_tx_digest_hex : "");
    pthread_mutex_unlock(&g_tx_digest_lock);
}

bool txindex_dump_state_json(struct json_value *out, const char *key)
{
    if (!out)
        return false;
    json_set_object(out);
    json_push_kv_bool(out, "enabled", txindex_projection_enabled());

    if (!key || !key[0]) {
        /* Bare status read: atomics only — NO disk touch (health-rollup sweep
         * runs this in a datadir-less process). */
        tx_dump_status(out);
        return true;
    }

    /* keyed query: "<64-hex txid>" */
    char hexbuf[80];
    snprintf(hexbuf, sizeof(hexbuf), "%s", key);
    if (strlen(hexbuf) != 64 || !IsHex(hexbuf)) {
        json_push_kv_str(out, "error", "key must be a 64-hex txid");
        return true;
    }
    uint8_t txid[32];
    if (ParseHex(hexbuf, txid, sizeof(txid)) != 32) {
        json_push_kv_str(out, "error", "txid parse failed");
        return true;
    }

    json_push_kv_str(out, "txid", hexbuf);

    /* The keyed lookup queries the DB directly (independent of the -txindex
     * flag): the projection tables may exist and be inspectable even on a boot
     * that isn't actively backfilling. Only a KEY engages disk; the bare status
     * path above stays side-effect-free. */
    sqlite3 *db = projection_store_db();
    if (!db) {
        json_push_kv_str(out, "error", "projection store not open");
        return true;
    }
    if (!projection_store_tx_trylock()) {
        json_push_kv_bool(out, "busy", true);
        return true;
    }
    int64_t cursor = -1;
    (void)txindex_projection_get_cursor(db, &cursor);
    int64_t height = -1, tx_n = -1;
    uint8_t block_hash[32];
    int r = txindex_projection_lookup(db, txid, &height, block_hash, &tx_n);
    projection_store_tx_unlock();

    json_push_kv_int(out, "cursor", cursor);
    if (r < 0) {
        json_push_kv_str(out, "error", "lookup failed");
        return true;
    }
    int64_t hstar = (int64_t)tip_finalize_stage_cursor();
    switch (txindex_projection_classify(r == 1, cursor, hstar)) {
    case TXINDEX_READ_FOUND: {
        char bhex[65];
        HexStr(block_hash, 32, false, bhex, sizeof(bhex));
        json_push_kv_bool(out, "found", true);
        json_push_kv_int(out, "height", height);
        json_push_kv_str(out, "block_hash", bhex);
        json_push_kv_int(out, "tx_n", tx_n);
        break;
    }
    case TXINDEX_READ_BEHIND: {
        char msg[64];
        snprintf(msg, sizeof(msg), "txindex behind: cursor=%lld",
                 (long long)cursor);
        json_push_kv_bool(out, "found", false);
        json_push_kv_str(out, "error", msg);
        break;
    }
    case TXINDEX_READ_ABSENT:
    default:
        json_push_kv_bool(out, "found", false);
        break;
    }
    return true;
}
