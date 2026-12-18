// one-result-type-ok:json-dump-bool — the sole non-zcl_result surfaces here
// are the CLAUDE.md-convention dump (address_index_dump_state_json, bool) and
// the boolean supervisor-registration latch; every fallible DB primitive lives
// in jobs/address_index.c. There is no orchestration result to propagate.

/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * address_index_service — supervised, bounded backfill for the address_index
 * projection. See services/address_index_service.h for the design contract.
 *
 * Crash-only / projection discipline: a firing DB error or a missing body
 * stops THIS batch and surfaces a coverage blocker in dumpstate; the process
 * and every other stage keep running. It never changes a validity predicate or
 * the primary derivation — it only folds verified persisted bodies (<= H*) into
 * a rebuildable secondary index. */

#include "services/address_index_service.h"

#include "config/runtime.h"
#include "encoding/utilstrencodings.h"
#include "jobs/address_index.h"
#include "jobs/tip_finalize_stage.h"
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
static _Atomic bool    g_ai_registered      = false;
static _Atomic bool    g_ai_schema_ready    = false;
static _Atomic int64_t g_ai_cursor          = -1;
static _Atomic int64_t g_ai_hstar           = -1;
static _Atomic int64_t g_ai_rows            = -1;  /* -1 until known */
static _Atomic int64_t g_ai_blocks_folded   = 0;   /* lifetime */
static _Atomic int64_t g_ai_ticks           = 0;
static _Atomic int64_t g_ai_last_batch_blocks = 0;
static _Atomic int64_t g_ai_last_batch_us   = 0;
static _Atomic int64_t g_ai_resets          = 0;
static _Atomic bool    g_ai_blocked         = false;
static _Atomic int64_t g_ai_blocked_height  = -1;

static pthread_mutex_t g_ai_digest_lock = PTHREAD_MUTEX_INITIALIZER;
static char g_ai_digest_hex[65];

static struct liveness_contract g_ai_contract;
static _Atomic supervisor_child_id g_ai_id = SUPERVISOR_INVALID_ID;
static _Atomic int64_t g_ai_hstar_override = -1;   /* test-only; -1 = none */

void address_index_service_set_hstar_for_test(int64_t hstar)
{
    atomic_store(&g_ai_hstar_override, hstar);
}

/* The fold frontier H*: the tip_finalize cursor, or the height a test pinned.
 * -1 while the stage is unbound or still hydrating its durable cursor: an
 * unknown frontier, never a real H* of 0. */
static int64_t ai_finalized_height(void)
{
    int64_t o = atomic_load(&g_ai_hstar_override);
    return o >= 0 ? o : tip_finalize_stage_ready_cursor();
}

/* Census of a store folded before the row count was persisted. Touched only
 * under the projection tx lock, by the one fold caller. */
static struct {
    bool    active;
    int64_t folded;             /* rows folded above the floor since begin */
    struct address_index_census scan;
} g_ai_census;

/* Census is bounded by rows and wall time. Fold commits instead use the full
 * block cap, keeping shared B-tree pages in one transaction. */
static void ai_census_advance(sqlite3 *db, int64_t cursor, int64_t *rows)
{
    if (!g_ai_census.active) {
        address_index_census_begin(&g_ai_census.scan, cursor);
        g_ai_census.folded = 0;
        g_ai_census.active = true;
    }
    int64_t deadline = platform_time_monotonic_us() + ADDRESS_INDEX_BATCH_US;
    bool done = address_index_census_step(db, &g_ai_census.scan,
                                          ADDRESS_INDEX_CENSUS_ROWS,
                                          deadline) &&
                g_ai_census.scan.done;
    int64_t total = g_ai_census.scan.counted + g_ai_census.folded;
    if (done && address_index_set_rows(db, total)) {
        g_ai_census.active = false;
        *rows = total;
    }
}

/* The "rows" gauge reads the persisted count: O(1) on every tick, boot
 * included. A store without one is counted once by the census; *rows stays
 * -1 until that completes. False only on a real SQLite error: the tick then
 * skips its fold, so the persisted count never misses a batch. */
static bool ai_rows_refresh(sqlite3 *db, int64_t cursor, int64_t *rows)
{
    bool found = false;
    bool ok = address_index_get_rows(db, rows, &found);
    if (ok && found)
        g_ai_census.active = false;
    else if (ok)
        ai_census_advance(db, cursor, rows);
    return ok;
}

static bool ai_begin_reconcile(sqlite3 *db, const char *datadir,
                               enum index_fold_reorg action)
{
    if (action == INDEX_FOLD_RETRY)
        return false;
    if (action == INDEX_FOLD_REWIND &&
        (!index_fold_disk_ok("address_index", "address_index", datadir) ||
         !address_index_ensure_rewind_indexes(db)))
        return false;
    return sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL) == SQLITE_OK;
}

static bool ai_reconcile(sqlite3 *db, const char *datadir,
                         struct block_index *tip, int64_t cursor)
{
    struct index_fold_anchor anchor = { .height = -1 };
    enum index_fold_reorg action = index_fold_check(db, true, tip, cursor,
                                                   &anchor);
    if (action == INDEX_FOLD_CURRENT)
        return false;
    if (!ai_begin_reconcile(db, datadir, action))
        return true;

    int64_t rows = 0;
    bool ok;
    if (action == INDEX_FOLD_RESET) {
        ok = address_index_drop(db) && address_index_ensure_schema(db);
    } else {
        int64_t removed = 0;
        bool found = false;
        ok = index_fold_delete_tail(db, true, cursor, anchor.height, &removed) &&
             address_index_get_rows(db, &rows, &found) &&
             address_index_set_cursor(db, anchor.height, anchor.digest);
        rows = found ? (rows > removed ? rows - removed : 0) : -1;
        if (ok && found)
            ok = address_index_set_rows(db, rows);
    }
    if (!ok || sqlite3_get_autocommit(db) ||
        sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK) {
        sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
        return true;
    }
    g_ai_census.active = false;
    atomic_store(&g_ai_rows, rows);
    atomic_store(&g_ai_cursor, anchor.height);
    pthread_mutex_lock(&g_ai_digest_lock);
    if (action == INDEX_FOLD_RESET) {
        atomic_fetch_add(&g_ai_resets, 1);
        g_ai_digest_hex[0] = '\0';
    } else {
        HexStr(anchor.digest, 32, false, g_ai_digest_hex,
               sizeof(g_ai_digest_hex));
    }
    pthread_mutex_unlock(&g_ai_digest_lock);
    return true;
}

static void ai_note_absent_block(sqlite3 *db, const struct block_index *bi,
                                 int64_t h, bool *blocked, int64_t *blocked_h)
{
    *blocked = true;
    *blocked_h = h;
    /* Name the floor: below the snapshot seed this is a structural
     * DEPENDENCY (bodies never downloaded), above it a transient gap. */
    index_fold_note_absent_body("address_index", "address_index", db, h);
    if (bi && bi->phashBlock)
        index_fold_note_absent_body_hash("address_index", h,
                                         bi->phashBlock->data);
}

static bool ai_fold_pending_blocks(struct block_index *tip, const char *datadir,
                                   sqlite3 *db, int64_t cursor, int64_t hstar,
                                   uint8_t digest[32], int *folded,
                                   int *total_added, bool *blocked,
                                   int64_t *blocked_h, int64_t *last_good)
{
    if (hstar <= cursor)
        return true;
    int64_t span = hstar - cursor;
    int count = span > ADDRESS_INDEX_BATCH_BLOCKS
                    ? ADDRESS_INDEX_BATCH_BLOCKS : (int)span;
    struct block_index *batch_bi[ADDRESS_INDEX_BATCH_BLOCKS];
    index_fold_collect_batch(tip, cursor + 1, cursor + count, batch_bi);

    struct address_index_writer writer = {0};
    struct index_fold_ckpt_writer ckpt = {0};
    if (!address_index_writer_init(&writer, db) ||
        !index_fold_ckpt_writer_init(&ckpt, db, true)) {
        address_index_writer_close(&writer);
        index_fold_ckpt_writer_close(&ckpt);
        *blocked = true;
        *blocked_h = cursor + 1;
        return false;
    }

    bool clean = true;
    disk_block_io_read_fd_cache_enter();
    for (int i = 0; i < count; i++) {
        int64_t h = cursor + 1 + i;
        struct block_index *bi = batch_bi[i];
        struct block blk;
        block_init(&blk);
        if (!bi || !bi->phashBlock || !index_fold_read_body(&blk, bi, h, datadir)) {
            block_free(&blk);
            ai_note_absent_block(db, bi, h, blocked, blocked_h);
            break;                          /* body absent — coverage floor */
        }
        int added = 0;
        bool put_ok = address_index_writer_put_block(&writer, &blk, (int)h,
                                                     digest, &added);
        block_free(&blk);
        if (!put_ok || !index_fold_ckpt_writer_save(&ckpt, bi, digest)) {
            *blocked = true;
            *blocked_h = h;
            clean = false;                  /* Abort even earlier blocks. */
            break;
        }
        *total_added += added;
        *last_good = h;
        (*folded)++;
    }
    disk_block_io_read_fd_cache_exit();
    index_fold_ckpt_writer_close(&ckpt);
    address_index_writer_close(&writer);
    return clean;
}

/* `rows` is the persisted count before this batch, -1 while it is unknown.
 * SQLite answers some errors (FULL, IOERR, NOMEM, BUSY) by rolling back the
 * whole batch. The handle is then in autocommit mode, where a cursor or count
 * write would commit alone and claim rows that are gone. */
static bool ai_try_commit_fold(sqlite3 *db, int folded, int64_t last_good,
                               uint8_t digest[32], int64_t rows,
                               int total_added)
{
    bool commit = false;
    if (folded > 0 && !sqlite3_get_autocommit(db) &&
        address_index_set_cursor(db, last_good, digest) &&
        index_fold_trim(db, true, last_good) &&
        (rows < 0 || address_index_set_rows(db, rows + total_added)) &&
        sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_OK) {
        commit = true;
    }
    if (!commit)
        sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
    return commit;
}

static void ai_publish_batch_stats(bool commit, int folded, bool blocked,
                                   int64_t blocked_h, int64_t elapsed)
{
    if (commit && !blocked)
        index_fold_clear_seed_blocker("address_index");
    atomic_store(&g_ai_blocked, blocked);
    atomic_store(&g_ai_blocked_height, blocked ? blocked_h : -1);
    atomic_store(&g_ai_last_batch_blocks, commit ? folded : 0);
    atomic_store(&g_ai_last_batch_us, elapsed);
}

static void ai_publish_fold_result(int64_t last_good, int folded,
                                   int64_t rows, int total_added,
                                   uint8_t digest[32])
{
    atomic_store(&g_ai_cursor, last_good);
    atomic_fetch_add(&g_ai_blocks_folded, folded);
    if (rows >= 0)
        atomic_store(&g_ai_rows, rows + total_added);
    else
        g_ai_census.folded += total_added;
    char hex[65];
    HexStr(digest, 32, false, hex, sizeof(hex));
    pthread_mutex_lock(&g_ai_digest_lock);
    memcpy(g_ai_digest_hex, hex, sizeof(hex));
    pthread_mutex_unlock(&g_ai_digest_lock);
}

/* ── one bounded fold batch (tx lock held by caller) ────────────────── */
static int ai_fold_from(sqlite3 *db, const char *datadir, struct block_index *tip,
                        int64_t cursor, int64_t rows)
{
    /* Free-disk precheck: never start/continue the historical fold when disk
     * headroom is low — it raises a named address_index.disk_low blocker and
     * yields, so consensus writes keep their last bytes instead of the catalog
     * filling the disk. */
    if (!index_fold_disk_ok("address_index", "address_index", datadir))
        return 0;

    uint8_t digest[32];
    bool dfound = false;
    if (!address_index_get_digest(db, digest, &dfound))
        return 0;
    if (!dfound)
        memset(digest, 0, 32);

    if (sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL) != SQLITE_OK) {
        LOG_WARN("address_index", "[address_index] BEGIN failed: %s",
                 sqlite3_errmsg(db));
        return 0;
    }

    int64_t start_us = platform_time_monotonic_us();
    int folded = 0, total_added = 0;
    bool blocked = false;
    int64_t blocked_h = -1, last_good = cursor;

    bool clean = ai_fold_pending_blocks(tip, datadir, db, cursor,
                                        tip->nHeight, digest, &folded,
                                        &total_added, &blocked, &blocked_h,
                                        &last_good);

    bool commit = ai_try_commit_fold(db, clean ? folded : 0, last_good,
                                     digest, rows,
                                     total_added);

    int64_t elapsed = platform_time_monotonic_us() - start_us;
    ai_publish_batch_stats(commit, folded, blocked, blocked_h, elapsed);
    if (commit)
        ai_publish_fold_result(last_good, folded, rows, total_added, digest);
    return commit ? folded : 0;
}

static int ai_do_batch(struct main_state *ms, const char *datadir, sqlite3 *db)
{
    if (!atomic_load(&g_ai_schema_ready)) {
        if (!address_index_ensure_schema(db))
            return 0;
        atomic_store(&g_ai_schema_ready, true);
    }

    int64_t cursor = -1;
    if (!address_index_get_cursor(db, &cursor))
        return 0;
    int64_t hstar = ai_finalized_height();
    atomic_store(&g_ai_hstar, hstar);
    atomic_store(&g_ai_cursor, cursor);

    /* Unknown frontier (boot before tip_finalize binds, a re-anchor, or
     * shutdown): touch nothing. Reading that window as H* = 0 made the
     * deep-rewind net below drop the whole index and refold it from genesis,
     * a sustained progress.kv rewrite on the supervisor tick runner. */
    if (hstar < 0)
        return 0;

    struct block_index *tip = index_fold_tip(
        &ms->chain_active, cursor, hstar, ADDRESS_INDEX_BATCH_BLOCKS);
    if (!tip || ai_reconcile(db, datadir, tip, cursor))
        return 0;
    const struct block_index *next_bi =
        (cursor + 1 >= 0 && cursor + 1 <= INT32_MAX)
            ? active_chain_at(&ms->chain_active, (int)(cursor + 1))
            : NULL;
    const uint8_t *next_hash =
        (next_bi && next_bi->phashBlock) ? next_bi->phashBlock->data : NULL;
    if (index_fold_body_retry_blocked("address_index", cursor + 1, next_hash))
        return 0;
    int64_t rows = -1;
    bool rows_ok = ai_rows_refresh(db, cursor, &rows);
    atomic_store(&g_ai_rows, rows);
    if (!rows_ok)
        return 0;
    if (cursor >= hstar) {                 /* caught up to the finalized tip */
        atomic_store(&g_ai_blocked, false);
        atomic_store(&g_ai_last_batch_blocks, 0);
        index_fold_clear_seed_blocker("address_index");
        return 0;
    }

    return ai_fold_from(db, datadir, tip, cursor, rows);
}

int address_index_service_tick_once(void)
{
    if (!address_index_enabled())
        return 0;
    struct main_state *ms = app_runtime_main_state();
    if (ms && atomic_load(&g_ai_blocked)) {
        int64_t bh = atomic_load(&g_ai_blocked_height);
        const struct block_index *bi =
            (bh >= 0 && bh <= INT32_MAX)
                ? active_chain_at(&ms->chain_active, (int)bh)
                : NULL;
        const uint8_t *hdata = (bi && bi->phashBlock) ? bi->phashBlock->data : NULL;
        if (index_fold_body_retry_blocked("address_index", bh, hdata))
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
    int folded = ai_do_batch(ms, datadir, db);
    projection_store_tx_unlock();
    return folded;
}

/* ── supervisor child (chain domain, on_tick driven) ────────────────── */
static void ai_tick(struct liveness_contract *c)
{
    (void)c;
    (void)address_index_service_tick_once();
    int64_t marker = atomic_fetch_add(&g_ai_ticks, 1) + 1;
    supervisor_progress(atomic_load(&g_ai_id), marker);
    supervisor_tick(atomic_load(&g_ai_id));
}

bool address_index_service_register(void)
{
    if (!address_index_enabled())
        return false; // raw-return-ok:opt-in-disabled-is-not-a-failure
    supervisor_domains_init();
    if (atomic_load(&g_ai_id) != SUPERVISOR_INVALID_ID)
        return true;                        /* idempotent */
    liveness_contract_init(&g_ai_contract, "chain.address_index");
    atomic_store(&g_ai_contract.period_secs, (int64_t)ADDRESS_INDEX_TICK_SECONDS);
    atomic_store(&g_ai_contract.deadline_secs, (int64_t)0);
    atomic_store(&g_ai_contract.progress_max_quiet_us, (int64_t)0);
    g_ai_contract.on_tick = ai_tick;
    g_ai_contract.on_stall = NULL;
    supervisor_child_id id =
        supervisor_register_in_domain(g_chain_sup, &g_ai_contract);
    atomic_store(&g_ai_id, id);
    atomic_store(&g_ai_registered, id != SUPERVISOR_INVALID_ID);
    if (id == SUPERVISOR_INVALID_ID)
        LOG_WARN("address_index", "[address_index] Could not register the address index with the service monitor. Address indexing cannot run; check earlier service-monitor errors.");
    return id != SUPERVISOR_INVALID_ID;
}

bool address_index_service_registered(void)
{
    return atomic_load(&g_ai_registered);
}

/* ── dumpstate `address_index` ──────────────────────────────────────── */
static void ai_dump_status(struct json_value *out)
{
    int64_t cursor = atomic_load(&g_ai_cursor);
    int64_t hstar  = atomic_load(&g_ai_hstar);
    json_push_kv_int(out, "cursor", cursor);
    json_push_kv_int(out, "hstar", hstar);
    json_push_kv_int(out, "gap", (hstar > cursor) ? (hstar - cursor) : 0);
    json_push_kv_int(out, "rows", atomic_load(&g_ai_rows));
    json_push_kv_int(out, "blocks_folded_total",
                     atomic_load(&g_ai_blocks_folded));
    json_push_kv_int(out, "ticks", atomic_load(&g_ai_ticks));
    json_push_kv_int(out, "last_batch_blocks",
                     atomic_load(&g_ai_last_batch_blocks));
    json_push_kv_int(out, "last_batch_us", atomic_load(&g_ai_last_batch_us));
    json_push_kv_int(out, "resets", atomic_load(&g_ai_resets));
    json_push_kv_bool(out, "registered", atomic_load(&g_ai_registered));
    bool blocked = atomic_load(&g_ai_blocked);
    json_push_kv_bool(out, "coverage_blocked", blocked);
    if (blocked) {
        json_push_kv_int(out, "blocked_height",
                         atomic_load(&g_ai_blocked_height));
        json_push_kv_str(out, "blocked_reason", "body_absent");
    }
    pthread_mutex_lock(&g_ai_digest_lock);
    json_push_kv_str(out, "digest",
                     g_ai_digest_hex[0] ? g_ai_digest_hex : "");
    pthread_mutex_unlock(&g_ai_digest_lock);
}

bool address_index_dump_state_json(struct json_value *out, const char *key)
{
    if (!out)
        return false;
    json_set_object(out);
    json_push_kv_bool(out, "enabled", address_index_enabled());

    if (!key || !key[0]) {
        ai_dump_status(out);
        return true;
    }

    /* keyed query: "<64-hex scripthash>[:<from_height>]" */
    char hexbuf[80];
    int64_t from_height = 0;
    snprintf(hexbuf, sizeof(hexbuf), "%s", key);
    char *colon = strchr(hexbuf, ':');
    if (colon) {
        *colon = '\0';
        from_height = strtoll(colon + 1, NULL, 10);
        if (from_height < 0)
            from_height = 0;
    }
    if (strlen(hexbuf) != 64 || !IsHex(hexbuf)) {
        json_push_kv_str(out, "error",
                         "key must be a 64-hex scripthash [:from_height]");
        return true;
    }
    uint8_t sh[32];
    if (ParseHex(hexbuf, sh, sizeof(sh)) != 32) {
        json_push_kv_str(out, "error", "scripthash parse failed");
        return true;
    }

    json_push_kv_str(out, "scripthash", hexbuf);
    json_push_kv_int(out, "from_height", from_height);

    sqlite3 *db = projection_store_db();
    if (!db) {
        json_push_kv_str(out, "error", "projection store not open");
        return true;
    }
    if (!projection_store_tx_trylock()) {
        json_push_kv_bool(out, "busy", true);
        return true;
    }
    struct json_value arr;
    json_init(&arr);
    json_set_array(&arr);
    int64_t balance = 0;
    int n = address_index_query_appearances(db, sh, from_height,
                                            ADDRESS_INDEX_QUERY_MAX_ROWS,
                                            &arr, &balance);
    projection_store_tx_unlock();

    if (n < 0) {
        json_push_kv_str(out, "error", "query failed");
        json_free(&arr);
        return true;
    }
    json_push_kv(out, "appearances", &arr);
    json_push_kv_int(out, "count", n);
    json_push_kv_int(out, "balance", balance);
    if (n == ADDRESS_INDEX_QUERY_MAX_ROWS)
        json_push_kv_bool(out, "truncated", true);
    json_free(&arr);
    return true;
}
