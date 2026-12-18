/* Unit tests for the txindex transaction-location projection — the rebuildable
 * catalog that answers "where does transaction T live" (height, block hash,
 * index-in-block) without a full-chain scan, so a getrawtransaction-class
 * lookup can jump straight to the block. Mirrors test_address_index.c. */

#include "test/test_core.h"

#include "core/uint256.h"
#include "config/runtime.h"
#include "encoding/utilstrencodings.h"
#include "jobs/address_index.h"
#include "jobs/reducer_frontier.h"
#include "jobs/tip_finalize_stage.h"
#include "jobs/txindex_projection.h"
#include "json/json.h"
#include "platform/time_compat.h"
#include "primitives/block.h"
#include "primitives/transaction.h"
#include "services/address_index_service.h"
#include "services/index_fold_guard.h"
#include "services/txindex_projection_service.h"
#include "storage/disk_block_io.h"
#include "storage/progress_store.h"
#include "storage/projection_store.h"
#include "util/blocker.h"
#include "util/safe_alloc.h"
#include "util/util.h"
#include "validation/main_state.h"

#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TI_CHECK(name, expr) do {                                     \
    if (expr) { printf("  txindex: %s... OK\n", (name)); }            \
    else { printf("  txindex: %s... FAIL\n", (name)); failures++; }   \
} while (0)

/* Set tx->hash to a deterministic 32-byte value from `tag`. */
static void ti_set_txid(struct transaction *tx, uint8_t tag)
{
    memset(tx->hash.data, 0, 32);
    tx->hash.data[0] = tag;
    tx->hash.data[31] = 0xAB;
}

/* Compound pass/fail conditions for the TI_CHECKs below — extracted verbatim
 * so the printing and failure counting stay in the test function itself. */

/* -txindex=0: registration is a clean no-op (nothing registered). */
static bool ti_service_register_is_noop(void)
{
    return !txindex_projection_service_register() &&
           !txindex_projection_service_registered();
}

/* Read the projection cursor and compare it against `expect`. */
static bool ti_cursor_reads_as(sqlite3 *db, int64_t expect)
{
    int64_t c = -1;
    return txindex_projection_get_cursor(db, &c) && c == expect;
}

/* A located transaction sits at exactly (want_height, want_tx_n). */
static bool ti_location_is(int64_t height, int64_t tx_n, int64_t want_height,
                           int64_t want_tx_n)
{
    return height == want_height && tx_n == want_tx_n;
}

/* A located tx is at (want_height, want_tx_n) in want_block_hash. */
static bool ti_location_with_hash_is(int64_t height, int64_t tx_n,
                                     const uint8_t *block_hash,
                                     int64_t want_height, int64_t want_tx_n,
                                     const uint8_t *want_block_hash)
{
    return height == want_height && tx_n == want_tx_n &&
           memcmp(block_hash, want_block_hash, 32) == 0;
}

/* A lookup miss returns 0 and resets (height, tx_n) to the -1 sentinels. */
static bool ti_lookup_miss_resets_location(sqlite3 *db, uint8_t *txid)
{
    int64_t h = 7, n = 7; uint8_t bh[32];
    return txindex_projection_lookup(db, txid, &h, bh, &n) == 0 &&
           h == -1 && n == -1;
}

/* The persisted cursor digest reads back byte-identical to `expect`. */
static bool ti_digest_round_trips(sqlite3 *db, const uint8_t *expect)
{
    uint8_t dg[32]; bool found = false;
    return txindex_projection_get_digest(db, dg, &found) && found &&
           memcmp(dg, expect, 32) == 0;
}

/* The dump error is the soft "txindex behind" message. */
static bool ti_error_is_txindex_behind(const char *err)
{
    return err && strncmp(err, "txindex behind: cursor=", 23) == 0;
}

/* Dumping a malformed key reports an error instead of crashing. */
static bool ti_dump_bad_key_errors(struct json_value *out)
{
    return txindex_dump_state_json(out, "not-a-txid") &&
           json_get(out, "error") != NULL;
}

/* txindex.disk_low is raised as a RESOURCE blocker. */
static bool ti_disk_low_blocker_is_resource(void)
{
    return blocker_exists("txindex.disk_low") &&
           blocker_class_for("txindex.disk_low") == BLOCKER_RESOURCE;
}

/* Disk headroom recovered: disk_ok passes and disk_low is cleared. */
static bool ti_disk_ok_and_disk_low_cleared(char *dir)
{
    return index_fold_disk_ok("txindex", "txindex", dir) &&
           !blocker_exists("txindex.disk_low");
}

/* txindex.below_snapshot_seed is raised as a DEPENDENCY blocker. */
static bool ti_below_seed_blocker_is_dependency(void)
{
    return blocker_exists("txindex.below_snapshot_seed") &&
           blocker_class_for("txindex.below_snapshot_seed") ==
           BLOCKER_DEPENDENCY;
}

int test_txindex_projection(void);

/* No tip_finalize stage binds in this process: an unknown frontier, never
 * H* = 0. Repeated ticks against a cursor past that 0 must not run the
 * deep-rewind drop (which refolds the whole index from genesis) and must
 * write nothing to progress.kv. */
static int ti_check_unknown_hstar_inert(sqlite3 *db, const char *dir)
{
    int failures = 0;
    struct main_state ms;
    struct app_runtime_context runtime;
    memset(&runtime, 0, sizeof(runtime));
    main_state_init(&ms);
    runtime.main_state = &ms;
    uint8_t digest[32] = {0};
    bool up = SetDataDir(dir) && txindex_projection_set_cursor(db, 5, digest);
    app_runtime_set_current(&runtime);
    int64_t rows = txindex_projection_row_count(db);
    sqlite3_int64 changes = sqlite3_total_changes64(db);
    int folded = 0;
    for (int i = 0; i < 16; i++)
        folded += txindex_projection_service_tick_once();
    TI_CHECK("unknown H*: runtime up, no tip_finalize stage bound",
             up && tip_finalize_stage_ready_cursor() == -1);
    TI_CHECK("unknown H*: repeated ticks fold nothing", folded == 0);
    TI_CHECK("unknown H*: cursor 5 kept, no deep-rewind drop",
             ti_cursor_reads_as(db, 5) &&
             txindex_projection_row_count(db) == rows);
    TI_CHECK("unknown H*: zero progress.kv changes",
             sqlite3_total_changes64(db) == changes);
    app_runtime_set_current(NULL);
    (void)SetDataDir(NULL);
    main_state_free(&ms);
    return failures;
}

static int64_t ti_status_int(bool addresses, const char *key)
{
    struct json_value out;
    json_init(&out);
    bool ok = addresses ? address_index_dump_state_json(&out, NULL)
                        : txindex_dump_state_json(&out, NULL);
    int64_t value = ok ? json_get_int(json_get(&out, key)) : INT64_MIN;
    json_free(&out);
    return value;
}

static bool ti_sql_int(sqlite3 *db, const char *sql, int64_t *out)
{
    sqlite3_stmt *st = NULL;
    bool ok = sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK;
    if (ok && sqlite3_step(st) == SQLITE_ROW)
        *out = sqlite3_column_int64(st, 0);
    else
        ok = false;
    sqlite3_finalize(st);
    return ok;
}

static long ti_file_bytes(const char *path)
{
    FILE *fp = fopen(path, "rb");
    if (!fp) return -1;
    long n = fseek(fp, 0, SEEK_END) == 0 ? ftell(fp) : -1;
    fclose(fp);
    return n;
}

static int ti_check_write_amp(sqlite3 *db, const char *dir)
{
    int failures = 0;
    long wal[2] = {0};
    char path[1024];
    snprintf(path, sizeof(path), "%s/progress.kv-wal", dir);
    for (int mode = 0; mode < 2; mode++) {
        int batch = mode == 0 ? 1 : 128;
        TI_CHECK("write-amp schema", txindex_projection_drop(db) &&
                 txindex_projection_ensure_schema(db));
        sqlite3_wal_checkpoint_v2(db, NULL, SQLITE_CHECKPOINT_TRUNCATE, NULL, NULL);
        for (int h = 0; h < 256; h++) {
            if (h % batch == 0)
                sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL);
            struct block b;
            block_init(&b);
            b.num_vtx = 1;
            b.vtx = zcl_calloc(1, sizeof(struct transaction), "amp_tx");
            transaction_init(&b.vtx[0]);
            ti_set_txid(&b.vtx[0], (uint8_t)h);
            b.vtx[0].hash.data[1] = (uint8_t)(h >> 8);
            uint8_t bh[32] = {0}, digest[32] = {0};
            bh[0] = (uint8_t)h;
            int added = 0;
            txindex_projection_put_block(db, &b, h, bh, digest, &added);
            block_free(&b);
            if (h % batch == batch - 1)
                sqlite3_exec(db, "COMMIT", NULL, NULL, NULL);
        }
        TI_CHECK("write-amp rows", txindex_projection_row_count(db) == 256);
        wal[mode] = ti_file_bytes(path);
    }
    printf("  txindex: WRITE_AMP per_block_wal=%ld batch_128_wal=%ld\n",
           wal[0], wal[1]);
    TI_CHECK("128-block commits cut WAL page amplification by over 4x",
             wal[1] > 0 && wal[0] > wal[1] * 4);
    return failures;
}

struct ti_sql_census {
    int count_calls;
    int fullscan_steps;
    int sorts;
};

static int ti_census_auth(void *ctx, int action, const char *a, const char *b,
                          const char *c, const char *d)
{
    (void)a; (void)c; (void)d;
    struct ti_sql_census *sc = ctx;
    if (action == SQLITE_FUNCTION && b && strcmp(b, "count") == 0)
        sc->count_calls++;
    return SQLITE_OK;
}

static int ti_census_trace(unsigned type, void *ctx, void *p, void *x)
{
    (void)x;
    if (type != SQLITE_TRACE_PROFILE || !p)
        return 0;
    struct ti_sql_census *sc = ctx;
    sqlite3_stmt *st = p;
    sc->fullscan_steps += sqlite3_stmt_status(st, SQLITE_STMTSTATUS_FULLSCAN_STEP, 0);
    sc->sorts += sqlite3_stmt_status(st, SQLITE_STMTSTATUS_SORT, 0);
    return 0;
}

static bool ti_sql_clean(const struct ti_sql_census *sc)
{
    return sc->count_calls == 0 && sc->fullscan_steps == 0 && sc->sorts == 0;
}

static int ti_tick_audited(sqlite3 *db, struct ti_sql_census *sc)
{
    memset(sc, 0, sizeof(*sc));
    sqlite3_set_authorizer(db, ti_census_auth, sc);
    sqlite3_trace_v2(db, SQLITE_TRACE_PROFILE, ti_census_trace, sc);
    int folded = txindex_projection_service_tick_once();
    sqlite3_trace_v2(db, 0, NULL, NULL);
    sqlite3_set_authorizer(db, NULL, NULL);
    return folded;
}

static bool ti_rows_exact(sqlite3 *db, int64_t want)
{
    int64_t persisted = -2;
    bool found = false;
    return ti_status_int(false, "rows") == want &&
           txindex_projection_get_rows(db, &persisted, &found) &&
           found && persisted == want &&
           txindex_projection_row_count(db) == want;
}

static bool ti_write_n_tx_block(const char *datadir, int h, int ntx,
                                int salt, const struct uint256 *prev,
                                struct block_index *bi, struct uint256 *hash)
{
    unsigned char magic[4] = {0x24, 0xe9, 0x27, 0x64};
    struct block b;
    block_init(&b);
    b.header.nVersion = 4;
    b.header.nBits = 0x2000ffff;
    b.header.nTime = (uint32_t)(1700000000 + salt * 1000 + h);
    b.num_vtx = (size_t)ntx;
    b.vtx = zcl_calloc((size_t)ntx, sizeof(struct transaction), "rg_tx");
    for (int i = 0; i < ntx; i++) {
        transaction_init(&b.vtx[i]);
        b.vtx[i].num_vout = 1;
        b.vtx[i].vout = zcl_calloc(1, sizeof(struct tx_out), "rg_out");
        b.vtx[i].vout[0].value = (int64_t)salt * 10000 + h * 100 + i + 1;
    }
    if (prev) b.header.hashPrevBlock = *prev;
    struct disk_block_pos pos = {.nFile = -1, .nPos = 0};
    bool ok = write_block_to_disk(&b, &pos, datadir, magic);
    block_header_get_hash(&b.header, hash);
    block_free(&b);
    block_index_init(bi);
    bi->nHeight = h;
    bi->nStatus |= BLOCK_HAVE_DATA;
    bi->phashBlock = hash;
    block_index_disk_pos_store(bi, pos.nFile, pos.nPos);
    return ok;
}

static bool ti_seed_legacy_rows(sqlite3 *db, int count)
{
    if (!txindex_projection_drop(db) || !txindex_projection_ensure_schema(db))
        return false;
    if (sqlite3_exec(db, "BEGIN", NULL, NULL, NULL) != SQLITE_OK)
        return false;
    sqlite3_stmt *st = NULL;
    bool ok = sqlite3_prepare_v2(db,
        "INSERT INTO txindex(txid,height,block_hash,tx_n) "
        "VALUES(?,0,zeroblob(32),0)", -1, &st, NULL) == SQLITE_OK;
    for (int i = 1; ok && i <= count; i++) {
        uint8_t txid[32] = {0};
        txid[28] = (uint8_t)((unsigned)i >> 24);
        txid[29] = (uint8_t)((unsigned)i >> 16);
        txid[30] = (uint8_t)((unsigned)i >> 8);
        txid[31] = (uint8_t)i;
        sqlite3_reset(st);
        sqlite3_bind_blob(st, 1, txid, 32, SQLITE_STATIC);
        ok = sqlite3_step(st) == SQLITE_DONE;
    }
    sqlite3_finalize(st);
    uint8_t zero[32] = {0};
    ok = ok && txindex_projection_set_cursor(db, 0, zero);
    return ok && sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_OK;
}

static int ti_check_rows_primitives(sqlite3 *db)
{
    int failures = 0;
    TI_CHECK("rows prim: clean schema",
             txindex_projection_drop(db) && txindex_projection_ensure_schema(db));
    int64_t rows = 99;
    bool found = true;
    TI_CHECK("rows prim: absent before first write",
             txindex_projection_get_rows(db, &rows, &found) && !found && rows == -1);
    TI_CHECK("rows prim: set/get 42",
             txindex_projection_set_rows(db, 42) &&
             txindex_projection_get_rows(db, &rows, &found) && found && rows == 42);
    TI_CHECK("rows prim: set/get 0",
             txindex_projection_set_rows(db, 0) &&
             txindex_projection_get_rows(db, &rows, &found) && found && rows == 0);
    TI_CHECK("rows prim: seed 3 rows (2 <= floor=1, 1 > floor)",
             sqlite3_exec(db,
                 "INSERT INTO txindex VALUES(zeroblob(32),0,zeroblob(32),0),"
                 "(x'0000000000000000000000000000000000000000000000000000000000000001',1,zeroblob(32),0),"
                 "(x'0000000000000000000000000000000000000000000000000000000000000002',2,zeroblob(32),0)",
                 NULL, NULL, NULL) == SQLITE_OK);
    struct txindex_projection_census c;
    txindex_projection_census_begin(&c, 1);
    int64_t far_future = platform_time_monotonic_us() + 60LL * 1000000LL;
    TI_CHECK("rows prim: census step 1 scans 2 rows and is not done",
             txindex_projection_census_step(db, &c, 2, far_future) && !c.done &&
             c.counted == 2);
    TI_CHECK("rows prim: census step 2 finishes and ignores height > floor",
             txindex_projection_census_step(db, &c, 2, far_future) && c.done &&
             c.counted == 2);
    return failures;
}

static int ti_check_legacy_census(sqlite3 *db)
{
    int failures = 0;
    const int legacy = 2 * TXINDEX_CENSUS_ROWS + 123;
    TI_CHECK("legacy census: seed legacy rows without 'rows' key",
             ti_seed_legacy_rows(db, legacy));
    txindex_projection_service_set_hstar_for_test(1);
    struct ti_sql_census sc;
    int folded1 = ti_tick_audited(db, &sc);
    TI_CHECK("legacy census: tick 1 has zero COUNT(*)/fullscan/sort",
             ti_sql_clean(&sc));
    TI_CHECK("legacy census: tick 1 folds h=1 concurrently with rows=-1",
             folded1 == 1 && ti_status_int(false, "rows") == -1);
    int ticks = 1;
    bool all_clean = true;
    while (ti_status_int(false, "rows") < 0 && ticks < 16) {
        (void)ti_tick_audited(db, &sc);
        all_clean = all_clean && ti_sql_clean(&sc);
        ticks++;
    }
    const int64_t want = (int64_t)legacy + 2;
    TI_CHECK("legacy census: completes cleanly across >= 3 bounded ticks",
             all_clean && ticks >= 3 && ti_rows_exact(db, want));
    int folded_idle = ti_tick_audited(db, &sc);
    TI_CHECK("legacy census: caught-up tick is O(1) and clean",
             folded_idle == 0 && ti_sql_clean(&sc) && ti_rows_exact(db, want));
    return failures;
}

static int ti_check_rewind_clamp_and_legacy(sqlite3 *db, struct main_state *ms,
                                            struct block_index *orig2,
                                            struct block_index *alt2)
{
    int failures = 0;
    struct ti_sql_census sc;
    /* Clamp at 0 on underflow + legacy rewind without 'rows' key. */
    TI_CHECK("rewind clamp: force persisted rows=0 and replace h=2",
             txindex_projection_set_rows(db, 0) &&
             active_chain_install_tip_slot(&ms->chain_active, orig2));
    (void)ti_tick_audited(db, &sc);
    TI_CHECK("rewind clamp: clamps at 0 instead of negative",
             sc.count_calls == 0 && sc.sorts == 0 &&
             ti_status_int(false, "rows") == 0);
    (void)ti_tick_audited(db, &sc); /* refolds orig2 */
    TI_CHECK("legacy rewind: delete 'rows' key and replace h=2",
             sqlite3_exec(db, "DELETE FROM txindex_state WHERE k='rows'",
                          NULL, NULL, NULL) == SQLITE_OK &&
             active_chain_install_tip_slot(&ms->chain_active, alt2));
    (void)ti_tick_audited(db, &sc);
    TI_CHECK("legacy rewind: marks rows=-1 until census converges",
             sc.count_calls == 0 && sc.sorts == 0 &&
             ti_status_int(false, "rows") == -1);
    (void)ti_tick_audited(db, &sc);
    TI_CHECK("legacy rewind: next tick refolds and converges exact count",
             ti_sql_clean(&sc) && ti_rows_exact(db, 8));
    return failures;
}

static int ti_check_reset_rows(sqlite3 *db)
{
    int failures = 0;
    uint8_t zero[32] = {0};
    int64_t resets0 = ti_status_int(false, "resets");
    txindex_projection_service_set_hstar_for_test(0);
    TI_CHECK("reset rows: force unprovable cursor=2",
             txindex_projection_set_cursor(db, 2, zero));
    struct ti_sql_census sc;
    (void)ti_tick_audited(db, &sc);
    int64_t cur = -2;
    TI_CHECK("reset rows: reset zeroes rows and cursor",
             sc.count_calls == 0 &&
             ti_status_int(false, "resets") == resets0 + 1 &&
             ti_status_int(false, "rows") == 0 &&
             txindex_projection_row_count(db) == 0 &&
             txindex_projection_get_cursor(db, &cur) && cur == -1);
    int f0 = ti_tick_audited(db, &sc);
    TI_CHECK("reset rows: refold genesis yields exact 3 rows",
             f0 == 1 && ti_sql_clean(&sc) && ti_rows_exact(db, 3));
    txindex_projection_service_set_hstar_for_test(2);
    int f12 = ti_tick_audited(db, &sc);
    TI_CHECK("reset rows: fold h=1..2 yields exact 7 rows",
             f12 == 2 && ti_sql_clean(&sc) && ti_rows_exact(db, 7));
    return failures;
}

static int ti_check_rewind_rows(sqlite3 *db, struct main_state *ms,
                                const char *dir,
                                struct block_index chain[3],
                                struct uint256 hashes[3])
{
    int failures = 0;
    struct ti_sql_census sc;
    int64_t cur = -2;
    /* Replace height 2 with 3-tx block -> rewind (7-2=5) then refold (5+3=8). */
    struct block_index alt2;
    struct uint256 alt_h2;
    TI_CHECK("rewind rows: write replacement h=2 (3 txs)",
             ti_write_n_tx_block(dir, 2, 3, 20, &hashes[1], &alt2, &alt_h2));
    alt2.pprev = &chain[1];
    TI_CHECK("rewind rows: install replacement tip",
             active_chain_install_tip_slot(&ms->chain_active, &alt2));
    int64_t resets1 = ti_status_int(false, "resets");
    (void)ti_tick_audited(db, &sc);
    TI_CHECK("rewind rows: rewind decrements rows to 5 without reset",
             sc.count_calls == 0 && sc.sorts == 0 &&
             ti_status_int(false, "resets") == resets1 &&
             txindex_projection_get_cursor(db, &cur) && cur == 1 &&
             ti_rows_exact(db, 5));
    int f2 = ti_tick_audited(db, &sc);
    TI_CHECK("rewind rows: refold yields exact 8 rows",
             f2 == 1 && ti_sql_clean(&sc) && ti_rows_exact(db, 8));
    failures += ti_check_rewind_clamp_and_legacy(db, ms, &chain[2], &alt2);
    return failures;
}

static int ti_check_row_gauge(sqlite3 *db, const char *dir)
{
    int failures = ti_check_rows_primitives(db);
    struct main_state ms;
    struct app_runtime_context runtime = {0};
    struct block_index chain[3];
    struct uint256 hashes[3];
    main_state_init(&ms);
    runtime.main_state = &ms;
    app_runtime_set_current(&runtime);
    SetDataDir(dir);
    index_fold_set_min_free_for_test(0);

    bool built = ti_write_n_tx_block(dir, 0, 3, 1, NULL, &chain[0], &hashes[0]) &&
                 ti_write_n_tx_block(dir, 1, 2, 2, &hashes[0], &chain[1], &hashes[1]) &&
                 ti_write_n_tx_block(dir, 2, 2, 3, &hashes[1], &chain[2], &hashes[2]);
    chain[1].pprev = &chain[0];
    chain[2].pprev = &chain[1];
    built = built &&
            active_chain_install_tip_slot(&ms.chain_active, &chain[0]) &&
            active_chain_install_tip_slot(&ms.chain_active, &chain[1]) &&
            active_chain_install_tip_slot(&ms.chain_active, &chain[2]);
    TI_CHECK("row_gauge: 3-block fixture chain built", built);
    if (built) {
        failures += ti_check_legacy_census(db);
        failures += ti_check_reset_rows(db);
        failures += ti_check_rewind_rows(db, &ms, dir, chain, hashes);
    }

    txindex_projection_service_set_hstar_for_test(-1);
    index_fold_set_min_free_for_test(-1);
    app_runtime_set_current(NULL);
    SetDataDir(NULL);
    main_state_free(&ms);
    return failures;
}

static int ti_check_stale_read(sqlite3 *db, const struct block *blk,
                               const uint8_t block_hash[32],
                               const uint8_t digest[32])
{
    int failures = 0;
    struct main_state ms;
    struct app_runtime_context runtime = {0};
    struct block_index chain[101];
    struct uint256 hashes[101];
    main_state_init(&ms);
    runtime.main_state = &ms;
    bool installed = true;
    for (int h = 0; h <= 100; h++) {
        memset(&hashes[h], 0, sizeof(hashes[h]));
        hashes[h].data[0] = (uint8_t)(h + 1);
        block_index_init(&chain[h]);
        chain[h].nHeight = h;
        chain[h].phashBlock = &hashes[h];
        chain[h].pprev = h ? &chain[h - 1] : NULL;
        if (!active_chain_install_tip_slot(&ms.chain_active, &chain[h]))
            installed = false;
    }
    memcpy(hashes[100].data, block_hash, 32);
    app_runtime_set_current(&runtime);
    uint8_t fold_digest[32] = {0};
    int added = 0;
    TI_CHECK("stale read fixture", installed && txindex_projection_drop(db) &&
             txindex_projection_ensure_schema(db) &&
             txindex_projection_put_block(db, blk, 100, block_hash,
                                          fold_digest, &added) &&
             txindex_projection_set_cursor(db, 101, digest));
    int64_t height = -1, tx_n = -1, cursor = -1;
    uint8_t located[32];
    TI_CHECK("active read_locate returns FOUND",
             txindex_projection_read_locate(blk->vtx[0].hash.data, &height,
                 located, &tx_n, &cursor) == TXINDEX_READ_FOUND &&
             ti_location_with_hash_is(height, tx_n, located, 100, 0, block_hash));
    hashes[100].data[0] ^= 0xff;
    height = 7;
    tx_n = 7;
    memset(located, 0x55, sizeof(located));
    TI_CHECK("reorg-stale read_locate fails soft instead of serving a location",
             txindex_projection_read_locate(blk->vtx[0].hash.data, &height,
                 located, &tx_n, &cursor) == TXINDEX_READ_BEHIND);
    TI_CHECK("stale read_locate leaves location outputs untouched",
             height == 7 && tx_n == 7 && located[0] == 0x55 &&
             located[31] == 0x55 && cursor == 101);
    app_runtime_set_current(NULL);
    main_state_free(&ms);
    return failures;
}

#define TI_CHAIN_TIP 128
#define TI_BLOCK_TXS 16
#define TI_PROFILE_DELAY_US 400

static bool ti_install_chain(struct main_state *ms, const char *datadir,
                             struct block_index chain[TI_CHAIN_TIP + 1],
                             struct uint256 hashes[TI_CHAIN_TIP + 1])
{
    unsigned char magic[4] = {0x24, 0xe9, 0x27, 0x64};
    for (int h = 0; h <= TI_CHAIN_TIP; h++) {
        struct block b;
        block_init(&b);
        b.header.nVersion = 4;
        b.header.nBits = 0x2000ffff;
        b.num_vtx = TI_BLOCK_TXS;
        b.vtx = zcl_calloc(TI_BLOCK_TXS, sizeof(struct transaction), "batch_tx");
        for (int ti = 0; ti < TI_BLOCK_TXS; ti++) {
            transaction_init(&b.vtx[ti]);
            ti_set_txid(&b.vtx[ti], (uint8_t)ti);
            b.vtx[ti].num_vout = 1;
            b.vtx[ti].vout = zcl_calloc(1, sizeof(struct tx_out), "batch_out");
            b.vtx[ti].vout[0].value = h * TI_BLOCK_TXS + ti + 1;
        }
        if (h) b.header.hashPrevBlock = hashes[h - 1];
        struct disk_block_pos pos = {.nFile = -1, .nPos = 0};
        bool ok = write_block_to_disk(&b, &pos, datadir, magic);
        block_header_get_hash(&b.header, &hashes[h]);
        block_free(&b);
        block_index_init(&chain[h]);
        chain[h].nHeight = h;
        chain[h].nStatus |= BLOCK_HAVE_DATA;
        chain[h].phashBlock = &hashes[h];
        chain[h].pprev = h ? &chain[h - 1] : NULL;
        block_index_disk_pos_store(&chain[h], pos.nFile, pos.nPos);
        if (!ok || !active_chain_install_tip_slot(&ms->chain_active, &chain[h]))
            return false;
    }
    return true;
}

static int ti_fold_delay(unsigned type, void *ctx, void *p, void *x)
{
    (void)ctx; (void)p; (void)x;
    if (type == SQLITE_TRACE_PROFILE) {
        int64_t end = platform_time_monotonic_us() + TI_PROFILE_DELAY_US;
        while (platform_time_monotonic_us() < end) { }
    }
    return 0;
}

static bool ti_fold_both_to(sqlite3 *db, int64_t height)
{
    for (int i = 0; i < 4; i++) {
        (void)address_index_service_tick_once();
        (void)txindex_projection_service_tick_once();
        int64_t ai = -1, tx = -1;
        if (address_index_get_cursor(db, &ai) &&
            txindex_projection_get_cursor(db, &tx) && ai == height && tx == height)
            return true;
    }
    return false;
}

static int ti_count_sql(void *ctx, int action, const char *a, const char *b,
                        const char *c, const char *d)
{
    (void)action; (void)a; (void)b; (void)c; (void)d;
    (*(int *)ctx)++;
    return SQLITE_OK;
}

static int ti_check_reorg_bypass(sqlite3 *db,
                                 struct block_index chain[TI_CHAIN_TIP + 1],
                                 const struct uint256 *orig_hash)
{
    int failures = 0;
    int64_t ai = -1, tx = -1;
    chain[1].phashBlock = orig_hash;
    chain[1].nStatus |= BLOCK_HAVE_DATA;
    int reorg_folded = address_index_service_tick_once();
    reorg_folded += txindex_projection_service_tick_once();
    TI_CHECK("reorg at blocked height bypasses 60s hold immediately",
             reorg_folded > 0 &&
             address_index_get_cursor(db, &ai) &&
             txindex_projection_get_cursor(db, &tx) && ai == 2 && tx == 2);
    return failures;
}

static int ti_check_missing_backoff(sqlite3 *db,
                                    struct block_index chain[TI_CHAIN_TIP + 1])
{
    int failures = 0;
    TI_CHECK("missing-body schemas", address_index_drop(db) &&
             address_index_ensure_schema(db) && txindex_projection_drop(db) &&
             txindex_projection_ensure_schema(db));
    const struct uint256 *orig_hash = chain[1].phashBlock;
    struct uint256 alt_hash = *orig_hash;
    alt_hash.data[0] ^= 0xff;
    chain[1].phashBlock = &alt_hash;
    chain[1].nStatus &= ~BLOCK_HAVE_DATA;
    setenv("ZCL_BODY_HISTORY_BACKFILL_MODE", "off", 1);
    index_fold_absent_retry_reset_for_test();
    address_index_service_set_hstar_for_test(2);
    txindex_projection_service_set_hstar_for_test(2);
    int first = address_index_service_tick_once();
    first += txindex_projection_service_tick_once();
    uint64_t probes = index_fold_body_read_probes_for_test();
    sqlite3_int64 changes = sqlite3_total_changes64(db);
    int folded = 0, sql_calls = 0;
    sqlite3_set_authorizer(db, ti_count_sql, &sql_calls);
    for (int i = 0; i < 16; i++) {
        folded += address_index_service_tick_once();
        folded += txindex_projection_service_tick_once();
    }
    sqlite3_set_authorizer(db, NULL, NULL);
    int64_t ai = -1, tx = -1;
    TI_CHECK("missing bodies commit only the readable prefix", first == 2 &&
             address_index_get_cursor(db, &ai) &&
             txindex_projection_get_cursor(db, &tx) && ai == 0 && tx == 0);
    TI_CHECK("backfill-off ticks make no SQL, body probes, or writes",
             folded == 0 && sql_calls == 0 &&
             index_fold_body_read_probes_for_test() == probes &&
             sqlite3_total_changes64(db) == changes);
    /* A reorg replacing the absent block at height 1 must bypass the 60s hold
     * immediately without resetting the timer. */
    failures += ti_check_reorg_bypass(db, chain, orig_hash);
    unsetenv("ZCL_BODY_HISTORY_BACKFILL_MODE");
    index_fold_absent_retry_reset_for_test();
    return failures;
}

static int ti_check_deep_reset(sqlite3 *db, struct main_state *ms)
{
    int failures = 0;
    TI_CHECK("deep-reset schemas", address_index_drop(db) &&
             address_index_ensure_schema(db) && txindex_projection_drop(db) &&
             txindex_projection_ensure_schema(db));
    address_index_service_set_hstar_for_test(TI_CHAIN_TIP);
    txindex_projection_service_set_hstar_for_test(TI_CHAIN_TIP);
    TI_CHECK("deep-reset original chain folds", ti_fold_both_to(db, TI_CHAIN_TIP));
    int64_t ai_resets = ti_status_int(true, "resets");
    int64_t tx_resets = ti_status_int(false, "resets");
    struct block_index replacement[TI_CHAIN_TIP + 1];
    struct uint256 hashes[TI_CHAIN_TIP + 1];
    bool installed = true;
    for (int h = 0; h <= TI_CHAIN_TIP; h++) {
        memset(&hashes[h], 0xd5, sizeof(hashes[h]));
        hashes[h].data[0] = (uint8_t)h;
        block_index_init(&replacement[h]);
        replacement[h].nHeight = h;
        replacement[h].phashBlock = &hashes[h];
        replacement[h].pprev = h ? &replacement[h - 1] : NULL;
        if (!active_chain_install_tip_slot(&ms->chain_active, &replacement[h]))
            installed = false;
    }
    TI_CHECK("deep-reset replacement chain installs", installed);
    (void)address_index_service_tick_once();
    (void)txindex_projection_service_tick_once();
    int64_t ai = -2, tx = -2;
    TI_CHECK("over-128 reorg resets the address cursor",
             address_index_get_cursor(db, &ai) && ai == -1);
    TI_CHECK("over-128 reorg resets the txindex cursor",
             txindex_projection_get_cursor(db, &tx) && tx == -1);
    TI_CHECK("over-128 reset removes all projection rows",
             address_index_row_count(db) == 0 && txindex_projection_row_count(db) == 0);
    TI_CHECK("over-128 reset is counted once per projection",
             ti_status_int(true, "resets") == ai_resets + 1 &&
             ti_status_int(false, "resets") == tx_resets + 1);
    return failures;
}

struct ti_prep_budget {
    int ai_ins;
    int ai_upd;
    int ai_ckpt;
    int tx_ins;
    int tx_ckpt;
};

static int ti_count_batch_prepares(void *ctx, int action, const char *a,
                                   const char *b, const char *c, const char *d)
{
    (void)b; (void)c; (void)d;
    struct ti_prep_budget *obs = ctx;
    if (!a)
        return SQLITE_OK;
    if (action == SQLITE_INSERT && strcmp(a, "address_index") == 0)
        obs->ai_ins++;
    else if (action == SQLITE_UPDATE && strcmp(a, "address_index") == 0 &&
             b && strcmp(b, "spent_height") == 0)
        obs->ai_upd++;
    else if (action == SQLITE_INSERT && strcmp(a, "address_index_checkpoints") == 0)
        obs->ai_ckpt++;
    else if (action == SQLITE_INSERT && strcmp(a, "txindex") == 0)
        obs->tx_ins++;
    else if (action == SQLITE_INSERT && strcmp(a, "txindex_checkpoints") == 0)
        obs->tx_ckpt++;
    return SQLITE_OK;
}

static int ti_check_collect_batch(struct block_index chain[TI_CHAIN_TIP + 1])
{
    int failures = 0;
    struct block_index *full[TI_CHAIN_TIP];
    index_fold_collect_batch(&chain[TI_CHAIN_TIP], 0, TI_CHAIN_TIP - 1, full);
    bool full_ok = true;
    for (int h = 0; h < TI_CHAIN_TIP; h++) {
        if (full[h] != &chain[h])
            full_ok = false;
    }
    TI_CHECK("collect_batch fills 0..127 via single pprev walk", full_ok);

    struct block_index *tail[8];
    index_fold_collect_batch(&chain[TI_CHAIN_TIP], TI_CHAIN_TIP - 3,
                             TI_CHAIN_TIP + 4, tail);
    TI_CHECK("collect_batch clamps at tip and NULLs heights above tip",
             tail[0] == &chain[TI_CHAIN_TIP - 3] &&
             tail[3] == &chain[TI_CHAIN_TIP] &&
             tail[4] == NULL && tail[7] == NULL);

    struct block_index *above[2] = { &chain[0], &chain[1] };
    index_fold_collect_batch(&chain[TI_CHAIN_TIP], TI_CHAIN_TIP + 1,
                             TI_CHAIN_TIP + 2, above);
    TI_CHECK("collect_batch NULLs entire output when start_h > tip",
             above[0] == NULL && above[1] == NULL);
    return failures;
}

static int ti_check_writer_duplicate_parity(sqlite3 *db,
                                            const struct uint256 *bh)
{
    int failures = 0;
    struct block b;
    block_init(&b);
    b.header.nVersion = 4;
    b.header.nBits = 0x2000ffff;
    b.num_vtx = 1;
    b.vtx = zcl_calloc(1, sizeof(struct transaction), "dup_tx");
    transaction_init(&b.vtx[0]);
    ti_set_txid(&b.vtx[0], 0x77);
    b.vtx[0].num_vout = 2;
    b.vtx[0].vout = zcl_calloc(2, sizeof(struct tx_out), "dup_out");
    b.vtx[0].vout[0].value = 100;
    b.vtx[0].vout[1].value = 200;

    TI_CHECK("writer parity: clean schemas",
             address_index_drop(db) && address_index_ensure_schema(db) &&
             txindex_projection_drop(db) && txindex_projection_ensure_schema(db));
    uint8_t d_single_ai[32] = {0}, d_batch_ai[32] = {0};
    uint8_t d_single_tx[32] = {0}, d_batch_tx[32] = {0};
    int a1 = -1, a2 = -1, t1 = -1, t2 = -1;
    TI_CHECK("writer parity: single put_block",
             address_index_put_block(db, &b, 5, d_single_ai, &a1) && a1 == 2 &&
             txindex_projection_put_block(db, &b, 5, bh->data, d_single_tx, &t1) &&
             t1 == 1);
    struct address_index_writer aiw;
    struct txindex_projection_writer txw;
    TI_CHECK("writer parity: init batch writers",
             address_index_writer_init(&aiw, db) &&
             txindex_projection_writer_init(&txw, db));
    /* Re-putting the same block at height 5 exercises lazy own-row check and
     * must preserve exact row count and digest without dangling read locks. */
    TI_CHECK("writer parity: batched refold matches single digest and count",
             address_index_writer_put_block(&aiw, &b, 5, d_batch_ai, &a2) &&
             a2 == 2 && memcmp(d_batch_ai, d_single_ai, 32) == 0 &&
             txindex_projection_writer_put_block(&txw, &b, 5, bh->data,
                                                 d_batch_tx, &t2) &&
             t2 == 0 && memcmp(d_batch_tx, d_single_tx, 32) == 0);
    address_index_writer_close(&aiw);
    txindex_projection_writer_close(&txw);
    block_free(&b);
    return failures;
}

static int ti_check_batch_prepare_budget(sqlite3 *db,
                                         struct block_index chain[TI_CHAIN_TIP + 1])
{
    int failures = 0;
    failures += ti_check_collect_batch(chain);
    failures += ti_check_writer_duplicate_parity(db, chain[0].phashBlock);
    TI_CHECK("batch budget: clean schemas",
             address_index_drop(db) && address_index_ensure_schema(db) &&
             txindex_projection_drop(db) && txindex_projection_ensure_schema(db));
    address_index_service_set_hstar_for_test(TI_CHAIN_TIP);
    txindex_projection_service_set_hstar_for_test(TI_CHAIN_TIP);

    struct ti_prep_budget obs = {0};
    sqlite3_set_authorizer(db, ti_count_batch_prepares, &obs);
    int ai_folded = address_index_service_tick_once();
    int tx_folded = txindex_projection_service_tick_once();
    sqlite3_set_authorizer(db, NULL, NULL);

    TI_CHECK("batch budget: both projections fold full 128-block batch",
             ai_folded == ADDRESS_INDEX_BATCH_BLOCKS &&
             tx_folded == TXINDEX_BATCH_BLOCKS);
    TI_CHECK("batch budget: address_index prepares once per batch (1/1/1, not 128x)",
             obs.ai_ins == 1 && obs.ai_upd == 1 && obs.ai_ckpt == 1);
    TI_CHECK("batch budget: txindex prepares once per batch (1/1, not 128x)",
             obs.tx_ins == 1 && obs.tx_ckpt == 1);
    return failures;
}

static int ti_check_full_batch(sqlite3 *db, const char *dir)
{
    int failures = 0;
    struct main_state ms;
    struct app_runtime_context runtime = {0};
    struct block_index chain[TI_CHAIN_TIP + 1];
    struct uint256 hashes[TI_CHAIN_TIP + 1];
    main_state_init(&ms);
    runtime.main_state = &ms;
    bool up = SetDataDir(dir);
    char netdir[1024];
    GetDataDir(true, netdir, sizeof(netdir));
    app_runtime_set_current(&runtime);
    index_fold_set_min_free_for_test(0);
    TI_CHECK("full-batch datadir", up);
    TI_CHECK("full-batch chain", ti_install_chain(&ms, netdir, chain, hashes));
    TI_CHECK("full-batch schema", txindex_projection_drop(db) &&
             txindex_projection_ensure_schema(db));
    txindex_projection_service_set_hstar_for_test(TI_CHAIN_TIP);
    sqlite3_trace_v2(db, SQLITE_TRACE_PROFILE, ti_fold_delay, NULL);
    int folded = txindex_projection_service_tick_once();
    sqlite3_trace_v2(db, 0, NULL, NULL);
    TI_CHECK("soft wall clock does not fragment the 128-block commit",
             folded == TI_CHAIN_TIP);
    TI_CHECK("full batch commits every row",
             txindex_projection_row_count(db) == TI_CHAIN_TIP * TI_BLOCK_TXS);
    failures += ti_check_batch_prepare_budget(db, chain);
    failures += ti_check_missing_backoff(db, chain);
    failures += ti_check_deep_reset(db, &ms);
    address_index_service_set_hstar_for_test(-1);
    txindex_projection_service_set_hstar_for_test(-1);
    app_runtime_set_current(NULL);
    index_fold_set_min_free_for_test(-1);
    (void)SetDataDir(NULL);
    main_state_free(&ms);
    return failures;
}

static int ti_check_overwritten_spend(sqlite3 *db)
{
    int failures = 0;
    TI_CHECK("undo schema", address_index_ensure_schema(db));
    TI_CHECK("overwritten spend fixture", sqlite3_exec(db,
        "DELETE FROM address_index;"
        "INSERT INTO address_index(scripthash,txid,vout,height,value,script_type) "
        "VALUES(x'aa',x'bb',0,100,1,0);"
        "UPDATE address_index SET spent_height=101,spent_by_txid=x'cc';"
        "UPDATE address_index SET spent_height=102,spent_by_txid=x'dd';",
        NULL, NULL, NULL) == SQLITE_OK);
    int64_t n = 0;
    TI_CHECK("overwritten spend saves the first spend",
             ti_sql_int(db, "SELECT count(*) FROM address_index_spend_undo "
                 "WHERE old_height=101 AND old_txid=x'cc'", &n) && n == 1);
    int64_t removed = 0;
    TI_CHECK("overwritten-spend rewind succeeds",
             index_fold_delete_tail(db, true, 102, 101, &removed));
    TI_CHECK("overwritten-spend rewind restores the first spender",
             ti_sql_int(db, "SELECT count(*) FROM address_index WHERE "
                 "spent_height=101 AND spent_by_txid=x'cc'", &n) && n == 1);
    TI_CHECK("overwritten-spend rewind consumes undo",
             ti_sql_int(db, "SELECT count(*) FROM address_index_spend_undo", &n) &&
             n == 0);
    return failures;
}

int test_txindex_projection(void)
{
    int failures = 0;
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "txindex_projection", "main");

    TI_CHECK("progress_store opens", progress_store_open(dir));
    /* Wave A2 split: the txindex fold + keyed dumper query / read_locate run on
     * the projection handle. Open it (same physical file) so the dump/lookup
     * assertions observe the rows the raw primitives commit. */
    TI_CHECK("projection_store opens", projection_store_open(dir));
    /* A4/A3 physical split: txindex is a projection table written and read
     * through the projection handle (progress.kv), a DIFFERENT file from the
     * consensus.db kernel. Fold + dump on that handle so they see the same rows. */
    sqlite3 *db = projection_store_db();
    TI_CHECK("db handle", db != NULL);

    /* OMNISCIENCE default: with no -txindex arg the projection service is ON so
     * a plain boot builds the tx-location catalog. */
    {
        const char *noargs[] = { "test" };
        ParseParameters(1, noargs);
        txindex_projection_enabled_reset_for_test();
        TI_CHECK("enabled by default (omniscience)",
                 txindex_projection_enabled());
    }
    /* Off-switch: -txindex=0 fully disables; registration + a service tick are
     * clean no-ops that write no projection rows. */
    {
        const char *offargs[] = { "test", "-txindex=0" };
        ParseParameters(2, offargs);
        txindex_projection_enabled_reset_for_test();
        TI_CHECK("-txindex=0 disables", !txindex_projection_enabled());
        TI_CHECK("register no-op when disabled",
                 ti_service_register_is_noop());
        TI_CHECK("tick no-op when disabled",
                 txindex_projection_service_tick_once() == 0);
        uint8_t any[32]; memset(any, 0x11, 32);
        int64_t h = 0, n = 0, c = 0; uint8_t bh[32];
        TI_CHECK("read_locate DISABLED when off",
                 txindex_projection_read_locate(any, &h, bh, &n, &c) ==
                 TXINDEX_READ_DISABLED);
    }
    /* Restore default-on (arg cleared) for the rest of the test. */
    {
        const char *noargs[] = { "test" };
        ParseParameters(1, noargs);
        txindex_projection_enabled_reset_for_test();
    }

    /* Cursor read before schema exists is a clean cursor=-1 (not an error). */
    {
        TI_CHECK("cursor before schema -> -1", ti_cursor_reads_as(db, -1));
    }

    TI_CHECK("ensure_schema", txindex_projection_ensure_schema(db));
    TI_CHECK("ensure_schema idempotent", txindex_projection_ensure_schema(db));

    /* ── fixture chain ────────────────────────────────────────────── */
    /* block 100: coinbase(CB) + tx(P);  block 101: tx(S). Only the txid and
     * count matter to the projection — vin/vout are untouched. */
    struct block blk100; block_init(&blk100);
    blk100.num_vtx = 2;
    blk100.vtx = zcl_calloc(2, sizeof(struct transaction), "b100");
    transaction_init(&blk100.vtx[0]);
    transaction_init(&blk100.vtx[1]);
    ti_set_txid(&blk100.vtx[0], 0xC0); /* coinbase */
    ti_set_txid(&blk100.vtx[1], 0x50); /* P */

    struct block blk101; block_init(&blk101);
    blk101.num_vtx = 1;
    blk101.vtx = zcl_calloc(1, sizeof(struct transaction), "b101");
    transaction_init(&blk101.vtx[0]);
    ti_set_txid(&blk101.vtx[0], 0x51); /* S */

    uint8_t bh100[32]; memset(bh100, 0, 32); bh100[0] = 0xB1; bh100[31] = 0x64;
    uint8_t bh101[32]; memset(bh101, 0, 32); bh101[0] = 0xB1; bh101[31] = 0x65;

    /* Fold ascending, maintaining the running digest. */
    uint8_t digest[32]; memset(digest, 0, 32);
    int added100 = 0, added101 = 0;
    TI_CHECK("put block 100",
             txindex_projection_put_block(db, &blk100, 100, bh100, digest,
                                          &added100));
    TI_CHECK("block 100 added 2 rows", added100 == 2);
    uint8_t digest_after_100[32]; memcpy(digest_after_100, digest, 32);
    TI_CHECK("digest advanced after block 100",
             memcmp(digest_after_100, (uint8_t[32]){0}, 32) != 0);
    TI_CHECK("put block 101",
             txindex_projection_put_block(db, &blk101, 101, bh101, digest,
                                          &added101));
    TI_CHECK("block 101 added 1 row", added101 == 1);
    TI_CHECK("digest advanced after block 101",
             memcmp(digest, digest_after_100, 32) != 0);
    uint8_t digest_full[32]; memcpy(digest_full, digest, 32);

    /* ── lookups hit with exact location ─────────────────────────── */
    {
        int64_t h = -1, n = -1; uint8_t gotbh[32];
        TI_CHECK("lookup CB -> found",
                 txindex_projection_lookup(db, blk100.vtx[0].hash.data,
                                           &h, gotbh, &n) == 1);
        TI_CHECK("CB: height 100 tx_n 0", ti_location_is(h, n, 100, 0));
        TI_CHECK("CB: block_hash matches", memcmp(gotbh, bh100, 32) == 0);
    }
    {
        int64_t h = -1, n = -1; uint8_t gotbh[32];
        TI_CHECK("lookup P -> found",
                 txindex_projection_lookup(db, blk100.vtx[1].hash.data,
                                           &h, gotbh, &n) == 1);
        TI_CHECK("P: height 100 tx_n 1", ti_location_is(h, n, 100, 1));
    }
    {
        int64_t h = -1, n = -1; uint8_t gotbh[32];
        TI_CHECK("lookup S -> found",
                 txindex_projection_lookup(db, blk101.vtx[0].hash.data,
                                           &h, gotbh, &n) == 1);
        TI_CHECK("S: height 101 tx_n 0 block_hash bh101",
                 ti_location_with_hash_is(h, n, gotbh, 101, 0, bh101));
    }
    {
        uint8_t absent[32]; memset(absent, 0xEE, 32);
        TI_CHECK("lookup absent txid -> 0",
                 ti_lookup_miss_resets_location(db, absent));
    }

    TI_CHECK("row_count == 3", txindex_projection_row_count(db) == 3);

    /* ── idempotent re-fold: INSERT OR IGNORE adds no rows ────────── */
    {
        uint8_t d2[32]; memcpy(d2, digest, 32);
        int added = -1;
        TI_CHECK("re-put block 100 idempotent",
                 txindex_projection_put_block(db, &blk100, 100, bh100, d2,
                                              &added));
        TI_CHECK("re-put added 0 rows (IGNORE)", added == 0);
        TI_CHECK("row_count still 3", txindex_projection_row_count(db) == 3);
    }

    /* ── cursor + digest persist round-trip ──────────────────────── */
    TI_CHECK("set_cursor",
             txindex_projection_set_cursor(db, 101, digest_full));
    {
        TI_CHECK("get_cursor == 101", ti_cursor_reads_as(db, 101));
        TI_CHECK("get_digest matches",
                 ti_digest_round_trips(db, digest_full));
    }

    /* ── drop-and-rederive is deterministic (rebuildable) ────────── */
    TI_CHECK("drop", txindex_projection_drop(db));
    TI_CHECK("row_count 0 after drop", txindex_projection_row_count(db) == 0);
    {
        TI_CHECK("cursor -1 after drop", ti_cursor_reads_as(db, -1));
    }
    TI_CHECK("re-ensure_schema", txindex_projection_ensure_schema(db));
    {
        uint8_t d[32]; memset(d, 0, 32);
        int a1 = 0, a2 = 0;
        TI_CHECK("refold block 100",
                 txindex_projection_put_block(db, &blk100, 100, bh100, d, &a1));
        TI_CHECK("refold block 101",
                 txindex_projection_put_block(db, &blk101, 101, bh101, d, &a2));
        TI_CHECK("rederived digest identical",
                 memcmp(d, digest_full, 32) == 0);
        TI_CHECK("rederived row_count == 3",
                 txindex_projection_row_count(db) == 3);
    }

    /* ── read classification (pure) — the "fail soft when behind" rule ── */
    TI_CHECK("classify found -> FOUND",
             txindex_projection_classify(true, 50, 100) == TXINDEX_READ_FOUND);
    TI_CHECK("classify miss below tip -> BEHIND (fail soft)",
             txindex_projection_classify(false, 50, 100) ==
             TXINDEX_READ_BEHIND);
    TI_CHECK("classify miss at tip -> ABSENT",
             txindex_projection_classify(false, 100, 100) ==
             TXINDEX_READ_ABSENT);
    TI_CHECK("classify miss above tip -> ABSENT",
             txindex_projection_classify(false, 101, 100) ==
             TXINDEX_READ_ABSENT);

    /* ── dumpstate `txindex` ─────────────────────────────────────── */
    {
        struct json_value out;

        /* status (no key): atomics only, side-effect-free. */
        json_init(&out);
        TI_CHECK("dump status returns true",
                 txindex_dump_state_json(&out, NULL));
        TI_CHECK("dump status has rows key", json_get(&out, "rows") != NULL);
        TI_CHECK("dump status enabled=true (omniscience default)",
                 json_get_bool(json_get(&out, "enabled")));
        json_free(&out);

        /* keyed hit: CB is folded at height 100 (cursor 101 >= H*=0 in test). */
        char cbhex[65];
        HexStr(blk100.vtx[0].hash.data, 32, false, cbhex, sizeof(cbhex));
        txindex_projection_set_cursor(db, 101, digest_full);
        json_init(&out);
        TI_CHECK("dump keyed hit returns true",
                 txindex_dump_state_json(&out, cbhex));
        TI_CHECK("dump keyed: found true",
                 json_get_bool(json_get(&out, "found")));
        TI_CHECK("dump keyed: height 100",
                 json_get_int(json_get(&out, "height")) == 100);
        TI_CHECK("dump keyed: tx_n 0",
                 json_get_int(json_get(&out, "tx_n")) == 0);
        json_free(&out);

        /* keyed miss on a FRESH (unfolded) projection -> soft "behind". */
        TI_CHECK("drop for behind test", txindex_projection_drop(db));
        TI_CHECK("re-ensure for behind test",
                 txindex_projection_ensure_schema(db));
        uint8_t miss[32]; memset(miss, 0x33, 32);
        char misshex[65];
        HexStr(miss, 32, false, misshex, sizeof(misshex));
        json_init(&out);
        TI_CHECK("dump keyed behind returns true",
                 txindex_dump_state_json(&out, misshex));
        TI_CHECK("dump keyed behind: found false",
                 !json_get_bool(json_get(&out, "found")));
        {
            const char *err = json_get_str(json_get(&out, "error"));
            TI_CHECK("dump keyed behind: 'txindex behind: cursor=' message",
                     ti_error_is_txindex_behind(err));
        }
        json_free(&out);

        /* bad key -> error, no crash. */
        json_init(&out);
        TI_CHECK("dump bad key -> error, no crash",
                 ti_dump_bad_key_errors(&out));
        json_free(&out);
    }

    /* ── backfill safety rails (index_fold_guard, txindex-named) ──── */
    {
        blocker_reset_for_testing();

        /* Disk precheck raises a txindex.disk_low RESOURCE blocker below floor. */
        index_fold_set_min_free_for_test(INT64_MAX);
        TI_CHECK("disk_ok false when below floor",
                 !index_fold_disk_ok("txindex", "txindex", dir));
        TI_CHECK("txindex.disk_low raised (RESOURCE)",
                 ti_disk_low_blocker_is_resource());
        index_fold_set_min_free_for_test(0);
        TI_CHECK("disk_ok true after recovery clears disk_low",
                 ti_disk_ok_and_disk_low_cleared(dir));
        index_fold_set_min_free_for_test(-1);   /* restore default */

        /* Seed floor: below the installed snapshot seed raises a DEPENDENCY. */
        {
            int64_t base = 2000;
            uint8_t blob[8];
            for (int i = 0; i < 8; i++)
                blob[i] = (uint8_t)((uint64_t)base >> (8 * i));
            /* A4: the seed floor is a kernel fact — write it to the kernel
             * store (progress_store_db), where the guard now reads it. */
            TI_CHECK("write trusted_base_height=2000",
                     progress_meta_set(progress_store_db(),
                                       REDUCER_TRUSTED_BASE_HEIGHT_KEY,
                                       blob, sizeof(blob)));
        }
        index_fold_note_absent_body("txindex", "txindex", db, 1000);
        TI_CHECK("below-seed raises txindex.below_snapshot_seed (DEPENDENCY)",
                 ti_below_seed_blocker_is_dependency());
        index_fold_note_absent_body("txindex", "txindex", db, 3000);
        TI_CHECK("above-seed clears txindex.below_snapshot_seed",
                 !blocker_exists("txindex.below_snapshot_seed"));

        blocker_reset_for_testing();
    }

    failures += ti_check_stale_read(db, &blk100, bh100, digest_full);
    /* Must run BEFORE ti_check_unknown_hstar_inert so g_tx_schema_ready is
     * still false on tick 1 (catching any boot-time COUNT(*) in schema init). */
    failures += ti_check_row_gauge(db, dir);
    failures += ti_check_unknown_hstar_inert(db, dir);
    failures += ti_check_full_batch(db, dir);
    failures += ti_check_overwritten_spend(db);
    failures += ti_check_write_amp(db, dir);

    /* cleanup */
    for (size_t i = 0; i < blk100.num_vtx; i++)
        transaction_free(&blk100.vtx[i]);
    free(blk100.vtx);
    transaction_free(&blk101.vtx[0]);
    free(blk101.vtx);
    projection_store_close();
    progress_store_close();
    (void)test_rm_rf_recursive(dir);
    return failures;
}
