/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * txindex_projection — transaction-location projection. See
 * jobs/txindex_projection.h for the design rationale. Raw SQLite over the
 * shared progress.kv kernel store, mirroring address_index.c's prepare / bind /
 * step / finalize idiom (loud on error). The caller owns
 * progress_store_tx_lock serialization. */

#include "jobs/txindex_projection.h"

#include "crypto/sha3.h"
#include "encoding/utilstrencodings.h"
#include "platform/time_compat.h"
#include "primitives/block.h"
#include "primitives/transaction.h"
#include "util/log_macros.h"
#include "util/util.h"

#include <sqlite3.h>
#include <string.h>

/* ── little-endian scalar writers for the deterministic digest ────── */
static void ti_put_u32le(uint8_t b[4], uint32_t v)
{
    b[0] = (uint8_t)(v);
    b[1] = (uint8_t)(v >> 8);
    b[2] = (uint8_t)(v >> 16);
    b[3] = (uint8_t)(v >> 24);
}
static void ti_put_u64le(uint8_t b[8], uint64_t v)
{
    for (int i = 0; i < 8; i++)
        b[i] = (uint8_t)(v >> (8 * i));
}
static uint64_t ti_get_u64le(const uint8_t b[8])
{
    uint64_t v = 0;
    for (int i = 0; i < 8; i++)
        v |= (uint64_t)b[i] << (8 * i);
    return v;
}

/* Cached -txindex decision (file-scope so a test can reset it). -1 = unknown. */
static int g_tx_enabled_cache = -1;

bool txindex_projection_enabled(void)
{
    /* Args are parsed once at startup; cache the decision.
     * OMNISCIENCE default (owner directive: "the node obsesses about knowing
     * everything about the ZClassic network"): ON by default so a plain boot
     * builds the tx-location catalog (getrawtransaction-class lookups without a
     * full-chain scan). Opt OUT with -txindex=0. The backfill is a bounded,
     * supervised, disk-pre-checked, tip-yielding background job — it never
     * wedges tip-follow (txindex_projection_service.c). */
    /* The true default is the full-boot omniscience default. -profile=light
     * writes -txindex=0 before this is read when the operator did not name
     * the flag, so a light boot answers false without a second default. */
    if (g_tx_enabled_cache < 0)
        g_tx_enabled_cache = GetBoolArg("-txindex", true) ? 1 : 0;
    return g_tx_enabled_cache == 1;
}

void txindex_projection_enabled_reset_for_test(void)
{
    g_tx_enabled_cache = -1;
}

bool txindex_projection_ensure_schema(sqlite3 *db)
{
    if (!db)
        LOG_FAIL("txindex", "ensure_schema: NULL db");
    static const char *const sql =
        "CREATE TABLE IF NOT EXISTS txindex ("
        "  txid       BLOB    NOT NULL,"
        "  height     INTEGER NOT NULL,"
        "  block_hash BLOB    NOT NULL,"
        "  tx_n       INTEGER NOT NULL,"
        "  PRIMARY KEY (txid)"
        ") WITHOUT ROWID;"
        "CREATE INDEX IF NOT EXISTS txindex_height ON txindex(height);"
        "CREATE TABLE IF NOT EXISTS txindex_checkpoints ("
        "  height INTEGER PRIMARY KEY, hash BLOB NOT NULL, digest BLOB NOT NULL"
        ");"
        "CREATE TABLE IF NOT EXISTS txindex_state ("
        "  k TEXT PRIMARY KEY,"
        "  v BLOB"
        ");";
    char *err = NULL;
    if (sqlite3_exec(db, sql, NULL, NULL, &err) != SQLITE_OK) {
        LOG_WARN("txindex", "[txindex] schema ensure failed: %s; transaction lookup tables could not be initialized. Check database access and available disk space.",
                 err ? err : "(no message)");
        if (err) sqlite3_free(err);
        return false;
    }
    return true;
}

bool txindex_projection_drop(sqlite3 *db)
{
    if (!db)
        LOG_FAIL("txindex", "drop: NULL db");
    static const char *const sql =
        "DROP TABLE IF EXISTS txindex;"
        "DROP TABLE IF EXISTS txindex_checkpoints;"
        "DROP TABLE IF EXISTS txindex_state;";
    char *err = NULL;
    if (sqlite3_exec(db, sql, NULL, NULL, &err) != SQLITE_OK) {
        LOG_WARN("txindex", "[txindex] drop failed: %s; transaction lookup tables could not be removed. Check database access and retry the requested operation.",
                 err ? err : "(no message)");
        if (err) sqlite3_free(err);
        return false;
    }
    return true;
}

bool txindex_projection_writer_init(struct txindex_projection_writer *w,
                                    sqlite3 *db)
{
    if (w)
        memset(w, 0, sizeof(*w));
    if (!w || !db)
        LOG_FAIL("txindex", "writer_init: NULL w/db");

    if (sqlite3_prepare_v2(db,
        "INSERT OR IGNORE INTO txindex "
        "(txid, height, block_hash, tx_n) VALUES (?,?,?,?)",
        -1, &w->ins, NULL) != SQLITE_OK) {
        LOG_WARN("txindex", "[txindex] insert prepare failed: %s",
                 sqlite3_errmsg(db));
        return false;
    }
    w->db = db;
    return true;
}

void txindex_projection_writer_close(struct txindex_projection_writer *w)
{
    if (!w)
        return;
    sqlite3_finalize(w->ins);
    memset(w, 0, sizeof(*w));
}

bool txindex_projection_writer_put_block(struct txindex_projection_writer *w,
                                         const struct block *blk, int height,
                                         const uint8_t block_hash[32],
                                         uint8_t digest[32],
                                         int *rows_added_out)
{
    if (rows_added_out) *rows_added_out = 0;
    if (!w || !w->db || !w->ins || !blk || !block_hash || !digest)
        LOG_FAIL("txindex", "writer_put_block: NULL arg");

    /* One digest pass, chained from the prior running value: the fold is
     * ascending and single-pass, so a full rebuild reproduces this exact
     * chain — the projection's self-integrity anchor. Bind the block identity
     * (height + block_hash) before folding its transactions. */
    struct sha3_256_ctx dctx;
    sha3_256_init(&dctx);
    sha3_256_write(&dctx, digest, 32);
    uint8_t hb[4];
    ti_put_u32le(hb, (uint32_t)height);
    sha3_256_write(&dctx, hb, 4);
    sha3_256_write(&dctx, block_hash, 32);

    bool ok = true;
    int added = 0;

    for (size_t ti = 0; ok && ti < blk->num_vtx; ti++) {
        const struct transaction *tx = &blk->vtx[ti];

        /* digest tuple: txid(32) tx_n(4) */
        uint8_t nb[4];
        ti_put_u32le(nb, (uint32_t)ti);
        sha3_256_write(&dctx, tx->hash.data, 32);
        sha3_256_write(&dctx, nb, 4);

        sqlite3_reset(w->ins);
        sqlite3_bind_blob (w->ins, 1, tx->hash.data, 32, SQLITE_STATIC);
        sqlite3_bind_int64(w->ins, 2, (sqlite3_int64)height);
        sqlite3_bind_blob (w->ins, 3, block_hash, 32, SQLITE_STATIC);
        sqlite3_bind_int64(w->ins, 4, (sqlite3_int64)ti);
        int rc = sqlite3_step(w->ins);  // raw-sql-ok:progress-kv-kernel-store
        if (rc != SQLITE_DONE) {
            LOG_WARN("txindex", "[txindex] insert h=%d tx=%zu rc=%d",
                     height, ti, rc);
            ok = false;
            break;
        }
        added += sqlite3_changes(w->db);
    }

    sqlite3_reset(w->ins);
    if (!ok)
        return false;

    sha3_256_finalize(&dctx, digest);
    if (rows_added_out) *rows_added_out = added;
    return true;
}

bool txindex_projection_put_block(sqlite3 *db, const struct block *blk,
                                  int height, const uint8_t block_hash[32],
                                  uint8_t digest[32], int *rows_added_out)
{
    if (rows_added_out) *rows_added_out = 0;
    if (!db || !blk || !block_hash || !digest)
        LOG_FAIL("txindex", "put_block: NULL db/blk/block_hash/digest");

    struct txindex_projection_writer w;
    bool ok = txindex_projection_writer_init(&w, db) &&
              txindex_projection_writer_put_block(&w, blk, height, block_hash,
                                                  digest, rows_added_out);
    txindex_projection_writer_close(&w);
    return ok;
}

static bool ti_state_get(sqlite3 *db, const char *key, void *out, int n,
                         bool *found)
{
    *found = false;
    sqlite3_stmt *st = NULL;
    int prepare = sqlite3_prepare_v2(
        db, "SELECT v FROM txindex_state WHERE k=?", -1, &st, NULL);
    if (prepare != SQLITE_OK) {
        if (prepare == SQLITE_ERROR)
            return true; /* table can be absent */
        LOG_WARN("txindex", "[txindex] state get '%s' prepare rc=%d: %s",
                 key, prepare, sqlite3_errmsg(db));
        return false;
    }
    sqlite3_bind_text(st, 1, key, -1, SQLITE_STATIC);
    int rc = sqlite3_step(st);  // raw-sql-ok:progress-kv-kernel-store
    if (rc == SQLITE_ROW) {
        const void *b = sqlite3_column_blob(st, 0);
        if (b && sqlite3_column_bytes(st, 0) == n) {
            memcpy(out, b, (size_t)n);
            *found = true;
        }
    } else if (rc != SQLITE_DONE) {
        LOG_WARN("txindex", "[txindex] state get '%s' step rc=%d: %s",
                 key, rc, sqlite3_errmsg(db));
        sqlite3_finalize(st);
        return false;
    }
    sqlite3_finalize(st);
    return true;
}

static bool ti_state_put(sqlite3 *db, const char *key, const void *v, int n)
{
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db,
        "INSERT OR REPLACE INTO txindex_state(k,v) VALUES(?,?)",
        -1, &st, NULL) != SQLITE_OK) {
        LOG_WARN("txindex", "[txindex] state put '%s' prepare: %s",
                 key, sqlite3_errmsg(db));
        return false;
    }
    sqlite3_bind_text(st, 1, key, -1, SQLITE_STATIC);
    sqlite3_bind_blob(st, 2, v, n, SQLITE_STATIC);
    bool ok = sqlite3_step(st) == SQLITE_DONE;  // raw-sql-ok:progress-kv-kernel-store
    if (!ok)
        LOG_WARN("txindex", "[txindex] state put '%s' step: %s",
                 key, sqlite3_errmsg(db));
    sqlite3_finalize(st);
    return ok;
}

static bool ti_state_get_i64(sqlite3 *db, const char *key, int64_t *v,
                             bool *found)
{
    uint8_t b[8];
    bool ok = ti_state_get(db, key, b, 8, found);
    if (!ok || !*found)
        return ok;
    uint64_t u = ti_get_u64le(b);
    if (u <= (uint64_t)INT64_MAX)
        *v = (int64_t)u;
    else
        *found = false;
    return true;
}

static bool ti_state_put_i64(sqlite3 *db, const char *key, int64_t v)
{
    uint8_t b[8];
    ti_put_u64le(b, (uint64_t)v);
    return ti_state_put(db, key, b, 8);
}

bool txindex_projection_get_cursor(sqlite3 *db, int64_t *cursor_out)
{
    if (cursor_out) *cursor_out = -1;
    if (!db || !cursor_out)
        LOG_FAIL("txindex", "get_cursor: NULL db/out");
    bool found = false;
    return ti_state_get_i64(db, "cursor", cursor_out, &found);
}

bool txindex_projection_set_cursor(sqlite3 *db, int64_t cursor,
                                   const uint8_t digest[32])
{
    if (!db || !digest)
        LOG_FAIL("txindex", "set_cursor: NULL db/digest");
    return ti_state_put_i64(db, "cursor", cursor) &&
           ti_state_put(db, "digest", digest, 32);
}

bool txindex_projection_get_digest(sqlite3 *db, uint8_t digest[32], bool *found)
{
    if (found) *found = false;
    if (digest) memset(digest, 0, 32);
    if (!db || !digest || !found)
        LOG_FAIL("txindex", "get_digest: NULL arg");
    return ti_state_get(db, "digest", digest, 32, found);
}

bool txindex_projection_get_rows(sqlite3 *db, int64_t *rows_out, bool *found)
{
    if (found) *found = false;
    if (rows_out) *rows_out = -1;
    if (!db || !rows_out || !found)
        LOG_FAIL("txindex", "get_rows: NULL arg");
    return ti_state_get_i64(db, "rows", rows_out, found);
}

bool txindex_projection_set_rows(sqlite3 *db, int64_t rows)
{
    if (!db || rows < 0)
        LOG_FAIL("txindex", "set_rows: invalid arg");
    return ti_state_put_i64(db, "rows", rows);
}

void txindex_projection_census_begin(struct txindex_projection_census *c,
                                     int64_t floor)
{
    if (!c) return;
    memset(c, 0, sizeof(*c));
    c->floor = floor;
}

static void ti_census_bind(sqlite3_stmt *st,
                           const struct txindex_projection_census *c,
                           int max_rows)
{
    if (c->started)
        sqlite3_bind_blob(st, 1, c->txid, 32, SQLITE_TRANSIENT);
    else
        sqlite3_bind_zeroblob(st, 1, 0);
    sqlite3_bind_int(st, 2, max_rows);
}

static bool ti_census_take(sqlite3_stmt *st,
                           struct txindex_projection_census *c)
{
    const void *txid = sqlite3_column_blob(st, 0);
    if (!txid || sqlite3_column_bytes(st, 0) != 32)
        LOG_FAIL("txindex", "census: malformed txid blob");
    memcpy(c->txid, txid, 32);
    c->started = true;
    if (sqlite3_column_int64(st, 1) <= c->floor)
        c->counted++;
    return true;
}

static bool ti_census_scan_loop(sqlite3 *db, sqlite3_stmt *st,
                                struct txindex_projection_census *c,
                                int max_rows, int64_t deadline_us,
                                int *scanned_out, int *rc_out)
{
    int scanned = 0, rc = SQLITE_DONE;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) { // raw-sql-ok:progress-kv-kernel-store
        if (!ti_census_take(st, c)) {
            *scanned_out = scanned;
            *rc_out = rc;
            return false; // raw-return-ok:ti_census_take logged above
        }
        if (++scanned < max_rows && platform_time_monotonic_us() >= deadline_us)
            break;
    }
    *scanned_out = scanned;
    *rc_out = rc;
    if (rc != SQLITE_ROW && rc != SQLITE_DONE) {
        LOG_WARN("txindex", "[txindex] census step rc=%d: %s",
                 rc, sqlite3_errmsg(db));
        return false;
    }
    return true;
}

bool txindex_projection_census_step(sqlite3 *db,
                                    struct txindex_projection_census *c,
                                    int max_rows, int64_t deadline_us)
{
    if (!db || !c || max_rows <= 0)
        LOG_FAIL("txindex", "census_step: invalid arg");
    if (c->done)
        return true;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db,
            "SELECT txid, height FROM txindex "
            "WHERE txid > ? ORDER BY txid LIMIT ?",
            -1, &st, NULL) != SQLITE_OK) {
        LOG_WARN("txindex", "[txindex] census prepare: %s", sqlite3_errmsg(db));
        return false;
    }
    ti_census_bind(st, c, max_rows);
    int scanned = 0, rc = SQLITE_DONE;
    bool ok = ti_census_scan_loop(db, st, c, max_rows, deadline_us,
                                  &scanned, &rc);
    sqlite3_finalize(st);
    if (ok && rc == SQLITE_DONE && scanned < max_rows)
        c->done = true;
    return ok;
}

int64_t txindex_projection_row_count(sqlite3 *db)
{
    if (!db)
        LOG_RETURN(-1, "txindex", "row_count: NULL db");
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM txindex",
                           -1, &st, NULL) != SQLITE_OK) {
        return 0; /* no table yet — not an error */
    }
    int64_t n = -1;
    if (sqlite3_step(st) == SQLITE_ROW)  // raw-sql-ok:progress-kv-kernel-store
        n = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return n;
}

int txindex_projection_lookup(sqlite3 *db, const uint8_t txid[32],
                              int64_t *height_out, uint8_t block_hash_out[32],
                              int64_t *tx_n_out)
{
    if (height_out) *height_out = -1;
    if (tx_n_out) *tx_n_out = -1;
    if (block_hash_out) memset(block_hash_out, 0, 32);
    if (!db || !txid)
        LOG_RETURN(-1, "txindex", "lookup: NULL db/txid");
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db,
        "SELECT height, block_hash, tx_n FROM txindex WHERE txid=?",
        -1, &st, NULL) != SQLITE_OK) {
        return 0; /* no table yet — a benign miss, not an error */
    }
    sqlite3_bind_blob(st, 1, txid, 32, SQLITE_STATIC);
    int rc = sqlite3_step(st);  // raw-sql-ok:progress-kv-kernel-store
    int result;
    if (rc == SQLITE_ROW) {
        if (height_out) *height_out = sqlite3_column_int64(st, 0);
        const void *bh = sqlite3_column_blob(st, 1);
        int bh_n = sqlite3_column_bytes(st, 1);
        if (block_hash_out && bh && bh_n == 32)
            memcpy(block_hash_out, bh, 32);
        if (tx_n_out) *tx_n_out = sqlite3_column_int64(st, 2);
        result = 1;
    } else if (rc == SQLITE_DONE) {
        result = 0;
    } else {
        LOG_WARN("txindex", "[txindex] lookup step rc=%d: %s",
                 rc, sqlite3_errmsg(db));
        result = -1;
    }
    sqlite3_finalize(st);
    return result;
}
