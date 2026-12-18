/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * address_index — script-appearance projection. See jobs/address_index.h for
 * the design rationale. Raw SQLite over the shared progress.kv kernel store,
 * mirroring created_outputs_index.c's prepare / bind / step / finalize idiom
 * (loud on error). The caller owns progress_store_tx_lock serialization. */

#include "jobs/address_index.h"

#include "crypto/sha3.h"
#include "encoding/utilstrencodings.h"
#include "json/json.h"
#include "platform/time_compat.h"
#include "primitives/block.h"
#include "primitives/transaction.h"
#include "script/standard.h"
#include "util/log_macros.h"
#include "util/util.h"

#include <sqlite3.h>
#include <string.h>

/* ── little-endian scalar writers for the deterministic digest ────── */
static void ai_put_u32le(uint8_t b[4], uint32_t v)
{
    b[0] = (uint8_t)(v);
    b[1] = (uint8_t)(v >> 8);
    b[2] = (uint8_t)(v >> 16);
    b[3] = (uint8_t)(v >> 24);
}
static void ai_put_u64le(uint8_t b[8], uint64_t v)
{
    for (int i = 0; i < 8; i++)
        b[i] = (uint8_t)(v >> (8 * i));
}
static uint64_t ai_get_u64le(const uint8_t b[8])
{
    uint64_t v = 0;
    for (int i = 0; i < 8; i++)
        v |= (uint64_t)b[i] << (8 * i);
    return v;
}

/* Cached -addressindex decision (file-scope so a test can reset it). -1 =
 * unknown. */
static int g_ai_enabled_cache = -1;

bool address_index_enabled(void)
{
    /* Args are parsed once at startup; cache the decision.
     * OMNISCIENCE default (owner directive: "the node obsesses about knowing
     * everything about the ZClassic network"): ON by default so a plain boot
     * builds the script-appearance catalog. Opt OUT with -addressindex=0. The
     * backfill is a bounded, supervised, disk-pre-checked, tip-yielding
     * background job (address_index_service.c) — it never wedges tip-follow. */
    /* The true default is the full-boot omniscience default. -profile=light
     * writes -addressindex=0 before this is read when the operator did not
     * name the flag, so a light boot answers false without a second default. */
    if (g_ai_enabled_cache < 0)
        g_ai_enabled_cache = GetBoolArg("-addressindex", true) ? 1 : 0;
    return g_ai_enabled_cache == 1;
}

void address_index_enabled_reset_for_test(void)
{
    g_ai_enabled_cache = -1;
}

void address_index_scripthash(const uint8_t *script, size_t len,
                              uint8_t out[32])
{
    /* Total function: a NULL/empty script hashes the empty string, so every
     * output — including a zero-length scriptPubKey — maps to one key. */
    sha3_256(script ? script : (const uint8_t *)"", script ? len : 0, out);
}

bool address_index_ensure_rewind_indexes(sqlite3 *db)
{
    int rc = sqlite3_exec(db,
        "CREATE INDEX IF NOT EXISTS address_index_height "
        "ON address_index(height);"
        "CREATE INDEX IF NOT EXISTS address_index_spent_height "
        "ON address_index(spent_height) WHERE spent_height IS NOT NULL;",
        NULL, NULL, NULL);
    if (rc != SQLITE_OK)
        LOG_WARN("address_index", "create rewind indexes: %s", sqlite3_errmsg(db));
    return rc == SQLITE_OK;
}

/* Avoid scanning a populated legacy table on the first tick. Its range
 * indexes are installed if it later needs an incremental rewind. */
static bool ai_ensure_empty_rewind_indexes(sqlite3 *db)
{
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "SELECT 1 FROM address_index LIMIT 1",
                           -1, &st, NULL) != SQLITE_OK)
        return false;
    int probe = sqlite3_step(st); // raw-sql-ok:progress-kv-kernel-store
    sqlite3_finalize(st);
    return probe == SQLITE_ROW ||
           (probe == SQLITE_DONE && address_index_ensure_rewind_indexes(db));
}

bool address_index_ensure_schema(sqlite3 *db)
{
    if (!db)
        LOG_FAIL("address_index", "ensure_schema: NULL db");
    static const char *const sql =
        "CREATE TABLE IF NOT EXISTS address_index ("
        "  scripthash    BLOB    NOT NULL,"
        "  txid          BLOB    NOT NULL,"
        "  vout          INTEGER NOT NULL,"
        "  height        INTEGER NOT NULL,"
        "  value         INTEGER NOT NULL,"
        "  script_type   INTEGER NOT NULL,"
        "  spent_by_txid BLOB,"
        "  spent_height  INTEGER,"
        "  PRIMARY KEY (scripthash, txid, vout)"
        ") WITHOUT ROWID;"
        "CREATE INDEX IF NOT EXISTS address_index_outpoint "
        "  ON address_index(txid, vout);"
        "CREATE INDEX IF NOT EXISTS address_index_sh_height "
        "  ON address_index(scripthash, height);"
        "CREATE TABLE IF NOT EXISTS address_index_checkpoints ("
        "  height INTEGER PRIMARY KEY, hash BLOB NOT NULL, digest BLOB NOT NULL"
        ");"
        "CREATE TABLE IF NOT EXISTS address_index_spend_undo ("
        "  height INTEGER NOT NULL, scripthash BLOB NOT NULL,"
        "  txid BLOB NOT NULL, vout INTEGER NOT NULL,"
        "  old_height INTEGER NOT NULL, old_txid BLOB,"
        "  PRIMARY KEY(height,scripthash,txid,vout)"
        ") WITHOUT ROWID;"
        "CREATE TRIGGER IF NOT EXISTS address_index_save_spend "
        "AFTER UPDATE OF spent_height ON address_index "
        "WHEN OLD.spent_height < NEW.spent_height "
        "BEGIN "
        "  INSERT INTO address_index_spend_undo VALUES "
        "    (NEW.spent_height, OLD.scripthash, OLD.txid, OLD.vout,"
        "     OLD.spent_height, OLD.spent_by_txid);"
        "END;"
        "CREATE TABLE IF NOT EXISTS address_index_state ("
        "  k TEXT PRIMARY KEY,"
        "  v BLOB"
        ");";
    char *err = NULL;
    if (sqlite3_exec(db, sql, NULL, NULL, &err) != SQLITE_OK) {
        LOG_WARN("address_index", "[address_index] schema ensure failed: %s; address lookup tables could not be initialized. Check database access and available disk space.",
                 err ? err : "(no message)");
        if (err) sqlite3_free(err);
        return false;
    }
    return ai_ensure_empty_rewind_indexes(db);
}

bool address_index_drop(sqlite3 *db)
{
    if (!db)
        LOG_FAIL("address_index", "drop: NULL db");
    static const char *const sql =
        "DROP TABLE IF EXISTS address_index;"
        "DROP TABLE IF EXISTS address_index_checkpoints;"
        "DROP TABLE IF EXISTS address_index_spend_undo;"
        "DROP TABLE IF EXISTS address_index_state;";
    char *err = NULL;
    if (sqlite3_exec(db, sql, NULL, NULL, &err) != SQLITE_OK) {
        LOG_WARN("address_index", "[address_index] drop failed: %s; address lookup tables could not be removed. Check database access and retry the requested operation.",
                 err ? err : "(no message)");
        if (err) sqlite3_free(err);
        return false;
    }
    return true;
}

/* An insert its key blocked: *own=1 when the present row is at `height`, a
 * row an earlier attempt at this block wrote before failing. *st is prepared
 * on first use, so a block without a blocked insert never prepares it.
 * Returns SQLITE_DONE, else the failing sqlite rc. */
static int ai_present_row_is_own(sqlite3 *db, sqlite3_stmt **st,
                                 const uint8_t sh[32], const uint8_t txid[32],
                                 size_t vo, int height, int *own)
{
    if (!*st && sqlite3_prepare_v2(db,
            "SELECT 1 FROM address_index "
            "WHERE scripthash=? AND txid=? AND vout=? AND height=?",
            -1, st, NULL) != SQLITE_OK)
        return sqlite3_errcode(db);
    sqlite3_reset(*st);
    sqlite3_bind_blob (*st, 1, sh, 32, SQLITE_STATIC);
    sqlite3_bind_blob (*st, 2, txid, 32, SQLITE_STATIC);
    sqlite3_bind_int64(*st, 3, (sqlite3_int64)vo);
    sqlite3_bind_int64(*st, 4, (sqlite3_int64)height);
    int rc = sqlite3_step(*st);  // raw-sql-ok:progress-kv-kernel-store
    *own = rc == SQLITE_ROW;
    sqlite3_reset(*st);
    return rc == SQLITE_ROW ? SQLITE_DONE : rc;
}

/* Pass 1: create a row per output + fold it into the digest. *added counts
 * the block's own rows: those inserted and those an earlier attempt at this
 * block left behind. */
/* Returns SQLITE_DONE when every insert succeeds, else the failing sqlite rc
 * with its tx and vout indexes. */
static int ai_put_block_outputs(sqlite3 *db, sqlite3_stmt *ins,
                                sqlite3_stmt **own, const struct block *blk,
                                int height, struct sha3_256_ctx *dctx,
                                int *added, size_t *ti_out, size_t *vo_out)
{
    for (size_t ti = 0; ti < blk->num_vtx; ti++) {
        const struct transaction *tx = &blk->vtx[ti];
        for (size_t vo = 0; vo < tx->num_vout; vo++) {
            const struct tx_out *o = &tx->vout[vo];
            uint8_t sh[32];
            address_index_scripthash(o->script_pub_key.data,
                                     o->script_pub_key.size, sh);
            bool has_addr = false;
            uint8_t addr_hash[20];
            enum script_type stype = utxo_classify_script(
                o->script_pub_key.data, o->script_pub_key.size,
                addr_hash, &has_addr);

            /* digest tuple: sh(32) txid(32) vout(4) value(8) */
            uint8_t vb[4], valb[8];
            ai_put_u32le(vb, (uint32_t)vo);
            ai_put_u64le(valb, (uint64_t)o->value);
            sha3_256_write(dctx, sh, 32);
            sha3_256_write(dctx, tx->hash.data, 32);
            sha3_256_write(dctx, vb, 4);
            sha3_256_write(dctx, valb, 8);

            sqlite3_reset(ins);
            sqlite3_bind_blob (ins, 1, sh, 32, SQLITE_STATIC);
            sqlite3_bind_blob (ins, 2, tx->hash.data, 32, SQLITE_STATIC);
            sqlite3_bind_int64(ins, 3, (sqlite3_int64)vo);
            sqlite3_bind_int64(ins, 4, (sqlite3_int64)height);
            sqlite3_bind_int64(ins, 5, (sqlite3_int64)o->value);
            sqlite3_bind_int  (ins, 6, (int)stype);
            int rc = sqlite3_step(ins);  // raw-sql-ok:progress-kv-kernel-store
            int n = rc == SQLITE_DONE ? sqlite3_changes(db) : 0;
            if (rc == SQLITE_DONE && n == 0)
                rc = ai_present_row_is_own(db, own, sh, tx->hash.data, vo,
                                           height, &n);
            if (rc != SQLITE_DONE) {
                *ti_out = ti;
                *vo_out = vo;
                return rc;
            }
            *added += n;
        }
    }
    return SQLITE_DONE;
}

/* Pass 2: mark spends. Coinbase inputs carry a null prevout — skip them.
 * A spend of a pre-index (below-cursor) output no-ops; that output simply
 * was never indexed, which is a coverage-floor truth, not an error. */
/* Returns SQLITE_DONE when every spend succeeds, else the failing rc with its
 * tx and vin indexes. */
static int ai_put_block_spends(sqlite3_stmt *spend, const struct block *blk,
                               int height, size_t *ti_out, size_t *vi_out)
{
    for (size_t ti = 0; ti < blk->num_vtx; ti++) {
        const struct transaction *tx = &blk->vtx[ti];
        if (transaction_is_coinbase(tx))
            continue;
        for (size_t vi = 0; vi < tx->num_vin; vi++) {
            const struct outpoint *op = &tx->vin[vi].prevout;
            if (outpoint_is_null(op))
                continue;
            sqlite3_reset(spend);
            sqlite3_bind_blob (spend, 1, tx->hash.data, 32, SQLITE_STATIC);
            sqlite3_bind_int64(spend, 2, (sqlite3_int64)height);
            sqlite3_bind_blob (spend, 3, op->hash.data, 32, SQLITE_STATIC);
            sqlite3_bind_int64(spend, 4, (sqlite3_int64)op->n);
            int rc = sqlite3_step(spend);  // raw-sql-ok:progress-kv-kernel-store
            if (rc != SQLITE_DONE) {
                *ti_out = ti;
                *vi_out = vi;
                return rc;
            }
        }
    }
    return SQLITE_DONE;
}

bool address_index_writer_init(struct address_index_writer *w, sqlite3 *db)
{
    if (w)
        memset(w, 0, sizeof(*w));
    if (!w || !db)
        LOG_FAIL("address_index", "writer_init: NULL w/db");

    if (sqlite3_prepare_v2(db,
        "INSERT OR IGNORE INTO address_index "
        "(scripthash, txid, vout, height, value, script_type) "
        "VALUES (?,?,?,?,?,?)",
        -1, &w->ins, NULL) != SQLITE_OK) {
        LOG_WARN("address_index", "[address_index] insert prepare failed: %s",
                 sqlite3_errmsg(db));
        return false;
    }
    if (sqlite3_prepare_v2(db,
        "UPDATE address_index SET spent_by_txid=?, spent_height=? "
        "WHERE txid=? AND vout=?",
        -1, &w->spend, NULL) != SQLITE_OK) {
        LOG_WARN("address_index", "[address_index] spend prepare failed: %s",
                 sqlite3_errmsg(db));
        sqlite3_finalize(w->ins);
        w->ins = NULL;
        return false;
    }
    w->db = db;
    return true;
}

void address_index_writer_close(struct address_index_writer *w)
{
    if (!w)
        return;
    sqlite3_finalize(w->ins);
    sqlite3_finalize(w->own);
    sqlite3_finalize(w->spend);
    memset(w, 0, sizeof(*w));
}

bool address_index_writer_put_block(struct address_index_writer *w,
                                    const struct block *blk, int height,
                                    uint8_t digest[32], int *rows_added_out)
{
    if (rows_added_out) *rows_added_out = 0;
    if (!w || !w->db || !w->ins || !w->spend || !blk || !digest)
        LOG_FAIL("address_index", "writer_put_block: NULL arg");

    /* One digest pass, chained from the prior running value: the fold is
     * ascending and single-pass, so a full rebuild reproduces this exact
     * chain — the projection's self-integrity anchor. */
    struct sha3_256_ctx dctx;
    sha3_256_init(&dctx);
    sha3_256_write(&dctx, digest, 32);
    uint8_t hb[4];
    ai_put_u32le(hb, (uint32_t)height);
    sha3_256_write(&dctx, hb, 4);

    bool ok = true;
    int added = 0;
    size_t ti = 0, vo = 0, vi = 0;

    int rc = ai_put_block_outputs(w->db, w->ins, &w->own, blk, height, &dctx,
                                  &added, &ti, &vo);
    if (rc != SQLITE_DONE) {
        LOG_WARN("address_index",
                 "[address_index] insert h=%d tx=%zu vout=%zu rc=%d",
                 height, ti, vo, rc);
        ok = false;
    }
    /* Pass 2 runs only after a clean pass 1: a failed insert skips the spends. */
    if (ok) {
        rc = ai_put_block_spends(w->spend, blk, height, &ti, &vi);
        if (rc != SQLITE_DONE) {
            LOG_WARN("address_index",
                     "[address_index] spend h=%d tx=%zu vin=%zu rc=%d",
                     height, ti, vi, rc);
            ok = false;
        }
    }

    sqlite3_reset(w->ins);
    sqlite3_reset(w->spend);
    if (w->own)
        sqlite3_reset(w->own);
    if (!ok)
        return false;

    sha3_256_finalize(&dctx, digest);
    if (rows_added_out) *rows_added_out = added;
    return true;
}

bool address_index_put_block(sqlite3 *db, const struct block *blk, int height,
                             uint8_t digest[32], int *rows_added_out)
{
    if (rows_added_out) *rows_added_out = 0;
    if (!db || !blk || !digest)
        LOG_FAIL("address_index", "put_block: NULL db/blk/digest");

    struct address_index_writer w;
    bool ok = address_index_writer_init(&w, db) &&
              address_index_writer_put_block(&w, blk, height, digest,
                                             rows_added_out);
    address_index_writer_close(&w);
    return ok;
}

/* One address_index_state value of exactly `n` bytes. A missing table, key or
 * size is a clean *found=false; false only on a real SQLite error. */
static bool ai_state_get(sqlite3 *db, const char *key, void *out, int n,
                         bool *found)
{
    *found = false;
    sqlite3_stmt *st = NULL;
    int prepare = sqlite3_prepare_v2(db,
        "SELECT v FROM address_index_state WHERE k=?", -1, &st, NULL);
    if (prepare != SQLITE_OK)
        return prepare == SQLITE_ERROR; /* The table can be absent. */
    sqlite3_bind_text(st, 1, key, -1, SQLITE_STATIC);
    int rc = sqlite3_step(st);  // raw-sql-ok:progress-kv-kernel-store
    if (rc == SQLITE_ROW) {
        const void *b = sqlite3_column_blob(st, 0);
        if (b && sqlite3_column_bytes(st, 0) == n) {
            memcpy(out, b, (size_t)n);
            *found = true;
        }
    } else if (rc != SQLITE_DONE) {
        LOG_WARN("address_index", "[address_index] get %s step rc=%d: %s",
                 key, rc, sqlite3_errmsg(db));
        sqlite3_finalize(st);
        return false;
    }
    sqlite3_finalize(st);
    return true;
}

static bool ai_state_put(sqlite3 *db, const char *key, const void *v, int n)
{
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db,
        "INSERT OR REPLACE INTO address_index_state(k,v) VALUES(?,?)",
        -1, &st, NULL) != SQLITE_OK) {
        LOG_WARN("address_index", "[address_index] set %s prepare: %s",
                 key, sqlite3_errmsg(db));
        return false;
    }
    sqlite3_bind_text(st, 1, key, -1, SQLITE_STATIC);
    sqlite3_bind_blob(st, 2, v, n, SQLITE_STATIC);
    bool ok = sqlite3_step(st) == SQLITE_DONE;  // raw-sql-ok:progress-kv-kernel-store
    if (!ok)
        LOG_WARN("address_index", "[address_index] set %s rc: %s",
                 key, sqlite3_errmsg(db));
    sqlite3_finalize(st);
    return ok;
}

static bool ai_state_get_i64(sqlite3 *db, const char *key, int64_t *v,
                             bool *found)
{
    uint8_t b[8];
    bool ok = ai_state_get(db, key, b, 8, found);
    if (ok && *found)
        *v = (int64_t)ai_get_u64le(b);
    return ok;
}

static bool ai_state_put_i64(sqlite3 *db, const char *key, int64_t v)
{
    uint8_t b[8];
    ai_put_u64le(b, (uint64_t)v);
    return ai_state_put(db, key, b, 8);
}

bool address_index_get_cursor(sqlite3 *db, int64_t *cursor_out)
{
    if (cursor_out) *cursor_out = -1;
    if (!db || !cursor_out)
        LOG_FAIL("address_index", "get_cursor: NULL db/out");
    bool found = false;
    return ai_state_get_i64(db, "cursor", cursor_out, &found);
}

bool address_index_set_cursor(sqlite3 *db, int64_t cursor,
                              const uint8_t digest[32])
{
    if (!db || !digest)
        LOG_FAIL("address_index", "set_cursor: NULL db/digest");
    return ai_state_put_i64(db, "cursor", cursor) &&
           ai_state_put(db, "digest", digest, 32);
}

bool address_index_get_digest(sqlite3 *db, uint8_t digest[32], bool *found)
{
    if (found) *found = false;
    if (digest) memset(digest, 0, 32);
    if (!db || !digest || !found)
        LOG_FAIL("address_index", "get_digest: NULL arg");
    return ai_state_get(db, "digest", digest, 32, found);
}

bool address_index_get_rows(sqlite3 *db, int64_t *rows_out, bool *found)
{
    if (found) *found = false;
    if (rows_out) *rows_out = -1;
    if (!db || !rows_out || !found)
        LOG_FAIL("address_index", "get_rows: NULL arg");
    return ai_state_get_i64(db, "rows", rows_out, found);
}

bool address_index_set_rows(sqlite3 *db, int64_t rows)
{
    if (!db || rows < 0)
        LOG_FAIL("address_index", "set_rows: NULL db or negative count");
    return ai_state_put_i64(db, "rows", rows);
}

void address_index_census_begin(struct address_index_census *c, int64_t floor)
{
    memset(c, 0, sizeof(*c));
    c->floor = floor;
}

/* Binds the scan position. An empty blob sorts before every 32-byte key. */
static void ai_census_bind(sqlite3_stmt *st,
                           const struct address_index_census *c, int max_rows)
{
    if (c->started) {
        sqlite3_bind_blob(st, 1, c->scripthash, 32, SQLITE_TRANSIENT);
        sqlite3_bind_blob(st, 2, c->txid, 32, SQLITE_TRANSIENT);
    } else {
        sqlite3_bind_zeroblob(st, 1, 0);
        sqlite3_bind_zeroblob(st, 2, 0);
    }
    sqlite3_bind_int64(st, 3, (sqlite3_int64)c->vout);
    sqlite3_bind_int(st, 4, max_rows);
}

/* Counts the current row and advances the scan position past it. False when
 * a key column is not the 32 bytes every fold writes. */
static bool ai_census_take(sqlite3_stmt *st, struct address_index_census *c)
{
    const void *sh = sqlite3_column_blob(st, 0);
    int sh_n = sqlite3_column_bytes(st, 0);
    const void *txid = sqlite3_column_blob(st, 1);
    int txid_n = sqlite3_column_bytes(st, 1);
    if (!sh || sh_n != 32 || !txid || txid_n != 32)
        return false;
    memcpy(c->scripthash, sh, 32);
    memcpy(c->txid, txid, 32);
    c->vout = sqlite3_column_int64(st, 2);
    c->started = true;
    if (sqlite3_column_int64(st, 3) <= c->floor)
        c->counted++;
    return true;
}

bool address_index_census_step(sqlite3 *db, struct address_index_census *c,
                               int max_rows, int64_t deadline_us)
{
    if (!db || !c || max_rows <= 0)
        LOG_FAIL("address_index", "census_step: bad args");
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db,
        "SELECT scripthash, txid, vout, height FROM address_index "
        "WHERE (scripthash, txid, vout) > (?, ?, ?) "
        "ORDER BY scripthash, txid, vout LIMIT ?",
        -1, &st, NULL) != SQLITE_OK)
        LOG_FAIL("address_index", "census prepare: %s", sqlite3_errmsg(db));
    ai_census_bind(st, c, max_rows);
    int scanned = 0;
    int rc;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {  // raw-sql-ok:progress-kv-kernel-store
        if (!ai_census_take(st, c)) {
            rc = SQLITE_MISMATCH;
            break;
        }
        if (++scanned < max_rows &&
            platform_time_monotonic_us() >= deadline_us)
            break;                      /* budget spent: resume next step */
    }
    sqlite3_finalize(st);
    if (rc != SQLITE_ROW && rc != SQLITE_DONE)
        LOG_FAIL("address_index", "census step rc=%d: %s", rc,
                 sqlite3_errmsg(db));
    c->done = rc == SQLITE_DONE && scanned < max_rows;
    return true;
}

int64_t address_index_row_count(sqlite3 *db)
{
    if (!db)
        LOG_RETURN(-1, "address_index", "row_count: NULL db");
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM address_index",
                           -1, &st, NULL) != SQLITE_OK) {
        return 0; /* no table yet — not an error */
    }
    int64_t n = -1;
    if (sqlite3_step(st) == SQLITE_ROW)  // raw-sql-ok:progress-kv-kernel-store
        n = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    return n;
}

/* Confirmed unspent balance across ALL appearances (not just this page). */
static void ai_query_balance(sqlite3 *db, const uint8_t scripthash[32],
                             int64_t *balance_out)
{
    sqlite3_stmt *bs = NULL;
    if (sqlite3_prepare_v2(db,
        "SELECT COALESCE(SUM(value),0) FROM address_index "
        "WHERE scripthash=? AND spent_by_txid IS NULL",
        -1, &bs, NULL) == SQLITE_OK) {
        sqlite3_bind_blob(bs, 1, scripthash, 32, SQLITE_STATIC);
        if (sqlite3_step(bs) == SQLITE_ROW)  // raw-sql-ok:progress-kv-kernel-store
            *balance_out = sqlite3_column_int64(bs, 0);
        sqlite3_finalize(bs);
    }
}

/* Appends one appearance object to out_arr from the current row of st. */
static void ai_query_append_row(sqlite3_stmt *st, struct json_value *out_arr)
{
    const void *txid = sqlite3_column_blob(st, 0);
    int txid_n = sqlite3_column_bytes(st, 0);
    int64_t vout = sqlite3_column_int64(st, 1);
    int64_t h = sqlite3_column_int64(st, 2);
    int64_t val = sqlite3_column_int64(st, 3);
    int64_t stype = sqlite3_column_int64(st, 4);
    const void *sby = sqlite3_column_blob(st, 5);
    int sby_n = sqlite3_column_bytes(st, 5);
    bool spent = sby && sby_n == 32;

    struct json_value row;
    json_init(&row);
    json_set_object(&row);
    char hex[65];
    if (txid && txid_n == 32) {
        HexStr(txid, 32, false, hex, sizeof(hex));
        json_push_kv_str(&row, "txid", hex);
    }
    json_push_kv_int(&row, "vout", vout);
    json_push_kv_int(&row, "height", h);
    json_push_kv_int(&row, "value", val);
    json_push_kv_int(&row, "script_type", stype);
    json_push_kv_bool(&row, "spent", spent);
    if (spent) {
        HexStr(sby, 32, false, hex, sizeof(hex));
        json_push_kv_str(&row, "spent_by_txid", hex);
        json_push_kv_int(&row, "spent_height",
                         sqlite3_column_int64(st, 6));
    }
    json_push_back(out_arr, &row);
    json_free(&row);
}

int address_index_query_appearances(sqlite3 *db, const uint8_t scripthash[32],
                                    int64_t from_height, int limit,
                                    struct json_value *out_arr,
                                    int64_t *balance_out)
{
    if (balance_out) *balance_out = 0;
    if (!db || !scripthash || !out_arr)
        LOG_RETURN(-1, "address_index", "query_appearances: NULL arg");
    if (limit <= 0 || limit > ADDRESS_INDEX_QUERY_MAX_ROWS)
        limit = ADDRESS_INDEX_QUERY_MAX_ROWS;

    if (balance_out)
        ai_query_balance(db, scripthash, balance_out);

    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db,
        "SELECT txid, vout, height, value, script_type, "
        "       spent_by_txid, spent_height "
        "FROM address_index "
        "WHERE scripthash=? AND height>=? "
        "ORDER BY height, txid, vout LIMIT ?",
        -1, &st, NULL) != SQLITE_OK) {
        return -1; // raw-return-ok:no-address-index-table-is-a-benign-empty-query
    }
    sqlite3_bind_blob (st, 1, scripthash, 32, SQLITE_STATIC);
    sqlite3_bind_int64(st, 2, (sqlite3_int64)from_height);
    sqlite3_bind_int  (st, 3, limit);

    int appended = 0;
    int rc;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {  // raw-sql-ok:progress-kv-kernel-store
        ai_query_append_row(st, out_arr);
        appended++;
    }
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE && rc != SQLITE_ROW)
        LOG_RETURN(-1, "address_index", "query step rc=%d: %s",
                   rc, sqlite3_errmsg(db));
    return appended;
}
