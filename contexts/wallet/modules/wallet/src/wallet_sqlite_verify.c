/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Read-only wallet.db / node.db parity verification; see
 * wallet/wallet_sqlite_verify.h for the fail-closed contract. Both
 * databases are opened SQLITE_OPEN_READONLY, so not a single byte can
 * be written to either file by any code path below. The row hashing is
 * wallet_db_digest_query (wallet_sqlite_digest.c); the report framing
 * mirrors the extractor's so an extracted wallet.db verifies to the
 * digest the extraction reported. */

#include "wallet/wallet_sqlite_verify.h"

#include "wallet/wallet_sqlite_digest.h"
#include "platform/private_file.h"
#include "util/ar_step_readonly.h"

#include <sqlite3.h>
#include <stdio.h>
#include <string.h>

/* Catalog tables + the state-key marker (a catalog that outgrows this
 * fails closed). The widest quoted column list (vault_intents, 26
 * columns) is ~400 bytes; statements fit 1024. */
#define WDV_MAX_RESULTS 24
#define WDV_COLS_CAP 512
#define WDV_SQL_CAP 1024

struct wdv_result {
    const char *name; /* catalog table, or the state-key marker */
    int64_t rows;
    uint8_t digest[WALLET_DB_EXTRACT_DIGEST_LEN];
};

/* Open one database strictly read-only. SQLITE_OPEN_READONLY makes
 * every write structurally impossible, so verification can never
 * disturb either file; a hot WAL that needs recovery fails closed. */
static struct zcl_result wdv_open_ro(const char *path, sqlite3 **out,
                                     const char *what)
{
    if (platform_private_path_absent(path))
        return ZCL_ERR(-50, "verify: %s %s does not exist", what, path);
    sqlite3 *db = NULL;
    int rc = sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL);
    if (rc != SQLITE_OK || !db) {
        if (db)
            sqlite3_close(db);
        return ZCL_ERR(-51, "verify: cannot open %s %s read-only (rc=%d)",
                       what, path, rc);
    }
    *out = db;
    return ZCL_OK;
}

/* PRAGMA integrity_check must answer exactly one row, "ok". */
static struct zcl_result wdv_integrity_ok(sqlite3 *db)
{
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "PRAGMA integrity_check", -1, &st, NULL) !=
            SQLITE_OK || !st)
        return ZCL_ERR(-52, "verify: integrity_check prepare failed: %s",
                       sqlite3_errmsg(db));
    int rc = AR_STEP_ROW_READONLY(st);
    const char *first =
        (rc == SQLITE_ROW) ? (const char *)sqlite3_column_text(st, 0) : NULL;
    bool ok = first && strcmp(first, "ok") == 0;
    if (ok) {
        rc = AR_STEP_ROW_READONLY(st);
        ok = rc == SQLITE_DONE;
    }
    sqlite3_finalize(st);
    if (!ok)
        return ZCL_ERR(-53, "verify: wallet.db failed integrity_check");
    return ZCL_OK;
}

/* 0 = the quoted comma-separated column list of main.<table> in cid
 * order was written to cols; 1 = the table is absent (pragma_table_info
 * yields no rows); -1 = error. A column name carrying a quote
 * character is refused, never quoted unsafely. */
static int wdv_table_columns(sqlite3 *db, const char *table,
                             char *cols, size_t cap)
{
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "SELECT name FROM pragma_table_info(?1,"
                            "'main')", -1, &st, NULL) != SQLITE_OK || !st)
        return -1;
    sqlite3_bind_text(st, 1, table, -1, SQLITE_STATIC);
    size_t o = 0;
    int n = 0;
    int rc;
    while ((rc = AR_STEP_ROW_READONLY(st)) == SQLITE_ROW) {
        const char *name = (const char *)sqlite3_column_text(st, 0);
        int w = name && !strchr(name, '"') ?
            snprintf(cols + o, cap - o, "%s\"%s\"", n ? "," : "", name) : -1;
        if (w < 0 || (size_t)w >= cap - o)
            break; /* unsafe identifier or overflow: refuse below */
        o += (size_t)w;
        n++;
    }
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE)
        return -1;
    return n == 0 ? 1 : 0;
}

/* Digest one named source on both connections and require identical
 * row counts and SHA3-256 digests. Returns 0 and fills *out on exact
 * parity, 1 when the table is absent on the NODE side (skipped, the
 * same rule the extractor applied), or -1 with *r_out filled on any
 * mismatch or error. */
static int wdv_pair_digest(sqlite3 *node, sqlite3 *wallet,
                           const char *label, const char *node_sql,
                           const char *wallet_sql, struct wdv_result *out,
                           struct zcl_result *r_out)
{
    uint8_t node_dig[32], wallet_dig[32];
    int64_t node_rows = 0, wallet_rows = 0;
    struct zcl_result r = wallet_db_digest_query(node, node_sql, label,
                                                 node_dig, &node_rows);
    if (!r.ok) {
        const char *msg = sqlite3_errmsg(node);
        if (msg && strstr(msg, "no such table"))
            return 1; /* absent in node.db: skipped, not a failure */
        *r_out = r;
        return -1;
    }
    r = wallet_db_digest_query(wallet, wallet_sql, label, wallet_dig,
                               &wallet_rows);
    if (!r.ok) {
        *r_out = ZCL_ERR(-54, "verify: wallet.db cannot read %s: %s", label,
                         r.message);
        return -1;
    }
    if (node_rows != wallet_rows ||
            memcmp(node_dig, wallet_dig, 32) != 0) {
        *r_out = ZCL_ERR(-55, "verify: %s parity mismatch (rows %lld vs "
                             "%lld, or SHA3-256 digest differs)", label,
                         (long long)node_rows, (long long)wallet_rows);
        return -1;
    }
    out->name = label;
    out->rows = node_rows;
    memcpy(out->digest, node_dig, sizeof(out->digest));
    return 0;
}

/* The node lacks <table>: wallet.db may hold it only empty, because a
 * row that exists nowhere in node.db is extra wallet data. Returns 0
 * ok, -1 with *r_out on error. */
static int wdv_require_empty(sqlite3 *wallet, const char *cols,
                             const char *table, struct zcl_result *r_out)
{
    char sql[WDV_SQL_CAP];
    if (snprintf(sql, sizeof(sql), "SELECT %s FROM %s ORDER BY %s", cols,
                 table, cols) >= (int)sizeof(sql)) {
        *r_out = ZCL_ERR(-57, "verify: SQL for %s overflows the buffer",
                         table);
        return -1;
    }
    uint8_t digest[32];
    int64_t rows = 0;
    struct zcl_result r = wallet_db_digest_query(wallet, sql, table, digest,
                                                 &rows);
    if (!r.ok) {
        *r_out = ZCL_ERR(-54, "verify: wallet.db cannot read %s: %s", table,
                         r.message);
        return -1;
    }
    if (rows != 0) {
        *r_out = ZCL_ERR(-58, "verify: wallet.db holds %lld extra %s "
                             "row(s) node.db does not have",
                         (long long)rows, table);
        return -1;
    }
    return 0;
}

/* Verify one catalog table end to end: identical column list (same
 * columns, same order), then identical row count and digest through the
 * same explicit SELECT on both sides. Returns 0 = verified and
 * recorded in *out, 1 = absent in node.db (skipped, wallet side proven
 * empty when present), -1 = *r_out carries the violation. */
static int wdv_table_pair(sqlite3 *node, sqlite3 *wallet, const char *table,
                          struct wdv_result *out, struct zcl_result *r_out)
{
    char node_cols[WDV_COLS_CAP], wallet_cols[WDV_COLS_CAP];
    int nn = wdv_table_columns(node, table, node_cols, sizeof(node_cols));
    int nw = wdv_table_columns(wallet, table, wallet_cols,
                               sizeof(wallet_cols));
    if (nn < 0 || nw < 0) {
        *r_out = ZCL_ERR(-56, "verify: schema of %s is unreadable", table);
        return -1;
    }
    if (nn == 1) {
        if (nw == 1)
            return 1; /* absent on both sides: parity holds */
        if (wdv_require_empty(wallet, wallet_cols, table, r_out) != 0)
            return -1;
        return 1;
    }
    if (nw == 1) {
        *r_out = ZCL_ERR(-59, "verify: wallet.db is missing table %s that "
                             "node.db holds", table);
        return -1;
    }
    if (strcmp(node_cols, wallet_cols) != 0) {
        *r_out = ZCL_ERR(-60, "verify: %s column list drifted between "
                             "node.db and wallet.db", table);
        return -1;
    }
    char sql[WDV_SQL_CAP];
    if (snprintf(sql, sizeof(sql), "SELECT %s FROM %s ORDER BY %s",
                 wallet_cols, table, wallet_cols) >= (int)sizeof(sql)) {
        *r_out = ZCL_ERR(-57, "verify: SQL for %s overflows the buffer",
                         table);
        return -1;
    }
    return wdv_pair_digest(node, wallet, table, sql, sql, out, r_out);
}

/* The wallet-scoped node_state slice: node.db's wallet_ prefixed rows
 * must equal wallet.db's whole node_state table, because the standalone
 * file holds only those rows. The wallet side must also carry exactly
 * the (key,value) layout: an extra column would be a data channel the
 * fixed key,value SELECT digests around. */
static int wdv_state_pair(sqlite3 *node, sqlite3 *wallet,
                          struct wdv_result *out, struct zcl_result *r_out)
{
    char cols[WDV_COLS_CAP];
    if (wdv_table_columns(wallet, "node_state", cols, sizeof(cols)) != 0 ||
            strcmp(cols, "\"key\",\"value\"") != 0) {
        *r_out = ZCL_ERR(-65, "verify: wallet.db node_state column list "
                             "drifted from the wallet schema");
        return -1;
    }
    int rc = wdv_pair_digest(node, wallet, "node_state[wallet_]",
        "SELECT key,value FROM node_state "
        "WHERE substr(key,1,7)='wallet_' ORDER BY key",
        "SELECT key,value FROM node_state ORDER BY key", out, r_out);
    if (rc != 1)
        return rc;
    /* node.db has no node_state at all: wallet.db may hold only zero
     * rows of it. */
    if (wdv_require_empty(wallet, "\"key\",\"value\"", "node_state",
                          r_out) != 0)
        return -1;
    return 1;
}

/* True when name is a SQLite internal TABLE wallet.db may legitimately
 * hold. The prefix alone is too wide (a crafted file can carry any
 * sqlite_-prefixed table), so only the actual internals are admitted;
 * sqlite_autoindex_* rows are indexes and are admitted by type below. */
static bool wdv_sqlite_internal_table(const char *name)
{
    static const char *const INTERNAL[] = {
        "sqlite_sequence", "sqlite_stat1", "sqlite_stat2",
        "sqlite_stat3", "sqlite_stat4",
    };
    for (size_t i = 0; i < sizeof(INTERNAL) / sizeof(INTERNAL[0]); i++)
        if (strcmp(name, INTERNAL[i]) == 0)
            return true;
    return false;
}

/* True when a TABLE name wallet.db may hold: a catalog wallet table,
 * the wallet-scoped node_state, or an exact SQLite internal. */
static bool wdv_table_name_admitted(const char *name, size_t n_tables,
                                    const char *const *tables)
{
    if (strcmp(name, "node_state") == 0)
        return true;
    if (strncmp(name, "sqlite_", 7) == 0)
        return wdv_sqlite_internal_table(name);
    for (size_t i = 0; i < n_tables; i++)
        if (strcmp(name, tables[i]) == 0)
            return true;
    return false;
}

/* One sqlite_master row. Indexes are derived data bound to their tables
 * by integrity_check, so any index is admitted; tables follow the
 * catalog rule; a wallet.db never legitimately holds a view or a
 * trigger, and both are custody hazards -- a trigger executes on the
 * first later write, a view can shadow a table's reads -- so every
 * other object type is refused. */
static bool wdv_object_admitted(const char *type, const char *name,
                                size_t n_tables, const char *const *tables)
{
    if (!type || !name)
        return false;
    if (strcmp(type, "index") == 0)
        return true;
    if (strcmp(type, "table") != 0)
        return false; /* view, trigger, anything else */
    return wdv_table_name_admitted(name, n_tables, tables);
}

/* wallet.db must hold ONLY wallet-room objects: any other table (a
 * chain, block, UTXO, explorer or mesh table, or a planted one), any
 * view and any trigger is a parity violation named in the error. */
static struct zcl_result wdv_wallet_schema_admit(sqlite3 *wallet)
{
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(wallet, "SELECT type,name FROM sqlite_master "
                            "ORDER BY type,name", -1, &st, NULL) !=
            SQLITE_OK || !st)
        return ZCL_ERR(-61, "verify: wallet.db schema is unreadable: %s",
                       sqlite3_errmsg(wallet));
    size_t n_tables = 0;
    const char *const *tables = wallet_db_sqlite_tables(&n_tables);
    struct zcl_result r = ZCL_OK;
    int rc;
    while ((rc = AR_STEP_ROW_READONLY(st)) == SQLITE_ROW) {
        const char *type = (const char *)sqlite3_column_text(st, 0);
        const char *name = (const char *)sqlite3_column_text(st, 1);
        if (!wdv_object_admitted(type, name, n_tables, tables)) {
            r = ZCL_ERR(-62, "verify: wallet.db holds unexpected %s %s",
                        type ? type : "(unknown type)",
                        name ? name : "(unnamed)");
            break;
        }
    }
    sqlite3_finalize(st);
    if (r.ok && rc != SQLITE_DONE)
        r = ZCL_ERR(-63, "verify: wallet.db schema walk failed: %s",
                    sqlite3_errmsg(wallet));
    return r;
}

/* The catalog comparison phase: every wallet table, in catalog order. */
static struct zcl_result wdv_tables_phase(sqlite3 *node, sqlite3 *wallet,
                                          struct wdv_result *results,
                                          size_t *n_results,
                                          uint64_t *total_rows)
{
    size_t n_tables = 0;
    const char *const *tables = wallet_db_sqlite_tables(&n_tables);
    if (n_tables + 1 > WDV_MAX_RESULTS)
        return ZCL_ERR(-64, "verify: table catalog (%zu) exceeds the "
                            "results buffer", n_tables);
    struct zcl_result r = ZCL_OK;
    for (size_t i = 0; r.ok && i < n_tables; i++) {
        if (wdv_table_pair(node, wallet, tables[i], &results[*n_results],
                           &r) == 0) {
            *total_rows += (uint64_t)results[*n_results].rows;
            (*n_results)++;
        }
    }
    return r;
}

/* Compose the report digest over the verified results with the SAME
 * framing as the extractor (domain tag, result count, per result the
 * NUL-terminated name, row count and 32-byte digest, then the total
 * row count), so a verified wallet.db yields the digest that extracted
 * it; the slice-2 tests pin this equivalence. */
static void wdv_fill_report(const struct wdv_result *results,
                            size_t n_results, uint64_t total_rows,
                            struct wallet_db_extract_report *rep)
{
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    wallet_db_digest_hash_be64(&ctx, 0x5A5A0001u);
    wallet_db_digest_hash_be64(&ctx, (uint64_t)n_results);
    for (size_t i = 0; i < n_results; i++) {
        sha3_256_write(&ctx, (const unsigned char *)results[i].name,
                       strlen(results[i].name) + 1);
        wallet_db_digest_hash_be64(&ctx, (uint64_t)results[i].rows);
        sha3_256_write(&ctx, results[i].digest, 32);
    }
    wallet_db_digest_hash_be64(&ctx, total_rows);
    sha3_256_finalize(&ctx, rep->digest_sha3_256);
    rep->tables_copied = 0;
    for (size_t i = 0; i < n_results; i++)
        if (strcmp(results[i].name, "node_state[wallet_]") != 0)
            rep->tables_copied++;
    rep->total_rows = total_rows;
}

static struct zcl_result wdv_arg_check(const char *node_db_path,
                                       const char *wallet_db_path)
{
    if (!node_db_path || !node_db_path[0])
        return ZCL_ERR(-1, "verify: node_db_path is NULL or empty");
    if (!wallet_db_path || !wallet_db_path[0])
        return ZCL_ERR(-1, "verify: wallet_db_path is NULL or empty");
    return ZCL_OK;
}

struct zcl_result wallet_db_verify_against_node_db(
    const char *node_db_path, const char *wallet_db_path,
    struct wallet_db_extract_report *report_out)
{
    if (!report_out)
        return ZCL_ERR(-1, "verify: report_out pointer is NULL");
    memset(report_out, 0, sizeof(*report_out));
    struct zcl_result r = wdv_arg_check(node_db_path, wallet_db_path);
    sqlite3 *node = NULL, *wallet = NULL;
    if (r.ok)
        r = wdv_open_ro(node_db_path, &node, "node.db");
    if (r.ok)
        r = wdv_open_ro(wallet_db_path, &wallet, "wallet.db");
    if (r.ok)
        r = wdv_integrity_ok(wallet);
    if (r.ok)
        r = wdv_wallet_schema_admit(wallet);

    struct wdv_result results[WDV_MAX_RESULTS];
    memset(results, 0, sizeof(results));
    size_t n_results = 0;
    uint64_t total_rows = 0;
    if (r.ok)
        r = wdv_tables_phase(node, wallet, results, &n_results,
                             &total_rows);
    if (r.ok) {
        if (wdv_state_pair(node, wallet, &results[n_results], &r) == 0) {
            total_rows += (uint64_t)results[n_results].rows;
            n_results++;
        }
    }
    if (r.ok)
        wdv_fill_report(results, n_results, total_rows, report_out);
    if (wallet)
        sqlite3_close(wallet);
    if (node)
        sqlite3_close(node);
    return r;
}
