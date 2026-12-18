/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Verified non-destructive wallet extraction; see
 * wallet/wallet_sqlite_extract.h for the fail-closed contract. Every
 * statement against the source is a SELECT through a read-only ATTACH,
 * so node.db is never modified; the wallet-table DML (INSERT INTO
 * wallet_*) is why this file lives in models/. */

#include "wallet/wallet_sqlite_extract.h"

#include "wallet/wallet_sqlite_db.h"
#include "wallet/wallet_sqlite_digest.h"
#include "platform/private_file.h"
#include "util/ar_step_readonly.h"
#include "util/log_macros.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

#if !defined(_WIN32)
#include <unistd.h>
#else
#include <process.h>
#endif

/* Catalog tables + the node_state entry + headroom (a catalog that
 * outgrows this fails closed). The widest quoted column list
 * (vault_intents, 26 columns) is ~400 bytes; statements fit 1024. */
#define WDE_MAX_RESULTS 24
#define WDE_COLS_CAP 512
#define WDE_SQL_CAP 1024

struct wde_result {
    const char *name; /* catalog table, or the state-key marker */
    int64_t rows;
    uint8_t digest[WALLET_DB_EXTRACT_DIGEST_LEN];
};

/* Copy one named source: digest and count the source rows,
 * INSERT...SELECT them across, then digest and count the destination
 * rows and require 100% equality. A table the source lacks is
 * skipped, not a failure; any other outcome fails the extraction. */
static struct zcl_result wde_copy_named(sqlite3 *db, const char *label,
                                        const char *src_sql,
                                        const char *ins_sql,
                                        const char *dst_sql,
                                        struct wde_result *out)
{
    uint8_t src_dig[32], dst_dig[32];
    int64_t src_rows = 0, dst_rows = 0;
    struct zcl_result r = wallet_db_digest_query(db, src_sql, label,
                                                  src_dig, &src_rows);
    if (!r.ok) {
        const char *msg = sqlite3_errmsg(db);
        if (msg && strstr(msg, "no such table"))
            return ZCL_OK; /* absent in source: skipped */
        return r;
    }
    sqlite3_stmt *ins = NULL;
    if (sqlite3_prepare_v2(db, ins_sql, -1, &ins, NULL) != SQLITE_OK || !ins)
        return ZCL_ERR(-23, "extract: prepare copy of %s failed: %s", label,
                       sqlite3_errmsg(db));
    int rc = AR_STEP_WRITE(ins);
    sqlite3_finalize(ins);
    if (rc != SQLITE_DONE)
        return ZCL_ERR(-23, "extract: copy of %s failed (rc=%d): %s", label,
                       rc, sqlite3_errmsg(db));
    r = wallet_db_digest_query(db, dst_sql, label, dst_dig, &dst_rows);
    if (!r.ok)
        return r;
    if (src_rows != dst_rows || memcmp(src_dig, dst_dig, 32) != 0)
        return ZCL_ERR(-24, "extract: %s verification mismatch "
                            "(rows %lld vs %lld)", label,
                       (long long)src_rows, (long long)dst_rows);
    out->name = label;
    out->rows = src_rows;
    memcpy(out->digest, src_dig, sizeof(out->digest));
    return ZCL_OK;
}

/* Build the quoted comma-separated column list of main.<table> from
 * the wallet schema this layer just created. That list is the
 * extraction's column authority: every INSERT and SELECT below names
 * these columns explicitly (never *), so column-order drift can
 * never misplace a value and a source missing one refuses. */
static struct zcl_result wde_column_list(sqlite3 *db, const char *table,
                                         char *cols, size_t cap,
                                         size_t *n_cols)
{
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "SELECT name FROM pragma_table_info(?1,"
                            "'main')", -1, &st, NULL) != SQLITE_OK || !st)
        return ZCL_ERR(-40, "extract: schema of %s is unreadable: %s",
                       table, sqlite3_errmsg(db));
    sqlite3_bind_text(st, 1, table, -1, SQLITE_STATIC);
    size_t o = 0, n = 0;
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
    if (rc != SQLITE_DONE || n == 0)
        return ZCL_ERR(-42, "extract: schema of %s is empty or unsafe",
                       table);
    *n_cols = n;
    return ZCL_OK;
}

/* True when the quoted token [tok,tok+len) is a whole entry of the
 * comma-separated list; exact-token: '"a"' never matches '"ba"'. */
static bool wde_token_in_list(const char *tok, size_t len, const char *list)
{
    while (list) {
        const char *end = strchr(list, ',');
        size_t n = end ? (size_t)(end - list) : strlen(list);
        if (n == len && memcmp(list, tok, len) == 0)
            return true;
        list = end ? end + 1 : NULL;
    }
    return false;
}

/* Runtime drift guard: the source table's column set must equal the
 * wallet schema's exactly. A missing column already refuses at SELECT
 * prepare; this catches the opposite drift -- a source holding wallet
 * columns this schema does not prove -- before publication. */
static struct zcl_result wde_src_columns_admit(sqlite3 *db,
                                               const char *table,
                                               const char *cols,
                                               size_t n_main)
{
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "SELECT name FROM pragma_table_info(?1,"
                            "'src')", -1, &st, NULL) != SQLITE_OK || !st)
        return ZCL_ERR(-43, "extract: source schema of %s is unreadable: %s",
                       table, sqlite3_errmsg(db));
    sqlite3_bind_text(st, 1, table, -1, SQLITE_STATIC);
    bool ok = true;
    size_t n_src = 0;
    int rc;
    while (ok && (rc = AR_STEP_ROW_READONLY(st)) == SQLITE_ROW) {
        const char *name = (const char *)sqlite3_column_text(st, 0);
        char quoted[80];
        n_src++;
        if (name && snprintf(quoted, sizeof(quoted), "\"%s\"", name) <
                        (int)sizeof(quoted))
            ok = wde_token_in_list(quoted, strlen(quoted), cols);
        else
            ok = false;
    }
    sqlite3_finalize(st);
    if (!ok || rc != SQLITE_DONE || n_src != n_main)
        return ZCL_ERR(-45, "extract: %s column set drifted from the "
                            "wallet schema (%zu vs %zu columns)", table,
                       n_src, n_main);
    return ZCL_OK;
}

/* Copy one catalog table. The explicit column list maps values by
 * name on both sides; ORDER BY makes the digests deterministic. */
static struct zcl_result wde_copy_one_table(sqlite3 *db, const char *table,
                                            struct wde_result *out)
{
    char cols[WDE_COLS_CAP];
    size_t n_cols = 0;
    struct zcl_result r = wde_column_list(db, table, cols, sizeof(cols),
                                          &n_cols);
    if (!r.ok)
        return r;
    static const char SEL[] = "SELECT %s FROM %s.%s ORDER BY %s";
    char src_sql[WDE_SQL_CAP], dst_sql[WDE_SQL_CAP], ins_sql[WDE_SQL_CAP];
    if (snprintf(src_sql, sizeof(src_sql), SEL, cols, "src", table, cols) >=
            (int)sizeof(src_sql) ||
        snprintf(dst_sql, sizeof(dst_sql), SEL, cols, "main", table, cols) >=
            (int)sizeof(dst_sql) ||
        snprintf(ins_sql, sizeof(ins_sql), "INSERT INTO main.%s(%s) "
                 "SELECT %s FROM src.%s", table, cols, cols, table) >=
            (int)sizeof(ins_sql))
        return ZCL_ERR(-22, "extract: SQL for %s overflows the buffer",
                       table);
    r = wde_copy_named(db, table, src_sql, ins_sql, dst_sql, out);
    if (r.ok && out->name)
        r = wde_src_columns_admit(db, table, cols, n_cols);
    return r;
}

/* Copy the wallet_ prefixed node_state rows -- the wallet-scoped
 * slice of the shared key/value table. The destination is fresh and
 * holds only these rows, so its ordered digest must equal the
 * source's wallet_ slice. */
static struct zcl_result wde_copy_state_keys(sqlite3 *db,
                                             struct wde_result *out)
{
    return wde_copy_named(db, "node_state[wallet_]",
        "SELECT key,value FROM src.node_state "
        "WHERE substr(key,1,7)='wallet_' ORDER BY key",
        "INSERT INTO main.node_state(key,value) "
        "SELECT key,value FROM src.node_state "
        "WHERE substr(key,1,7)='wallet_'",
        "SELECT key,value FROM main.node_state ORDER BY key", out);
}

static struct zcl_result wde_verify_integrity(sqlite3 *db)
{
    sqlite3_stmt *st = NULL;
    int prc = sqlite3_prepare_v2(db, "PRAGMA integrity_check", -1, &st, NULL);
    if (prc != SQLITE_OK || !st)
        return ZCL_ERR(-25, "extract: integrity_check prepare failed: %s",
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
        return ZCL_ERR(-26, "extract: integrity_check did not return ok");
    return ZCL_OK;
}

/* Remove the temp wallet file and its WAL sidecars; a removal failure
 * is logged, never hidden. */
static void wde_discard_tmp(const char *tmp)
{
    static const char *const SUFFIX[] = { "", "-wal", "-shm" };
    for (size_t i = 0; i < sizeof(SUFFIX) / sizeof(SUFFIX[0]); i++) {
        char path[640];
        int n = snprintf(path, sizeof(path), "%s%s", tmp, SUFFIX[i]);
        if (n < 0 || (size_t)n >= sizeof(path))
            continue;
        if (!platform_private_file_unlink_missing_ok(path))
            LOG_WARN("wallet_db_extract",
                     "cannot remove failed temporary %s: %s", path,
                     strerror(errno));
    }
}

/* Authority-grade flush of the verified temp file, the no-clobber
 * rename into place, and the parent-directory flush. After a
 * successful rename the file is complete and verified, so it is
 * never removed here. */
static struct zcl_result wde_publish(const char *tmp, const char *dest)
{
    char tmp_real[1024], tmp_parent[1024], dst_real[1024], dst_parent[1024];
    if (!platform_private_destination_resolve(tmp, tmp_real,
                                              sizeof(tmp_real), tmp_parent,
                                              sizeof(tmp_parent)) ||
        !platform_private_destination_resolve(dest, dst_real,
                                              sizeof(dst_real), dst_parent,
                                              sizeof(dst_parent)))
        return ZCL_ERR(-27, "extract: cannot resolve %s to publish it",
                       dest);
    struct platform_private_file file;
    platform_private_file_init(&file);
    if (!platform_private_file_open_locked(tmp_real, &file))
        return ZCL_ERR(-27, "extract: cannot reopen verified %s to publish",
                       tmp_real);
    if (!platform_private_file_authority_flush(&file)) {
        platform_private_file_close(&file);
        return ZCL_ERR(-28, "extract: durability barrier failed for %s",
                       tmp_real);
    }
    bool exists = false;
    bool moved = platform_private_file_publish_no_clobber(
        &file, tmp_real, dst_real, &exists);
    platform_private_file_close(&file);
    if (!moved)
        return exists ?
            ZCL_ERR(-29, "extract: %s already exists; refusing to replace "
                         "it", dst_real) :
            ZCL_ERR(-29, "extract: cannot rename verified %s into place",
                    tmp_real);
    if (!platform_private_parent_flush(dst_parent))
        return ZCL_ERR(-30, "extract: wallet.db is complete and verified "
                            "and was kept, but its directory entry may not "
                            "survive a power loss (directory flush failed)");
    return ZCL_OK;
}

/* Read-only ATTACH of the source: the URI's mode=ro makes every write
 * on src fail, so node.db is structurally never modified. */
static struct zcl_result wde_attach_source(sqlite3 *db, const char *path)
{
    char uri[1100];
    size_t o = 0;
    for (const char *p = "file:"; *p; p++)
        uri[o++] = *p;
    for (size_t i = 0; path[i] && o + 8 < sizeof(uri); i++) {
        char c = path[i];
        if (c == '\\' || c == '/')
            uri[o++] = '/';
        else if (c == '%' || c == '?' || c == '#')
            o += (size_t)snprintf(uri + o, sizeof(uri) - o, "%%%02X",
                                  (unsigned char)c);
        else
            uri[o++] = c;
    }
    if (o + 8 >= sizeof(uri) || !path[0])
        return ZCL_ERR(-31, "extract: node_db path is empty or too long");
    o += (size_t)snprintf(uri + o, sizeof(uri) - o, "?mode=ro");
    sqlite3_stmt *att = NULL;
    if (sqlite3_prepare_v2(db, "ATTACH DATABASE ? AS src", -1, &att, NULL) !=
            SQLITE_OK || !att)
        return ZCL_ERR(-31, "extract: cannot attach source read-only");
    sqlite3_bind_text(att, 1, uri, -1, SQLITE_TRANSIENT);
    int rc = AR_STEP_ROW_READONLY(att);
    sqlite3_finalize(att);
    if (rc != SQLITE_DONE)
        return ZCL_ERR(-32, "extract: cannot open %s read-only (rc=%d)",
                       path, rc);
    return ZCL_OK;
}

static void wde_fill_report(const struct wde_result *results,
                            size_t n_results, uint64_t total_rows,
                            struct wallet_db_extract_report *rep)
{
    struct sha3_256_ctx ctx;
    sha3_256_init(&ctx);
    wallet_db_digest_hash_be64(&ctx, 0x5A5A0001u); /* domain + version tag */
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

/* Argument and pre-existence admission plus the temp path. */
static struct zcl_result wde_precheck(const char *node_db_path,
                                      const char *wallet_db_path,
                                      char *tmp, size_t tmp_cap)
{
    if (!platform_private_path_absent(wallet_db_path))
        return ZCL_ERR(-10, "extract: refusing to overwrite existing %s",
                       wallet_db_path);
    if (platform_private_path_absent(node_db_path))
        return ZCL_ERR(-11, "extract: source %s does not exist",
                       node_db_path);
#if defined(_WIN32)
    long pid = (long)_getpid();
#else
    long pid = (long)getpid();
#endif
    if (snprintf(tmp, tmp_cap, "%s.tmp.%ld", wallet_db_path, pid) >=
            (int)tmp_cap)
        return ZCL_ERR(-12, "extract: temporary path is too long");
    wde_discard_tmp(tmp);
    return ZCL_OK;
}

/* Attach the source, copy every present table plus the wallet-scoped
 * state keys inside one read snapshot, and commit. */
static struct zcl_result wde_copy_phase(sqlite3 *db,
                                        const char *node_db_path,
                                        struct wde_result *results,
                                        size_t *n_results,
                                        uint64_t *total_rows)
{    size_t n_tables = 0;
    const char *const *tables = wallet_db_sqlite_tables(&n_tables);
    if (n_tables + 1 > WDE_MAX_RESULTS)
        return ZCL_ERR(-34, "extract: table catalog (%zu) exceeds the "
                            "results buffer", n_tables);
    struct zcl_result r = wde_attach_source(db, node_db_path);
    if (r.ok && sqlite3_exec(db, "BEGIN", NULL, NULL, NULL) != SQLITE_OK)
        r = ZCL_ERR(-33, "extract: cannot begin the copy transaction: %s",
                    sqlite3_errmsg(db));
    for (size_t i = 0; r.ok && i < n_tables; i++) {
        r = wde_copy_one_table(db, tables[i], &results[*n_results]);
        if (r.ok && results[*n_results].name) {
            *total_rows += (uint64_t)results[*n_results].rows;
            (*n_results)++;
        }
    }
    if (r.ok) {
        r = wde_copy_state_keys(db, &results[*n_results]);
        if (r.ok && results[*n_results].name) {
            *total_rows += (uint64_t)results[*n_results].rows;
            (*n_results)++;
        }
    }
    if (r.ok && sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK) {
        (void)sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
        r = ZCL_ERR(-35, "extract: commit failed: %s", sqlite3_errmsg(db));
    }
    if (r.ok && sqlite3_exec(db, "DETACH DATABASE src", NULL, NULL, NULL) !=
                    SQLITE_OK)
        r = ZCL_ERR(-36, "extract: detach of the source failed: %s",
                    sqlite3_errmsg(db));
    return r;
}

struct zcl_result wallet_db_extract_from_node_db(
    const char *node_db_path, const char *wallet_db_path,
    struct wallet_db_extract_report *report_out)
{
    if (!report_out)
        return ZCL_ERR(-1, "extract: report_out pointer is NULL");
    memset(report_out, 0, sizeof(*report_out));
    if (!node_db_path || !node_db_path[0])
        return ZCL_ERR(-1, "extract: node_db_path is NULL or empty");
    if (!wallet_db_path || !wallet_db_path[0])
        return ZCL_ERR(-1, "extract: wallet_db_path is NULL or empty");
    char tmp_path[640];
    struct zcl_result r = wde_precheck(node_db_path, wallet_db_path,
                                        tmp_path, sizeof(tmp_path));
    if (!r.ok)
        return r;
    struct wde_result results[WDE_MAX_RESULTS];
    memset(results, 0, sizeof(results));
    size_t n_results = 0;
    uint64_t total_rows = 0;    struct wallet_db_sqlite wdb;
    r = wallet_db_sqlite_open(&wdb, tmp_path, true);
    if (r.ok)
        r = wde_copy_phase(wdb.db, node_db_path, results, &n_results,
                           &total_rows);
    if (r.ok)
        r = wde_verify_integrity(wdb.db);
    if (r.ok) {
        wde_fill_report(results, n_results, total_rows, report_out);
        if (sqlite3_exec(wdb.db, "PRAGMA wal_checkpoint(TRUNCATE)", NULL,
                         NULL, NULL) != SQLITE_OK)
            r = ZCL_ERR(-37, "extract: WAL checkpoint failed: %s",
                        sqlite3_errmsg(wdb.db));
    }
    wallet_db_sqlite_close(&wdb);
    if (r.ok)
        r = wde_publish(tmp_path, wallet_db_path);
    if (!r.ok)
        wde_discard_tmp(tmp_path);
    return r;
}
