/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * sqlq — read-only SQL query CLI over any sqlite database file.
 *
 * The operator/diagnosis story: python is banned in this repo and the
 * sqlite3 CLI is not installed on the host, so ad-hoc inspection of the
 * node's sqlite stores (the `consensus.db` kernel store's stage cursors —
 * `progress.kv` on a pre-flip datadir — node.db tables, or a copied fixture
 * datadir) from a shell needs a vendored-sqlite C tool (same precedent as
 * tools/p2_invariant_check.c). `core storage query` covers node.db but
 * cannot reach the kernel store or a copied fixture datadir.
 *
 *   build/bin/sqlq <db-path> <SELECT ...>
 *
 * Opens SQLITE_OPEN_READONLY (never creates, never writes, WAL-reader
 * safe against a live node). An empty path is refused because SQLite opens
 * a private temporary database for it. Prints rows tab-separated, NULL as
 * "NULL", BLOBs as lowercase hex. Exit 0 on success, 1 on usage/open/SQL
 * error.
 */

#include "multicall.h"
#include "base/hex.h"
#include <sqlite3.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

/* Validate without preparing another statement: some PRAGMAs take effect
 * during prepare. SQLite permits empty statements and trailing comments. */
static bool sqlq_empty_tail(const char *tail)
{
    while (*tail) {
        if (strchr(" \t\r\n\f\v;", *tail)) {
            tail++;
        } else if (tail[0] == '-' && tail[1] == '-') {
            tail += 2;
            while (*tail && *tail != '\n') tail++;
        } else if (tail[0] == '/' && tail[1] == '*') {
            const char *end = strstr(tail + 2, "*/");
            if (!end) return true;
            tail = end + 2;
        } else {
            return false;
        }
    }
    return true;
}

static sqlite3_stmt *sqlq_prepare(sqlite3 *db, const char *sql)
{
    sqlite3_stmt *st = NULL;
    const char *tail = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &st, &tail) != SQLITE_OK) {
        fprintf(stderr, "sqlq: prepare failed: %s\n", sqlite3_errmsg(db));
        return NULL;
    }
    if (!sqlq_empty_tail(tail)) {
        fputs("sqlq: expected one statement; trailing SQL is not allowed\n", stderr);
        sqlite3_finalize(st);
        return NULL;
    }
    /* There is no binding interface: SQLite would silently substitute NULL. */
    if (sqlite3_bind_parameter_count(st) != 0) {
        fputs("sqlq: unbound SQL parameters are not supported; use literal values\n", stderr);
        sqlite3_finalize(st);
        return NULL;
    }
    return st;
}

static int finish_stdout(int rc)
{
    if (fflush(stdout) != 0 || ferror(stdout)) {
        fputs("sqlq: stdout write failed\n", stderr);
        return 1;
    }
    return rc;
}

static bool sqlq_print_text(sqlite3_stmt *st, int column)
{
    const unsigned char *text = sqlite3_column_text(st, column);
    if (!text) {
        fprintf(stderr, "sqlq: column %d text conversion failed: %s\n",
                column, sqlite3_errmsg(sqlite3_db_handle(st)));
        return false;
    }
    int length = sqlite3_column_bytes(st, column);
    return fwrite(text, 1, (size_t)length, stdout) == (size_t)length;
}

static bool sqlq_print_blob(sqlite3_stmt *st, int column)
{
    const unsigned char *bytes = sqlite3_column_blob(st, column);
    if (!bytes && sqlite3_errcode(sqlite3_db_handle(st)) == SQLITE_NOMEM) {
        fprintf(stderr, "sqlq: column %d blob conversion failed\n", column);
        return false;
    }
    int len = sqlite3_column_bytes(st, column);
    enum { SQLQ_BLOB_CHUNK = 4096 };
    char encoded[SQLQ_BLOB_CHUNK * 2 + 1];
    for (size_t offset = 0; offset < (size_t)len;) {
        size_t chunk = (size_t)len - offset;
        if (chunk > SQLQ_BLOB_CHUNK) chunk = SQLQ_BLOB_CHUNK;
        zcl_hex_encode(bytes + offset, chunk, encoded);
        if (fwrite(encoded, 2, chunk, stdout) != chunk) return false;
        offset += chunk;
    }
    return true;
}

static bool sqlq_allowed_prefix(const char *sql)
{
    return strncasecmp(sql, "SELECT", 6) == 0 ||
           strncasecmp(sql, "PRAGMA", 6) == 0;
}

/* Opens the database read-only. Returns NULL after reporting why the
 * handle cannot be used. */
static sqlite3 *sqlq_open(const char *path)
{
    if (!*path) {
        fputs("sqlq: empty database path\n", stderr);
        return NULL;
    }
    sqlite3 *db = NULL;
    if (sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) {
        fprintf(stderr, "sqlq: open failed: %s\n",
                db ? sqlite3_errmsg(db) : "out of memory");
        sqlite3_close_v2(db);
        return NULL;
    }
    sqlite3_busy_timeout(db, 2000);
    return db;
}

static bool sqlq_print_row(sqlite3_stmt *st)
{
    int n = sqlite3_column_count(st);
    for (int i = 0; i < n; i++) {
        if (i) fputc('\t', stdout);
        switch (sqlite3_column_type(st, i)) {
        case SQLITE_NULL:
            fputs("NULL", stdout);
            break;
        case SQLITE_BLOB:
            if (!sqlq_print_blob(st, i)) return false;
            break;
        default:
            if (!sqlq_print_text(st, i)) return false;
        }
    }
    fputc('\n', stdout);
    return !ferror(stdout);
}

/* Steps one statement, printing each row until it completes or a row
 * cannot be written. Returns SQLITE_DONE, the step error code, or
 * SQLQ_OUTPUT_FAILED. */
enum { SQLQ_OUTPUT_FAILED = 0 };

static int sqlq_rows(sqlite3_stmt *st)
{
    int rc;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) // raw-sql-ok:read-only-diagnostic-cli
        if (!sqlq_print_row(st))
            return SQLQ_OUTPUT_FAILED;
    return rc;
}

int sqlq_main(int argc, char **argv)
{
    if (argc != 3) {
        fputs("usage: sqlq <db-path> <SELECT ...>\n", stderr);
        return 1;
    }
    if (!sqlq_allowed_prefix(argv[2])) {
        fputs("sqlq: read-only — SELECT/PRAGMA only\n", stderr);
        return 1;
    }
    sqlite3 *db = sqlq_open(argv[1]);
    if (!db)
        return 1;
    sqlite3_stmt *st = sqlq_prepare(db, argv[2]);
    bool ok = false;
    if (st) {
        int rc = sqlq_rows(st);
        ok = rc == SQLITE_DONE;
        if (!ok && rc != SQLQ_OUTPUT_FAILED)
            fprintf(stderr, "sqlq: step failed: %s\n", sqlite3_errmsg(db));
        int final = sqlite3_finalize(st);
        if (ok && final != SQLITE_OK) {
            fprintf(stderr, "sqlq: finalize failed: %s\n", sqlite3_errmsg(db));
            ok = false;
        }
    }
    sqlite3_close_v2(db);
    return finish_stdout(ok ? 0 : 1);
}
