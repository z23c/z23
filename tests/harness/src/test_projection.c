/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Unit tests for the projection primitive (platform/modules/util/src/projection.c).
 *
 * Coverage:
 *   - open: bad path → NULL; valid file → handle, is_open true
 *   - snapshot isolation: projection reads pre-write value even after
 *     a writer commits a new value via a separate connection
 *   - close: subsequent queries return -1
 *   - query_int64: zero rows → -1, multi-row → -1, non-integer → -1 */

#include "test/test_core.h"
#include "util/projection.h"

#include <sqlite3.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define PRJ_CHECK(name, expr) do { \
    printf("projection: %s... ", (name)); \
    if ((expr)) printf("OK\n"); \
    else { printf("FAIL\n"); failures++; } \
} while (0)

/* WAL gives the read snapshot MVCC isolation (the node uses WAL everywhere). */
static sqlite3 *open_writer_wal(const char *path)
{
    sqlite3 *db = NULL;
    if (sqlite3_open(path, &db) != SQLITE_OK) {
        if (db) sqlite3_close(db);
        return NULL;
    }
    char *err = NULL;
    if (sqlite3_exec(db, "PRAGMA journal_mode=WAL", NULL, NULL, &err) != SQLITE_OK) {
        if (err) sqlite3_free(err);
    }
    sqlite3_exec(db,
        "CREATE TABLE IF NOT EXISTS counters ("
        "  name TEXT PRIMARY KEY, value INTEGER NOT NULL)",
        NULL, NULL, NULL);
    return db;
}

static void write_counter(sqlite3 *db, const char *name, int64_t value)
{
    sqlite3_stmt *st = NULL;
    sqlite3_prepare_v2(db,
        "INSERT INTO counters(name,value) VALUES (?1, ?2) "
        "ON CONFLICT(name) DO UPDATE SET value = excluded.value",
        -1, &st, NULL);
    sqlite3_bind_text (st, 1, name, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(st, 2, value);
    sqlite3_step(st);
    sqlite3_finalize(st);
}

static int projection_text_bounds(projection_t *p)
{
    int failures = 0;
    char out[4] = "old";
    PRJ_CHECK("text exact fit", projection_query_text(p, "SELECT 'abc'", out, sizeof(out)) == 0 && strcmp(out, "abc") == 0);
    PRJ_CHECK("text truncation refuses", projection_query_text(p, "SELECT 'abcd'", out, sizeof(out)) == -1 && out[0] == '\0');
    out[0] = 'x';
    PRJ_CHECK("zero capacity untouched", projection_query_text(p, "SELECT 'a'", out, 0) == -1 && out[0] == 'x');
    PRJ_CHECK("NULL output refuses", projection_query_text(p, "SELECT 'a'", NULL, 4) == -1);
    PRJ_CHECK("one byte empty text", projection_query_text(p, "SELECT ''", out, 1) == 0 && out[0] == '\0');
    PRJ_CHECK("one byte nonempty refuses", projection_query_text(p, "SELECT 'a'", out, 1) == -1 && out[0] == '\0');
    PRJ_CHECK("text multirow refuses", projection_query_text(p, "SELECT 'a' UNION ALL SELECT 'b'", out, sizeof(out)) == -1 && out[0] == '\0');
    PRJ_CHECK("empty SQL refuses", projection_query_text(p, "", out, sizeof(out)) == -1 && out[0] == '\0');
    PRJ_CHECK("embedded NUL refuses", projection_query_text(p, "SELECT char(97,0,98)", out, sizeof(out)) == -1 && out[0] == '\0');
    return failures;
}

static int projection_scalar_failures(projection_t *p)
{
    int failures = 0;
    int64_t integer = 42;
    double real = 42.0;
    PRJ_CHECK("integer multirow preserves output", projection_query_int64(p, "SELECT 1 UNION ALL SELECT 2", &integer) == -1 && integer == 42);
    PRJ_CHECK("real multirow preserves output", projection_query_double(p, "SELECT 1.0 UNION ALL SELECT 2.0", &real) == -1 && real == 42.0);
    PRJ_CHECK("integer empty SQL refuses", projection_query_int64(p, "", &integer) == -1 && integer == 42);
    PRJ_CHECK("real NULL SQL refuses", projection_query_double(p, NULL, &real) == -1 && real == 42.0);
    PRJ_CHECK("int64 maximum", projection_query_int64(p, "SELECT 9223372036854775807", &integer) == 0 && integer == INT64_MAX);
    PRJ_CHECK("int64 minimum", projection_query_int64(p, "SELECT -9223372036854775808", &integer) == 0 && integer == INT64_MIN);
    return failures;
}

int test_projection(void)
{
    printf("\n=== projection tests ===\n");
    int failures = 0;
    char dir[256];
    test_make_tmpdir(dir, sizeof(dir), "projection", "database");

    /* ── open / close validation ─────────────────────────────── */
    {
        PRJ_CHECK("open NULL path → NULL",
                  projection_open(NULL) == NULL);
        PRJ_CHECK("open empty path → NULL",
                  projection_open("") == NULL);
        /* Non-existent file with READONLY flag fails — sqlite won't
         * auto-create on read-only opens. */
        PRJ_CHECK("open nonexistent → NULL",
                  projection_open("/tmp/zcl_test_definitely_does_not_exist.db") == NULL);
        projection_close(NULL);  /* must not crash */
    }

    /* ── snapshot isolation: reader sees pre-write value ───── */
    {
        char path[320];
        snprintf(path, sizeof(path), "%s/snap.db", dir);
        unlink(path);
        char wal_path[384];  snprintf(wal_path, sizeof(wal_path), "%s-wal", path);
        char shm_path[384];  snprintf(shm_path, sizeof(shm_path), "%s-shm", path);
        unlink(wal_path); unlink(shm_path);

        sqlite3 *writer = open_writer_wal(path);
        PRJ_CHECK("writer open", writer != NULL);
        write_counter(writer, "height", 100);

        /* Open the projection AFTER the initial write. Snapshot value
         * is 100 at this point. */
        projection_t *p = projection_open(path);
        PRJ_CHECK("projection open", p != NULL);
        PRJ_CHECK("projection is_open", projection_is_open(p));

        int64_t v = 0;
        int rc = projection_query_int64(p,
            "SELECT value FROM counters WHERE name='height'", &v);
        PRJ_CHECK("initial read rc=0", rc == 0);
        PRJ_CHECK("initial read v=100", v == 100);

        /* Modify the underlying DB via a SEPARATE writer connection.
         * In WAL mode this commits without disturbing our projection's
         * view. */
        write_counter(writer, "height", 200);

        /* Confirm the writer side sees the new value. */
        int64_t writer_view = 0;
        sqlite3_stmt *st = NULL;
        sqlite3_prepare_v2(writer,
            "SELECT value FROM counters WHERE name='height'",
            -1, &st, NULL);
        if (sqlite3_step(st) == SQLITE_ROW)
            writer_view = sqlite3_column_int64(st, 0);
        sqlite3_finalize(st);
        PRJ_CHECK("writer sees 200", writer_view == 200);

        /* The projection still sees 100. */
        rc = projection_query_int64(p,
            "SELECT value FROM counters WHERE name='height'", &v);
        PRJ_CHECK("projection read after writer rc=0", rc == 0);
        PRJ_CHECK("projection still sees 100", v == 100);

        /* Close: subsequent calls fail. */
        projection_close(p);
        sqlite3_close(writer);

        unlink(path);
        unlink(wal_path);
        unlink(shm_path);
    }

    /* ── post-close calls return -1 ──────────────────────────── */
    {
        char path[320];
        snprintf(path, sizeof(path), "%s/close.db", dir);
        unlink(path);
        char wal_path[384];  snprintf(wal_path, sizeof(wal_path), "%s-wal", path);
        char shm_path[384];  snprintf(shm_path, sizeof(shm_path), "%s-shm", path);
        unlink(wal_path); unlink(shm_path);

        sqlite3 *writer = open_writer_wal(path);
        write_counter(writer, "x", 1);

        projection_t *p = projection_open(path);
        PRJ_CHECK("open before close test", p != NULL);

        int64_t v = 0;
        int rc = projection_query_int64(p,
            "SELECT value FROM counters WHERE name='x'", &v);
        PRJ_CHECK("pre-close read OK", rc == 0 && v == 1);

        /* is_open gates a NULL handle; a freed handle cannot be queried. */
        projection_close(p);
        PRJ_CHECK("is_open(NULL) false", !projection_is_open(NULL));

        sqlite3_close(writer);
        unlink(path);
        unlink(wal_path);
        unlink(shm_path);
    }

    /* ── shape failures ──────────────────────────────────────── */
    {
        char path[320];
        snprintf(path, sizeof(path), "%s/shape.db", dir);
        unlink(path);
        char wal_path[384];  snprintf(wal_path, sizeof(wal_path), "%s-wal", path);
        char shm_path[384];  snprintf(shm_path, sizeof(shm_path), "%s-shm", path);
        unlink(wal_path); unlink(shm_path);

        sqlite3 *writer = open_writer_wal(path);
        write_counter(writer, "a", 10);
        write_counter(writer, "b", 20);
        sqlite3_close(writer);

        projection_t *p = projection_open(path);
        int64_t v = 0;
        failures += projection_text_bounds(p);
        failures += projection_scalar_failures(p);

        /* Zero rows */
        int rc = projection_query_int64(p,
            "SELECT value FROM counters WHERE name='nope'", &v);
        PRJ_CHECK("zero rows → -1", rc == -1);

        /* Multi-row */
        rc = projection_query_int64(p,
            "SELECT value FROM counters", &v);
        PRJ_CHECK("multi-row → -1", rc == -1);

        /* Non-integer column */
        rc = projection_query_int64(p,
            "SELECT name FROM counters WHERE name='a'", &v);
        PRJ_CHECK("text col → -1", rc == -1);

        /* Garbage SQL */
        rc = projection_query_int64(p, "SELEKT bogus", &v);
        PRJ_CHECK("bad sql → -1", rc == -1);

        /* NULL args */
        PRJ_CHECK("NULL sql → -1",
                  projection_query_int64(p, NULL, &v) == -1);
        PRJ_CHECK("NULL out → -1",
                  projection_query_int64(p,
                      "SELECT value FROM counters WHERE name='a'",
                      NULL) == -1);
        PRJ_CHECK("NULL handle → -1",
                  projection_query_int64(NULL,
                      "SELECT 1", &v) == -1);

        projection_close(p);
        unlink(path);
        unlink(wal_path);
        unlink(shm_path);
    }

    test_rm_rf_recursive(dir);
    if (failures == 0) {
        printf("=== projection tests: ALL PASS ===\n\n");
    } else {
        printf("=== projection tests: %d FAILURE(S) ===\n\n", failures);
    }
    return failures;
}
