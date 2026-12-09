/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * wallet_db_separation slice 2 cases: the read-only parity verifier
 * (exact digest match after extraction, node.db untouched, every
 * fail-closed tamper refusal including views and triggers), the
 * strictly opt-in separate-wallet resolver (first-use extract+verify+
 * open, reuse of an existing wallet.db, removal of an output it cannot
 * verify, fresh-datadir 0600 creation) and -walletdb mode parsing.
 * Shared fixtures: test_wallet_db_separation_common.h. */

#include "test/test_wallet_db_separation_common.h"

#include "config/args.h"
#include "config/boot.h"
#include "wallet/wallet_sqlite_db.h"
#include "wallet/wallet_sqlite_verify.h"
#include "platform/private_file.h"
#include "util/safe_alloc.h"

#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#if !defined(_WIN32)
#include <sys/stat.h>
#include <sys/types.h>
#endif

/* Run one mutating statement against wallet.db on its own handle. */
static bool wds_wallet_exec(const char *path, const char *sql)
{
    sqlite3 *db = NULL;
    if (sqlite3_open(path, &db) != SQLITE_OK) {
        sqlite3_close(db);
        return false;
    }
    bool ok = sqlite3_exec(db, sql, NULL, NULL, NULL) == SQLITE_OK;
    sqlite3_close(db);
    return ok;
}

/* Flip one byte inside the SQLite header magic (offset 5): a
 * corruption no integrity check can miss. */
static bool wds_flip_header_byte(const char *path)
{
    FILE *fp = fopen(path, "r+b");
    bool ok = fp && fseek(fp, 5, SEEK_SET) == 0;
    int c = ok ? fgetc(fp) : EOF;
    ok = ok && c != EOF && fseek(fp, 5, SEEK_SET) == 0 &&
         fputc(c ^ 0xFF, fp) != EOF;
    if (fp)
        fclose(fp);
    return ok;
}

static bool wds_report_zeroed(const struct wallet_db_extract_report *rep)
{
    for (size_t i = 0; i < sizeof(rep->digest_sha3_256); i++)
        if (rep->digest_sha3_256[i] != 0)
            return false;
    return rep->tables_copied == 0 && rep->total_rows == 0;
}

#if !defined(_WIN32)
static bool wds_file_meta(const char *path, off_t *size, time_t *mtime)
{
    struct stat st;
    if (stat(path, &st) != 0)
        return false;
    *size = st.st_size;
    *mtime = st.st_mtime;
    return true;
}
#endif

/* Hand-built minimal node.db for the drift case: node_state with one
 * wallet_ key plus a wallet_labels holding the wallet schema's column
 * SET in a different order -- extraction admits it (name-mapped copy)
 * while the verifier's ordered column-list comparison refuses it. */
static bool wds_seed_drift_node_db(const char *dbpath, bool reordered)
{
    sqlite3 *db = NULL;
    if (sqlite3_open(dbpath, &db) != SQLITE_OK) {
        sqlite3_close(db);
        return false;
    }
    bool ok = sqlite3_exec(db, reordered ?
        "CREATE TABLE wallet_labels (label TEXT PRIMARY KEY,"
        "address TEXT NOT NULL,updated_at INTEGER NOT NULL DEFAULT 0);"
        "INSERT INTO wallet_labels(label,address,updated_at) VALUES"
        "('spending','t1exampleaddr0000000000000000000001',1000);" : "",
        NULL, NULL, NULL) == SQLITE_OK;
    ok = ok && sqlite3_exec(db, "CREATE TABLE node_state ("
        "key TEXT PRIMARY KEY,value BLOB);"
        "INSERT INTO node_state(key,value) VALUES"
        "('wallet_best_block',x'bb');", NULL, NULL, NULL) == SQLITE_OK;
    sqlite3_close(db);
    return ok;
}

/* (a) verification passes right after extraction, agrees with the
 * extraction report digest, and does not touch node.db. */
static int t_verify_passes_after_extract(void)
{
    int failures = 0;
    TEST("wallet_db_separation: verify passes right after extraction "
         "and leaves node.db untouched") {
        struct wds_fixture f;
        struct wallet_db_extract_report rep, vrep;
        uint8_t node_before[32], node_after[32];
        ASSERT(wds_make_extracted(&f, "vok", &rep));
        ASSERT(wds_file_sha3(f.dbpath, node_before) == 0);
#if !defined(_WIN32)
        off_t size_before, size_after;
        time_t mtime_before, mtime_after;
        ASSERT(wds_file_meta(f.dbpath, &size_before, &mtime_before));
#endif
        struct zcl_result r = wallet_db_verify_against_node_db(
            f.dbpath, f.wallet_path, &vrep);
        ASSERT_RESULT_OK(r);
        ASSERT_EQ(vrep.tables_copied, rep.tables_copied);
        ASSERT_EQ(vrep.total_rows, rep.total_rows);
        ASSERT(memcmp(vrep.digest_sha3_256, rep.digest_sha3_256, 32) == 0);
        ASSERT(wds_file_sha3(f.dbpath, node_after) == 0);
        ASSERT(memcmp(node_before, node_after, 32) == 0);
#if !defined(_WIN32)
        ASSERT(wds_file_meta(f.dbpath, &size_after, &mtime_after) &&
               size_before == size_after && mtime_before == mtime_after);
#endif
        wds_fixture_tear_down(&f);
        PASS();
    } _test_next:;
    return failures;
}

/* (b) every tamper, corruption and missing-file case fails closed and
 * leaves the report zeroed. */
static int t_verify_fail_closed(void)
{
    int failures = 0;
    TEST("wallet_db_separation: verify fails closed on tampered value, "
         "extra row, missing row, rogue table, corrupt file and missing "
         "files") {
        struct wds_fixture f;
        struct wallet_db_extract_report rep, vrep;

        /* single-byte value tamper inside wallet.db */
        ASSERT(wds_make_extracted(&f, "tamper", &rep));
        ASSERT(wds_wallet_exec(f.wallet_path, "UPDATE wallet_labels SET "
            "label='spXnding' WHERE label='spending'"));
        memset(&vrep, 0xA5, sizeof(vrep));
        ASSERT(!wallet_db_verify_against_node_db(f.dbpath, f.wallet_path,
                                                 &vrep).ok);
        ASSERT(wds_report_zeroed(&vrep));
        wds_fixture_tear_down(&f);

        /* extra row that exists nowhere in node.db */
        ASSERT(wds_make_extracted(&f, "extra", &rep));
        ASSERT(wds_wallet_exec(f.wallet_path, "INSERT INTO "
            "wallet_labels(address,label,updated_at) "
            "VALUES('t1extraaddr0000000000000000000099','x',9)"));
        ASSERT(!wallet_db_verify_against_node_db(f.dbpath, f.wallet_path,
                                                 &vrep).ok);
        wds_fixture_tear_down(&f);

        /* missing row node.db still holds */
        ASSERT(wds_make_extracted(&f, "missing", &rep));
        ASSERT(wds_wallet_exec(f.wallet_path, "DELETE FROM wallet_labels "
            "WHERE label='spending'"));
        ASSERT(!wallet_db_verify_against_node_db(f.dbpath, f.wallet_path,
                                                 &vrep).ok);
        wds_fixture_tear_down(&f);

        /* tampered wallet-scoped node_state value */
        ASSERT(wds_make_extracted(&f, "state", &rep));
        ASSERT(wds_wallet_exec(f.wallet_path, "UPDATE node_state SET "
            "value=x'cc' WHERE key='wallet_best_block'"));
        ASSERT(!wallet_db_verify_against_node_db(f.dbpath, f.wallet_path,
                                                 &vrep).ok);
        wds_fixture_tear_down(&f);

        /* unexpected non-wallet table inside wallet.db */
        ASSERT(wds_make_extracted(&f, "rogue", &rep));
        ASSERT(wds_wallet_exec(f.wallet_path, "CREATE TABLE blocks ("
            "hash BLOB PRIMARY KEY)"));
        ASSERT(!wallet_db_verify_against_node_db(f.dbpath, f.wallet_path,
                                                 &vrep).ok);
        wds_fixture_tear_down(&f);

        /* a view is not a wallet-room object (it can shadow reads) */
        ASSERT(wds_make_extracted(&f, "view", &rep));
        ASSERT(wds_wallet_exec(f.wallet_path, "CREATE VIEW rogue_view AS "
            "SELECT 1"));
        ASSERT(!wallet_db_verify_against_node_db(f.dbpath, f.wallet_path,
                                                 &vrep).ok);
        wds_fixture_tear_down(&f);

        /* a trigger executes on the first later write: never admitted */
        ASSERT(wds_make_extracted(&f, "trig", &rep));
        ASSERT(wds_wallet_exec(f.wallet_path, "CREATE TRIGGER rogue_trig "
            "AFTER INSERT ON wallet_labels BEGIN SELECT 1; END"));
        ASSERT(!wallet_db_verify_against_node_db(f.dbpath, f.wallet_path,
                                                 &vrep).ok);
        wds_fixture_tear_down(&f);

        /* extra node_state column in wallet.db: a data channel the
         * fixed key,value digest reads around */
        ASSERT(wds_make_extracted(&f, "statecol", &rep));
        ASSERT(wds_wallet_exec(f.wallet_path, "ALTER TABLE node_state "
            "ADD COLUMN smuggled BLOB; UPDATE node_state SET "
            "smuggled=x'dead'"));
        ASSERT(!wallet_db_verify_against_node_db(f.dbpath, f.wallet_path,
                                                 &vrep).ok);
        wds_fixture_tear_down(&f);

        /* corrupt wallet.db (header magic flipped) */
        ASSERT(wds_make_extracted(&f, "corrupt", &rep));
        ASSERT(wds_flip_header_byte(f.wallet_path));
        ASSERT(!wallet_db_verify_against_node_db(f.dbpath, f.wallet_path,
                                                 &vrep).ok);
        wds_fixture_tear_down(&f);

        /* missing wallet.db with node.db present */
        ASSERT(wds_fixture_init(&f, "nowallet"));
        ASSERT(wds_seed_node_db(f.dbpath));
        ASSERT(!wallet_db_verify_against_node_db(f.dbpath, f.wallet_path,
                                                 &vrep).ok);
        wds_fixture_tear_down(&f);

        /* missing node.db with wallet.db present */
        ASSERT(wds_make_extracted(&f, "nonode", &rep));
        ASSERT(!wallet_db_verify_against_node_db("/nonexistent/path/node.db",
                                                 f.wallet_path, &vrep).ok);
        wds_fixture_tear_down(&f);
        PASS();
    } _test_next:;
    return failures;
}

/* (c)(i) first use: node.db only -> auto-extract, verify, open. */
static int t_prepare_first_use_extracts(void)
{
    int failures = 0;
    TEST("wallet_db_separation: separate_prepare on a node.db-only "
         "datadir extracts, verifies parity and opens wallet.db; node.db "
         "untouched") {
        struct wds_fixture f;
        struct wallet_db_sqlite wdb;
        struct wallet_db_extract_report rep;
        bool extracted = false;
        uint8_t node_before[32], node_after[32];
        ASSERT(wds_fixture_init(&f, "prep1"));
        ASSERT(wds_seed_node_db(f.dbpath));
        ASSERT(wds_file_sha3(f.dbpath, node_before) == 0);
        struct zcl_result r = wallet_db_separate_prepare(f.datadir, &wdb,
                                                          &rep, &extracted);
        ASSERT_RESULT_OK(r);
        ASSERT(wdb.open && extracted);
        ASSERT_EQ(rep.tables_copied, 21);
        ASSERT_EQ(rep.total_rows, 16);
        wallet_db_sqlite_close(&wdb);
        ASSERT(wds_count_rows(f.wallet_path, "wallet_keys") == 3);
        ASSERT(wds_count_tmp_files(&f) == 0);
        ASSERT(wds_file_sha3(f.dbpath, node_after) == 0 &&
               memcmp(node_before, node_after, 32) == 0);
        wds_fixture_tear_down(&f);
        PASS();
    } _test_next:;
    return failures;
}

/* (c)(ii) second use: the existing wallet.db is opened as-is, never
 * re-extracted (a marker row only the kept file can hold proves it). */
static int t_prepare_reuses_existing(void)
{
    int failures = 0;
    TEST("wallet_db_separation: second separate_prepare opens the "
         "existing wallet.db without re-extracting") {
        struct wds_fixture f;
        struct wallet_db_sqlite wdb;
        struct wallet_db_extract_report rep;
        bool extracted = false;
        uint8_t node_before[32], node_after[32];
        ASSERT(wds_fixture_init(&f, "prep2"));
        ASSERT(wds_seed_node_db(f.dbpath));
        ASSERT(wds_file_sha3(f.dbpath, node_before) == 0);
        ASSERT(wallet_db_separate_prepare(f.datadir, &wdb, &rep,
                                          &extracted).ok);
        ASSERT(extracted);
        wallet_db_sqlite_close(&wdb);
        ASSERT(wds_wallet_exec(f.wallet_path, "INSERT INTO "
            "wallet_labels(address,label,updated_at) "
            "VALUES('t1markeraddr0000000000000000000098','kept',7)"));
        extracted = true; /* sentinel: must be reset to false */
        ASSERT(wallet_db_separate_prepare(f.datadir, &wdb, &rep,
                                          &extracted).ok);
        ASSERT(wdb.open && !extracted);
        wallet_db_sqlite_close(&wdb);
        ASSERT(wds_count_rows(f.wallet_path, "wallet_labels") == 3);
        ASSERT(wds_count_tmp_files(&f) == 0);
        ASSERT(wds_file_sha3(f.dbpath, node_after) == 0 &&
               memcmp(node_before, node_after, 32) == 0);
        wds_fixture_tear_down(&f);
        PASS();
    } _test_next:;
    return failures;
}

/* (c)(iii) fresh empty datadir -> create wallet.db (0600 on POSIX), and
 * an unextractable node.db fails closed leaving no wallet.db. */
static int t_prepare_fresh_and_refusal(void)
{
    int failures = 0;
    TEST("wallet_db_separation: separate_prepare on a fresh empty "
         "datadir creates a 0600 wallet.db; a corrupt node.db refuses "
         "cleanly") {
        struct wds_fixture f;
        struct wallet_db_sqlite wdb;
        struct wallet_db_extract_report rep;
        bool extracted = true;
        ASSERT(wds_fixture_init(&f, "prep3"));
        ASSERT(wallet_db_separate_prepare(f.datadir, &wdb, &rep,
                                          &extracted).ok);
        ASSERT(wdb.open);
        ASSERT(!extracted);
        ASSERT_EQ(rep.tables_copied, 0);
        ASSERT_EQ(rep.total_rows, 0);
        wallet_db_sqlite_close(&wdb);
        ASSERT(wds_count_rows(f.wallet_path, "wallet_keys") == 0);
        ASSERT(wds_count_rows(f.wallet_path, "node_state") == 0);
#if !defined(_WIN32)
        struct stat st;
        ASSERT(stat(f.wallet_path, &st) == 0);
        ASSERT_EQ((int)(st.st_mode & 0777), 0600);
#endif
        wds_fixture_tear_down(&f);

        /* a node.db too corrupt to extract leaves no wallet.db and a
         * zeroed, closed handle */
        ASSERT(wds_fixture_init(&f, "prep4"));
        FILE *fp = fopen(f.dbpath, "wb");
        ASSERT(fp);
        ASSERT(fwrite("not a database at all....", 1, 25, fp) == 25);
        fclose(fp);
        extracted = true;
        ASSERT(!wallet_db_separate_prepare(f.datadir, &wdb, &rep,
                                           &extracted).ok);
        ASSERT(!wdb.open);
        ASSERT(!extracted);
        ASSERT(platform_private_path_absent(f.wallet_path));
        ASSERT(wds_count_tmp_files(&f) == 0);
        wds_fixture_tear_down(&f);
        PASS();
    } _test_next:;
    return failures;
}

/* (c) failure between extraction and verification: extraction admits a
 * same-set reordered wallet_labels, verification refuses the ordered
 * drift, and the resolver removes the unverified wallet.db it just
 * created instead of leaving it for a later call to open as existing. */
static int t_prepare_verify_fail_removes(void)
{
    int failures = 0;
    TEST("wallet_db_separation: a wallet.db the resolver cannot verify "
         "after extracting it is removed, never left behind") {
        struct wds_fixture f;
        struct wallet_db_sqlite wdb;
        struct wallet_db_extract_report rep;
        bool extracted = true;
        uint8_t node_before[32], node_after[32];
        ASSERT(wds_fixture_init(&f, "vfail"));
        ASSERT(wds_seed_drift_node_db(f.dbpath, true));
        ASSERT(wds_file_sha3(f.dbpath, node_before) == 0);
        ASSERT(!wallet_db_separate_prepare(f.datadir, &wdb, &rep,
                                           &extracted).ok);
        ASSERT(!wdb.open && !extracted);
        ASSERT(platform_private_path_absent(f.wallet_path));
        ASSERT(wds_count_tmp_files(&f) == 0);
        ASSERT(wds_file_sha3(f.dbpath, node_after) == 0 &&
               memcmp(node_before, node_after, 32) == 0);
        wds_fixture_tear_down(&f);
        PASS();
    } _test_next:;
    return failures;
}

/* (d) -walletdb mode parsing: the wallet primitive. */
static int t_mode_parse(void)
{
    int failures = 0;
    TEST("wallet_db_separation: mode parse accepts shared/separate, "
         "defaults shared, refuses unknown values") {
        enum wallet_db_mode m = WALLET_DB_MODE_SEPARATE;
        ASSERT(wallet_db_mode_parse(NULL, &m).ok);
        ASSERT_EQ(m, WALLET_DB_MODE_SHARED);
        ASSERT(wallet_db_mode_parse("", &m).ok &&
               m == WALLET_DB_MODE_SHARED);
        ASSERT(wallet_db_mode_parse("shared", &m).ok &&
               m == WALLET_DB_MODE_SHARED);
        ASSERT(wallet_db_mode_parse("separate", &m).ok &&
               m == WALLET_DB_MODE_SEPARATE);
        m = WALLET_DB_MODE_SHARED;
        ASSERT(!wallet_db_mode_parse("bogus", &m).ok);
        ASSERT_EQ(m, WALLET_DB_MODE_SHARED);
        ASSERT(!wallet_db_mode_parse("SHARED", &m).ok);
        ASSERT(!wallet_db_mode_parse("seperate", &m).ok);
        PASS();
    } _test_next:;
    return failures;
}

/* (d) -walletdb mode parsing: the args seam (z23.conf route). */
static int t_args_wallet_db_policy(void)
{
    int failures = 0;
    TEST("wallet_db_separation: args resolution applies -walletdb "
         "fail-closed and keeps the default shared") {
        struct app_context *c = zcl_calloc(1, sizeof(*c), "wds_args");
        ASSERT(c);
        app_context_defaults(c);
        ASSERT_EQ(c->wallet_db_mode, WALLET_DB_MODE_SHARED);
        ASSERT_EQ(args_resolve_wallet_db_mode(c, "separate"), 0);
        ASSERT_EQ(c->wallet_db_mode, WALLET_DB_MODE_SEPARATE);
        ASSERT_EQ(args_resolve_wallet_db_mode(c, "shared"), 0);
        ASSERT_EQ(c->wallet_db_mode, WALLET_DB_MODE_SHARED);
        ASSERT(args_resolve_wallet_db_mode(c, NULL) == 0 &&
               c->wallet_db_mode == WALLET_DB_MODE_SHARED);
        ASSERT(args_resolve_wallet_db_mode(c, "seperate") == 1 &&
               c->wallet_db_mode == WALLET_DB_MODE_SHARED);
        free(c);
        PASS();
    } _test_next:;
    return failures;
}

int wallet_db_separation_slice2_cases(void)
{
    int failures = 0;
    failures += t_verify_passes_after_extract();
    failures += t_verify_fail_closed();
    failures += t_prepare_first_use_extracts();
    failures += t_prepare_reuses_existing();
    failures += t_prepare_fresh_and_refusal();
    failures += t_prepare_verify_fail_removes();
    failures += t_mode_parse();
    failures += t_args_wallet_db_policy();
    return failures;
}
