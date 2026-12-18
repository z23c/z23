/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * wallet_db_separation custody cases: the standalone wallet.db under
 * the existing wallet_sqlite layer (custody pragmas and 0600 in
 * force, key material cleansed after reading), VACUUM while node.db
 * has an open reader, idempotent re-extraction, and every fail-closed
 * refusal. Shared fixtures live in test/test_wallet_db_separation_common.h;
 * part of the test_wallet_db_separation group. */

#include "test/test_wallet_db_separation_common.h"

#include "base/cleanse.h"
#include "wallet/wallet_sqlite_db.h"
#include "wallet/keystore.h"
#include "wallet/wallet.h"
#include "wallet/wallet_canary.h"
#include "wallet/wallet_sqlite.h"
#include "platform/private_file.h"
#include "util/safe_alloc.h"

#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if !defined(_WIN32)
#include <sys/stat.h>
#endif

static int t_wallet_sqlite_reads_standalone(void)
{
    int failures = 0;
    TEST("wallet_db_separation: wallet_sqlite opens the standalone "
         "wallet.db, custody pragmas and 0600 in force") {
        struct wds_fixture f;
        struct wallet_db_extract_report rep;
        ASSERT(wds_make_extracted(&f, "wsql", &rep));

        struct wallet_db_sqlite wdb;
        struct zcl_result r = wallet_db_sqlite_open(&wdb, f.wallet_path, false);
        ASSERT_RESULT_OK(r);
        ASSERT(wdb.open);

        struct wallet_sqlite ws;
        r = wallet_sqlite_open_r(&ws, wdb.db);
        ASSERT_RESULT_OK(r);

        struct wallet *w = zcl_calloc(1, sizeof(*w), "wds_wallet");
        ASSERT(w);
        keystore_init(&w->keystore);
        sapling_keystore_init(&w->sapling_keys);
        zcl_mutex_init(&w->cs);
        r = wallet_sqlite_read_keys_r(&ws, w);
        ASSERT_RESULT_OK(r);
        ASSERT_EQ(w->keystore.num_keys, (size_t)3);

        /* The canary subsystem round-trips its probe on the
         * standalone file. */
        ASSERT(wallet_canary_run(wdb.db, NULL) == WALLET_CANARY_OK);

        /* Custody posture of the open handle. */
        ASSERT_EQ(wds_pragma_int(wdb.db, "PRAGMA foreign_keys"), 1);
        ASSERT_EQ(wds_pragma_int(wdb.db, "PRAGMA synchronous"), 2);
        ASSERT_EQ(wds_pragma_int(wdb.db, "PRAGMA secure_delete"), 1);
        char mode[16];
        wds_pragma_text(wdb.db, "PRAGMA journal_mode", mode, sizeof(mode));
        ASSERT_STR_EQ(mode, "wal");
#if !defined(_WIN32)
        struct stat st;
        ASSERT(stat(f.wallet_path, &st) == 0);
        ASSERT_EQ((int)(st.st_mode & 0777), 0600);
#endif

        /* Labels read back identically; chain tables stay absent
         * after the schema idempotence pass. */
        ASSERT(wds_count_rows(f.wallet_path, "wallet_labels") == 2);
        ASSERT(wds_count_rows(f.wallet_path, "blocks") < 0);
        ASSERT(wds_count_rows(f.wallet_path, "utxos") < 0);

        wallet_sqlite_close(&ws);
        wallet_db_sqlite_close(&wdb);
        /* Key material is scrubbed before the wallet struct is freed:
         * keystore_free and sapling_keystore_free cleanse their own
         * slots; the final cleanse covers the rest of the struct. */
        keystore_free(&w->keystore);
        sapling_keystore_free(&w->sapling_keys);
        zcl_mutex_destroy(&w->cs);
        memory_cleanse(w, sizeof(*w));
        free(w);
        wds_fixture_tear_down(&f);
        PASS();
    } _test_next:;
    return failures;
}

static int t_vacuum_with_node_db_reader(void)
{
    int failures = 0;
    TEST("wallet_db_separation: VACUUM on wallet.db succeeds while "
         "node.db has an open reader") {
        struct wds_fixture f;
        struct wallet_db_extract_report rep;
        uint8_t before[32], after[32];
        ASSERT(wds_make_extracted(&f, "vac", &rep));
        ASSERT(wds_file_sha3(f.dbpath, before) == 0);

        sqlite3 *reader = NULL;
        ASSERT(sqlite3_open_v2(f.dbpath, &reader, SQLITE_OPEN_READONLY,
                               NULL) == SQLITE_OK);
        sqlite3_stmt *pin = NULL;
        ASSERT(sqlite3_prepare_v2(reader, "SELECT count(*) FROM blocks",
                                  -1, &pin, NULL) == SQLITE_OK);
        ASSERT(sqlite3_step(pin) == SQLITE_ROW);
        sqlite3_finalize(pin);

        struct wallet_db_sqlite wdb;
        struct zcl_result r = wallet_db_sqlite_open(&wdb, f.wallet_path, false);
        ASSERT_RESULT_OK(r);
        r = wallet_db_sqlite_vacuum(&wdb);
        ASSERT_RESULT_OK(r);
        ASSERT(wds_count_rows(f.wallet_path, "wallet_keys") == 3);
        ASSERT(wds_count_tmp_files(&f) == 0);
        ASSERT_EQ(wds_pragma_int(wdb.db, "PRAGMA secure_delete"), 1);

        wallet_db_sqlite_close(&wdb);
        sqlite3_close(reader);
        ASSERT(wds_file_sha3(f.dbpath, after) == 0);
        ASSERT(memcmp(before, after, 32) == 0);
        wds_fixture_tear_down(&f);
        PASS();
    } _test_next:;
    return failures;
}

static int t_idempotent_reextract(void)
{
    int failures = 0;
    TEST("wallet_db_separation: re-extraction is idempotent (identical "
         "report digest and row counts)") {
        struct wds_fixture f;
        struct wallet_db_extract_report r1, r2;
        ASSERT(wds_fixture_init(&f, "idem"));
        ASSERT(wds_seed_node_db(f.dbpath));
        char second[352];
        snprintf(second, sizeof(second), "%s/wallet2.db", f.datadir);
        struct zcl_result r = wallet_db_extract_from_node_db(
            f.dbpath, f.wallet_path, &r1);
        ASSERT_RESULT_OK(r);
        r = wallet_db_extract_from_node_db(f.dbpath, second, &r2);
        ASSERT_RESULT_OK(r);
        ASSERT_EQ(r1.tables_copied, r2.tables_copied);
        ASSERT_EQ(r1.total_rows, r2.total_rows);
        ASSERT(memcmp(r1.digest_sha3_256, r2.digest_sha3_256, 32) == 0);
        ASSERT(wds_count_rows(second, "wallet_keys") == 3);
        ASSERT(wds_count_rows(second, "wallet_sapling_notes") == 2);
        wds_fixture_tear_down(&f);
        PASS();
    } _test_next:;
    return failures;
}

static int t_fail_closed_refusals(void)
{
    int failures = 0;
    TEST("wallet_db_separation: existing wallet.db never overwritten; "
         "missing, corrupt and unmigrated sources refuse cleanly") {
        struct wds_fixture f;
        struct wallet_db_extract_report rep;
        uint8_t before[32], after[32];

        /* An existing destination refuses before a byte is written. */
        ASSERT(wds_make_extracted(&f, "ref", &rep));
        ASSERT(wds_file_sha3(f.wallet_path, before) == 0);
        ASSERT(!wallet_db_extract_from_node_db(f.dbpath, f.wallet_path,
                                               &rep).ok);
        ASSERT(wds_file_sha3(f.wallet_path, after) == 0);
        ASSERT(memcmp(before, after, 32) == 0);
        ASSERT(wds_count_tmp_files(&f) == 0);
        wds_fixture_tear_down(&f);

        /* A missing source refuses with no stray files. */
        ASSERT(wds_fixture_init(&f, "miss"));
        ASSERT(!wallet_db_extract_from_node_db(
            "/nonexistent/path/node.db", f.wallet_path, &rep).ok);
        ASSERT(platform_private_path_absent(f.wallet_path));
        ASSERT(wds_count_tmp_files(&f) == 0);
        wds_fixture_tear_down(&f);

        /* A corrupt source refuses with no stray files. */
        ASSERT(wds_fixture_init(&f, "cor"));
        FILE *fp = fopen(f.dbpath, "wb");
        ASSERT(fp);
        ASSERT(fwrite("not a database at all....", 1, 25, fp) == 25);
        fclose(fp);
        ASSERT(!wallet_db_extract_from_node_db(f.dbpath, f.wallet_path,
                                               &rep).ok);
        ASSERT(platform_private_path_absent(f.wallet_path));
        ASSERT(wds_count_tmp_files(&f) == 0);
        wds_fixture_tear_down(&f);

        /* An unmigrated source (wallet_sapling_notes still at 14
         * columns, no witness pair) refuses: the copy rolls back,
         * no wallet.db appears, no temp files survive. */
        ASSERT(wds_fixture_init(&f, "leg"));
        ASSERT(wds_seed_legacy_node_db(f.dbpath));
        ASSERT(!wallet_db_extract_from_node_db(f.dbpath, f.wallet_path,
                                               &rep).ok);
        ASSERT(platform_private_path_absent(f.wallet_path));
        ASSERT(wds_count_tmp_files(&f) == 0);
        wds_fixture_tear_down(&f);
        PASS();
    } _test_next:;
    return failures;
}

int wallet_db_separation_cases(void)
{
    int failures = 0;
    failures += t_wallet_sqlite_reads_standalone();
    failures += t_vacuum_with_node_db_reader();
    failures += t_idempotent_reextract();
    failures += t_fail_closed_refusals();
    return failures;
}
