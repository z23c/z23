/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * wallet_db_separation slice 4B: opt-in separate boot attach, reverse
 * shutdown, and fail-closed refusal. Shared mode does no file I/O. */
#include "test/test_wallet_db_separation_common.h"
#include "config/boot_cursor_state.h"
#include "config/boot_internal.h"
#include "config/boot_wallet_db_separate.h"
#include "models/wallet_label.h"
#include "wallet/wallet_lock.h"
#include "wallet/wallet_sqlite.h"
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
static const uint8_t SLICE4B_KEY[20] = {
    0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01
};
static const char SLICE4B_ADDR[] = "t1Slice4bSeparate";
static const char SLICE4B_LABEL[] = "slice4b-new";
static char g_slice4b_detail[160];
static const char *slice4b_detail(const char *text, int a, int b)
{
    snprintf(g_slice4b_detail, sizeof(g_slice4b_detail), "%s %d %d", text, a, b);
    return g_slice4b_detail;
}
static int64_t slice4b_count(sqlite3 *db, const char *table)
{
    char sql[96];
    sqlite3_stmt *s = NULL;
    int64_t n = -1;
    snprintf(sql, sizeof(sql), "SELECT COUNT(*) FROM %s", table);
    if (sqlite3_prepare_v2(db, sql, -1, &s, NULL) == SQLITE_OK &&
        sqlite3_step(s) == SQLITE_ROW)
        n = sqlite3_column_int64(s, 0);
    sqlite3_finalize(s);
    return n;
}
static int slice4b_stmts(sqlite3 *db)
{
    int n = 0;
    sqlite3_stmt *s;
    if (!db)
        return -1;
    for (s = sqlite3_next_stmt(db, NULL); s; s = sqlite3_next_stmt(db, s))
        n++;
    return n;
}
static int slice4b_cached(const struct node_db *ndb)
{
    int n = 0;
    if (ndb->stmt_wallet_utxo_insert)
        n++;
    if (ndb->stmt_wallet_utxo_spend)
        n++;
    if (ndb->stmt_wallet_balance)
        n++;
    return n;
}
static bool slice4b_has_label(sqlite3 *db, const char *address)
{
    sqlite3_stmt *s = NULL;
    bool found = false;
    if (sqlite3_prepare_v2(db, "SELECT 1 FROM wallet_labels WHERE address=?",
                           -1, &s, NULL) != SQLITE_OK)
        return false;
    if (sqlite3_bind_text(s, 1, address, -1, SQLITE_STATIC) == SQLITE_OK &&
        sqlite3_step(s) == SQLITE_ROW)
        found = true;
    sqlite3_finalize(s);
    return found;
}
static bool slice4b_key_visible(struct wallet_sqlite *ws)
{
    sqlite3_stmt *s = NULL;
    int64_t count = -1;
    bool hash_ok = false;
    if (!wallet_sqlite_key_count_r(ws, &count).ok || count != 3)
        return false;
    if (sqlite3_prepare_v2(ws->db,
            "SELECT pubkey_hash FROM wallet_keys WHERE pubkey_hash=?",
            -1, &s, NULL) != SQLITE_OK)
        return false;
    if (sqlite3_bind_blob(s, 1, SLICE4B_KEY, 20, SQLITE_STATIC) == SQLITE_OK &&
        sqlite3_step(s) == SQLITE_ROW && sqlite3_column_bytes(s, 0) == 20 &&
        memcmp(sqlite3_column_blob(s, 0), SLICE4B_KEY, 20) == 0)
        hash_ok = true;
    sqlite3_finalize(s);
    return hash_ok;
}
static bool slice4b_mode_0600(const char *path)
{
#if !defined(_WIN32)
    struct stat st;
    if (stat(path, &st) != 0)
        return false;
    return (st.st_mode & 0777) == 0600;
#else
    struct stat st;
    return stat(path, &st) == 0;
#endif
}
static const char *slice4b_open_seeded(struct wds_fixture *f, struct node_db *ndb,
                                      const char *tag)
{
    memset(f, 0, sizeof(*f));
    memset(ndb, 0, sizeof(*ndb));
    if (!wds_fixture_init(f, tag))
        return "fixture";
    if (!wds_seed_node_db(f->dbpath))
        return "seed";
    if (!node_db_open(ndb, f->dbpath))
        return "open";
    return NULL;
}
static void slice4b_release(struct wds_fixture *f, struct node_db *ndb,
                           struct boot_wallet_db_separate *sep,
                           struct wallet_sqlite *ws)
{
    if (ws && ws->open)
        wallet_sqlite_close(ws);
    if (sep)
        boot_wallet_db_separate_detach(sep, ndb);
    if (ndb && ndb->open)
        node_db_close(ndb);
    if (f && f->datadir[0])
        wds_fixture_tear_down(f);
}
static const char *slice4b_write_label(struct node_db *ndb)
{
    struct db_wallet_label label;
    memset(&label, 0, sizeof(label));
    snprintf(label.address, sizeof(label.address), "%s", SLICE4B_ADDR);
    snprintf(label.label, sizeof(label.label), "%s", SLICE4B_LABEL);
    if (!db_wallet_label_save(ndb, &label))
        return "save";
    if (slice4b_count(ndb->db, "wallet_labels") != 2)
        return "node labels";
    if (slice4b_count(node_db_wallet_sqlite(ndb), "wallet_labels") != 3)
        return "wallet labels";
    if (!slice4b_has_label(node_db_wallet_sqlite(ndb), SLICE4B_ADDR))
        return "wallet label missing";
    if (slice4b_has_label(ndb->db, SLICE4B_ADDR))
        return "node label leaked";
    return NULL;
}
static const char *slice4b_shutdown_clean(struct wallet_sqlite *ws,
                                         struct boot_wallet_db_separate *sep,
                                         struct node_db *ndb)
{
    int live;
    int owned;
    if (ws->open)
        wallet_sqlite_close(ws);
    live = slice4b_stmts(sep->wdb.db);
    owned = slice4b_cached(ndb);
    if (live != owned || owned != 3)
        return slice4b_detail("leaked stmt", live, owned);
    boot_wallet_db_separate_detach(sep, ndb);
    if (ndb->wallet_db != NULL || sep->active || sep->wdb.db != NULL)
        return "detach";
    node_db_close(ndb);
    if (ndb->open || ndb->wallet_db != NULL)
        return "node close";
    return NULL;
}
static const char *slice4b_probe_close(const char *path)
{
    sqlite3 *db = NULL;
    int rc = sqlite3_open_v2(path, &db, SQLITE_OPEN_READWRITE, NULL);
    if (rc != SQLITE_OK) {
        if (db)
            sqlite3_close(db);
        return "probe open";
    }
    rc = sqlite3_close(db);
    if (rc != SQLITE_OK)
        return "probe close SQLITE_OK";
    return NULL;
}
static const char *slice4b_bound(const struct boot_wallet_db_separate *sep,
                                const struct node_db *ndb, const char *dbpath,
                                const char *wallet_path, const uint8_t before[32])
{
    uint8_t after[32];
    if (!sep->active)
        return "inactive";
    if (ndb->wallet_db == NULL)
        return "unbound";
    if (node_db_wallet_sqlite(ndb) == ndb->db)
        return "still node.db";
    if (!slice4b_mode_0600(wallet_path))
        return "mode";
    if (wds_file_sha3(dbpath, after) != 0)
        return "hash after";
    if (memcmp(before, after, 32) != 0)
        return "node.db mutated";
    return NULL;
}
static const char *slice4b_reopen(struct wds_fixture *f, struct node_db *ndb,
                                 struct boot_wallet_db_separate *sep)
{
    char err[256];
    struct db_wallet_label found;
    memset(ndb, 0, sizeof(*ndb));
    memset(sep, 0, sizeof(*sep));
    err[0] = '\0';
    if (!node_db_open(ndb, f->dbpath))
        return "reopen node";
    if (!boot_wallet_db_separate_attach(sep, WALLET_DB_MODE_SEPARATE, f->datadir,
                                       ndb, err, sizeof(err)))
        return "reattach";
    if (!db_wallet_label_find(ndb, SLICE4B_ADDR, &found))
        return "label lost";
    if (strcmp(found.label, SLICE4B_LABEL) != 0)
        return "label text";
    if (slice4b_count(ndb->db, "wallet_labels") != 2)
        return "node overwritten";
    return NULL;
}
static const char *slice4b_fail(struct wds_fixture *f, struct node_db *ndb,
                               struct boot_wallet_db_separate *sep,
                               struct wallet_sqlite *ws, const char *stage)
{
    slice4b_release(f, ndb, sep, ws);
    return stage;
}
static const char *slice4b_lifecycle(void)
{
    struct wds_fixture f;
    struct node_db ndb;
    struct boot_wallet_db_separate sep;
    struct wallet_sqlite ws;
    char err[256];
    uint8_t before[32];
    const char *stage;
    memset(&sep, 0, sizeof(sep));
    memset(&ws, 0, sizeof(ws));
    err[0] = '\0';
    stage = slice4b_open_seeded(&f, &ndb, "s4b-life");
    if (stage)
        return slice4b_fail(&f, &ndb, &sep, &ws, stage);
    if (wds_file_sha3(f.dbpath, before) != 0)
        return slice4b_fail(&f, &ndb, &sep, &ws, "hash before");
    if (!boot_wallet_db_separate_attach(&sep, WALLET_DB_MODE_SEPARATE, f.datadir,
                                       &ndb, err, sizeof(err)))
        return slice4b_fail(&f, &ndb, &sep, &ws, "attach");
    stage = slice4b_bound(&sep, &ndb, f.dbpath, f.wallet_path, before);
    if (stage)
        return slice4b_fail(&f, &ndb, &sep, &ws, stage);
    if (!wallet_sqlite_open_r(&ws, node_db_wallet_sqlite(&ndb)).ok)
        return slice4b_fail(&f, &ndb, &sep, &ws, "sqlite open");
    if (!slice4b_key_visible(&ws))
        return slice4b_fail(&f, &ndb, &sep, &ws, "key");
    stage = slice4b_write_label(&ndb);
    if (stage)
        return slice4b_fail(&f, &ndb, &sep, &ws, stage);
    stage = slice4b_shutdown_clean(&ws, &sep, &ndb);
    if (stage)
        return slice4b_fail(&f, &ndb, &sep, &ws, stage);
    stage = slice4b_probe_close(f.wallet_path);
    if (stage)
        return slice4b_fail(&f, &ndb, &sep, NULL, stage);
    stage = slice4b_reopen(&f, &ndb, &sep);
    slice4b_release(&f, &ndb, &sep, NULL);
    return stage;
}
static const char *slice4b_shared(void)
{
    struct wds_fixture f;
    struct node_db ndb;
    struct boot_wallet_db_separate sep;
    char err[64];
    struct stat st;
    const char *stage;
    memset(&sep, 0, sizeof(sep));
    if (!boot_wallet_db_separate_attach(&sep, WALLET_DB_MODE_SHARED, NULL, NULL,
                                       err, sizeof(err)))
        return "null shared";
    if (sep.active)
        return "null active";
    if (strcmp(boot_wallet_db_mode_label(WALLET_DB_MODE_SHARED), "shared") != 0)
        return "label shared";
    if (strcmp(boot_wallet_db_mode_label(WALLET_DB_MODE_SEPARATE), "separate") != 0)
        return "label separate";
    stage = slice4b_open_seeded(&f, &ndb, "s4b-shared");
    if (stage)
        return slice4b_fail(&f, &ndb, &sep, NULL, stage);
    if (!boot_wallet_db_separate_attach(&sep, WALLET_DB_MODE_SHARED, f.datadir,
                                       &ndb, err, sizeof(err)))
        return slice4b_fail(&f, &ndb, &sep, NULL, "attach");
    if (sep.active)
        return slice4b_fail(&f, &ndb, &sep, NULL, "active");
    if (ndb.wallet_db != NULL)
        return slice4b_fail(&f, &ndb, &sep, NULL, "wallet_db");
    if (node_db_wallet_sqlite(&ndb) != ndb.db)
        return slice4b_fail(&f, &ndb, &sep, NULL, "route");
    boot_wallet_db_separate_detach(&sep, &ndb);
    if (stat(f.wallet_path, &st) == 0)
        return slice4b_fail(&f, &ndb, &sep, NULL, "created wallet.db");
    slice4b_release(&f, &ndb, &sep, NULL);
    return NULL;
}
static const char *slice4b_corrupt(void)
{
    struct wds_fixture f;
    struct node_db ndb;
    struct boot_wallet_db_separate sep;
    char err[256];
    uint8_t before[32];
    uint8_t after[32];
    int64_t keys_before;
    FILE *fp;
    const char *stage;
    memset(&sep, 0, sizeof(sep));
    err[0] = '\0';
    stage = slice4b_open_seeded(&f, &ndb, "s4b-bad");
    if (stage)
        return slice4b_fail(&f, &ndb, &sep, NULL, stage);
    keys_before = slice4b_count(ndb.db, "wallet_keys");
    fp = fopen(f.wallet_path, "wb");
    if (!fp)
        return slice4b_fail(&f, &ndb, &sep, NULL, "plant");
    if (fwrite("not a wallet database", 1, 21, fp) != 21) {
        fclose(fp);
        return slice4b_fail(&f, &ndb, &sep, NULL, "write");
    }
    fclose(fp);
    if (wds_file_sha3(f.dbpath, before) != 0)
        return slice4b_fail(&f, &ndb, &sep, NULL, "hash before");
    if (boot_wallet_db_separate_attach(&sep, WALLET_DB_MODE_SEPARATE, f.datadir,
                                      &ndb, err, sizeof(err)))
        return slice4b_fail(&f, &ndb, &sep, NULL, "attach succeeded");
    if (err[0] == '\0')
        return slice4b_fail(&f, &ndb, &sep, NULL, "empty err");
    if (sep.active || sep.wdb.open || ndb.wallet_db != NULL)
        return slice4b_fail(&f, &ndb, &sep, NULL, "fail closed");
    if (wds_file_sha3(f.dbpath, after) != 0)
        return slice4b_fail(&f, &ndb, &sep, NULL, "hash after");
    if (memcmp(before, after, 32) != 0)
        return slice4b_fail(&f, &ndb, &sep, NULL, "node.db modified");
    if (slice4b_count(ndb.db, "wallet_keys") != keys_before)
        return slice4b_fail(&f, &ndb, &sep, NULL, "keys changed");
    slice4b_release(&f, &ndb, &sep, NULL);
    return NULL;
}
static void slice4b_boot_cleanup(struct node_db *ndb, struct wallet_sqlite *ws,
                                struct wds_fixture *f)
{
    if (ws && ws->open)
        wallet_sqlite_close(ws);
    boot_wallet_separate_cleanup_test();
    if (ndb && ndb->open)
        node_db_close(ndb);
    boot_cursor_install_reorg_clamp(NULL);
    wallet_lock_reset_for_test();
    if (f && f->datadir[0])
        wds_fixture_tear_down(f);
}
static const char *slice4b_boot_check(struct node_db *ndb, struct wallet_sqlite *ws,
                                     const char *wallet_path, bool want_separate,
                                     int64_t rows)
{
    struct stat st;
    if (!ws->open || rows != 3)
        return "sqlite";
    if (want_separate) {
        if (node_db_wallet_sqlite(ndb) == ndb->db || ws->db == ndb->db)
            return "not separate";
        if (stat(wallet_path, &st) != 0)
            return "missing wallet.db";
        return NULL;
    }
    if (node_db_wallet_sqlite(ndb) != ndb->db || ws->db != ndb->db)
        return "left node.db";
    if (stat(wallet_path, &st) == 0)
        return "shared created wallet.db";
    return NULL;
}
static const char *slice4b_boot_one(const char *tag, enum wallet_db_mode mode,
                                   bool want_separate)
{
    struct wds_fixture f;
    struct node_db *ndb = NULL;
    struct wallet_sqlite *ws = NULL;
    struct wallet *wallet = NULL;
    struct main_state *main = NULL;
    int64_t rows = -1;
    bool opened = false;
    const char *stage;
    boot_wallet_cutover_test_slots(&ndb, &ws, &wallet, &main);
    memset(&f, 0, sizeof(f));
    if (ndb->open)
        node_db_close(ndb);
    if (!wds_fixture_init(&f, tag))
        return "fixture";
    if (!wds_seed_node_db(f.dbpath))
        return slice4b_fail(&f, ndb, NULL, NULL, "seed");
    memset(ndb, 0, sizeof(*ndb));
    if (!node_db_open(ndb, f.dbpath))
        return slice4b_fail(&f, ndb, NULL, NULL, "open");
    boot_wallet_mode_test_set(mode);
    boot_wallet_open_persistence_test(f.datadir, &rows, &opened);
    stage = opened
        ? slice4b_boot_check(ndb, ws, f.wallet_path, want_separate, rows)
        : slice4b_detail("not opened", (int)rows, opened);
    slice4b_boot_cleanup(ndb, ws, &f);
    return stage;
}
static const char *slice4b_boot_paths(void)
{
    const char *stage = slice4b_boot_one("s4b-boot-sep", WALLET_DB_MODE_SEPARATE, true);
    if (stage)
        return stage;
    return slice4b_boot_one("s4b-boot-shared", WALLET_DB_MODE_SHARED, false);
}
static int slice4b_case(const char *name, const char *(*fn)(void))
{
    int failures = 0;
    TEST(name) {
        const char *stage = fn();
        if (stage)
            fprintf(stderr, "slice4b failed at %s\n", stage);
        ASSERT(stage == NULL);
        PASS();
    } _test_next:;
    return failures;
}
int wallet_db_separation_slice4b_cases(void)
{
    int failures = 0;
    failures += slice4b_case(
        "wallet_db_separation: slice 4B shared attach is a no-op", slice4b_shared);
    failures += slice4b_case(
        "wallet_db_separation: slice 4B separate lifecycle and reopen",
        slice4b_lifecycle);
    failures += slice4b_case(
        "wallet_db_separation: slice 4B corrupt wallet.db fails closed",
        slice4b_corrupt);
    failures += slice4b_case(
        "wallet_db_separation: slice 4B boot persistence shared and separate",
        slice4b_boot_paths);
    return failures;
}
