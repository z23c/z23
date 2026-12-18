/* SPDX-License-Identifier: Apache-2.0
 * Copyright 2026 Rhett Creighton
 *
 * Tests for the wallet-backup storage seam.
 *
 * wallet_backup_service.c performs its sqlite work (source-path lookup,
 * row counts, and the ATTACH + CREATE-TABLE-AS-SELECT snapshot + verify
 * reopen) through wallet_backup_store_port. This file exercises the sqlite
 * adapter that now backs those ops — against ISOLATED file-backed fixture
 * DBs in ./test-tmp, never the live node DB.
 *
 * The adapter ATTACHes the source by its on-disk path, so the fixtures are
 * real files (an in-memory source has no path — that case is asserted to
 * fail source_path()).
 *
 * Coverage:
 *   - source_path copies a complete file path or refuses with empty output.
 *     NULL output and zero capacity are refused without writing.
 *   - count_rows over the source counts wallet_keys exactly.
 *   - write_snapshot copies every wallet table that exists, skips missing
 *     ones, and returns WB_STORE_OK; the backup file is created.
 *   - count_rows_in_file reopens the backup and counts rows.
 *   - SECURITY: the private-key BLOB bytes round-trip byte-for-byte into
 *     the backup file (no decode/decrypt/transform across the boundary),
 *     and NO port method ever surfaces key material — only paths/counts.
 *   - Driving wallet_backup_run_once over the same fixture produces a
 *     verified backup whose keys match the source bit-for-bit.
 *   - NULL / bad-arg guards.
 *
 * NOTE on coupling: test_wallet_backup.c drives the full service over its
 * own fixtures and is left untouched; this file is hermetic.
 */

#include "test/test_core.h"
#include "platform/private_directory.h"
#include "platform/private_file.h"
#include "base/safe_alloc.h"

#include "adapters/outbound/persistence/wallet_backup_store_sqlite.h"
#include "adapters/outbound/persistence/wallet_restore_store_sqlite.h"
#include "ports/wallet_backup_store_port.h"
#include "services/wallet_backup_service.h"
#include "models/database.h"
#if defined(_WIN32)
#include "platform/private_directory.h"
#endif

#include <dirent.h>
#include <errno.h>
#include <pthread.h>
#include <sqlite3.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define WBP_DIR "./test-tmp"

#define WBP_CHECK(name, expr) do {                       \
    printf("wallet_backup_port: %s... ", (name));        \
    if ((expr)) { printf("OK\n"); }                      \
    else { printf("FAIL\n"); failures++; }               \
} while (0)

/* The full wallet table set the service snapshots, mirrored here so the
 * test exercises the same list (missing tables must be skipped, present
 * ones copied). */
static const char *const WBP_TABLES[] = {
    "wallet_keys",
    "wallet_sapling_keys",
    "wallet_seed",
    "wallet_scripts",
    "wallet_transactions",
    "wallet_utxos",
    "wallet_sapling_notes",
};
#define WBP_TABLE_COUNT (sizeof(WBP_TABLES) / sizeof(WBP_TABLES[0]))

/* Deterministic private-key bytes for row i; the security assertion later
 * recomputes these and demands an exact match in the backup file. */
static void wbp_privkey_for(int i, uint8_t out[32])
{
    for (int b = 0; b < 32; b++)
        out[b] = (uint8_t)((i * 31 + b * 7 + 0x80) & 0xff);
}

/* Seed N wallet_keys rows into an open node_db. Uses raw sqlite here only
 * because this is TEST fixture code seeding the source, not the adapter. */
static int wbp_seed_keys(struct node_db *ndb, int n)
{
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(ndb->db,
        "INSERT INTO wallet_keys(pubkey_hash,pubkey,privkey,compressed) "
        "VALUES(?,?,?,1)", -1, &st, NULL) != SQLITE_OK)
        return 0;
    int wrote = 0;
    for (int i = 0; i < n; i++) {
        uint8_t hash[20] = {0}, pub[33] = {0}, priv[32];
        hash[0] = (uint8_t)(i + 1);
        pub[0] = 0x02; pub[1] = (uint8_t)(i + 1);
        wbp_privkey_for(i, priv);
        sqlite3_reset(st);
        sqlite3_bind_blob(st, 1, hash, sizeof(hash), SQLITE_STATIC);
        sqlite3_bind_blob(st, 2, pub,  sizeof(pub),  SQLITE_STATIC);
        sqlite3_bind_blob(st, 3, priv, sizeof(priv), SQLITE_STATIC);
        if (sqlite3_step(st) == SQLITE_DONE) wrote++;
    }
    sqlite3_finalize(st);
    return wrote;
}

/* Fetch privkey BLOB for pubkey_hash[0]==tag from a backup FILE opened
 * read-only. Returns true and fills out[32] on an exact 32-byte hit. */
static bool wbp_file_privkey(const char *path, uint8_t tag, uint8_t out[32])
{
    sqlite3 *db = NULL;
    if (sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) {
        if (db) sqlite3_close(db);
        return false;
    }
    sqlite3_stmt *st = NULL;
    bool got = false;
    if (sqlite3_prepare_v2(db,
        "SELECT privkey FROM wallet_keys WHERE pubkey_hash=?",
        -1, &st, NULL) == SQLITE_OK) {
        uint8_t hash[20] = {0};
        hash[0] = tag;
        sqlite3_bind_blob(st, 1, hash, sizeof(hash), SQLITE_STATIC);
        if (sqlite3_step(st) == SQLITE_ROW) {
            const void *blob = sqlite3_column_blob(st, 0);
            int len = sqlite3_column_bytes(st, 0);
            if (blob && len == 32) {
                memcpy(out, blob, 32);
                got = true;
            }
        }
        sqlite3_finalize(st);
    }
    sqlite3_close(db);
    return got;
}

static void wbp_rm(const char *path)
{
    if (path && path[0]) unlink(path);
}

static int wbp_source_path_bounds(struct wallet_backup_store_port *port,
                                  sqlite3 *db)
{
    int failures = 0;
    char short_path[8] = "stale";
    bool short_sp_ok = port->source_path(port->self, short_path,
                                        sizeof(short_path));
    WBP_CHECK("source_path rejects a buffer that would truncate the path",
              !short_sp_ok);
    WBP_CHECK("source_path clears output when exact copy is impossible",
              short_path[0] == '\0');

    const char *path = sqlite3_db_filename(db, "main");
    WBP_CHECK("source_path fixture has an on-disk filename", path && *path);
    if (!path || !*path)
        return failures;
    size_t len = strlen(path);
    char exact[1024] = "stale";
    WBP_CHECK("source_path fixture fits boundary buffer", len < sizeof(exact));
    if (len >= sizeof(exact))
        return failures;
    bool ok = port->source_path(port->self, exact, len);
    WBP_CHECK("source_path refuses capacity without room for NUL",
              !ok && exact[0] == '\0');
    ok = port->source_path(port->self, exact, len + 1);
    WBP_CHECK("source_path accepts exact capacity with identical bytes",
              ok && memcmp(exact, path, len + 1) == 0);

    char sentinel = 'x';
    ok = port->source_path(port->self, &sentinel, 0);
    WBP_CHECK("source_path refuses zero capacity without writing",
              !ok && sentinel == 'x');
    WBP_CHECK("source_path refuses NULL output",
              !port->source_path(port->self, NULL, sizeof(exact)));
    exact[0] = 'x';
    ok = port->source_path(NULL, exact, sizeof(exact));
    WBP_CHECK("source_path clears output for NULL context",
              !ok && exact[0] == '\0');
    return failures;
}

static int wbp_service_backup(struct node_db *ndb, int seeded)
{
    int failures = 0;
    char svc_dir[256];
    snprintf(svc_dir, sizeof(svc_dir),
             WBP_DIR "/wbp_%d_svc_out", (int)getpid());
    /* A plain Windows mkdir inherits the parent DACL.  Create this leaf
     * through the production owner-private seam so run_once can validate
     * the exact directory object on every platform. */
    WBP_CHECK("service output directory is owner-private",
              platform_private_directory_ensure(svc_dir));

    char out_path[512] = {0};
    int64_t out_keys = -1;
    char err[256] = {0};
    struct zcl_result r = wallet_backup_run_once(svc_dir, ndb,
                              out_path, sizeof(out_path),
                              &out_keys, err, sizeof(err));
    WBP_CHECK("service run_once ok over port", r.ok);
    WBP_CHECK("service run_once key_count == 5", out_keys == 5);

    /* The service's verified backup carries the same key bytes. */
    bool svc_key_match = true;
    for (int i = 0; i < seeded && r.ok; i++) {
        uint8_t want[32], got[32];
        wbp_privkey_for(i, want);
        if (!wbp_file_privkey(out_path, (uint8_t)(i + 1), got) ||
            memcmp(want, got, 32) != 0) {
            svc_key_match = false;
            break;
        }
    }
    WBP_CHECK("service backup preserves privkey bytes", svc_key_match);

    wbp_rm(out_path);
    test_cleanup_tmpdir(svc_dir);
    return failures;
}

static const uint8_t wbp_existing_ciphertext[] = {0x57, 0x42, 0x45, 0x31,
                                                  0x00, 0xa5, 0xff};

static bool wbp_seed_ciphertext(const char *path)
{
    struct platform_private_file file;
    platform_private_file_init(&file);
    if (!platform_private_file_create(path, &file))
        return false;
    bool ok = platform_private_file_write_at(
        &file, wbp_existing_ciphertext, sizeof(wbp_existing_ciphertext), 0);
    platform_private_file_close(&file);
    return ok;
}

static bool wbp_ciphertext_unchanged(const char *path)
{
    FILE *file = fopen(path, "rb");
    if (!file)
        return false;
    uint8_t bytes[sizeof(wbp_existing_ciphertext) + 1];
    size_t size = fread(bytes, 1, sizeof(bytes), file);
    bool ok = !ferror(file) && size == sizeof(wbp_existing_ciphertext) &&
        memcmp(bytes, wbp_existing_ciphertext, size) == 0;
    fclose(file);
    return ok;
}

static bool wbp_collision_staging_retired(const char *path)
{
    DIR *dir = opendir(path);
    if (!dir)
        return false;
    size_t entries = 0;
    struct dirent *entry;
    errno = 0;
    while ((entry = readdir(dir)) != NULL) {
        if (strcmp(entry->d_name, ".") != 0 && strcmp(entry->d_name, "..") != 0)
            entries++;
    }
    bool only_ciphertext = errno == 0 && entries == 1;
    return closedir(dir) == 0 && only_ciphertext;
}

static int wbp_encrypt_collision(const char *source)
{
    int failures = 0;
    char dir[256], enc[512];
    snprintf(dir, sizeof(dir), WBP_DIR "/wbp_%d_collision", (int)getpid());
    snprintf(enc, sizeof(enc), "%s/exists.sqlite.enc", dir);
    bool ready = platform_private_directory_ensure(dir) &&
        wbp_seed_ciphertext(enc);
    WBP_CHECK("encrypted collision fixture is private", ready);
    if (ready) {
        struct zcl_result result = wallet_backup_encrypt_file(source, enc, "pw");
        WBP_CHECK("encrypt refuses existing ciphertext", !result.ok);
        WBP_CHECK("existing ciphertext is byte-for-byte intact",
                  wbp_ciphertext_unchanged(enc));
        WBP_CHECK("encrypted collision retires its staging file",
                  wbp_collision_staging_retired(dir));
    }
    test_cleanup_tmpdir(dir);
    return failures;
}

static pthread_mutex_t wbp_startup_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t wbp_startup_done = PTHREAD_COND_INITIALIZER;
static bool wbp_startup_completed;

static void wbp_observe_startup_run(void)
{
    pthread_mutex_lock(&wbp_startup_lock);
    wbp_startup_completed = true;
    pthread_cond_signal(&wbp_startup_done);
    pthread_mutex_unlock(&wbp_startup_lock);
}

static bool wbp_wait_startup_run(void)
{
    int rc = 0;
    pthread_mutex_lock(&wbp_startup_lock);
    while (!wbp_startup_completed && rc == 0)
        rc = pthread_cond_wait(&wbp_startup_done, &wbp_startup_lock);
    pthread_mutex_unlock(&wbp_startup_lock);

    struct wallet_backup_status status;
    wallet_backup_status_snapshot(&status);
    return rc == 0 && status.last_error[0] == '\0';
}

static int wbp_encryption_failure(const char *old)
{
    int failures = 0;
    bool seeded = wbp_seed_ciphertext(old);
    WBP_CHECK("seed older backup before encryption failure", seeded);
    if (!seeded)
        return failures;

    zcl_alloc_fault_fail_next("wallet_backup encrypt_buf");
    struct zcl_result res = wallet_backup_now();
    WBP_CHECK("encryption allocation fault fired",
              zcl_alloc_fault_armed_label() == NULL);
    zcl_alloc_fault_clear();
    WBP_CHECK("backup propagates encryption failure", !res.ok && res.code == -3);
    WBP_CHECK("encryption failure preserves older backup",
              wbp_ciphertext_unchanged(old));
    wbp_rm(old);
    return failures;
}

static int wbp_receipt_failure(struct node_db *ndb, const char *old)
{
    int failures = 0;
    bool seeded = wbp_seed_ciphertext(old);
    WBP_CHECK("seed older backup before receipt failure", seeded);
    if (!seeded)
        return failures;

    bool armed = sqlite3_exec(ndb->db,
        "CREATE TEMP TRIGGER wbp_refuse_receipt "
        "BEFORE INSERT ON wallet_backup_receipts BEGIN "
        "SELECT RAISE(ABORT,'fixture refuses backup receipt'); END",
        NULL, NULL, NULL) == SQLITE_OK;
    WBP_CHECK("arm encrypted receipt write failure", armed);
    if (armed) {
        struct zcl_result res = wallet_backup_now();
        WBP_CHECK("backup propagates receipt write failure",
                  !res.ok && strcmp(res.message,
                      "encrypted backup receipt could not be persisted") == 0);
        WBP_CHECK("receipt failure preserves older backup",
                  wbp_ciphertext_unchanged(old));
        WBP_CHECK("remove receipt fault", sqlite3_exec(ndb->db,
            "DROP TRIGGER temp.wbp_refuse_receipt",
            NULL, NULL, NULL) == SQLITE_OK);
    }
    wbp_rm(old);
    return failures;
}

static int wbp_service_failure_retention(struct node_db *ndb)
{
    int failures = 0;
    char dir[256], old[512];
    snprintf(dir, sizeof(dir), WBP_DIR "/wbp_%d_retention", (int)getpid());
    snprintf(old, sizeof(old), "%s/wallet_backup_1_000000.sqlite.enc", dir);
    struct wallet_backup_config cfg;
    wallet_backup_config_defaults(&cfg);
    cfg.backup_dir = dir;
    cfg.interval_seconds = 3600;
    cfg.max_versions = 1;
    cfg.encrypt = true;
    cfg.encrypt_password = "pw";

    wbp_startup_completed = false;
    wallet_backup_test_set_after_run_hook(wbp_observe_startup_run);
    bool started = wallet_backup_start(&cfg, ndb).ok;
    WBP_CHECK("start encrypted backup service", started);
    if (started) {
        bool ready = wbp_wait_startup_run();
        WBP_CHECK("startup backup completed before injecting faults", ready);
        if (ready) {
            failures += wbp_encryption_failure(old);
            failures += wbp_receipt_failure(ndb, old);
        }
        wallet_backup_stop();
    }
    wallet_backup_test_set_after_run_hook(NULL);
    test_cleanup_tmpdir(dir);
    return failures;
}

#ifndef _WIN32
static int wbp_encrypted_path_overflow(struct node_db *ndb)
{
    int failures = 0;
    char dir[256], padded_dir[473], old[512];
    snprintf(dir, sizeof(dir), WBP_DIR "/wbp_%d_long_path", (int)getpid());
    snprintf(old, sizeof(old), "%s/wallet_backup_1_000000.sqlite.enc", dir);
    size_t dir_len = strlen(dir);
    memcpy(padded_dir, dir, dir_len);
    /* Exercise the reported path bound without long filesystem components. */
    memset(padded_dir + dir_len, '/', sizeof(padded_dir) - dir_len - 1);
    padded_dir[sizeof(padded_dir) - 1] = '\0';
    bool ready = platform_private_directory_ensure(dir);
    WBP_CHECK("long backup path fixture is private", ready);
    if (!ready)
        return failures;

    struct wallet_backup_config cfg;
    wallet_backup_config_defaults(&cfg);
    cfg.backup_dir = padded_dir;
    cfg.interval_seconds = 3600;
    cfg.max_versions = 1;
    wbp_startup_completed = false;
    wallet_backup_test_set_after_run_hook(wbp_observe_startup_run);
    bool started = wallet_backup_start(&cfg, ndb).ok;
    WBP_CHECK("start service with long plaintext path", started);
    if (started) {
        bool primed = wbp_wait_startup_run() && wbp_seed_ciphertext(old);
        WBP_CHECK("long plaintext backup fits and older ciphertext exists",
                  primed);
        if (primed) {
            struct zcl_result res = wallet_backup_now_encrypted("pw");
            struct wallet_backup_status status;
            wallet_backup_status_snapshot(&status);
            WBP_CHECK("encrypted path overflow reports its cause",
                      !res.ok && res.code == -12 &&
                      strcmp(res.message, "encrypted backup path is too long") == 0);
            WBP_CHECK("encrypted path overflow keeps the plaintext",
                      strlen(status.last_path) == sizeof(status.last_path) - 1 &&
                      access(status.last_path, F_OK) == 0);
            WBP_CHECK("encrypted path overflow skips receipt and rotation",
                      status.last_encrypted_path[0] == '\0' &&
                      wbp_ciphertext_unchanged(old));
        }
        wallet_backup_stop();
    }
    wallet_backup_test_set_after_run_hook(NULL);
    test_cleanup_tmpdir(dir);
    return failures;
}
#endif

struct wbp_restore_fault { sqlite3 *db; const char *table; int hits; };

static int wbp_restore_deny_read(void *ctx, int action, const char *table,
                                 const char *column, const char *database,
                                 const char *trigger)
{
    (void)column; (void)trigger;
    struct wbp_restore_fault *fault = ctx;
    if (action == SQLITE_READ && table && database && !strcmp(database, "bak") &&
        !strcmp(table, fault->table) && !sqlite3_get_autocommit(fault->db)) {
        fault->hits++;
        return SQLITE_DENY;
    }
    return SQLITE_OK;
}

static bool wbp_restore_preserved(const char *path)
{
    sqlite3 *db = NULL;
    if (sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) {
        if (db) sqlite3_close(db);
        return false;
    }
    sqlite3_stmt *st = NULL;
    const char *sql = "SELECT (SELECT count(*) FROM wallet_keys WHERE id=1 AND v=100),"
        "(SELECT count(*) FROM wallet_keys WHERE id=2),"
        "(SELECT count(*) FROM wallet_scripts WHERE id=1 AND v=100),"
        "(SELECT count(*) FROM wallet_scripts WHERE id=2),"
        "(SELECT count(*) FROM wallet_key_encryption WHERE id=1 AND wrapped_dek=x'01')";
    bool ok = sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK && st &&
        sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int(st, 0) == 1 &&
        sqlite3_column_int(st, 1) == 0 && sqlite3_column_int(st, 2) == 1 &&
        sqlite3_column_int(st, 3) == 0 && sqlite3_column_int(st, 4) == 1;
    sqlite3_finalize(st);
    sqlite3_close(db);
    return ok;
}

static int wbp_restore_denials(struct wallet_restore_store_port *port, sqlite3 *target,
                               const char *target_path, const char *backup_path)
{
    int failures = 0;
    const char *tables[] = { "wallet_keys", "wallet_scripts" };
    struct wallet_restore_table_report reports[2];
    enum wallet_restore_store_status status;
    char err[256];
    const char *denied[] = { "sqlite_master", "wallet_key_encryption", "wallet_scripts" };
    for (size_t i = 0; i < sizeof(denied) / sizeof(denied[0]); i++) {
        WBP_CHECK("reset target before each denial", sqlite3_exec(target, "DELETE FROM wallet_keys WHERE id=2;DELETE FROM wallet_scripts WHERE id=2", NULL, NULL, NULL) == SQLITE_OK);
        struct wbp_restore_fault fault = { target, denied[i], 0 };
        WBP_CHECK("install restore read denial", sqlite3_set_authorizer(target, wbp_restore_deny_read, &fault) == SQLITE_OK);
        status = port->merge_into_target(port->self, backup_path, tables, 2, false, reports, err, sizeof(err));
        WBP_CHECK("restore denied read refuses", fault.hits > 0 && status == WR_STORE_MERGE_FAILED);
        if (i == 2) WBP_CHECK("restore failed after earlier insert", reports[0].rows_inserted == 1);
        WBP_CHECK("restore denied read ends transaction", sqlite3_get_autocommit(target));
        WBP_CHECK("restore denied read rolls back on reopen", wbp_restore_preserved(target_path));
        WBP_CHECK("remove restore read denial", sqlite3_set_authorizer(target, NULL, NULL) == SQLITE_OK);
    }
    return failures;
}


static int wbp_restore_setup(sqlite3 *target, sqlite3 *backup)
{
    int failures = 0;
    const char *schema = "CREATE TABLE wallet_keys(id INTEGER PRIMARY KEY,v INTEGER);"
        "CREATE TABLE wallet_scripts(id INTEGER PRIMARY KEY,v INTEGER);";
    const char *target_schema = "CREATE TABLE wallet_keys(id INTEGER PRIMARY KEY,v INTEGER,extra INTEGER DEFAULT 7);"
        "CREATE TABLE wallet_scripts(id INTEGER PRIMARY KEY,v INTEGER);";
    WBP_CHECK("restore target fixture", sqlite3_exec(target, target_schema, NULL, NULL, NULL) == SQLITE_OK &&
        sqlite3_exec(target, "CREATE TABLE wallet_key_encryption(id INTEGER PRIMARY KEY,wrapped_dek BLOB);"
                     "INSERT INTO wallet_key_encryption VALUES(1,x'01');"
                     "INSERT INTO wallet_keys(id,v) VALUES(1,100);INSERT INTO wallet_scripts VALUES(1,100)",
                     NULL, NULL, NULL) == SQLITE_OK);
    WBP_CHECK("restore legacy source fixture", sqlite3_exec(backup, schema, NULL, NULL, NULL) == SQLITE_OK &&
        sqlite3_exec(backup, "INSERT INTO wallet_keys VALUES(2,200);INSERT INTO wallet_scripts VALUES(2,200)",
                     NULL, NULL, NULL) == SQLITE_OK);
    return failures;
}


static int wbp_restore_manifest_flags(struct wallet_restore_store_port *port,
                                      const char *target_path,
                                      const char *backup_path)
{
    int failures = 0;
    sqlite3 *backup = NULL;
    if (sqlite3_open(backup_path, &backup) != SQLITE_OK || !backup) {
        if (backup) sqlite3_close(backup);
        return 1;
    }
    WBP_CHECK("create manifest fixture", sqlite3_exec(backup,
        "CREATE TABLE wallet_backup_manifest(table_name TEXT PRIMARY KEY,"
        "present_in_source INTEGER NOT NULL,row_count INTEGER NOT NULL);"
        "INSERT INTO wallet_backup_manifest VALUES('wallet_keys',0,-1)",
        NULL, NULL, NULL) == SQLITE_OK);
    const char *tables[] = { "wallet_keys" };
    struct wallet_restore_table_report report;
    char err[256];
    const int64_t invalid[] = { INT64_C(4294967296), INT64_C(4294967297), -1, 2 };
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        char sql[128];
        snprintf(sql, sizeof(sql), "UPDATE wallet_backup_manifest SET present_in_source=%lld",
                 (long long)invalid[i]);
        WBP_CHECK("set invalid manifest flag", sqlite3_exec(backup, sql, NULL, NULL, NULL) == SQLITE_OK);
        enum wallet_restore_store_status inspected = port->inspect_backup(port->self, backup_path,
            tables, 1, &report, err, sizeof(err));
        WBP_CHECK("invalid manifest flag refuses inspection", inspected == WR_STORE_OPEN_BACKUP_FAILED);
        enum wallet_restore_store_status merged = port->merge_into_target(port->self, backup_path,
            tables, 1, false, &report, err, sizeof(err));
        WBP_CHECK("invalid manifest flag refuses restore", merged == WR_STORE_MERGE_FAILED &&
                  wbp_restore_preserved(target_path));
    }
    WBP_CHECK("set absent manifest row", sqlite3_exec(backup,
        "UPDATE wallet_backup_manifest SET present_in_source=0,row_count=-1", NULL, NULL, NULL) == SQLITE_OK);
    enum wallet_restore_store_status inspected = port->inspect_backup(port->self, backup_path,
        tables, 1, &report, err, sizeof(err));
    WBP_CHECK("absent manifest row keeps negative count", inspected == WR_STORE_OK &&
              !report.manifest_present_in_source && report.manifest_row_count == -1);
    WBP_CHECK("set manifest mismatch", sqlite3_exec(backup,
        "UPDATE wallet_backup_manifest SET present_in_source=1,row_count=999", NULL, NULL, NULL) == SQLITE_OK);
    inspected = port->inspect_backup(port->self, backup_path, tables, 1, &report, err, sizeof(err));
    WBP_CHECK("manifest mismatch remains visible", inspected == WR_STORE_OK &&
              report.manifest_present_in_source && report.manifest_row_count == 999 && report.rows_in_backup == 1);
    WBP_CHECK("remove manifest fixture", sqlite3_exec(backup, "DROP TABLE wallet_backup_manifest", NULL, NULL, NULL) == SQLITE_OK);
    sqlite3_close(backup);
    return failures;
}

static int wbp_restore_faults(void)
{
    int failures = 0;
    char target_path[256], backup_path[256];
    snprintf(target_path, sizeof(target_path), WBP_DIR "/wrs_%d_target.db", (int)getpid());
    snprintf(backup_path, sizeof(backup_path), WBP_DIR "/wrs_%d_backup.db", (int)getpid());
    wbp_rm(target_path); wbp_rm(backup_path);
    sqlite3 *target = NULL, *backup = NULL;
    if (sqlite3_open(target_path, &target) != SQLITE_OK ||
        sqlite3_open(backup_path, &backup) != SQLITE_OK) {
        if (target) sqlite3_close(target);
        if (backup) sqlite3_close(backup);
        return 1;
    }
    failures += wbp_restore_setup(target, backup);
    sqlite3_close(backup);
    struct wallet_restore_store_sqlite_ctx ctx;
    struct wallet_restore_store_port port = {0};
    WBP_CHECK("restore adapter bind", wallet_restore_store_sqlite_bind(&ctx, target, &port));
    const char *tables[] = { "wallet_keys", "wallet_scripts" };
    struct wallet_restore_table_report reports[2];
    char err[256];
    enum wallet_restore_store_status status = port.merge_into_target(port.self, backup_path,
        tables, 2, false, reports, err, sizeof(err));
    WBP_CHECK("restore truly absent wrapper remains compatible", status == WR_STORE_OK &&
              reports[0].rows_inserted == 1 && reports[1].rows_inserted == 1);
    WBP_CHECK("reset restore target fixture", sqlite3_exec(target,
        "DELETE FROM wallet_keys WHERE id=2;DELETE FROM wallet_scripts WHERE id=2", NULL, NULL, NULL) == SQLITE_OK);
    WBP_CHECK("open source wrapper fixture", sqlite3_open(backup_path, &backup) == SQLITE_OK);
    if (!backup) { sqlite3_close(target); return failures + 1; }
    WBP_CHECK("create conflicting wrapper", sqlite3_exec(backup,
        "CREATE TABLE wallet_key_encryption(id INTEGER PRIMARY KEY,wrapped_dek BLOB);"
        "INSERT INTO wallet_key_encryption VALUES(1,x'02')", NULL, NULL, NULL) == SQLITE_OK);
    sqlite3_close(backup); backup = NULL;
    status = port.merge_into_target(port.self, backup_path, tables, 2, false, reports, err, sizeof(err));
    WBP_CHECK("restore conflicting wrapper refuses", status == WR_STORE_MERGE_FAILED && wbp_restore_preserved(target_path));
    WBP_CHECK("open matching wrapper fixture", sqlite3_open(backup_path, &backup) == SQLITE_OK);
    if (!backup) { sqlite3_close(target); return failures + 1; }
    WBP_CHECK("match wrapper", sqlite3_exec(backup,
        "UPDATE wallet_key_encryption SET wrapped_dek=x'01'", NULL, NULL, NULL) == SQLITE_OK);
    sqlite3_close(backup);
    failures += wbp_restore_manifest_flags(&port, target_path, backup_path);
    failures += wbp_restore_denials(&port, target, target_path, backup_path);
    status = port.merge_into_target(port.self, backup_path, tables, 2, false, reports, err, sizeof(err));
    WBP_CHECK("restore matching wrapper merges", status == WR_STORE_OK && reports[0].rows_inserted == 1 && reports[1].rows_inserted == 1);
    sqlite3_stmt *st = NULL;
    bool shared_columns = sqlite3_prepare_v2(target, "SELECT extra FROM wallet_keys WHERE id=2", -1, &st, NULL) == SQLITE_OK && st && sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int(st, 0) == 7;
    WBP_CHECK("restore preserves older backup shared-column merge", shared_columns);
    sqlite3_finalize(st);
    sqlite3_close(target);
    wbp_rm(target_path); wbp_rm(backup_path);
    return failures;
}

/* NULL, empty, quoted, and overlong names must not reach snprintf %s or a
 * truncated SQL statement. *out stays untouched and no backup file is created. */
static int wbp_identifier_cases(const struct wallet_backup_store_port *port)
{
    int failures = 0;
    int64_t n = 42;
    char huge[80];
    char err[96];
    char rejected[256];
    const char *null_name[] = { NULL };
    const char *long_name[] = { huge };
    struct wallet_backup_table_stat st;
    enum wallet_backup_store_status rc;
    struct stat fst;

    memset(huge, 'a', sizeof huge - 1);
    huge[sizeof huge - 1] = '\0';
    WBP_CHECK("count_rows rejects NULL table",
              !port->count_rows(port->self, NULL, &n) && n == 42);
    WBP_CHECK("count_rows rejects empty table",
              !port->count_rows(port->self, "", &n) && n == 42);
    WBP_CHECK("count_rows rejects overlong table",
              !port->count_rows(port->self, huge, &n) && n == 42);
    WBP_CHECK("count_rows rejects quoted table",
              !port->count_rows(port->self, "wallet_keys'", &n) && n == 42);
    WBP_CHECK("count_rows_in_file rejects NULL table",
              port->count_rows_in_file(port->self, "unused.db", NULL) == -1);
    WBP_CHECK("count_rows_in_file rejects overlong table",
              port->count_rows_in_file(port->self, "unused.db", huge) == -1);

    snprintf(rejected, sizeof rejected, "%s/wbp_ident_reject.sqlite", WBP_DIR);
    wbp_rm(rejected);
    memset(&st, 0x5a, sizeof st);
    err[0] = '\0';
    rc = port->write_snapshot(port->self, rejected, "unused-src",
                              null_name, 1, &st, err, sizeof err);
    WBP_CHECK("snapshot rejects NULL table name", rc == WB_STORE_COPY_FAILED);
    WBP_CHECK("NULL table name is not stored truncated", st.table[0] == '\0');
    WBP_CHECK("NULL table name sets an error", err[0] != '\0');
    WBP_CHECK("NULL table name creates no file", stat(rejected, &fst) != 0);

    memset(&st, 0x5a, sizeof st);
    err[0] = '\0';
    rc = port->write_snapshot(port->self, rejected, "unused-src",
                              long_name, 1, &st, err, sizeof err);
    WBP_CHECK("snapshot rejects overlong table name",
              rc == WB_STORE_COPY_FAILED);
    WBP_CHECK("overlong table name is not stored truncated",
              st.table[0] == '\0');
    WBP_CHECK("overlong table name creates no file", stat(rejected, &fst) != 0);
    wbp_rm(rejected);
    return failures;
}

int test_wallet_backup_port(void)
{
    int failures = 0;
    mkdir(WBP_DIR, 0755);
    failures += wbp_restore_faults();

    char src_db_path[256];
    char dst_path[256];
    snprintf(src_db_path, sizeof(src_db_path),
             WBP_DIR "/wbp_%d_src.db", (int)getpid());
    snprintf(dst_path, sizeof(dst_path),
             WBP_DIR "/wbp_%d_backup.sqlite", (int)getpid());
    wbp_rm(src_db_path);
    wbp_rm(dst_path);

    /* ---- file-backed source: bind + the four methods ---- */
    struct node_db ndb;
    bool opened = node_db_open(&ndb, src_db_path);
    WBP_CHECK("source node_db opens", opened);
    if (!opened) return failures + 1;

    int seeded = wbp_seed_keys(&ndb, 5);
    WBP_CHECK("seeded 5 wallet_keys", seeded == 5);

    struct wallet_backup_store_sqlite_ctx ctx;
    struct wallet_backup_store_port port = {0};
    WBP_CHECK("bind ok",
              wallet_backup_store_sqlite_bind(&ctx, ndb.db, &port));

    /* source_path resolves the on-disk file. */
    char resolved[1024] = {0};
    bool sp_ok = port.source_path(port.self, resolved, sizeof(resolved));
    WBP_CHECK("source_path returns true on file db", sp_ok);
    WBP_CHECK("source_path is non-empty", resolved[0] != '\0');
    failures += wbp_source_path_bounds(&port, ndb.db);

    /* count_rows over the source. */
    int64_t src_keys = -1;
    bool cr_ok = port.count_rows(port.self, "wallet_keys", &src_keys);
    WBP_CHECK("count_rows ok", cr_ok);
    WBP_CHECK("count_rows == 5", src_keys == 5);

    /* count_rows on a non-existent table returns false, leaves *out. */
    int64_t bogus = -123;
    bool cr_bad = port.count_rows(port.self, "no_such_table", &bogus);
    WBP_CHECK("count_rows missing table false", !cr_bad);
    WBP_CHECK("count_rows missing leaves out untouched", bogus == -123);
    failures += wbp_identifier_cases(&port);

    /* write_snapshot copies present tables and RECORDS missing ones. */
    char copy_err[256] = {0};
    struct wallet_backup_table_stat stats[WBP_TABLE_COUNT];
    enum wallet_backup_store_status st =
        port.write_snapshot(port.self, dst_path, resolved,
                            WBP_TABLES, WBP_TABLE_COUNT,
                            stats, copy_err, sizeof(copy_err));
    WBP_CHECK("write_snapshot WB_STORE_OK", st == WB_STORE_OK);

    /* Every requested table gets a stat entry naming it, whether or not
     * the source had it — the "silently skipped" behaviour is gone. */
    bool stats_named = true;
    for (size_t i = 0; i < WBP_TABLE_COUNT; i++)
        if (strcmp(stats[i].table, WBP_TABLES[i]) != 0)
            stats_named = false;
    WBP_CHECK("write_snapshot names every requested table in stats",
              stats_named);
    WBP_CHECK("wallet_keys stat: present with 5 rows",
              stats[0].present_in_source && stats[0].rows == 5);

    /* The manifest lands in the backup file and describes all seven. */
    int64_t manifest_rows = port.count_rows_in_file(
        port.self, dst_path, WALLET_BACKUP_MANIFEST_TABLE);
    WBP_CHECK("backup carries a manifest row per requested table",
              manifest_rows == (int64_t)WBP_TABLE_COUNT);

    struct stat fst;
    WBP_CHECK("backup file exists, non-empty",
              stat(dst_path, &fst) == 0 && fst.st_size > 0);

    /* count_rows_in_file reads the backup. */
    int64_t dst_keys = port.count_rows_in_file(port.self, dst_path,
                                               "wallet_keys");
    WBP_CHECK("count_rows_in_file == 5", dst_keys == 5);

    /* SECURITY: every seeded privkey BLOB is byte-identical in the
     * backup file. The bytes were never decoded across the boundary. */
    bool all_keys_identical = true;
    for (int i = 0; i < seeded; i++) {
        uint8_t want[32];
        uint8_t got[32];
        wbp_privkey_for(i, want);
        if (!wbp_file_privkey(dst_path, (uint8_t)(i + 1), got) ||
            memcmp(want, got, 32) != 0) {
            all_keys_identical = false;
            break;
        }
    }
    WBP_CHECK("privkey BLOBs round-trip byte-for-byte into backup",
              all_keys_identical);

    failures += wbp_service_backup(&ndb, seeded);
    failures += wbp_encrypt_collision(src_db_path);
    failures += wbp_service_failure_retention(&ndb);
#ifndef _WIN32
    failures += wbp_encrypted_path_overflow(&ndb);
#endif

    /* ---- NULL / bad-arg guards ---- */
    {
        struct wallet_backup_store_sqlite_ctx c2;
        struct wallet_backup_store_port p2 = {0};
        WBP_CHECK("bind rejects NULL ctx",
                  !wallet_backup_store_sqlite_bind(NULL, ndb.db, &p2));
        WBP_CHECK("bind rejects NULL out_port",
                  !wallet_backup_store_sqlite_bind(&c2, ndb.db, NULL));

        /* NULL src_db is permitted by bind; the source-reading methods
         * then fail safely (mirroring "db not open"). */
        struct wallet_backup_store_port pnull = {0};
        WBP_CHECK("bind accepts NULL src_db",
                  wallet_backup_store_sqlite_bind(&c2, NULL, &pnull));
        char buf[64] = "x";
        WBP_CHECK("source_path false on NULL src_db",
                  !pnull.source_path(pnull.self, buf, sizeof(buf)));
        WBP_CHECK("source_path clears output on NULL src_db", buf[0] == '\0');
        int64_t n = -7;
        WBP_CHECK("count_rows false on NULL src_db",
                  !pnull.count_rows(pnull.self, "wallet_keys", &n));
        WBP_CHECK("count_rows leaves out on NULL src_db", n == -7);

        /* count_rows_in_file on a missing file returns -1. */
        WBP_CHECK("count_rows_in_file missing file == -1",
                  port.count_rows_in_file(port.self,
                      WBP_DIR "/does_not_exist.sqlite", "wallet_keys") == -1);
    }

    /* ---- in-memory source has no on-disk path ---- */
    {
        sqlite3 *mem = NULL;
        if (sqlite3_open(":memory:", &mem) == SQLITE_OK && mem) {
            struct wallet_backup_store_sqlite_ctx cm;
            struct wallet_backup_store_port pm = {0};
            wallet_backup_store_sqlite_bind(&cm, mem, &pm);
            char buf[64] = "x";
            WBP_CHECK("source_path false for in-memory db",
                      !pm.source_path(pm.self, buf, sizeof(buf)));
            WBP_CHECK("source_path clears output for in-memory db",
                      buf[0] == '\0');
            sqlite3_close(mem);
        } else {
            if (mem) sqlite3_close(mem);
            WBP_CHECK("in-memory db opens", false);
        }
    }

    node_db_close(&ndb);
    wbp_rm(src_db_path);
    wbp_rm(dst_path);
    return failures;
}
