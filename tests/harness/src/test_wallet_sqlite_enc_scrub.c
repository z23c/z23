/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Purpose: regression tests for wallet plaintext storage scrub on standalone
 * vs shared node.db databases, WAL reader-contention retry markers, and
 * rpc_walletencrypt post-commit scrub warning honesty. */

#include "test/test_core.h"
#include "controllers/wallet_controller.h"
#include "json/json.h"
#include "keys/key.h"
#include "rpc/server.h"
#include "util/ar_step_readonly.h"
#include "util/safe_alloc.h"
#include "wallet/wallet.h"
#include "wallet/wallet_lock.h"
#include "wallet/wallet_sqlite.h"
#include "wallet/wallet_sqlite_key_crypto.h"

#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char k_scrub_schema[] =
    "CREATE TABLE wallet_keys("
    "pubkey_hash BLOB PRIMARY KEY,"
    "pubkey BLOB,privkey BLOB,compressed INT,created_at INT);"
    "CREATE TABLE wallet_keypool("
    "pubkey_hash BLOB PRIMARY KEY,generation INTEGER NOT NULL UNIQUE,"
    "FOREIGN KEY(pubkey_hash) REFERENCES wallet_keys(pubkey_hash) ON DELETE CASCADE);"
    "CREATE TABLE wallet_key_encryption("
    "id INTEGER PRIMARY KEY CHECK(id=1),wrapped_dek BLOB NOT NULL);"
    "CREATE TABLE wallet_sapling_keys("
    "ivk BLOB PRIMARY KEY,xsk BLOB,xfvk BLOB,"
    "diversifier BLOB,pk_d BLOB,child_index INT,address TEXT);"
    "CREATE TABLE wallet_seed("
    "id INTEGER PRIMARY KEY CHECK(id=1),seed BLOB,next_child INT);"
    "CREATE TABLE wallet_transactions("
    "txid BLOB PRIMARY KEY,raw_tx BLOB,block_hash BLOB,"
    "block_height INT,time_received INT,from_me INT,fee INT);"
    "CREATE TABLE wallet_scripts("
    "script_hash BLOB PRIMARY KEY,redeem_script BLOB);"
    "CREATE TABLE wallet_watch_only("
    "address_hash BLOB PRIMARY KEY,address TEXT,created_at INT);"
    "CREATE TABLE node_state(key TEXT PRIMARY KEY,value BLOB);";

static const char k_scrub_pass[] = "scrub-regression-passphrase";

static int wsr_scalar(sqlite3 *db, const char *sql)
{
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK || !stmt)
        return -1;
    int val = -1;
    if (AR_STEP_ROW_READONLY(stmt) == SQLITE_ROW)
        val = sqlite3_column_int(stmt, 0);
    sqlite3_finalize(stmt);
    return val;
}

static bool wsr_file_has(const char *path, const uint8_t *needle, size_t len)
{
    FILE *file = fopen(path, "rb");
    if (!file)
        return false;
    if (fseek(file, 0, SEEK_END) != 0) {
        fclose(file);
        return false;
    }
    long size = ftell(file);
    if (size <= 0 || size > 8 * 1024 * 1024) {
        fclose(file);
        return false;
    }
    rewind(file);
    uint8_t *buf = zcl_malloc((size_t)size, "wsr_file_has");
    if (!buf) {
        fclose(file);
        return false;
    }
    bool found = false;
    if (fread(buf, 1, (size_t)size, file) == (size_t)size) {
        for (size_t i = 0; i + len <= (size_t)size; i++) {
            if (memcmp(buf + i, needle, len) == 0) {
                found = true;
                break;
            }
        }
    }
    free(buf);
    fclose(file);
    return found;
}

static bool wsr_bind_secret(sqlite3 *db, const char *sql,
                            const uint8_t *buf, int len)
{
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK || !stmt)
        return false;
    bool ok = sqlite3_bind_blob(stmt, 1, buf, len, SQLITE_STATIC) == SQLITE_OK &&
              sqlite3_step(stmt) == SQLITE_DONE;
    return sqlite3_finalize(stmt) == SQLITE_OK && ok;
}

static bool wsr_seed_plaintext(sqlite3 *db, struct wallet_sqlite *ws,
                               uint8_t tkey[32], uint8_t xsk[169],
                               uint8_t seed[32])
{
    memset(tkey, 0x9b, 32);
    memset(xsk, 0x9c, 169);
    memset(seed, 0x9a, 32);
    if (sqlite3_exec(db,
            "INSERT INTO wallet_keys(pubkey_hash,privkey)"
            "VALUES(zeroblob(20),zeroblob(32));"
            "INSERT INTO wallet_sapling_keys(ivk,xsk)"
            "VALUES(zeroblob(32),zeroblob(169));", NULL, NULL, NULL) != SQLITE_OK)
        return false;
    return wsr_bind_secret(db, "UPDATE wallet_keys SET privkey=?1", tkey, 32) &&
           wsr_bind_secret(db, "UPDATE wallet_sapling_keys SET xsk=?1", xsk, 169) &&
           wallet_sqlite_write_sapling_seed(ws, seed);
}

static int wsr_test_storage_mode(bool shared)
{
    int failures = 0;
    char dir[256], path[320], wal[336];
    test_make_tmpdir(dir, sizeof(dir), "wallet_scrub", shared ? "shared" : "standalone");
    snprintf(path, sizeof(path), "%s/node.db", dir);
    snprintf(wal, sizeof(wal), "%s-wal", path);
    sqlite3 *db = NULL;
    struct wallet_sqlite ws = {0};
    TEST(shared ? "wallet_scrub: shared node.db skips VACUUM and scrubs DB+WAL"
                : "wallet_scrub: standalone db compacts freelist and scrubs DB+WAL") {
        wallet_lock_reset_for_test();
        ASSERT(sqlite3_open(path, &db) == SQLITE_OK);
        ASSERT(sqlite3_exec(db, "PRAGMA journal_mode=WAL;", NULL, NULL, NULL) == SQLITE_OK);
        ASSERT(sqlite3_exec(db, k_scrub_schema, NULL, NULL, NULL) == SQLITE_OK);
        if (shared)
            ASSERT(sqlite3_exec(db, "CREATE TABLE blocks(body BLOB);", NULL, NULL, NULL) == SQLITE_OK);
        ASSERT(sqlite3_exec(db, "CREATE TABLE scratch_pages(data BLOB);"
            "INSERT INTO scratch_pages VALUES(zeroblob(262144));"
            "DROP TABLE scratch_pages;", NULL, NULL, NULL) == SQLITE_OK);
        ASSERT(wallet_sqlite_open_r(&ws, db).ok);
        ASSERT(wsr_scalar(db, "PRAGMA freelist_count") > 0);
        if (shared) {
            ASSERT(wallet_lock_unlock(NULL, NULL, k_scrub_pass).ok);
            ASSERT(wallet_sqlite_scrub_plaintext_r(&ws).ok);
            ASSERT(wsr_scalar(db, "PRAGMA freelist_count") > 0);
            wallet_lock_reset_for_test();
        }
        uint8_t tkey[32], xsk[169], seed[32];
        ASSERT(wsr_seed_plaintext(db, &ws, tkey, xsk, seed));
        ASSERT(sqlite3_wal_checkpoint_v2(db, "main", SQLITE_CHECKPOINT_TRUNCATE, NULL, NULL) == SQLITE_OK);
        ASSERT(sqlite3_exec(db, "UPDATE wallet_seed SET next_child=next_child+1;"
            "UPDATE wallet_keys SET created_at=99;"
            "UPDATE wallet_sapling_keys SET child_index=99;", NULL, NULL, NULL) == SQLITE_OK);
        ASSERT(wsr_file_has(wal, tkey, 32) && wsr_file_has(wal, xsk, 169) && wsr_file_has(wal, seed, 32));
        ASSERT(wallet_lock_unlock(NULL, NULL, k_scrub_pass).ok);
        ASSERT(wallet_sqlite_scrub_plaintext_r(&ws).ok);
        ASSERT(wsr_scalar(db, "SELECT length(seed) FROM wallet_seed") > 32);
        ASSERT((wsr_scalar(db, "PRAGMA freelist_count") > 0) == shared);
        ASSERT(!wsr_file_has(path, tkey, 32) && !wsr_file_has(wal, tkey, 32));
        ASSERT(!wsr_file_has(path, xsk, 169) && !wsr_file_has(wal, xsk, 169));
        ASSERT(!wsr_file_has(path, seed, 32) && !wsr_file_has(wal, seed, 32));
        PASS();
    } _test_next:;
    if (ws.open) wallet_sqlite_close(&ws);
    if (db) sqlite3_close(db);
    wallet_lock_reset_for_test();
    test_rm_rf_recursive(dir);
    return failures;
}

static int wsr_test_shared_reader_retry(void)
{
    int failures = 0;
    char dir[256], path[320], wal[336];
    test_make_tmpdir(dir, sizeof(dir), "wallet_scrub", "reader_retry");
    snprintf(path, sizeof(path), "%s/node.db", dir);
    snprintf(wal, sizeof(wal), "%s-wal", path);
    sqlite3 *db = NULL, *reader = NULL;
    struct wallet_sqlite ws = {0};
    TEST("wallet_scrub: shared reader contention records retry marker and finishes on reopen") {
        wallet_lock_reset_for_test();
        ASSERT(sqlite3_open(path, &db) == SQLITE_OK);
        ASSERT(sqlite3_exec(db, "PRAGMA journal_mode=WAL;", NULL, NULL, NULL) == SQLITE_OK);
        ASSERT(sqlite3_exec(db, k_scrub_schema, NULL, NULL, NULL) == SQLITE_OK);
        ASSERT(sqlite3_exec(db, "CREATE TABLE blocks(body BLOB);", NULL, NULL, NULL) == SQLITE_OK);
        ASSERT(wallet_sqlite_open_r(&ws, db).ok);
        uint8_t seed[32];
        memset(seed, 0x8d, sizeof(seed));
        ASSERT(wallet_sqlite_write_sapling_seed(&ws, seed));
        ASSERT(wsr_file_has(wal, seed, sizeof(seed)));
        ASSERT(sqlite3_open(path, &reader) == SQLITE_OK);
        ASSERT(sqlite3_exec(reader, "BEGIN;", NULL, NULL, NULL) == SQLITE_OK);
        ASSERT(wsr_scalar(reader, "SELECT length(seed) FROM wallet_seed") == 32);
        ASSERT(wallet_lock_unlock(NULL, NULL, k_scrub_pass).ok);
        ASSERT(wallet_sqlite_scrub_plaintext_r(&ws).ok);
        ASSERT(wsr_scalar(db, "SELECT count(*) FROM node_state WHERE key='wallet_secret_wal_scrub_pending'") == 1);
        wallet_sqlite_close(&ws);
        ASSERT(sqlite3_close(db) == SQLITE_OK);
        db = NULL;
        ASSERT(sqlite3_exec(reader, "COMMIT;", NULL, NULL, NULL) == SQLITE_OK);
        ASSERT(sqlite3_close(reader) == SQLITE_OK);
        reader = NULL;
        wallet_lock_reset_for_test();
        ASSERT(sqlite3_open(path, &db) == SQLITE_OK);
        ASSERT(wallet_sqlite_open_r(&ws, db).ok);
        ASSERT(wallet_lock_unlock(NULL, NULL, k_scrub_pass).ok);
        ASSERT(wallet_sqlite_scrub_plaintext_r(&ws).ok);
        ASSERT(wsr_scalar(db, "SELECT count(*) FROM node_state WHERE key='wallet_secret_wal_scrub_pending'") == 0);
        ASSERT(!wsr_file_has(path, seed, sizeof(seed)) && !wsr_file_has(wal, seed, sizeof(seed)));
        PASS();
    } _test_next:;
    if (reader) sqlite3_close(reader);
    if (ws.open) wallet_sqlite_close(&ws);
    if (db) sqlite3_close(db);
    wallet_lock_reset_for_test();
    test_rm_rf_recursive(dir);
    return failures;
}

static int wsr_deny_vacuum(void *ctx, int action, const char *a, const char *b,
                           const char *c, const char *d)
{
    (void)ctx; (void)a; (void)b; (void)c; (void)d;
    return action == SQLITE_ATTACH ? SQLITE_DENY : SQLITE_OK;
}

static int wsr_test_rpc_walletencrypt_scrub(bool fail_scrub)
{
    int failures = 0;
    char dir[256], path[320];
    test_make_tmpdir(dir, sizeof(dir), "wallet_scrub", fail_scrub ? "rpc_warn" : "rpc_ok");
    snprintf(path, sizeof(path), "%s/wallet.db", dir);
    sqlite3 *db = NULL;
    struct wallet_sqlite ws = {0};
    struct wallet *w = NULL;
    struct rpc_table *tbl = NULL;
    struct json_value params, result;
    json_init(&params);
    json_init(&result);
    TEST(fail_scrub ? "walletencrypt: post-commit scrub refusal still reports encrypted and KEEP YOUR PASSPHRASE"
                    : "walletencrypt: clean encryption reports encrypted and scrub_complete=true") {
        wallet_lock_reset_for_test();
        ASSERT(sqlite3_open(path, &db) == SQLITE_OK);
        ASSERT(sqlite3_exec(db, "PRAGMA journal_mode=WAL;", NULL, NULL, NULL) == SQLITE_OK);
        ASSERT(sqlite3_exec(db, k_scrub_schema, NULL, NULL, NULL) == SQLITE_OK);
        ASSERT(wallet_sqlite_open_r(&ws, db).ok);
        w = zcl_calloc(1, sizeof(*w), "wsr_wallet");
        tbl = zcl_calloc(1, sizeof(*tbl), "wsr_rpc_table");
        ASSERT(w && tbl);
        wallet_init(w);
        struct privkey key;
        struct pubkey pk;
        privkey_init(&key);
        memset(key.vch, 0x5c, 32);
        key.vch[0] = 0x5c;
        key.vch[1] = 0xa3;
        key.fValid = true;
        key.fCompressed = true;
        ASSERT(privkey_get_pubkey(&key, &pk));
        ASSERT(wallet_sqlite_write_key(&ws, &pk, &key));
        ASSERT(wallet_sqlite_read_keys_r(&ws, w).ok);
        rpc_table_init(tbl);
        register_wallet_rpc_commands(tbl);
        char warm[32];
        if (rpc_is_in_warmup(warm, sizeof(warm)))
            set_rpc_warmup_finished();
        rpc_wallet_set_state(w, NULL, NULL, &ws, NULL, NULL);
        if (fail_scrub)
            ASSERT(sqlite3_set_authorizer(db, wsr_deny_vacuum, NULL) == SQLITE_OK);
        json_set_array(&params);
        struct json_value arg;
        json_init(&arg);
        json_set_str(&arg, k_scrub_pass);
        ASSERT(json_push_back(&params, &arg));
        json_free(&arg);
        ASSERT(rpc_table_execute(tbl, "walletencrypt", &params, &result));
        ASSERT(wallet_lock_encrypted_at_rest());
        ASSERT(json_get_bool(json_get(&result, "encrypted")));
        ASSERT(json_get_bool(json_get(&result, "locked")));
        ASSERT(json_get(&result, "scrub_complete") != NULL);
        ASSERT(json_get_bool(json_get(&result, "scrub_complete")) == !fail_scrub);
        if (fail_scrub) {
            const char *warn = json_get_str(json_get(&result, "warning"));
            ASSERT(warn && strstr(warn, "KEEP YOUR PASSPHRASE") != NULL);
        }
        ASSERT(wallet_lock_unlock(w, &ws, k_scrub_pass).ok);
        PASS();
    } _test_next:;
    rpc_wallet_set_state(NULL, NULL, NULL, NULL, NULL, NULL);
    json_free(&params);
    json_free(&result);
    if (w) {
        wallet_free(w);
        free(w);
    }
    free(tbl);
    if (ws.open) wallet_sqlite_close(&ws);
    if (db) sqlite3_close(db);
    wallet_lock_reset_for_test();
    test_rm_rf_recursive(dir);
    return failures;
}

int test_wallet_sqlite_enc_scrub_regressions(void)
{
    int failures = 0;
    failures += wsr_test_storage_mode(false);
    failures += wsr_test_storage_mode(true);
    failures += wsr_test_shared_reader_retry();
    failures += wsr_test_rpc_walletencrypt_scrub(false);
    failures += wsr_test_rpc_walletencrypt_scrub(true);
    return failures;
}
