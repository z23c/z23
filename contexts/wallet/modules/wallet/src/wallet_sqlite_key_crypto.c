/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * One expensive passphrase wrap per wallet, fast AEAD per key row. */

#include "wallet/wallet_sqlite_key_crypto.h"
#include "wallet_sqlite_internal.h"

#include "base/serialize_le.h"
#include "support/cleanse.h"
#include "util/ar_step_readonly.h"
#include "util/log_macros.h"
#include "util/result.h"
#include "util/safe_alloc.h"
#include "wallet/wallet_keystore.h"
#include "wallet/wallet_lock.h"
#include "wallet/wallet_sqlite.h"

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WKEY_DEK_LEN 32
#define WKEY_NONCE_LEN 12
#define WKEY_TAG_LEN 16
#define WKEY_VERSION 1U
#define WKEY_PASS_MAX 512

static pthread_mutex_t g_key_crypto_mu = PTHREAD_MUTEX_INITIALIZER;
static sqlite3 *g_key_crypto_db;
static uint8_t g_key_crypto_dek[WKEY_DEK_LEN];
static bool g_key_crypto_dek_page_locked;
static bool g_key_crypto_page_lock_warned;
static bool g_key_crypto_ready;
static bool g_key_crypto_failed;

static void wkey_release_dek_page(void)
{
    if (!g_key_crypto_dek_page_locked) {
        memory_cleanse(g_key_crypto_dek, sizeof(g_key_crypto_dek));
        return;
    }
    wallet_lock_secret_page_unlock(g_key_crypto_dek,
                                   sizeof(g_key_crypto_dek));
    g_key_crypto_dek_page_locked = false;
}

static void wkey_lock_dek_page(void)
{
    if (g_key_crypto_dek_page_locked)
        return;
    g_key_crypto_dek_page_locked = wallet_lock_secret_page_lock(
        g_key_crypto_dek, sizeof(g_key_crypto_dek));
    if (!g_key_crypto_dek_page_locked && !g_key_crypto_page_lock_warned) {
        g_key_crypto_page_lock_warned = true;
        LOG_WARN("wallet_sqlite", "DEK page lock unavailable; "
                 "continuing with cleanse-on-wipe memory");
    }
}

void wallet_sqlite_key_crypto_reset(void)
{
    pthread_mutex_lock(&g_key_crypto_mu);
    wkey_release_dek_page();
    g_key_crypto_db = NULL;
    g_key_crypto_ready = false;
    g_key_crypto_failed = false;
    pthread_mutex_unlock(&g_key_crypto_mu);
}

#ifdef ZCL_TESTING
bool wallet_sqlite_key_crypto_dek_page_locked_for_test(void)
{
    pthread_mutex_lock(&g_key_crypto_mu);
    bool locked = g_key_crypto_dek_page_locked;
    pthread_mutex_unlock(&g_key_crypto_mu);
    return locked;
}
#endif

static bool wkey_is_wkd1(const void *blob, size_t blob_len)
{
    return blob && blob_len >= WSQL_KEY_ENVELOPE_OVERHEAD &&
        memcmp(blob, WSQL_KEY_ENVELOPE_MAGIC,
               WSQL_KEY_ENVELOPE_MAGIC_LEN) == 0 &&
        zcl_read_u32_be((const uint8_t *)blob + 4) == WKEY_VERSION;
}

bool wallet_sqlite_key_is_envelope(const void *blob, size_t blob_len)
{
    bool wrapped = wkey_is_wkd1(blob, blob_len);
    if (wrapped)
        wallet_lock_note_encrypted_at_rest();
    return wrapped;
}

static bool read_wrapped_dek(sqlite3 *db, uint8_t *out, size_t out_cap,
                             size_t *out_len, bool *found)
{
    *found = false;
    *out_len = 0;
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db,
            "SELECT wrapped_dek FROM wallet_key_encryption WHERE id=1", -1,
            &stmt, NULL) != SQLITE_OK || !stmt) {
        if (stmt) sqlite3_finalize(stmt);
        return false;
    }
    int rc = AR_STEP_ROW_READONLY(stmt);
    if (rc == SQLITE_ROW) {
        const void *blob = sqlite3_column_blob(stmt, 0);
        int blob_len = sqlite3_column_bytes(stmt, 0);
        if (!blob || blob_len <= 0 || (size_t)blob_len > out_cap) {
            sqlite3_finalize(stmt);
            return false;
        }
        memcpy(out, blob, (size_t)blob_len);
        *out_len = (size_t)blob_len;
        *found = true;
    } else if (rc != SQLITE_DONE) {
        sqlite3_finalize(stmt);
        return false;
    }
    sqlite3_finalize(stmt);
    return true;
}

static bool insert_wrapped_dek(sqlite3 *db, const uint8_t *wrapped,
                               size_t wrapped_len)
{
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db,
            "INSERT OR IGNORE INTO wallet_key_encryption(id,wrapped_dek) "
            "VALUES(1,?1)",
            -1, &stmt, NULL) != SQLITE_OK || !stmt) {
        if (stmt) sqlite3_finalize(stmt);
        return false;
    }
    sqlite3_bind_blob(stmt, 1, wrapped, (int)wrapped_len,
                      SQLITE_TRANSIENT);
    int rc = AR_STEP_WRITE(stmt);
    sqlite3_finalize(stmt);
    return rc == SQLITE_DONE;
}

static bool wkey_decrypt_dek(const uint8_t *wrapped, size_t wrapped_len,
                             const char *pass, uint8_t (*dek)[WKEY_DEK_LEN])
{
    size_t dek_len = 0;
    return wks_decrypt(wrapped, wrapped_len, pass, *dek, sizeof(*dek),
                       &dek_len) && dek_len == sizeof(*dek);
}

static bool wkey_insert_new_dek(bool ok, sqlite3 *db, const char *pass,
                                uint8_t (*dek)[WKEY_DEK_LEN],
                                uint8_t (*wrapped)[WKS_HEADER_LEN + WKEY_DEK_LEN],
                                bool *reread, bool own_transaction)
{
    *reread = false;
    if (!ok)
        return ok;
    /* Only the scrub transaction owns rollback and invalidates its DEK. */
    ok = (own_transaction || sqlite3_get_autocommit(db) != 0) &&
         RAND_bytes(*dek, sizeof(*dek)) == 1;
    size_t created_len = 0;
    if (ok)
        ok = wks_encrypt(*dek, sizeof(*dek), pass,
                         wks_default_iterations(), *wrapped,
                         sizeof(*wrapped), &created_len) &&
             insert_wrapped_dek(db, *wrapped, created_len);
    /* INSERT OR IGNORE is race-safe. If another writer won, use the
     * authoritative stored wrapper rather than our candidate. */
    if (ok && sqlite3_changes(db) == 0)
        *reread = true;
    return ok;
}

static bool wkey_reread_authoritative_dek(
    sqlite3 *db, const char *pass, uint8_t (*dek)[WKEY_DEK_LEN],
    uint8_t (*wrapped)[WKS_HEADER_LEN + WKEY_DEK_LEN],
    size_t *wrapped_len, bool *found)
{
    *wrapped_len = 0;
    *found = false;
    bool ok = read_wrapped_dek(db, *wrapped, sizeof(*wrapped),
                               wrapped_len, found) && *found;
    if (ok)
        ok = wkey_decrypt_dek(*wrapped, *wrapped_len, pass, dek);
    return ok;
}

static bool wkey_prepare_dek(sqlite3 *db, bool own_transaction)
{
    if (!db)
        return false;
    char pass[WKEY_PASS_MAX + 1];
    if (!wallet_lock_copy_passphrase(pass, sizeof(pass)))
        return false;

    pthread_mutex_lock(&g_key_crypto_mu);
    if (g_key_crypto_db == db && g_key_crypto_ready) {
        pthread_mutex_unlock(&g_key_crypto_mu);
        memory_cleanse(pass, sizeof(pass));
        return true;
    }
    if (g_key_crypto_db == db && g_key_crypto_failed) {
        pthread_mutex_unlock(&g_key_crypto_mu);
        memory_cleanse(pass, sizeof(pass));
        return false;
    }
    memory_cleanse(g_key_crypto_dek, sizeof(g_key_crypto_dek));
    g_key_crypto_db = db;
    g_key_crypto_ready = false;
    g_key_crypto_failed = false;

    uint8_t wrapped[WKS_HEADER_LEN + WKEY_DEK_LEN];
    size_t wrapped_len = 0;
    bool found = false;
    bool ok = read_wrapped_dek(db, wrapped, sizeof(wrapped),
                               &wrapped_len, &found);
    uint8_t dek[WKEY_DEK_LEN];
    memset(dek, 0, sizeof(dek));

    if (ok && found) {
        ok = wkey_decrypt_dek(wrapped, wrapped_len, pass, &dek);
    } else {
        bool reread = false;
        ok = wkey_insert_new_dek(ok, db, pass, &dek, &wrapped, &reread,
                                 own_transaction);
        if (reread) {
            memory_cleanse(dek, sizeof(dek));
            ok = wkey_reread_authoritative_dek(db, pass, &dek, &wrapped,
                                               &wrapped_len, &found);
        }
    }

    if (ok) {
        wkey_lock_dek_page();
        memcpy(g_key_crypto_dek, dek, sizeof(dek));
        g_key_crypto_ready = true;
    } else {
        g_key_crypto_failed = true;
    }
    memory_cleanse(dek, sizeof(dek));
    memory_cleanse(wrapped, sizeof(wrapped));
    pthread_mutex_unlock(&g_key_crypto_mu);
    memory_cleanse(pass, sizeof(pass));
    if (ok && !own_transaction)
        wallet_lock_note_encrypted_at_rest();
    return ok;
}

bool wallet_sqlite_key_crypto_prepare(sqlite3 *db)
{
    return wkey_prepare_dek(db, false);
}

static bool copy_dek(sqlite3 *db, uint8_t out[WKEY_DEK_LEN])
{
    if (!wallet_sqlite_key_crypto_prepare(db))
        return false;
    pthread_mutex_lock(&g_key_crypto_mu);
    bool ok = g_key_crypto_db == db && g_key_crypto_ready;
    if (ok)
        memcpy(out, g_key_crypto_dek, WKEY_DEK_LEN);
    pthread_mutex_unlock(&g_key_crypto_mu);
    return ok;
}

static bool wkey_begin_output(size_t *out_len)
{
    if (!out_len)
        return false;
    *out_len = 0;
    return true;
}

static bool wkey_encrypt_args_ok(sqlite3 *db,
                                 const uint8_t pubkey_hash[20],
                                 const uint8_t *plaintext,
                                 size_t plaintext_len,
                                 uint8_t *out, size_t out_cap,
                                 size_t *out_len)
{
    if (!wkey_begin_output(out_len) || !db || !pubkey_hash ||
        (!plaintext && plaintext_len) || !out ||
        plaintext_len > (size_t)INT_MAX ||
        out_cap < wallet_sqlite_key_envelope_size(plaintext_len))
        return false;
    return true;
}

static bool wkey_gcm_encrypt_aad(EVP_CIPHER_CTX *ctx, const uint8_t *dek,
                                 const uint8_t (*nonce)[WKEY_NONCE_LEN],
                                 const uint8_t pubkey_hash[20], int *n)
{
    *n = 0;
    if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN,
                            sizeof(*nonce), NULL) != 1 ||
        EVP_EncryptInit_ex(ctx, NULL, NULL, dek, *nonce) != 1 ||
        EVP_EncryptUpdate(ctx, NULL, n, pubkey_hash, 20) != 1)
        return false;
    return true;
}

bool wallet_sqlite_key_encrypt(sqlite3 *db,
                               const uint8_t pubkey_hash[20],
                               const uint8_t *plaintext,
                               size_t plaintext_len,
                               uint8_t *out, size_t out_cap,
                               size_t *out_len)
{
    bool args_ok = wkey_encrypt_args_ok(db, pubkey_hash, plaintext,
                                        plaintext_len, out, out_cap,
                                        out_len);
    if (!args_ok)
        return false;
    uint8_t dek[WKEY_DEK_LEN], nonce[WKEY_NONCE_LEN], tag[WKEY_TAG_LEN];
    if (!copy_dek(db, dek) || RAND_bytes(nonce, sizeof(nonce)) != 1) {
        memory_cleanse(dek, sizeof(dek));
        return false;
    }
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        memory_cleanse(dek, sizeof(dek));
        return false;
    }
    bool ok = false;
    int n = 0;
    memcpy(out, WSQL_KEY_ENVELOPE_MAGIC, WSQL_KEY_ENVELOPE_MAGIC_LEN);
    zcl_write_u32_be(out + 4, WKEY_VERSION);
    memcpy(out + 8, nonce, sizeof(nonce));
    if (!wkey_gcm_encrypt_aad(ctx, dek, &nonce, pubkey_hash, &n))
        goto done;
    if (plaintext_len &&
        (EVP_EncryptUpdate(ctx, out + WSQL_KEY_ENVELOPE_OVERHEAD, &n,
                           plaintext, (int)plaintext_len) != 1 ||
         (size_t)n != plaintext_len))
        goto done;
    int final_len = 0;
    if (EVP_EncryptFinal_ex(ctx, NULL, &final_len) != 1 || final_len != 0 ||
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG,
                            sizeof(tag), tag) != 1)
        goto done;
    memcpy(out + 20, tag, sizeof(tag));
    *out_len = wallet_sqlite_key_envelope_size(plaintext_len);
    ok = true;
done:
    EVP_CIPHER_CTX_free(ctx);
    memory_cleanse(dek, sizeof(dek));
    memory_cleanse(tag, sizeof(tag));
    return ok;
}

static bool wkey_decrypt_args_ok(sqlite3 *db,
                                 const uint8_t pubkey_hash[20],
                                 const uint8_t *envelope,
                                 size_t envelope_len,
                                 uint8_t *out, size_t out_cap,
                                 size_t *out_len,
                                 size_t *out_ciphertext_len)
{
    *out_ciphertext_len = 0;
    if (!wkey_begin_output(out_len) || !db || !pubkey_hash || !envelope ||
        !out ||
        !wallet_sqlite_key_is_envelope(envelope, envelope_len))
        return false;
    size_t ciphertext_len = envelope_len - WSQL_KEY_ENVELOPE_OVERHEAD;
    if (ciphertext_len > out_cap || ciphertext_len > (size_t)INT_MAX)
        return false;
    *out_ciphertext_len = ciphertext_len;
    return true;
}

static bool wkey_gcm_decrypt_aad(EVP_CIPHER_CTX *ctx, const uint8_t *dek,
                                 const uint8_t *nonce,
                                 const uint8_t pubkey_hash[20], int *n)
{
    *n = 0;
    if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1 ||
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN,
                            WKEY_NONCE_LEN, NULL) != 1 ||
        EVP_DecryptInit_ex(ctx, NULL, NULL, dek, nonce) != 1 ||
        EVP_DecryptUpdate(ctx, NULL, n, pubkey_hash, 20) != 1)
        return false;
    return true;
}

static bool wkey_gcm_decrypt_final(EVP_CIPHER_CTX *ctx)
{
    int final_len = 0;
    if (EVP_DecryptFinal_ex(ctx, NULL, &final_len) != 1 || final_len != 0)
        return false;
    return true;
}

bool wallet_sqlite_key_decrypt(sqlite3 *db,
                               const uint8_t pubkey_hash[20],
                               const uint8_t *envelope,
                               size_t envelope_len,
                               uint8_t *out, size_t out_cap,
                               size_t *out_len)
{
    size_t ciphertext_len = 0;
    bool args_ok = wkey_decrypt_args_ok(db, pubkey_hash, envelope,
                                        envelope_len, out, out_cap, out_len,
                                        &ciphertext_len);
    if (!args_ok)
        return false;
    uint8_t dek[WKEY_DEK_LEN];
    if (!copy_dek(db, dek))
        return false;
    const uint8_t *nonce = envelope + 8;
    const uint8_t *tag = envelope + 20;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        memory_cleanse(dek, sizeof(dek));
        return false;
    }
    bool ok = false;
    int n = 0;
    if (!wkey_gcm_decrypt_aad(ctx, dek, nonce, pubkey_hash, &n))
        goto done;
    if (ciphertext_len &&
        (EVP_DecryptUpdate(ctx, out, &n,
                           envelope + WSQL_KEY_ENVELOPE_OVERHEAD,
                           (int)ciphertext_len) != 1 ||
         (size_t)n != ciphertext_len))
        goto done;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG,
                            WKEY_TAG_LEN, (void *)(uintptr_t)tag) != 1)
        goto done;
    if (!wkey_gcm_decrypt_final(ctx))
        goto done;
    *out_len = ciphertext_len;
    ok = true;
done:
    EVP_CIPHER_CTX_free(ctx);
    memory_cleanse(dek, sizeof(dek));
    if (!ok && ciphertext_len <= out_cap)
        memory_cleanse(out, ciphertext_len);
    return ok;
}

static bool wkey_is_wks1(const void *blob, size_t blob_len)
{
    bool wrapped = blob && blob_len >= WKS_HEADER_LEN &&
        memcmp(blob, WKS_MAGIC, WKS_MAGIC_LEN) == 0;
    if (wrapped)
        wallet_lock_note_encrypted_at_rest();
    return wrapped;
}

static bool wkey_legacy_encrypt(const uint8_t *plain, size_t plain_len,
                                uint8_t **out, size_t *out_len)
{
    *out = NULL;
    *out_len = 0;
    char pass[WKEY_PASS_MAX + 1];
    if (!wallet_lock_copy_passphrase(pass, sizeof(pass)))
        return false;
    size_t cap = wks_envelope_size(plain_len);
    uint8_t *wrapped = zcl_malloc(cap, "wallet_legacy_envelope");
    bool ok = wrapped && wks_encrypt(plain, plain_len, pass,
        wks_default_iterations(), wrapped, cap, out_len);
    memory_cleanse(pass, sizeof(pass));
    if (!ok) {
        if (wrapped) { memory_cleanse(wrapped, cap); free(wrapped); }
        return false;
    }
    *out = wrapped;
    return true;
}

static bool wkey_legacy_decrypt(const uint8_t *wrapped, size_t wrapped_len,
                                uint8_t **out, size_t *out_len)
{
    *out = NULL;
    *out_len = 0;
    char pass[WKEY_PASS_MAX + 1];
    if (!wallet_lock_copy_passphrase(pass, sizeof(pass)))
        return false;
    uint8_t *plain = zcl_malloc(wrapped_len, "wallet_legacy_plaintext");
    bool ok = plain && wks_decrypt(wrapped, wrapped_len, pass, plain,
                                   wrapped_len, out_len);
    memory_cleanse(pass, sizeof(pass));
    if (!ok) {
        if (plain) { memory_cleanse(plain, wrapped_len); free(plain); }
        return false;
    }
    *out = plain;
    return true;
}

static struct zcl_result wkey_scrub_fail(struct wallet_sqlite *ws,
                                         struct zcl_result result);

static bool wkey_shared_db(sqlite3 *db, bool *shared);

#define WKEY_SCRUB_PENDING "'wallet_secret_wal_scrub_pending'"

static int wkey_write_scrub_pending(sqlite3 *db, const char *sql)
{
    sqlite3_stmt *stmt = NULL;
    int rc = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL);
    if (rc != SQLITE_OK)
        return rc;
    rc = AR_STEP_WRITE(stmt);
    int finalized = sqlite3_finalize(stmt);
    return rc == SQLITE_DONE ? finalized : rc;
}

static bool wkey_mark_shared_scrub(sqlite3 *db)
{
    bool shared = false;
    return wkey_shared_db(db, &shared) &&
        (!shared || wkey_write_scrub_pending(db,
            "INSERT OR IGNORE INTO node_state(key,value) "
            "VALUES(" WKEY_SCRUB_PENDING ",1)") == SQLITE_OK);
}

static bool wkey_transparent_migration_needed(sqlite3 *db)
{
    sqlite3_stmt *scan = NULL;
    if (sqlite3_prepare_v2(db, "SELECT privkey FROM wallet_keys",
                           -1, &scan, NULL) != SQLITE_OK || !scan) {
        if (scan) sqlite3_finalize(scan);
        return true;
    }
    bool needed = false;
    int rc;
    while ((rc = AR_STEP_ROW_READONLY(scan)) == SQLITE_ROW) {
        const void *blob = sqlite3_column_blob(scan, 0);
        int blob_len = sqlite3_column_bytes(scan, 0);
        if (!wallet_sqlite_key_is_envelope(blob,
                                            blob_len > 0 ? (size_t)blob_len : 0)) {
            needed = true;
            break;
        }
    }
    if (rc != SQLITE_ROW && rc != SQLITE_DONE)
        needed = true;
    sqlite3_finalize(scan);
    return needed;
}

static struct zcl_result wkey_migrate_precheck(struct wallet_sqlite *ws,
                                               struct wallet *wallet,
                                               bool *proceed)
{
    *proceed = false;
    if (!ws || !wallet)
        return ZCL_ERR(WSQL_NULL_ARG, "key migration: NULL wallet argument");
    if (!ws->open)
        return wkey_scrub_fail(ws, ZCL_ERR(WSQL_DB_NOT_OPEN,
            "key migration: wallet_sqlite is not open"));
    if (!wallet_lock_effective_passphrase() ||
        !wkey_transparent_migration_needed(ws->db))
        return ZCL_OK;
    struct zcl_result secure = wsql_secure_delete(ws->db);
    if (!secure.ok)
        return wkey_scrub_fail(ws, secure);
    if (!wallet_sqlite_key_crypto_prepare(ws->db))
        return wkey_scrub_fail(ws, ZCL_ERR(WSQL_WRITE_FAIL,
            "key migration: wallet data-encryption key unavailable"));
    *proceed = true;
    return ZCL_OK;
}

static struct zcl_result wkey_migrate_loaded_keys(struct wallet_sqlite *ws,
                                                  struct wallet *wallet)
{
    struct zcl_result first_failure = ZCL_OK;
    zcl_mutex_lock(&wallet->keystore.cs);
    for (size_t i = 0; i < wallet->keystore.num_keys; i++) {
        if (!wallet->keystore.keys[i].used ||
            !wallet->keystore.keys[i].key.fValid)
            continue;
        struct pubkey pubkey;
        if (!privkey_get_pubkey(&wallet->keystore.keys[i].key, &pubkey)) {
            first_failure = ZCL_ERR(WSQL_INVARIANT_PRIVKEY,
                "key migration: loaded key %zu has no public key", i);
            break;
        }
        struct zcl_result written = wallet_sqlite_write_key_r(
            ws, &pubkey, &wallet->keystore.keys[i].key);
        if (!written.ok) {
            first_failure = written;
            break;
        }
    }
    zcl_mutex_unlock(&wallet->keystore.cs);
    return first_failure;
}

struct zcl_result wallet_sqlite_migrate_transparent_keys_r(
    struct wallet_sqlite *ws, struct wallet *wallet)
{
    bool proceed = false;
    struct zcl_result pre = wkey_migrate_precheck(ws, wallet, &proceed);
    if (!proceed)
        return pre;

    char *error = NULL;
    if (sqlite3_exec(ws->db, "BEGIN IMMEDIATE", NULL, NULL, &error)
            != SQLITE_OK) {
        struct zcl_result result = ZCL_ERR(WSQL_TXN_BEGIN_FAIL,
            "key migration: BEGIN IMMEDIATE failed: %s",
            error ? error : "(unknown)");
        if (error) sqlite3_free(error);
        return wkey_scrub_fail(ws, result);
    }

    struct zcl_result first_failure = wkey_migrate_loaded_keys(ws, wallet);
    if (!first_failure.ok) {
        sqlite3_exec(ws->db, "ROLLBACK", NULL, NULL, NULL);
        return wkey_scrub_fail(ws, first_failure);
    }

    if (!wkey_mark_shared_scrub(ws->db)) {
        sqlite3_exec(ws->db, "ROLLBACK", NULL, NULL, NULL);
        return wkey_scrub_fail(ws, ZCL_ERR(WSQL_WRITE_FAIL,
            "key migration: could not record pending storage cleanup"));
    }

    error = NULL;
    if (sqlite3_exec(ws->db, "COMMIT", NULL, NULL, &error) != SQLITE_OK) {
        struct zcl_result result = ZCL_ERR(WSQL_TXN_COMMIT_FAIL,
            "key migration: COMMIT failed: %s",
            error ? error : "(unknown)");
        if (error) sqlite3_free(error);
        sqlite3_exec(ws->db, "ROLLBACK", NULL, NULL, NULL);
        return wkey_scrub_fail(ws, result);
    }
    ws->scrub_pending = true;
    return ZCL_OK;
}

static bool wkey_scrub_prepare_stmts(sqlite3 *db, sqlite3_stmt **scan,
                                     sqlite3_stmt **update)
{
    *scan = NULL;
    *update = NULL;
    if (sqlite3_prepare_v2(db,
            "SELECT rowid,pubkey_hash,privkey FROM wallet_keys",
            -1, scan, NULL) != SQLITE_OK || !*scan ||
        sqlite3_prepare_v2(db,
            "UPDATE wallet_keys SET privkey=?1 WHERE rowid=?2",
            -1, update, NULL) != SQLITE_OK || !*update) {
        if (*scan) sqlite3_finalize(*scan);
        if (*update) sqlite3_finalize(*update);
        return false;
    }
    return true;
}

static inline bool wkey_scrub_row_usable(const void *hash, int hash_len,
                                         const void *blob, int blob_len)
{
    if (!hash || hash_len != 20 || !blob || blob_len <= 0)
        return false;
    return true;
}

static inline bool wkey_wrap_transparent_row(struct wallet_sqlite *ws,
                                             const void *hash,
                                             const void *blob, int blob_len,
                                             uint8_t **legacy_plain,
                                             size_t *plain_len,
                                             uint8_t **wrapped, size_t *cap,
                                             size_t *wrapped_len)
{
    *legacy_plain = NULL;
    *plain_len = 0;
    *wrapped = NULL;
    *cap = 0;
    *wrapped_len = 0;
    const uint8_t *plain = blob;
    *plain_len = (size_t)blob_len;
    bool decrypted = true;
    if (wkey_is_wks1(blob, (size_t)blob_len))
        decrypted = wkey_legacy_decrypt(blob, (size_t)blob_len,
                                        legacy_plain, plain_len);
    if (decrypted && *legacy_plain)
        plain = *legacy_plain;
    if (decrypted) {
        *cap = wallet_sqlite_key_envelope_size(*plain_len);
        *wrapped = zcl_malloc(*cap, "wallet_key_wkd1_migration");
        *wrapped_len = 0;
        decrypted = *wrapped && wallet_sqlite_key_encrypt(
            ws->db, hash, plain, *plain_len, *wrapped, *cap, wrapped_len);
    }
    return decrypted;
}

/* Upgrade transparent rows to WKD1. Legacy WKS1 rows pay their PBKDF2
 * cost once; future boots unwrap one wallet DEK. */
static int wkey_scrub_transparent(struct wallet_sqlite *ws)
{
    sqlite3_stmt *scan = NULL;
    sqlite3_stmt *update = NULL;
    if (!wkey_scrub_prepare_stmts(ws->db, &scan, &update))
        return -1;
    int upgraded = 0;
    bool failed = false;
    int rc;
    while ((rc = AR_STEP_ROW_READONLY(scan)) == SQLITE_ROW) {
        const void *hash = sqlite3_column_blob(scan, 1);
        int hash_len = sqlite3_column_bytes(scan, 1);
        const void *blob = sqlite3_column_blob(scan, 2);
        int blob_len = sqlite3_column_bytes(scan, 2);
        if (!wkey_scrub_row_usable(hash, hash_len, blob, blob_len)) {
            failed = true;
            break;
        }
        if (wkey_is_wkd1(blob, (size_t)blob_len))
            continue;

        uint8_t *legacy_plain = NULL;
        size_t plain_len = 0;
        uint8_t *wrapped = NULL;
        size_t cap = 0;
        size_t wrapped_len = 0;
        bool encrypted = wkey_wrap_transparent_row(
            ws, hash, blob, blob_len, &legacy_plain, &plain_len,
            &wrapped, &cap, &wrapped_len);
        if (legacy_plain) {
            memory_cleanse(legacy_plain, plain_len);
            free(legacy_plain);
        }
        if (!encrypted) {
            if (wrapped) { memory_cleanse(wrapped, cap); free(wrapped); }
            failed = true;
            break;
        }
        sqlite3_reset(update);
        sqlite3_bind_blob(update, 1, wrapped, (int)wrapped_len,
                          SQLITE_TRANSIENT);
        sqlite3_bind_int64(update, 2, sqlite3_column_int64(scan, 0));
        int update_rc = AR_STEP_WRITE(update);
        memory_cleanse(wrapped, cap);
        free(wrapped);
        if (update_rc != SQLITE_DONE) {
            failed = true;
            break;
        }
        upgraded++;
    }
    sqlite3_finalize(update);
    sqlite3_finalize(scan);
    return failed || rc != SQLITE_DONE ? -1 : upgraded;
}

/* Sapling keys and the HD seed retain the legacy WKS1 row format. */
static int wkey_scrub_legacy_column(sqlite3 *db, const char *table,
                                    const char *column)
{
    char select_sql[160];
    char update_sql[160];
    snprintf(select_sql, sizeof(select_sql),
             "SELECT rowid,%s FROM %s", column, table);
    snprintf(update_sql, sizeof(update_sql),
             "UPDATE %s SET %s=?1 WHERE rowid=?2", table, column);
    sqlite3_stmt *scan = NULL;
    sqlite3_stmt *update = NULL;
    if (sqlite3_prepare_v2(db, select_sql, -1, &scan, NULL) != SQLITE_OK ||
        !scan || sqlite3_prepare_v2(db, update_sql, -1, &update, NULL)
            != SQLITE_OK || !update) {
        if (scan) sqlite3_finalize(scan);
        if (update) sqlite3_finalize(update);
        return -1;
    }
    int upgraded = 0;
    bool failed = false;
    int rc;
    while ((rc = AR_STEP_ROW_READONLY(scan)) == SQLITE_ROW) {
        const void *blob = sqlite3_column_blob(scan, 1);
        int blob_len = sqlite3_column_bytes(scan, 1);
        if (!blob || blob_len <= 0 ||
            wkey_is_wks1(blob, (size_t)blob_len))
            continue;
        uint8_t *wrapped = NULL;
        size_t wrapped_len = 0;
        if (!wkey_legacy_encrypt(blob, (size_t)blob_len,
                                 &wrapped, &wrapped_len)) {
            failed = true;
            break;
        }
        sqlite3_reset(update);
        sqlite3_bind_blob(update, 1, wrapped, (int)wrapped_len,
                          SQLITE_TRANSIENT);
        sqlite3_bind_int64(update, 2, sqlite3_column_int64(scan, 0));
        int update_rc = AR_STEP_WRITE(update);
        memory_cleanse(wrapped, wrapped_len);
        free(wrapped);
        if (update_rc != SQLITE_DONE) {
            failed = true;
            break;
        }
        upgraded++;
    }
    sqlite3_finalize(update);
    sqlite3_finalize(scan);
    return failed || rc != SQLITE_DONE ? -1 : upgraded;
}

static struct zcl_result wkey_scrub_fail(struct wallet_sqlite *ws,
                                         struct zcl_result result)
{
    if (ws) {
        snprintf(ws->last_error, sizeof(ws->last_error), "%s",
                 result.message);
    }
    return result;
}

static struct zcl_result wkey_scrub_precheck(struct wallet_sqlite *ws,
                                             bool *proceed)
{
    *proceed = false;
    if (!ws)
        return ZCL_ERR(WSQL_NULL_ARG, "wallet_sqlite pointer is NULL");
    if (!ws->open)
        return wkey_scrub_fail(ws, ZCL_ERR(WSQL_DB_NOT_OPEN,
            "scrub: wallet_sqlite is not open"));
    struct zcl_result secure = wsql_secure_delete(ws->db);
    if (!secure.ok)
        return wkey_scrub_fail(ws, secure);
    if (!wallet_lock_effective_passphrase())
        return ZCL_OK;
    *proceed = true;
    return ZCL_OK;
}

static int wkey_has_table(sqlite3 *db, const char *table)
{
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db, "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1", -1, &st, NULL) != SQLITE_OK)
        return -1;
    int rc = -1;
    if (sqlite3_bind_text(st, 1, table, -1, SQLITE_STATIC) == SQLITE_OK) {
        enum zcl_step step = ar_step_checked(st, "wallet_ironwood_keys probe", NULL);
        rc = step == ZCL_STEP_ROW ? 1 : (step == ZCL_STEP_DONE ? 0 : -1);
    }
    sqlite3_finalize(st);
    return rc;
}

static bool wkey_scrub_upgrade_rows(struct wallet_sqlite *ws,
                                    int *transparent, int *sapling, int *seed)
{
    *transparent = 0;
    *sapling = 0;
    *seed = 0;
    *transparent = wkey_scrub_transparent(ws);
    *sapling = *transparent < 0 ? -1 : wkey_scrub_legacy_column(
        ws->db, "wallet_sapling_keys", "xsk");
    *seed = *transparent < 0 || *sapling < 0 ? -1 :
        wkey_scrub_legacy_column(ws->db, "wallet_seed", "seed");
    int has_iw = (*transparent >= 0 && *sapling >= 0 && *seed >= 0) ?
        wkey_has_table(ws->db, "wallet_ironwood_keys") : 0;
    int ironwood = has_iw < 0 ? -1 : (has_iw > 0 ?
        wkey_scrub_legacy_column(ws->db, "wallet_ironwood_keys", "sk") : 0);
    if (*transparent < 0 || *sapling < 0 || *seed < 0 || ironwood < 0)
        return false;
    return true;
}

static int wkey_checkpoint_truncate(sqlite3 *db)
{
    int log_frames = -1;
    int checkpointed = -1;
    int rc = sqlite3_wal_checkpoint_v2(db, "main", SQLITE_CHECKPOINT_TRUNCATE,
                                       &log_frames, &checkpointed);
    if (rc == SQLITE_OK && log_frames != checkpointed)
        return SQLITE_ERROR;
    return rc;
}

static bool wkey_shared_db(sqlite3 *db, bool *shared)
{
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db,
            "SELECT 1 FROM main.sqlite_schema WHERE type='table' AND "
            "name COLLATE NOCASE IN ('blocks','utxos','block_headers') LIMIT 1",
            -1, &stmt, NULL) != SQLITE_OK)
        return false;
    int rc = AR_STEP_ROW_READONLY(stmt);
    *shared = rc == SQLITE_ROW;
    if (*shared)
        rc = AR_STEP_ROW_READONLY(stmt);
    return sqlite3_finalize(stmt) == SQLITE_OK && rc == SQLITE_DONE;
}

static bool wkey_read_scrub_pending(sqlite3 *db, bool *pending)
{
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db,
            "SELECT 1 FROM node_state WHERE key=" WKEY_SCRUB_PENDING,
            -1, &stmt, NULL) != SQLITE_OK)
        return false;
    int rc = AR_STEP_ROW_READONLY(stmt);
    *pending = rc == SQLITE_ROW;
    if (*pending)
        rc = AR_STEP_ROW_READONLY(stmt);
    return sqlite3_finalize(stmt) == SQLITE_OK && rc == SQLITE_DONE;
}

static struct zcl_result wkey_scrub_standalone(sqlite3 *db)
{
    if (sqlite3_exec(db, "VACUUM main", NULL, NULL, NULL) != SQLITE_OK)
        return ZCL_ERR(WSQL_WRITE_FAIL, "scrub: VACUUM failed: %s",
                       sqlite3_errmsg(db));
    int rc = wkey_checkpoint_truncate(db);
    if (rc != SQLITE_OK)
        return ZCL_ERR(WSQL_WRITE_FAIL,
            "scrub: final WAL checkpoint(TRUNCATE) failed: %s",
            sqlite3_errstr(rc));
    return ZCL_OK;
}

static struct zcl_result wkey_scrub_storage(struct wallet_sqlite *ws,
                                            bool defer_shared_busy)
{
    bool persisted = false;
    if (!wkey_read_scrub_pending(ws->db, &persisted))
        return ZCL_ERR(WSQL_READ_FAIL, "scrub: cleanup state could not be read");
    if (!ws->scrub_pending && !persisted)
        return ZCL_OK;
    wallet_sqlite_reset_all_statements(ws);
    if (!sqlite3_get_autocommit(ws->db))
        return ZCL_ERR(WSQL_WRITE_FAIL,
            "scrub: storage cleanup requires an idle connection");
    bool shared = false;
    if (!wkey_shared_db(ws->db, &shared))
        return ZCL_ERR(WSQL_READ_FAIL, "scrub: database schema could not be read");
    /* TRUNCATE already waits for readers through the connection busy handler.
     * RESTART leaves the WAL bytes on disk and cannot certify erasure. */
    int rc = wkey_checkpoint_truncate(ws->db);
    if (shared && rc == SQLITE_BUSY) {
        LOG_WARN("wallet_sqlite", "Shared database wallet scrub incomplete: "
                 "WAL truncation is blocked by another connection");
        if (defer_shared_busy)
            return ZCL_OK;
    }
    if (rc != SQLITE_OK)
        return ZCL_ERR(WSQL_WRITE_FAIL,
            "scrub: initial WAL checkpoint(TRUNCATE) failed: %s",
            sqlite3_errstr(rc));
    if (!shared) {
        struct zcl_result rebuilt = wkey_scrub_standalone(ws->db);
        if (!rebuilt.ok)
            return rebuilt;
    }
    if (persisted) {
        rc = wkey_write_scrub_pending(ws->db,
            "DELETE FROM node_state WHERE key=" WKEY_SCRUB_PENDING);
        if (rc != SQLITE_OK)
            LOG_WARN("wallet_sqlite", "Wallet WAL scrub finished; could not clear "
                     "its retry marker: %s", sqlite3_errstr(rc));
    }
    ws->scrub_pending = false;
    return ZCL_OK;
}

struct zcl_result wallet_sqlite_scrub_committed_r(struct wallet_sqlite *ws)
{
    if (!ws || !ws->open)
        return wkey_scrub_fail(ws, ZCL_ERR(WSQL_DB_NOT_OPEN,
            "scrub: wallet_sqlite is not open"));
    struct zcl_result storage = wkey_scrub_storage(ws, false);
    return storage.ok ? storage : wkey_scrub_fail(ws, storage);
}

static struct zcl_result wkey_scrub_rollback(struct wallet_sqlite *ws,
                                              struct zcl_result error)
{
    sqlite3_exec(ws->db, "ROLLBACK", NULL, NULL, NULL);
    wallet_sqlite_key_crypto_reset();
    return wkey_scrub_fail(ws, error);
}

static struct zcl_result wkey_scrub_write_rows(struct wallet_sqlite *ws,
                                               struct wallet *wallet,
                                               bool *proceed)
{
    struct zcl_result pre = wkey_scrub_precheck(ws, proceed);
    if (!*proceed)
        return pre;

    if (sqlite3_exec(ws->db, "BEGIN IMMEDIATE", NULL, NULL, NULL) != SQLITE_OK)
        return wkey_scrub_fail(ws, ZCL_ERR(WSQL_TXN_BEGIN_FAIL,
            "scrub: BEGIN IMMEDIATE failed: %s", sqlite3_errmsg(ws->db)));
    if (!wkey_prepare_dek(ws->db, true))
        return wkey_scrub_rollback(ws, ZCL_ERR(WSQL_WRITE_FAIL,
            "scrub: wallet key data-encryption key unavailable"));
    bool migrate_loaded = wallet && wkey_transparent_migration_needed(ws->db);
    struct zcl_result migrated = migrate_loaded
        ? wkey_migrate_loaded_keys(ws, wallet) : ZCL_OK;
    int transparent = 0;
    int sapling = 0;
    int seed = 0;
    if (!migrated.ok || !wkey_scrub_upgrade_rows(ws, &transparent, &sapling, &seed))
        return wkey_scrub_rollback(ws, migrated.ok
            ? ZCL_ERR(WSQL_WRITE_FAIL, "scrub: at-rest upgrade failed: %s",
                      sqlite3_errmsg(ws->db)) : migrated);

    int upgraded = transparent + sapling + seed;
    bool changed = migrate_loaded || upgraded > 0;
    if (changed && !wkey_mark_shared_scrub(ws->db))
        return wkey_scrub_rollback(ws, ZCL_ERR(WSQL_WRITE_FAIL,
            "scrub: could not record pending storage cleanup"));
    if (sqlite3_exec(ws->db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK)
        return wkey_scrub_rollback(ws, ZCL_ERR(WSQL_TXN_COMMIT_FAIL,
            "scrub: COMMIT failed: %s", sqlite3_errmsg(ws->db)));
    ws->scrub_pending |= changed;
    wallet_lock_note_encrypted_at_rest();
    if (upgraded > 0)
        printf("wallet_sqlite: upgraded %d secret row(s) " // wallet-log-ok:row-count
               "(transparent_wkd1=%d sapling_wks1=%d seed_wks1=%d)\n",
               upgraded, transparent, sapling, seed);
    return ZCL_OK;
}

struct zcl_result wallet_sqlite_encrypt_rows_r(struct wallet_sqlite *ws,
                                                struct wallet *wallet)
{
    bool proceed = false;
    struct zcl_result rows = wkey_scrub_write_rows(ws, wallet, &proceed);
    if (rows.ok && !proceed)
        return wkey_scrub_fail(ws, ZCL_ERR(WSQL_WRITE_FAIL,
            "wallet encryption requires an active passphrase"));
    return rows;
}

struct zcl_result wallet_sqlite_scrub_plaintext_r(struct wallet_sqlite *ws)
{
    bool proceed = false;
    struct zcl_result rows = wkey_scrub_write_rows(ws, NULL, &proceed);
    if (!rows.ok || !proceed)
        return rows;
    struct zcl_result storage = wkey_scrub_storage(ws, true);
    return storage.ok ? storage : wkey_scrub_fail(ws, storage);
}
