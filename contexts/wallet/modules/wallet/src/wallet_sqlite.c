/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * SQLite-backed wallet storage. Uses node.db tables directly.
 * Replaces wallet_db.c (LevelDB) for all runtime wallet operations.
 *
 * Rich-error primary (`*_r`) returns struct zcl_result — every failure
 * carries a code, a message, and a source file:line. The bool-returning
 * names are kept as thin wrappers so callers (controllers) keep
 * compiling; each wrapper LOG_FAILs on non-ok, so a false return is
 * never silent (a silent `wallet_sqlite_open() returned false and
 * nobody noticed` would regenerate fresh keys and lose funds). */

#include "platform/time_compat.h"
#include "base/serialize_le.h"
#include "wallet/wallet_sqlite.h"
#include "models/database.h"
#include "models/wallet_key.h"
#include "models/ar_after_commit.h"
#include "sha3/sha3.h"
#include "wallet_sqlite_internal.h"
#include "wallet_phrase_internal.h"
#include "wallet/wallet_keystore.h"
#include "wallet/wallet_lock.h"
#include "wallet/wallet_sqlite_key_crypto.h"
#include "wallet/keystore.h"
#include "keys/key.h"
#include "keys/key_io.h"
#include "chain/chainparams.h"
#include "script/standard.h"
#include "core/serialize.h"
#include "crypto/sha256.h"
#include "encoding/utilstrencodings.h"
#include "storage/event_log_payloads.h"
#include "storage/wallet_projection.h"
#include "event/event.h"
#include "support/cleanse.h"
#include "util/ar_step_readonly.h"
#include "util/log_macros.h"
#include "util/result.h"
#include "util/safe_alloc.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <limits.h>

bool wsql_snapshot_release(sqlite3 *db, enum wsql_snapshot_kind kind)
{
    const bool scan = kind == WSQL_SNAPSHOT_SCAN;
    const char *release = scan ? "RELEASE wallet_scan_snapshot" : "RELEASE wallet_v2_snapshot";
    const char *rollback = scan ? "ROLLBACK TO wallet_scan_snapshot" : "ROLLBACK TO wallet_v2_snapshot";
    if (sqlite3_exec(db, release, NULL, NULL, NULL) == SQLITE_OK) return true;
    (void)sqlite3_exec(db, rollback, NULL, NULL, NULL);
    (void)sqlite3_exec(db, release, NULL, NULL, NULL);
    if (!sqlite3_get_autocommit(db)) (void)sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
    if (!sqlite3_get_autocommit(db)) {
        LOG_ERROR("wallet_sqlite", "%s read snapshot cleanup failed with live transaction", scan ? "scan" : "v2");
        abort();
    }
    return false;
}

/* Sentinel key used by wallet_sqlite_self_test.  The probe round-trips
 * this string through the node_state table — chosen because node_state
 * is in the baseline SCHEMA[] and always present.  The value is
 * overwritten with 32 fresh random bytes on every self-test, so stale
 * probes never pass. */
#define WSQL_CANARY_KEY "wallet_sqlite_canary"

/* Time-budgeted BEGIN IMMEDIATE retries for wallet_sqlite_flush_r under WAL
 * write-lock contention. Each attempt already blocks up to the connection
 * busy_timeout via the SQLite busy handler; between attempts we also sleep a
 * short backoff (releasing the shared connection mutex so other node.db
 * users make progress) and re-reset the cached statements. The budget is a
 * WALL-CLOCK window, not an attempt count: an 8-attempt cap exhausted in ~1s
 * against a sustained db-service job stream (each same-connection job makes
 * BEGIN fail fast with SQLITE_ERROR "cannot start a transaction within a
 * transaction", no busy-handler wait), which stranded the pre-broadcast
 * change-key persist (the C5 PAY-stage race). 30 s mirrors the coins_view
 * flush posture (coins_view_sqlite.c sqlite3_busy_timeout 30000) and gives
 * the flush ~100+ chances to slip into a gap between jobs. Key persistence
 * is rare and not latency-critical, so a slower success beats stranding a
 * keypool key in RAM (which makes getnewaddress refuse to hand out an
 * unsaved address). */
#define WALLET_FLUSH_BEGIN_BUDGET_MS 30000

/* Per-attempt backoff ceiling (ms) between BEGIN IMMEDIATE retries. */
#define WALLET_FLUSH_BEGIN_BACKOFF_MAX_MS 250

/* The live budget; tests override it via
 * wallet_sqlite_flush_set_begin_budget_ms. Never read concurrently with a
 * test override — production leaves it at the default. */
static int64_t g_flush_begin_budget_ms = WALLET_FLUSH_BEGIN_BUDGET_MS;

void wallet_sqlite_flush_set_begin_budget_ms(int64_t ms)
{
    g_flush_begin_budget_ms = (ms > 0) ? ms : WALLET_FLUSH_BEGIN_BUDGET_MS;
}

/* Counts rows dropped by read_keys_r because decode/decrypt failed.
 * Surfaced via wallet_sqlite_read_keys_corrupt_count() and, by
 * extension, the getwalletinfo.persistence JSON block.  Boot is
 * single-threaded so no synchronisation is needed; a reader sees a
 * consistent value once boot finishes. */
static int g_read_keys_corrupt_rows = 0;

/* Rows the last read_keys_r left sealed because no passphrase was loaded.
 * They stay on disk untouched and are not corruption. */
static int g_read_keys_locked_rows = 0;

int wallet_sqlite_read_keys_locked_count(void)
{
    return g_read_keys_locked_rows;
}

int wallet_sqlite_read_keys_corrupt_count(void)
{
    return g_read_keys_corrupt_rows;
}

/* ── Helpers ────────────────────────────────────────────────────── */

/* Capture a failure into ws->last_error so wallet_sqlite_get_health
 * can surface the most recent reason without the caller threading
 * state through the health struct. */
/* ── Wallet-at-rest encryption helpers ────────────────────────── */

/* The passphrase is copied under the lock module's mutex: a concurrent lock
 * cleanses the shared buffer, and sealing a row under the emptied string
 * would make it unreadable under the real passphrase. Runtime unlock is the
 * only secret source: environment variables never auto-unlock a live wallet.
 * False when the wallet is locked or plaintext. */
#define WSQL_PASS_MAX 512
static bool wsql_copy_passphrase(char *out, size_t cap)
{
    return wallet_lock_copy_passphrase(out, cap);
}

/* Detect a WKS1 envelope header in a blob.  Safe with NULL.  A hit means
 * this wallet stores key material encrypted at rest — record that so the
 * lock subsystem treats it as lockable even when booted without a passphrase
 * (the encrypted rows fail to decrypt and are dropped, but we still saw the
 * envelope and know the wallet is encrypted, not empty/plaintext). */
bool wsql_is_wks1_blob(const void *data, size_t len)
{
    bool hit = data && len >= WKS_HEADER_LEN &&
               memcmp(data, WKS_MAGIC, WKS_MAGIC_LEN) == 0;
    if (hit)
        wallet_lock_note_encrypted_at_rest();
    return hit;
}

/* Encrypt `plain` (plen bytes) into a malloc'd envelope.  Sets
 * *out and *out_len on success; caller must free *out.  Returns
 * false on any encryption failure (out stays NULL). */
bool wsql_encrypt_blob(const uint8_t *plain, size_t plen,
                                 uint8_t **out, size_t *out_len)
{
    *out = NULL;
    *out_len = 0;
    char pass[WSQL_PASS_MAX + 1];
    if (!wsql_copy_passphrase(pass, sizeof(pass))) return false;

    size_t cap = wks_envelope_size(plen);
    uint8_t *buf = zcl_malloc(cap, "wallet_encrypt_buf");
    if (!buf) {
        memory_cleanse(pass, sizeof(pass));
        return false;
    }

    size_t elen = 0;
    bool sealed = wks_encrypt(plain, plen, pass, wks_default_iterations(),
                              buf, cap, &elen);
    memory_cleanse(pass, sizeof(pass));
    if (!sealed) {
        free(buf);
        return false;
    }
    /* This wallet wraps key material at rest — tell the lock subsystem so a
     * runtime lock is meaningful (a plaintext wallet has nothing to lock). */
    wallet_lock_note_encrypted_at_rest();
    *out = buf;
    *out_len = elen;
    return true;
}

/* Decrypt a WKS1 envelope into a malloc'd plaintext.  Sets *out
 * and *out_len on success; caller must memory_cleanse+free *out.
 * Returns false on wrong passphrase / tampered data. */
bool wsql_decrypt_blob(const uint8_t *envelope, size_t env_len,
                                 uint8_t **out, size_t *out_len)
{
    *out = NULL;
    *out_len = 0;
    char pass[WSQL_PASS_MAX + 1];
    if (!wsql_copy_passphrase(pass, sizeof(pass))) return false;

    /* Plaintext can never be longer than the envelope. */
    uint8_t *buf = zcl_malloc(env_len, "wallet_decrypt_buf");
    if (!buf) {
        memory_cleanse(pass, sizeof(pass));
        return false;
    }

    size_t plen = 0;
    bool opened = wks_decrypt(envelope, env_len, pass, buf, env_len, &plen);
    memory_cleanse(pass, sizeof(pass));
    if (!opened) {
        free(buf);
        return false;
    }
    *out = buf;
    *out_len = plen;
    return true;
}

/* ── Key-write event emission ────────────────────────────────────── *
 * The app-model save hooks that used to feed these events are gone —
 * single-writer doctrine makes wallet_sqlite the ONLY writer of the
 * wallet_keys / wallet_sapling_keys secret columns, so the writer
 * itself owns the event feed.  Emission fires only when the row did
 * not previously exist (the deleted mirror's effective once-per-key
 * semantics) so a boot-time whole-wallet flush does not re-append the
 * entire keypool to the wallet event log.  Best-effort: an emit
 * failure never fails the key write (the projection is rebuildable,
 * and with no event log installed append is a no-op). */

static void wsql_emit_transparent_key_add(const struct key_id *kid)
{
    event_emitf(EV_WALLET_KEY_SAVED, 0, "kind=transparent");

    char address[EV_WALLET_ADDRESS_MAX + 1];
    memset(address, 0, sizeof(address));
    const struct chain_params *cp = chain_params_get();
    if (cp) {
        size_t pk_pfx_len = 0;
        size_t sc_pfx_len = 0;
        const unsigned char *pk_pfx = chain_params_base58_prefix(
            cp, B58_PUBKEY_ADDRESS, &pk_pfx_len);
        const unsigned char *sc_pfx = chain_params_base58_prefix(
            cp, B58_SCRIPT_ADDRESS, &sc_pfx_len);
        struct tx_destination dest;
        memset(&dest, 0, sizeof(dest));
        dest.type = DEST_KEY_ID;
        dest.id.key = *kid;
        (void)encode_destination(&dest, pk_pfx, pk_pfx_len,
                                 sc_pfx, sc_pfx_len,
                                 address, sizeof(address));
    }

    if (!wallet_projection_emit_key_add(kid->id.data, address, "",
            (uint32_t)platform_time_wall_time_t())) {
        LOG_WARN("wallet_projection",
                 "[wallet_projection] key add projection emit failed");
    }
}

/* Row-existence probes for the emit-once gate.  A failed probe is
 * treated as "new" — a duplicate emit is idempotent in the projection
 * (INSERT OR REPLACE), a missed row write is not. */

static bool wsql_wallet_key_row_exists(struct wallet_sqlite *ws,
                                       const struct key_id *kid)
{
    sqlite3_stmt *s = ws->stmt_key_read_one;
    sqlite3_reset(s);
    sqlite3_bind_blob(s, 1, kid->id.data, 20, SQLITE_STATIC);
    bool existed = (AR_STEP_ROW_READONLY(s) == SQLITE_ROW);
    sqlite3_reset(s);
    return existed;
}

/* ── Open / Close ──────────────────────────────────────────────── *
 *
 * Invariant: every wallet table this code prepares statements against
 * must exist in engine/models/src/database.c SCHEMA[] (the production
 * schema runner).  docs/spec/schema.sql is a reference dump and is never
 * executed, so a table present only there is absent at runtime.  A
 * missing table must surface WSQL_SCHEMA_MISSING / WSQL_PREPARE_FAIL
 * with the offending table name rather than returning a bare false:
 * a silent false lets boot conclude the keystore is empty, regenerate
 * a fresh keypool, and skip the flush — losing the real keys. */

/* Preparation descriptors — every statement includes the table name
 * it depends on so we can report which table is missing. */
struct wsql_prep_spec {
    sqlite3_stmt **out;
    const char   *sql;
    const char   *table;
    const char   *label;
};

static struct zcl_result wsql_prepare_one(sqlite3 *db,
                                           const struct wsql_prep_spec *spec)
{
    int rc = sqlite3_prepare_v2(db, spec->sql, -1, spec->out, NULL);
    if (rc != SQLITE_OK) {
        const char *msg = sqlite3_errmsg(db);
        int code = WSQL_PREPARE_FAIL;
        /* sqlite3 reports "no such table: X" for missing tables.
         * Hoist that up to a distinct error code so the boot state
         * machine can give a targeted remediation message. */
        if (msg && strstr(msg, "no such table"))
            code = WSQL_SCHEMA_MISSING;
        return ZCL_ERR(code,
            "prepare %s (table=%s) failed: %s",
            spec->label, spec->table, msg ? msg : "(null)");
    }
    return ZCL_OK;
}

struct zcl_result wallet_sqlite_open_r(struct wallet_sqlite *ws, sqlite3 *db)
{
    if (!ws)
        return ZCL_ERR(WSQL_NULL_ARG, "wallet_sqlite pointer is NULL");
    if (!db)
        return ZCL_ERR(WSQL_NULL_ARG, "sqlite3 pointer is NULL");

    /* Callers pass uninitialised stack structs in tests, so zero
     * before inspecting any field.  Callers that want to reopen an
     * already-open handle must close() first; that closes statements
     * and clears ws->open to false. */
    memset(ws, 0, sizeof(*ws));
    ws->db = db;
    struct zcl_result secure = wsql_secure_delete(db);
    if (!secure.ok) return wsql_fail(ws, secure);

    const struct wsql_prep_spec preps[] = {
        { &ws->stmt_key_write,
          "INSERT INTO wallet_keys"
          " (pubkey_hash, pubkey, privkey, compressed)"
          " VALUES(?,?,?,?) ON CONFLICT(pubkey_hash) DO UPDATE SET"
          " pubkey=excluded.pubkey,privkey=excluded.privkey,"
          " compressed=excluded.compressed",
          "wallet_keys", "key_write" },
        { &ws->stmt_key_read,
          "SELECT pubkey_hash, pubkey, privkey, compressed, rowid"
          " FROM wallet_keys",
          "wallet_keys", "key_read" },
        { &ws->stmt_key_read_one,
          "SELECT pubkey, privkey, compressed"
          " FROM wallet_keys WHERE pubkey_hash=?",
          "wallet_keys", "key_read_one" },
        { &ws->stmt_key_delete,
          "DELETE FROM wallet_keys WHERE pubkey_hash=?",
          "wallet_keys", "key_delete" },
        { &ws->stmt_keypool_write,
          "INSERT INTO wallet_keypool(pubkey_hash,generation) VALUES(?,?)",
          "wallet_keypool", "keypool_write" },
        { &ws->stmt_keypool_read,
          "SELECT pubkey_hash,generation FROM wallet_keypool "
          "ORDER BY generation",
          "wallet_keypool", "keypool_read" },
        { &ws->stmt_keypool_clear,
          "DELETE FROM wallet_keypool",
          "wallet_keypool", "keypool_clear" },
        { &ws->stmt_tx_write,
          "INSERT INTO wallet_transactions"
          " (txid, raw_tx, block_hash, block_height, time_received, from_me)"
          " VALUES(?,?,?,?,?,?) ON CONFLICT(txid) DO UPDATE SET "
          "raw_tx=excluded.raw_tx,block_hash=excluded.block_hash,"
          "block_height=excluded.block_height,time_received=excluded.time_received,"
          "from_me=excluded.from_me",
          "wallet_transactions", "tx_write" },
        { &ws->stmt_tx_read,
          "SELECT txid, raw_tx, block_hash, block_height,"
          " time_received, from_me"
          " FROM wallet_transactions",
          "wallet_transactions", "tx_read" },
        { &ws->stmt_seed_write,
          "INSERT INTO wallet_seed(id,seed,next_child) "
          "SELECT 1,?1,0 WHERE ?2 IS NULL OR EXISTS("
          "SELECT 1 FROM wallet_seed WHERE id=1 AND seed IS ?2) "
          "ON CONFLICT(id) DO UPDATE SET seed=excluded.seed "
          "WHERE wallet_seed.seed IS ?2 RETURNING id",
          "wallet_seed", "seed_write" },
        { &ws->stmt_seed_read,
          "SELECT seed, next_child FROM wallet_seed WHERE id=1",
          "wallet_seed", "seed_read" },
        { &ws->stmt_zkey_write,
          "INSERT OR REPLACE INTO wallet_sapling_keys"
          " (ivk, xsk, xfvk, diversifier, pk_d, child_index, address)"
          " VALUES(?,?,?,?,?,?,'')",
          "wallet_sapling_keys", "zkey_write" },
        { &ws->stmt_zkey_read,
          "SELECT ivk, xsk, xfvk, diversifier, pk_d, child_index"
          " FROM wallet_sapling_keys",
          "wallet_sapling_keys", "zkey_read" },
        { &ws->stmt_script_write,
          "INSERT OR REPLACE INTO wallet_scripts"
          " (script_hash, redeem_script) VALUES(?,?)",
          "wallet_scripts", "script_write" },
        { &ws->stmt_script_read,
          "SELECT script_hash, redeem_script FROM wallet_scripts",
          "wallet_scripts", "script_read" },
        { &ws->stmt_watch_write,
          "INSERT OR REPLACE INTO wallet_watch_only"
          " (address_hash, address, created_at) VALUES(?,?,?)",
          "wallet_watch_only", "watch_write" },
        { &ws->stmt_watch_read,
          "SELECT address_hash, address FROM wallet_watch_only",
          "wallet_watch_only", "watch_read" },
        { &ws->stmt_best_block_write,
          "INSERT OR REPLACE INTO node_state(key,value)"
          " VALUES('wallet_best_block',?)",
          "node_state", "best_block_write" },
        { &ws->stmt_best_block_read,
          "SELECT value FROM node_state WHERE key='wallet_best_block'",
          "node_state", "best_block_read" },
        { &ws->stmt_scan_height_write,
          "INSERT OR REPLACE INTO node_state(key,value)"
          " VALUES('wallet_scan_height',?)",
          "node_state", "scan_height_write" },
        { &ws->stmt_scan_height_read,
          "SELECT value FROM node_state WHERE key='wallet_scan_height'",
          "node_state", "scan_height_read" },
    };

    for (size_t i = 0; i < sizeof(preps) / sizeof(preps[0]); i++) {
        struct zcl_result r = wsql_prepare_one(db, &preps[i]);
        if (!r.ok) {
            wallet_sqlite_close(ws);
            return wsql_fail(ws, r);
        }
    }

    ws->open = true;
    ws->last_error[0] = '\0';
    return ZCL_OK;
}

bool wallet_sqlite_open(struct wallet_sqlite *ws, sqlite3 *db)
{
    struct zcl_result r = wallet_sqlite_open_r(ws, db);
    if (r.ok) return true;
    LOG_FAIL("wallet_sqlite", "code=%d (%s:%d) %s",
             r.code,
             r.source_file ? r.source_file : "?", r.source_line, r.message);
}

static void wsql_finalize_stmt(sqlite3_stmt **stmt)
{
    if (*stmt) { sqlite3_finalize(*stmt); *stmt = NULL; }
}

void wallet_sqlite_close(struct wallet_sqlite *ws)
{
    if (!ws) return;
    wsql_finalize_stmt(&ws->stmt_key_write); wsql_finalize_stmt(&ws->stmt_key_read); wsql_finalize_stmt(&ws->stmt_key_read_one);
    wsql_finalize_stmt(&ws->stmt_key_delete); wsql_finalize_stmt(&ws->stmt_keypool_write); wsql_finalize_stmt(&ws->stmt_keypool_read);
    wsql_finalize_stmt(&ws->stmt_keypool_clear); wsql_finalize_stmt(&ws->stmt_tx_write); wsql_finalize_stmt(&ws->stmt_tx_read);
    wsql_finalize_stmt(&ws->stmt_seed_write); wsql_finalize_stmt(&ws->stmt_seed_read); wsql_finalize_stmt(&ws->stmt_zkey_write);
    wsql_finalize_stmt(&ws->stmt_zkey_read); wsql_finalize_stmt(&ws->stmt_script_write); wsql_finalize_stmt(&ws->stmt_script_read);
    wsql_finalize_stmt(&ws->stmt_watch_write); wsql_finalize_stmt(&ws->stmt_watch_read); wsql_finalize_stmt(&ws->stmt_best_block_write);
    wsql_finalize_stmt(&ws->stmt_best_block_read); wsql_finalize_stmt(&ws->stmt_scan_height_write); wsql_finalize_stmt(&ws->stmt_scan_height_read);
    ws->db = NULL;
    ws->open = false;
    wallet_sqlite_key_crypto_reset();
}

/* ── Self-test ─────────────────────────────────────────────────── *
 *
 * Write → read → compare → delete round-trip on the `node_state`
 * table, which is already part of the baseline schema.  The probe
 * overwrites any previous canary value with 32 fresh random bytes
 * every call, so a stale blob can never pass the comparison.  This is
 * a lightweight subsystem check, not a durable boot-state canary. */
struct zcl_result wallet_sqlite_self_test(struct wallet_sqlite *ws)
{
    if (!ws)
        return ZCL_ERR(WSQL_NULL_ARG, "wallet_sqlite pointer is NULL");
    if (!ws->open || !ws->db)
        return wsql_fail(ws, ZCL_ERR(WSQL_DB_NOT_OPEN,
            "self_test: wallet_sqlite is not open"));

    uint8_t probe[32];
    sqlite3_stmt *ins = NULL, *sel = NULL, *del = NULL;

    /* Seed the probe from a blend of clock and getrandom-ish
     * sources.  Correctness here is about uniqueness across
     * consecutive calls, not cryptographic strength. */
    int64_t now = (int64_t)platform_time_wall_time_t();
    uint32_t salt = (uint32_t)((uintptr_t)ws ^ (uint32_t)now ^
                               (uint32_t)sqlite3_last_insert_rowid(ws->db));
    for (size_t i = 0; i < sizeof(probe); i++)
        probe[i] = (uint8_t)(salt ^ (i * 0x9E)) + (uint8_t)now;

    int rc = sqlite3_prepare_v2(ws->db,
        "INSERT OR REPLACE INTO node_state(key,value) VALUES(?, ?)",
        -1, &ins, NULL);
    if (rc != SQLITE_OK) {
        struct zcl_result r = ZCL_ERR(WSQL_PREPARE_FAIL,
            "self_test: prepare INSERT failed: %s", sqlite3_errmsg(ws->db));
        if (ins) sqlite3_finalize(ins);
        return wsql_fail(ws, r);
    }

    sqlite3_bind_text(ins, 1, WSQL_CANARY_KEY, -1, SQLITE_STATIC);
    sqlite3_bind_blob(ins, 2, probe, (int)sizeof(probe), SQLITE_STATIC);
    if (AR_STEP_WRITE(ins) != SQLITE_DONE) {
        struct zcl_result r = ZCL_ERR(WSQL_CANARY_WRITE_FAIL,
            "self_test: canary INSERT failed: %s", sqlite3_errmsg(ws->db));
        sqlite3_finalize(ins);
        return wsql_fail(ws, r);
    }
    sqlite3_finalize(ins);

    rc = sqlite3_prepare_v2(ws->db,
        "SELECT value FROM node_state WHERE key=?",
        -1, &sel, NULL);
    if (rc != SQLITE_OK) {
        struct zcl_result r = ZCL_ERR(WSQL_PREPARE_FAIL,
            "self_test: prepare SELECT failed: %s", sqlite3_errmsg(ws->db));
        if (sel) sqlite3_finalize(sel);
        return wsql_fail(ws, r);
    }
    sqlite3_bind_text(sel, 1, WSQL_CANARY_KEY, -1, SQLITE_STATIC);

    bool match = false;
    if (AR_STEP_ROW_READONLY(sel) == SQLITE_ROW) {
        const void *data = sqlite3_column_blob(sel, 0);
        int dlen = sqlite3_column_bytes(sel, 0);
        match = (data && dlen == (int)sizeof(probe) &&
                 memcmp(data, probe, sizeof(probe)) == 0);
    }
    sqlite3_finalize(sel);

    if (!match) {
        struct zcl_result r = ZCL_ERR(WSQL_CANARY_READ_MISMATCH,
            "self_test: probe readback did not match written value");
        return wsql_fail(ws, r);
    }

    /* Clean up so node_state does not retain stale canary material. */
    rc = sqlite3_prepare_v2(ws->db,
        "DELETE FROM node_state WHERE key=?", -1, &del, NULL);
    if (rc == SQLITE_OK) {
        sqlite3_bind_text(del, 1, WSQL_CANARY_KEY, -1, SQLITE_STATIC);
        (void)AR_STEP_WRITE(del);
        sqlite3_finalize(del);
    }

    ws->canary_ok = true;
    ws->canary_last_ok_ts = now;
    return ZCL_OK;
}

/* ── Keys ──────────────────────────────────────────────────────── */

static struct zcl_result wsql_validate_key(const struct pubkey *pk,
                                            const struct privkey *key)
{
    if (!pk)
        return ZCL_ERR(WSQL_INVARIANT_PUBKEY, "pubkey pointer is NULL");
    if (!key)
        return ZCL_ERR(WSQL_INVARIANT_PRIVKEY, "privkey pointer is NULL");
    if (pk->size != 33 && pk->size != 65)
        return ZCL_ERR(WSQL_INVARIANT_PUBKEY,
            "pubkey size %u is not 33 or 65", pk->size);
    if (!key->fValid)
        return ZCL_ERR(WSQL_INVARIANT_PRIVKEY,
            "privkey->fValid is false");

    static const uint8_t zero32[32] = {0};
    if (memcmp(key->vch, zero32, 32) == 0)
        return ZCL_ERR(WSQL_INVARIANT_PRIVKEY,
            "privkey is all zero");
    return ZCL_OK;
}

struct zcl_result wallet_sqlite_write_key_r(struct wallet_sqlite *ws,
                                            const struct pubkey *pk,
                                            const struct privkey *key)
{
    if (!ws)
        return ZCL_ERR(WSQL_NULL_ARG, "wallet_sqlite pointer is NULL");
    if (!ws->open)
        return wsql_fail(ws, ZCL_ERR(WSQL_DB_NOT_OPEN,
            "write_key: wallet_sqlite is not open"));

    struct zcl_result v = wsql_validate_key(pk, key);
    if (!v.ok) return wsql_fail(ws, v);

    struct key_id kid = pubkey_get_id(pk);
    bool existed = wsql_wallet_key_row_exists(ws, &kid);

    uint8_t enc_blob[WSQL_KEY_ENVELOPE_OVERHEAD + 32];
    size_t enc_len = 0;
    bool encryption_required =
        wallet_lock_effective_passphrase() != NULL ||
        wallet_lock_encrypted_at_rest();
    bool encrypted = encryption_required && wallet_sqlite_key_encrypt(
        ws->db, kid.id.data, key->vch, 32, enc_blob, sizeof(enc_blob),
        &enc_len);
    if (encryption_required && !encrypted) {
        memory_cleanse(enc_blob, sizeof(enc_blob));
        return wsql_fail(ws, ZCL_ERR(WSQL_WRITE_FAIL,
            "write_key: encrypted wallet key wrapping failed"));
    }

    sqlite3_stmt *s = ws->stmt_key_write;
    sqlite3_reset(s);
    sqlite3_bind_blob(s, 1, kid.id.data, 20, SQLITE_STATIC);
    sqlite3_bind_blob(s, 2, pk->vch, (int)pk->size, SQLITE_STATIC);
    if (encrypted)
        sqlite3_bind_blob(s, 3, enc_blob, (int)enc_len, SQLITE_TRANSIENT);
    else
        sqlite3_bind_blob(s, 3, key->vch, 32, SQLITE_STATIC);
    sqlite3_bind_int(s, 4, key->fCompressed ? 1 : 0);

    int rc = AR_STEP_WRITE(s);
    memory_cleanse(enc_blob, sizeof(enc_blob));

    if (rc != SQLITE_DONE)
        return wsql_fail(ws, ZCL_ERR(WSQL_WRITE_FAIL,
            "write_key: step rc=%d: %s", rc, sqlite3_errmsg(ws->db)));
    if (!existed)
        wsql_emit_transparent_key_add(&kid);
    return ZCL_OK;
}

bool wallet_sqlite_write_key(struct wallet_sqlite *ws, const struct pubkey *pk,
                              const struct privkey *key)
{
    struct zcl_result r = wallet_sqlite_write_key_r(ws, pk, key);
    if (r.ok) return true;
    LOG_FAIL("wallet_sqlite", "code=%d (%s:%d) %s",
             r.code,
             r.source_file ? r.source_file : "?", r.source_line, r.message);
}

struct zcl_result wallet_sqlite_delete_key_r(struct wallet_sqlite *ws,
                                             const struct pubkey *pk)
{
    if (!ws)
        return ZCL_ERR(WSQL_NULL_ARG, "wallet_sqlite pointer is NULL");
    if (!pk)
        return ZCL_ERR(WSQL_NULL_ARG, "pubkey pointer is NULL");
    if (!ws->open)
        return wsql_fail(ws, ZCL_ERR(WSQL_DB_NOT_OPEN,
            "delete_key: wallet_sqlite is not open"));

    struct key_id kid = pubkey_get_id(pk);
    sqlite3_stmt *s = ws->stmt_key_delete;
    sqlite3_reset(s);
    sqlite3_bind_blob(s, 1, kid.id.data, 20, SQLITE_STATIC);

    int rc = AR_STEP_WRITE(s);
    if (rc != SQLITE_DONE)
        return wsql_fail(ws, ZCL_ERR(WSQL_WRITE_FAIL,
            "delete_key: step rc=%d: %s", rc, sqlite3_errmsg(ws->db)));
    return ZCL_OK;
}

void wsql_wipe_free(uint8_t *plain, size_t len)
{
    if (plain) { memory_cleanse(plain, len); free(plain); }
}

/* Outcome of unwrapping a stored private-key blob into key->vch. */
enum wsql_key_unwrap { WSQL_KEY_UNWRAP_OK, WSQL_KEY_UNWRAP_WKD1_FAIL, WSQL_KEY_UNWRAP_WKS1_FAIL };

static enum wsql_key_unwrap wsql_unwrap_key_blob(sqlite3 *db, const uint8_t *pubkey_hash,
                                                 const uint8_t *blob, size_t len,
                                                 struct privkey *key)
{
    if (wallet_sqlite_key_is_envelope(blob, len)) {
        size_t plain_len = 0;
        if (!wallet_sqlite_key_decrypt(db, pubkey_hash, blob, len, key->vch,
                sizeof(key->vch), &plain_len) || plain_len != 32)
            return WSQL_KEY_UNWRAP_WKD1_FAIL;
    } else if (wsql_is_wks1_blob(blob, len)) {
        uint8_t *plain = NULL;
        size_t plain_len = 0;
        if (!wsql_decrypt_blob(blob, len, &plain, &plain_len) || plain_len < 32) {
            wsql_wipe_free(plain, plain_len);
            return WSQL_KEY_UNWRAP_WKS1_FAIL;
        }
        memcpy(key->vch, plain, 32);
        wsql_wipe_free(plain, plain_len);
    } else {
        memcpy(key->vch, blob, 32);
    }
    return WSQL_KEY_UNWRAP_OK;
}

struct zcl_result wallet_sqlite_read_single_key(struct wallet_sqlite *ws,
                                                const struct pubkey *pk,
                                                struct privkey *out_key)
{
    if (!ws)
        return ZCL_ERR(WSQL_NULL_ARG, "wallet_sqlite pointer is NULL");
    if (!pk)
        return ZCL_ERR(WSQL_NULL_ARG, "pubkey pointer is NULL");
    if (!out_key)
        return ZCL_ERR(WSQL_NULL_ARG, "out_key pointer is NULL");
    if (!ws->open)
        return wsql_fail(ws, ZCL_ERR(WSQL_DB_NOT_OPEN,
            "read_single_key: wallet_sqlite is not open"));

    struct key_id kid = pubkey_get_id(pk);
    sqlite3_stmt *s = ws->stmt_key_read_one;
    sqlite3_reset(s);
    sqlite3_bind_blob(s, 1, kid.id.data, 20, SQLITE_STATIC);

    int rc = AR_STEP_ROW_READONLY(s);
    if (rc == SQLITE_DONE) {
        sqlite3_reset(s);
        return wsql_fail(ws, ZCL_ERR(WSQL_READ_FAIL,
            "read_single_key: pubkey_hash not found in wallet_keys"));
    }
    if (rc != SQLITE_ROW) {
        struct zcl_result e = wsql_fail(ws, ZCL_ERR(WSQL_READ_FAIL,
            "read_single_key: step rc=%d: %s", rc, sqlite3_errmsg(ws->db)));
        sqlite3_reset(s);
        return e;
    }

    /* Copy the private-key blob out and RESET the cursor immediately and
     * UNCONDITIONALLY. A cached SELECT left parked on SQLITE_ROW keeps an
     * implicit read transaction (WAL snapshot) open on this shared connection;
     * every later write on the same handle (wallet flush, node_db state_set,
     * catchup) then fails forever with SQLITE_BUSY_SNAPSHOT. Same discipline as
     * wallet_sqlite_read_sapling_seed — the column pointer is invalidated by
     * reset, so the blob is copied into a local buffer first. */
    int priv_len = sqlite3_column_bytes(s, 1);
    const void *priv_data = sqlite3_column_blob(s, 1);
    int compressed = sqlite3_column_int(s, 2);
    uint8_t priv_buf[512];
    bool have_priv = priv_data && priv_len >= 32 &&
                     (size_t)priv_len <= sizeof(priv_buf);
    if (have_priv)
        memcpy(priv_buf, priv_data, (size_t)priv_len);
    sqlite3_reset(s);

    if (!have_priv)
        return wsql_fail(ws, ZCL_ERR(WSQL_READ_FAIL,
            "read_single_key: privkey column too short/long (%d bytes)",
            priv_len));

    privkey_init(out_key);
    enum wsql_key_unwrap uw = wsql_unwrap_key_blob(ws->db, kid.id.data,
        priv_buf, (size_t)priv_len, out_key);
    if (uw == WSQL_KEY_UNWRAP_WKD1_FAIL) {
        memory_cleanse(priv_buf, sizeof(priv_buf));
        memory_cleanse(out_key->vch, sizeof(out_key->vch));
        return wsql_fail(ws, ZCL_ERR(WSQL_READ_FAIL,
            "read_single_key: WKD1 decrypt failed "
            "(wrong passphrase, row swap, or tamper?)"));
    }
    if (uw == WSQL_KEY_UNWRAP_WKS1_FAIL) {
        memory_cleanse(priv_buf, sizeof(priv_buf));
        return wsql_fail(ws, ZCL_ERR(WSQL_READ_FAIL,
            "read_single_key: decrypt failed (wrong passphrase?)"));
    }
    memory_cleanse(priv_buf, sizeof(priv_buf));
    out_key->fValid = true;
    out_key->fCompressed = (compressed != 0);
    return ZCL_OK;
}

/* Decode the current wallet_keys row into the keystore. Returns 1 when a private
 * key was loaded, 0 otherwise. A row sealed for want of a passphrase becomes a
 * sealed entry. A dropped corrupt row increments a counter surfaced via
 * getwalletinfo.persistence: boot.c STATE F cannot distinguish a corrupted
 * keystore from an empty one, so a silently dropped row would look like an
 * empty wallet. */
static int wsql_load_key_row(struct wallet_sqlite *ws, struct wallet *w,
                             sqlite3_stmt *s)
{
    int pk_len = sqlite3_column_bytes(s, 1);
    const void *pk_data = sqlite3_column_blob(s, 1);
    int priv_len = sqlite3_column_bytes(s, 2);
    const void *priv_data = sqlite3_column_blob(s, 2);
    int compressed = sqlite3_column_int(s, 3);
    int64_t rowid = sqlite3_column_int64(s, 4);

    if (!pk_data || pk_len < 33 || !priv_data || priv_len < 32) {
        fprintf(stderr,  // obs-ok:corrupt-row-counted-via-g_read_keys_corrupt_rows
            "[wallet_sqlite] %s:%d %s(): read_keys: dropping "
            "malformed row rowid=%lld "
            "(pubkey col bytes=%d data=%s, privkey col bytes=%d data=%s)\n",
            __FILE__, __LINE__, __func__,
            (long long)rowid,
            pk_len, pk_data ? "present" : "NULL",
            priv_len, priv_data ? "present" : "NULL");
        g_read_keys_corrupt_rows++;
        return 0;
    }

    struct pubkey pk;
    pubkey_set(&pk, pk_data, (unsigned int)pk_len);

    struct privkey key;
    privkey_init(&key);

    struct key_id kid = pubkey_get_id(&pk);
    enum wsql_key_unwrap uw = wsql_unwrap_key_blob(ws->db, kid.id.data,
        priv_data, (size_t)priv_len, &key);
    if (uw != WSQL_KEY_UNWRAP_OK && !wallet_lock_effective_passphrase()) {
        /* No passphrase is loaded: the row stays sealed on disk, and its
         * public key keeps the address recognised as ours. */
        memory_cleanse(key.vch, sizeof(key.vch));
        g_read_keys_locked_rows++;
        if (!keystore_add_sealed(&w->keystore, &pk))
            g_read_keys_corrupt_rows++;
        return 0;
    }
    if (uw == WSQL_KEY_UNWRAP_WKD1_FAIL) {
        memory_cleanse(key.vch, sizeof(key.vch));
        fprintf(stderr,  // obs-ok:corrupt-row-counted-via-g_read_keys_corrupt_rows
            "[wallet_sqlite] %s:%d %s(): read_keys: dropping "
            "row rowid=%lld — WKD1 decrypt failed "
            "(wrong passphrase, row swap, or tamper?)\n",
            __FILE__, __LINE__, __func__, (long long)rowid);
        g_read_keys_corrupt_rows++;
        return 0;
    }
    if (uw == WSQL_KEY_UNWRAP_WKS1_FAIL) {
        fprintf(stderr,  // obs-ok:corrupt-row-counted-via-g_read_keys_corrupt_rows
            "[wallet_sqlite] %s:%d %s(): read_keys: dropping "
            "row rowid=%lld — WKS1 decrypt failed "
            "(wrong passphrase or tampered envelope?)\n",
            __FILE__, __LINE__, __func__, (long long)rowid);
        g_read_keys_corrupt_rows++;
        return 0;
    }
    key.fValid = true;
    key.fCompressed = (compressed != 0);

    keystore_add_key(&w->keystore, &key);
    memory_cleanse(key.vch, 32);
    return 1;
}

struct zcl_result wallet_sqlite_read_keys_r(struct wallet_sqlite *ws,
                                            struct wallet *w)
{
    if (!ws)
        return ZCL_ERR(WSQL_NULL_ARG, "wallet_sqlite pointer is NULL");
    if (!w)
        return ZCL_ERR(WSQL_NULL_ARG, "wallet pointer is NULL");
    if (!ws->open)
        return wsql_fail(ws, ZCL_ERR(WSQL_DB_NOT_OPEN,
            "read_keys: wallet_sqlite is not open"));

    g_read_keys_locked_rows = 0;
    sqlite3_stmt *s = ws->stmt_key_read;
    sqlite3_reset(s);

    int loaded = 0;
    int rc;
    while ((rc = AR_STEP_ROW_READONLY(s)) == SQLITE_ROW)
        loaded += wsql_load_key_row(ws, w, s);

    /* Release the cursor on EVERY exit — a normal drain to SQLITE_DONE
     * auto-completes, but a mid-iteration error (rc != ROW && != DONE) leaves
     * the statement parked on a row, pinning the WAL snapshot on this shared
     * connection (SQLITE_BUSY_SNAPSHOT for every later writer). */
    sqlite3_reset(s);
    if (rc != SQLITE_DONE)
        return wsql_fail(ws, ZCL_ERR(WSQL_READ_FAIL,
            "read_keys: step rc=%d after %d rows: %s",
            rc, loaded, sqlite3_errmsg(ws->db)));
    return ZCL_OK;
}

bool wallet_sqlite_read_keys(struct wallet_sqlite *ws, struct wallet *w)
{
    struct zcl_result r = wallet_sqlite_read_keys_r(ws, w);
    if (r.ok) return true;
    LOG_FAIL("wallet_sqlite", "code=%d (%s:%d) %s",
             r.code,
             r.source_file ? r.source_file : "?", r.source_line, r.message);
}

/* ── Scripts ───────────────────────────────────────────────────── */

bool wallet_sqlite_write_script(struct wallet_sqlite *ws,
                                  const struct uint160 *script_id,
                                  const struct script *redeem_script)
{
    if (!ws || !ws->open)
        LOG_FAIL("wallet_sqlite", "write_script: not open");

    sqlite3_stmt *s = ws->stmt_script_write;
    sqlite3_reset(s);
    sqlite3_bind_blob(s, 1, script_id->data, 20, SQLITE_STATIC);
    sqlite3_bind_blob(s, 2, redeem_script->data, (int)redeem_script->size,
                      SQLITE_STATIC);
    bool ok = AR_STEP_WRITE(s) == SQLITE_DONE;
    if (!ok)
        LOG_FAIL("wallet_sqlite", "write_script: step failed: %s",
                 sqlite3_errmsg(ws->db));
    return true;
}

bool wallet_sqlite_read_scripts(struct wallet_sqlite *ws, struct wallet *w)
{
    if (!ws || !ws->open) return false;

    sqlite3_stmt *s = ws->stmt_script_read;
    sqlite3_reset(s);

    while (AR_STEP_ROW_READONLY(s) == SQLITE_ROW) {
        const void *hash = sqlite3_column_blob(s, 0);
        const void *data = sqlite3_column_blob(s, 1);
        int data_len = sqlite3_column_bytes(s, 1);

        if (!hash || !data || data_len == 0 || data_len > MAX_SCRIPT_SIZE)
            continue;

        struct script scr;
        script_init(&scr);
        memcpy(scr.data, data, (size_t)data_len);
        scr.size = (size_t)data_len;
        keystore_add_cscript(&w->keystore, &scr);
    }

    /* Unconditional cursor release: a mid-iteration step error must not leave
     * this cached SELECT parked on a row pinning the WAL snapshot. */
    sqlite3_reset(s);
    return true;
}

/* ── Watch-only addresses ──────────────────────────────────────── */

bool wallet_sqlite_write_watch_only(struct wallet_sqlite *ws,
                                      const uint8_t address_hash[20],
                                      const char *address)
{
    if (!ws || !ws->open)
        LOG_FAIL("wallet_sqlite", "write_watch_only: not open");

    sqlite3_stmt *s = ws->stmt_watch_write;
    sqlite3_reset(s);
    sqlite3_bind_blob(s, 1, address_hash, 20, SQLITE_STATIC);
    sqlite3_bind_text(s, 2, address, -1, SQLITE_STATIC);
    sqlite3_bind_int64(s, 3, (int64_t)platform_time_wall_time_t());
    bool ok = AR_STEP_WRITE(s) == SQLITE_DONE;
    if (!ok)
        LOG_FAIL("wallet_sqlite", "write_watch_only: step failed: %s",
                 sqlite3_errmsg(ws->db));
    return true;
}

bool wallet_sqlite_read_watch_only(struct wallet_sqlite *ws, struct wallet *w)
{
    if (!ws || !ws->open) return false;

    sqlite3_stmt *s = ws->stmt_watch_read;
    sqlite3_reset(s);

    while (AR_STEP_ROW_READONLY(s) == SQLITE_ROW) {
        const void *hash = sqlite3_column_blob(s, 0);
        if (!hash || sqlite3_column_bytes(s, 0) != 20)
            continue;

        struct key_id kid;
        memcpy(kid.id.data, hash, 20);
        keystore_add_watch_only_id(&w->keystore, &kid);
    }

    /* Unconditional cursor release: a mid-iteration step error must not leave
     * this cached SELECT parked on a row pinning the WAL snapshot. */
    sqlite3_reset(s);
    return true;
}

/* ── Flush all wallet state to SQLite ──────────────────────────── */

/* True when this flush writes the seed, no seed is held, or the row exists. */
static bool wsql_flush_seed_row_present(struct wallet_sqlite *ws,
                                        const struct wallet *w, bool writes_secrets)
{
    return writes_secrets || !w->sapling_keys.has_seed || wsql_sapling_seed_row_exists(ws);
}

/* A full flush that cannot write secrets must find a row for every used key,
 * transparent or Sapling, and a seed row when a Sapling seed is held. An
 * entry minted in RAM and sealed before its first flush has a public
 * identifier and no secret anywhere; one still holding its secret has
 * nothing stored either. Reporting the flush clean would mark it persisted,
 * and a restart would find a pool entry or address without its key. Only an
 * unsealed entry that this flush writes itself (writes_secrets) needs no row
 * yet. The caller
 * holds the keystore mutexes and runs this inside the write transaction,
 * after the last point a lock could land unseen. */
bool wsql_used_entries_stored(struct wallet_sqlite *ws,
                                     const struct wallet *w,
                                     bool writes_secrets)
{
    for (size_t i = 0; i < w->keystore.num_keys; i++) {
        const struct key_entry *e = &w->keystore.keys[i];
        if (e->used && !(writes_secrets && !e->sealed) &&
            !wsql_wallet_key_row_exists(ws, &e->keyid))
            return false;
    }
    for (size_t i = 0; i < w->sapling_keys.num_keys; i++) {
        const struct sapling_key_entry *e = &w->sapling_keys.keys[i];
        if (e->used && !(writes_secrets && !e->secret_wiped) &&
            !wsql_sapling_key_row_exists(ws, e->ivk))
            return false;
    }
    return wsql_flush_seed_row_present(ws, w, writes_secrets);
}

/* Create/load the wallet data-encryption key before BEGIN. A sealed wallet
 * (encrypted, no passphrase) holds no secret to write, so it flushes only
 * what is public and a shutdown stays clean without a key. */
static bool wsql_flush_keys_ready(struct wallet_sqlite *ws, bool *full_state)
{
    /* Only key rows use the data-encryption key; a transactions-only flush
     * writes none, so it never prepares one and never depends on the
     * passphrase a lock may be clearing. */
    if (!*full_state)
        return true;
    if (wallet_lock_is_locked()) {
        *full_state = false;
        return true;
    }
    bool needed = wallet_lock_effective_passphrase() != NULL ||
                  wallet_lock_encrypted_at_rest();
    return !needed || wallet_sqlite_key_crypto_prepare(ws->db);
}

static struct zcl_result wsql_flush_precheck(struct wallet_sqlite *ws,
                                             const struct wallet *w)
{
    if (!ws)
        return ZCL_ERR(WSQL_NULL_ARG, "wallet_sqlite pointer is NULL");
    if (!w)
        return ZCL_ERR(WSQL_NULL_ARG, "wallet pointer is NULL");
    if (!ws->open)
        return wsql_fail(ws, ZCL_ERR(WSQL_DB_NOT_OPEN,
            "flush: wallet_sqlite is not open"));
    return ZCL_OK;
}

/* A flush halt with no failure recorded. */
static struct wsql_flush_halt wsql_flush_halt_none(void)
{
    struct wsql_flush_halt h = { 0 };
    h.first_fail = ZCL_OK;
    return h;
}

/* True for SQLITE_BUSY, SQLITE_LOCKED, or SQLITE_ERROR inside a transaction. */
static bool wsql_flush_begin_is_retryable(sqlite3 *db, int rc)
{
    if (rc == SQLITE_BUSY || rc == SQLITE_LOCKED)
        return true;
    /* The wallet shares ONE FULLMUTEX connection with every other
     * node.db writer (wallet_sqlite wraps g_node_db.db; db_service's
     * query_db IS node_db->db). A db-service job mid-transaction — e.g.
     * an async projection write enqueued by the regtest tip-finalize
     * feed — makes this BEGIN fail with SQLITE_ERROR "cannot start a
     * transaction within a transaction": same-connection contention,
     * reported outside the BUSY family. It is transient exactly like
     * BUSY (the competing COMMIT restores autocommit), so retry it on
     * the same time budget. A tx leaked by THIS thread would spin the
     * full budget and still fail — the same verdict as without this
     * clause, only slower, and a leak is a bug either way. */
    return rc == SQLITE_ERROR && !sqlite3_get_autocommit(db);
}

static void wsql_flush_begin_backoff(struct wallet_sqlite *ws,
                                    int begin_attempt)
{
    /* Backoff OUTSIDE the sqlite call so the shared connection mutex
     * is released between attempts (other node.db threads — the
     * db-service worker, coordinator/evidence writers, readers — can
     * run, and any WAL checkpoint / competing writer can complete and
     * drop the write lock). Exponential, capped. Then re-reset the
     * cached statements: a read cursor re-armed by another thread on
     * the shared handle can itself force SQLITE_BUSY on the next
     * BEGIN IMMEDIATE even once the external writer has released. */
    int backoff_ms = 10 << (begin_attempt < 5 ? begin_attempt : 5);
    if (backoff_ms > WALLET_FLUSH_BEGIN_BACKOFF_MAX_MS)
        backoff_ms = WALLET_FLUSH_BEGIN_BACKOFF_MAX_MS;
    platform_sleep_ms(backoff_ms);
    wallet_sqlite_reset_all_statements(ws);
}

static struct zcl_result wsql_flush_begin_immediate(struct wallet_sqlite *ws)
{
    /* Acquire the write transaction with BEGIN IMMEDIATE + a time-budgeted
     * retry.
     *
     * The wallet shares the node.db file with the reducer/coins and projection
     * writers (separate WAL connections). During bulk catch-up a coins/reducer
     * commit can hold the single WAL write lock longer than one busy_timeout
     * window, so a key persist that waits only one window fails with
     * SQLITE_BUSY and strands keypool keys in RAM (getnewaddress then refuses,
     * correctly, to hand out an unsaved address). BEGIN IMMEDIATE takes the
     * write lock atomically at begin (each sqlite3_exec already blocks up to
     * the connection busy_timeout via the busy handler); retrying the begin
     * until the wall-clock budget expires (WALLET_FLUSH_BEGIN_BUDGET_MS)
     * waits out even a sustained stream of same-connection db-service jobs.
     * Key persistence is rare and not latency-critical, so a slower success
     * beats losing the key.
     *
     * The retry runs BEFORE taking w->cs, so a contended flush never blocks
     * other wallet operations on the wallet mutex, and this path is only ever
     * reached from RPC handlers — never the reducer drive — so waiting here
     * cannot violate the reducer lock-order invariant. */
    const int64_t begin_deadline =
        platform_time_monotonic_ms() + g_flush_begin_budget_ms;
    for (int begin_attempt = 0; ; begin_attempt++) {
        char *begin_err = NULL;
        int rc = sqlite3_exec(ws->db, "BEGIN IMMEDIATE", NULL, NULL, &begin_err);
        if (rc == SQLITE_OK) {
            if (begin_err) sqlite3_free(begin_err);
            return ZCL_OK;
        }
        if (wsql_flush_begin_is_retryable(ws->db, rc) &&
            platform_time_monotonic_ms() < begin_deadline) {
            if (begin_attempt == 0 || (begin_attempt & 0x3F) == 0x3F)
                LOG_WARN_IN("wallet_sqlite_flush_scope_r",
                         "wallet_sqlite",
                         "flush: BEGIN IMMEDIATE busy (rc=%d), retrying "
                         "(attempt %d, budget %lld ms)",
                         rc, begin_attempt + 1,
                         (long long)g_flush_begin_budget_ms);
            if (begin_err) sqlite3_free(begin_err);
            wsql_flush_begin_backoff(ws, begin_attempt);
            continue;
        }
        struct zcl_result r = ZCL_ERR(WSQL_TXN_BEGIN_FAIL,
            "flush: BEGIN IMMEDIATE failed after %d attempt(s) over %lld ms: %s",
            begin_attempt + 1,
            (long long)(platform_time_monotonic_ms() -
                        (begin_deadline - g_flush_begin_budget_ms)),
            begin_err ? begin_err : "(unknown)");
        if (begin_err) sqlite3_free(begin_err);
        return wsql_fail(ws, r);
    }
}

/* Fail when a sealed entry has no row, then write used transparent keys. */
static struct wsql_flush_halt wsql_flush_write_transparent_keys(
    struct wallet_sqlite *ws, struct wallet *w, bool full_state, bool held)
{
    struct wsql_flush_halt h = wsql_flush_halt_none();
    if (held && !wsql_used_entries_stored(ws, w, full_state)) {
        h.n_key_fail++;
        h.first_fail = ZCL_ERR(WSQL_WRITE_FAIL,
            "flush: a sealed key has no stored row; refusing to report it "
            "persisted");
        h.halt = true;
        return h;
    }
    for (size_t i = 0; full_state && i < w->keystore.num_keys; i++) {
        if (!w->keystore.keys[i].used) continue;
        if (!w->keystore.keys[i].key.fValid) continue;

        struct pubkey pk;
        if (!privkey_get_pubkey(&w->keystore.keys[i].key, &pk))
            continue;

        struct zcl_result kr = wallet_sqlite_write_key_r(ws, &pk,
                                    &w->keystore.keys[i].key);
        if (!kr.ok) {
            fprintf(stderr,  // obs-ok:flush-failure-propagated-via-first_fail
                "[wallet_sqlite] flush: key slot %zu write failed: "
                "code=%d (%s:%d) %s\n",
                i, kr.code, kr.source_file, kr.source_line, kr.message);
            if (h.first_fail.ok) h.first_fail = kr;
            h.n_key_fail++;
            h.halt = true;
            return h;
        }
    }
    return h;
}

/* Replace the keypool, then write every used wallet transaction. */
struct wsql_flush_halt wsql_flush_write_keypool_and_tx(
    struct wallet_sqlite *ws, struct wallet *w, bool held)
{
    struct wsql_flush_halt h = wsql_flush_halt_none();
    int old_reference = 0;
    enum wallet_height_encoding encoding = wallet_sqlite_height_encoding(ws, &old_reference);
    if (encoding == WALLET_HEIGHT_ERROR || (encoding == WALLET_HEIGHT_V2 && w->best_block_height < 0)) {
        h.first_fail = ZCL_ERR(WSQL_WRITE_FAIL, "flush: invalid wallet height encoding");
        h.halt = true; return h;
    }
    if (!wallet_sqlite_replace_keypool_locked(ws, w, !held)) {
        h.n_keypool_fail++;
        if (h.first_fail.ok) h.first_fail = ZCL_ERR(WSQL_WRITE_FAIL,
            "flush: replace_keypool failed: %s", sqlite3_errmsg(ws->db));
        h.halt = true;
        return h;
    }
    for (size_t i = 0; i < MAX_WALLET_TX; i++) {
        if (!w->map_wallet[i].used) continue;
        if (!wsql_write_tx_reference(ws, &w->map_wallet[i], encoding == WALLET_HEIGHT_V2, w->best_block_height)) {
            h.n_tx_fail++;
            if (h.first_fail.ok) h.first_fail = ZCL_ERR(WSQL_WRITE_FAIL,
                "flush: write_tx slot %zu failed", i);
            h.halt = true;
            return h;
        }
    }
    if (encoding == WALLET_HEIGHT_V2 && !wsql_write_height_encoding(ws, w->best_block_height)) {
        h.first_fail = ZCL_ERR(WSQL_WRITE_FAIL, "flush: height reference write failed");
        h.halt = true;
    }
    return h;
}

/* Write the Sapling seed and every unsealed Sapling key on a full flush. */
static struct wsql_flush_halt wsql_flush_write_sapling_material(
    struct wallet_sqlite *ws, struct wallet *w, bool full_state,
    const struct wallet_phrase_undo *phrase)
{
    struct wsql_flush_halt h = wsql_flush_halt_none();
    struct sapling_keystore *sks = &w->sapling_keys;
    if (full_state && sks->has_seed) {
        bool saved = phrase ? wallet_sqlite_replace_sapling_seed(ws, sks->seed,
            phrase->had_seed ? phrase->seed : NULL) :
            wallet_sqlite_write_sapling_seed(ws, sks->seed);
        if (!saved) {
            h.n_zseed_fail++;
            if (h.first_fail.ok) h.first_fail = ZCL_ERR(WSQL_WRITE_FAIL,
                "flush: write_sapling_seed failed");
            h.halt = true;
            return h;
        }
    }
    for (size_t i = 0; full_state && i < sks->num_keys; i++) {
        if (!sks->keys[i].used || sks->keys[i].secret_wiped) continue;
        if (!wallet_sqlite_write_sapling_key(ws, sks->keys[i].child_index,
                                              &sks->keys[i])) {
            h.n_zkey_fail++;
            if (h.first_fail.ok) h.first_fail = ZCL_ERR(WSQL_WRITE_FAIL,
                "flush: write_sapling_key child=%u failed",
                sks->keys[i].child_index);
            h.halt = true;
            return h;
        }
    }
    return h;
}

/* Write used redeem scripts on a full flush, then the scan cursor. */
static struct wsql_flush_halt wsql_flush_write_scripts_and_scan(
    struct wallet_sqlite *ws, struct wallet *w, bool full_state)
{
    struct wsql_flush_halt h = wsql_flush_halt_none();
    for (size_t i = 0; full_state && i < w->keystore.num_scripts; i++) {
        if (!w->keystore.scripts[i].used) continue;
        if (!wallet_sqlite_write_script(ws,
                                         &w->keystore.scripts[i].script_id,
                                         &w->keystore.scripts[i].redeem_script)) {
            h.n_script_fail++;
            if (h.first_fail.ok) h.first_fail = ZCL_ERR(WSQL_WRITE_FAIL,
                "flush: write_script slot %zu failed", i);
            h.halt = true;
            return h;
        }
    }
    if (!wallet_sqlite_write_scan_state(ws, w)) {
        h.n_scanh_fail++;
        if (h.first_fail.ok) h.first_fail = ZCL_ERR(WSQL_WRITE_FAIL,
            "flush: write_scan_state failed");
        h.halt = true;
        return h;
    }
    return h;
}

/* COMMIT the open flush transaction, rolling it back if COMMIT fails. */
struct zcl_result wsql_flush_commit_txn(struct wallet_sqlite *ws)
{
    char *commit_err = NULL;
    int rc = sqlite3_exec(ws->db, "COMMIT", NULL, NULL, &commit_err);
    if (rc != SQLITE_OK) {
        struct zcl_result r = ZCL_ERR(WSQL_TXN_COMMIT_FAIL,
            "flush: COMMIT failed: %s", commit_err ? commit_err : "(unknown)");
        if (commit_err) sqlite3_free(commit_err);
        /* best-effort rollback */
        sqlite3_exec(ws->db, "ROLLBACK", NULL, NULL, NULL);
        return wsql_fail(ws, r);
    }
    return ZCL_OK;
}

/* Unlock the wallet domains, roll the transaction back, and report it. */
static struct zcl_result wsql_flush_rollback_txn(struct wallet_sqlite *ws,
                                                 struct wallet *w, bool held,
                                                 struct wsql_flush_halt h, bool count_failed)
{
    if (held) zcl_mutex_unlock(&w->sapling_keys.cs);
    if (held) zcl_mutex_unlock(&w->keystore.cs);
    zcl_mutex_unlock(&w->cs);
    {
        char *rb_err = NULL;
        int rb_rc = sqlite3_exec(ws->db, "ROLLBACK", NULL, NULL, &rb_err);
        if (rb_rc != SQLITE_OK) {
            fprintf(stderr,  // obs-ok:rollback-fallback-error-propagated
                "[wallet_sqlite] flush: ROLLBACK after write failure "
                "also failed rc=%d: %s\n",
                rb_rc, rb_err ? rb_err : "(unknown)");
            if (rb_err) sqlite3_free(rb_err);
        }
    }
    if (count_failed) return wsql_fail(ws, h.first_fail);
    return wsql_fail(ws, ZCL_ERR(WSQL_WRITE_FAIL,
        "flush: rolled back — keys=%d keypool=%d tx=%d zseed=%d zkey=%d "
        "script=%d scanh=%d; first failure: [%d] %s",
        h.n_key_fail, h.n_keypool_fail, h.n_tx_fail, h.n_zseed_fail,
        h.n_zkey_fail, h.n_script_fail, h.n_scanh_fail,
        h.first_fail.ok ? 0 : h.first_fail.code,
        h.first_fail.ok ? "(none captured)" : h.first_fail.message));
}

#ifdef ZCL_TESTING
static bool wsql_creation_exit_before_commit;
void wallet_sqlite_creation_exit_before_commit_for_test(void)
{
    wsql_creation_exit_before_commit = true;
}
#endif

static bool wsql_flush_creation_proof(struct wallet_sqlite *ws, struct wallet *w,
    struct node_db *db, const struct wallet_create_pending *creation)
{
    if (!creation) return true;
    uint8_t identity[32];
    return db && db->db == ws->db && wallet_scan_identity_locked(w, identity) &&
        !memcmp(identity, creation->identity, 32) && db_wallet_create_pending_commit(db, creation);
}

static void wsql_flush_unlock_wallet(struct wallet *w, bool held)
{
    if (held) {
        zcl_mutex_unlock(&w->sapling_keys.cs);
        zcl_mutex_unlock(&w->keystore.cs);
    }
    zcl_mutex_unlock(&w->cs);
}

static struct zcl_result wsql_flush_optional_evidence(struct wallet_sqlite *ws,
    struct wallet *w, struct node_db *db, const struct wallet_create_pending *creation,
    int64_t *count_out, int64_t *count)
{
    if (!wsql_flush_creation_proof(ws, w, db, creation))
        return ZCL_ERR(WSQL_WRITE_FAIL, "flush: creation proof transition failed");
    return count_out ? wallet_sqlite_key_count_r(ws, count) : ZCL_OK;
}

static struct zcl_result wsql_flush_finish(struct wallet_sqlite *ws,
    struct wallet *w, bool held, int64_t *count_out, int64_t count)
{
    wsql_flush_unlock_wallet(w, held);
    struct zcl_result result = wsql_flush_commit_txn(ws);
    if (result.ok && count_out) *count_out = count;
    return result;
}


static struct zcl_result wallet_sqlite_flush_scope_r(
    struct wallet_sqlite *ws, struct wallet *w, bool full_state,
    struct node_db *creation_db, const struct wallet_create_pending *creation,
    int64_t *count_out)
{
    struct zcl_result pre = wsql_flush_precheck(ws, w);
    if (!pre.ok)
        return pre;

    int64_t count = 0;
    bool count_failed = false;

    /* Create/load the wallet DEK before BEGIN. Creating it inside this
     * transaction and later rolling back would leave a cached orphan key. */
    /* A full flush keeps the keystore mutexes for its whole transaction, even
     * when a lock leaves it nothing secret to write. */
    const bool held = full_state;
    if (!wsql_flush_keys_ready(ws, &full_state))
        return wsql_fail(ws, ZCL_ERR(WSQL_WRITE_FAIL,
            "flush: wallet key data-encryption key unavailable"));
    if (creation && !full_state)
        return wsql_fail(ws, ZCL_ERR(WSQL_WRITE_FAIL,
            "flush: creation requires all secret material"));

    /* Boot/load reads use cached SELECT statements. If a read cursor is left
     * active, SQLite can reject the next BEGIN IMMEDIATE on the same handle
     * with SQLITE_BUSY even though no external writer owns the WAL lock. Make
     * the flush boundary release every cached VM before taking the write txn. */
    wallet_sqlite_reset_all_statements(ws);

    struct zcl_result begun = wsql_flush_begin_immediate(ws);
    if (!begun.ok)
        return begun;

    zcl_mutex_lock(&w->cs);
    /* Snapshot all three mutable wallet domains under one documented order:
     * wallet -> transparent keystore -> Sapling keystore. Key generation uses
     * wallet -> transparent, while Sapling generation takes only Sapling, so
     * no production path takes the reverse order. Without these inner locks a
     * concurrent address/import operation could publish half an entry while
     * the flush serialized it. */
    if (held) zcl_mutex_lock(&w->keystore.cs);
    if (held) zcl_mutex_lock(&w->sapling_keys.cs);

    /* Invariant: if ANY writer fails, ROLLBACK the whole transaction
     * rather than COMMIT a partial state — committing only the writes
     * that happened to succeed is silent-partial-state corruption.
     * Every writer's rc is observed; the first failure short-circuits
     * the remaining work so we don't bloat the rolled-back txn with
     * more doomed writes. */
    struct wsql_flush_halt h =
        wsql_flush_write_transparent_keys(ws, w, full_state, held);
    if (h.halt)
        goto rollback;
    h = wsql_flush_write_keypool_and_tx(ws, w, held);
    if (h.halt)
        goto rollback;
    h = wsql_flush_write_sapling_material(ws, w, full_state, NULL);
    if (h.halt)
        goto rollback;
    h = wsql_flush_write_scripts_and_scan(ws, w, full_state);
    if (h.halt)
        goto rollback;
    struct zcl_result evidence = wsql_flush_optional_evidence(ws, w, creation_db, creation, count_out, &count);
    if (!evidence.ok) {
        count_failed = evidence.code == WSQL_READ_FAIL;
        h.first_fail = evidence;
        goto rollback;
    }
#ifdef ZCL_TESTING
    if (creation && wsql_creation_exit_before_commit) _Exit(42);
#endif

    return wsql_flush_finish(ws, w, held, count_out, count);

rollback:
    return wsql_flush_rollback_txn(ws, w, held, h, count_failed);
}

struct zcl_result wallet_sqlite_flush_r(struct wallet_sqlite *ws, struct wallet *w) { return wallet_sqlite_flush_scope_r(ws, w, true, NULL, NULL, NULL); }
struct zcl_result wallet_sqlite_flush_transactions_r(struct wallet_sqlite *ws, struct wallet *w) { return wallet_sqlite_flush_scope_r(ws, w, false, NULL, NULL, NULL); }

static struct zcl_result wpr_save_installed(struct wallet_sqlite *ws, struct wallet *w,
                                             const struct wallet_phrase_undo *undo)
{
    struct wsql_flush_halt h = wsql_flush_write_transparent_keys(ws, w, true, true);
    if (h.halt) return h.first_fail;
    h = wsql_flush_write_sapling_material(ws, w, true, undo);
    if (h.halt) return h.first_fail;
    h = wsql_flush_write_keypool_and_tx(ws, w, true);
    if (h.halt) return h.first_fail;
    h = wsql_flush_write_scripts_and_scan(ws, w, true);
    if (h.halt) return h.first_fail;
    return ZCL_OK;
}

static struct zcl_result wpr_begin_restore(struct wallet_sqlite *ws, struct wallet *w)
{
    struct zcl_result result = wsql_flush_precheck(ws, w);
    if (!result.ok) return result;
    bool full_state = true;
    if (!wsql_flush_keys_ready(ws, &full_state) || !full_state)
        return ZCL_ERR(WSQL_WRITE_FAIL, "Wallet secrets unavailable for recovery");
    wallet_sqlite_reset_all_statements(ws);
    return wsql_flush_begin_immediate(ws);
}

static struct zcl_result wpr_apply_locked(struct wallet_sqlite *ws, struct wallet *w,
    const uint8_t seed[WALLET_PHRASE_SEED_SIZE], int start_height,
    struct wallet_phrase_addresses *addresses)
{
    if (wallet_lock_is_locked() || w->sapling_keys.locked)
        return ZCL_ERR(WSQL_WRITE_FAIL, "Wallet is locked");
    struct wallet_phrase_undo undo = {0};
    wallet_phrase_snapshot_locked(w, &undo);
    struct zcl_result result = wallet_phrase_install_locked(w, seed, start_height, addresses);
    if (result.ok && ws)
        result = wpr_save_installed(ws, w, &undo);
    if (result.ok && wallet_lock_is_locked())
        result = ZCL_ERR(WSQL_WRITE_FAIL, "Wallet locked during phrase restore");
    if (result.ok && ws)
        result = wsql_flush_commit_txn(ws);
    if (!result.ok)
        wallet_phrase_undo_locked(w, &undo);
    memory_cleanse(&undo, sizeof(undo));
    return result;
}

struct zcl_result wallet_phrase_restore(struct wallet_sqlite *ws, struct wallet *w,
    const uint8_t seed[WALLET_PHRASE_SEED_SIZE], int start_height,
    struct wallet_phrase_addresses *addresses)
{
    struct zcl_result result = ws ? wpr_begin_restore(ws, w) : ZCL_OK;
    if (!result.ok) return result;

    zcl_mutex_lock(&w->cs);
    zcl_mutex_lock(&w->keystore.cs);
    zcl_mutex_lock(&w->sapling_keys.cs);
    result = wpr_apply_locked(ws, w, seed, start_height, addresses);
    if (!result.ok && ws && !sqlite3_get_autocommit(ws->db)) {
        struct wsql_flush_halt halt = wsql_flush_halt_none();
        halt.first_fail = result;
        return wsql_flush_rollback_txn(ws, w, true, halt, true);
    }
    wsql_flush_unlock_wallet(w, true);
    return result;
}

struct zcl_result wallet_sqlite_flush_counted_r(struct wallet_sqlite *ws, struct wallet *w, int64_t *count)
{
    if (!count) return ZCL_ERR(WSQL_NULL_ARG, "flush: key count output missing");
    return wallet_sqlite_flush_scope_r(ws, w, true, NULL, NULL, count);
}

struct zcl_result wallet_sqlite_flush_created_r(struct wallet_sqlite *ws, struct wallet *w,
    struct node_db *ndb, const struct wallet_create_pending *pending)
{
    if (!ws || !w || !ndb || !pending) return ZCL_ERR(WSQL_NULL_ARG, "creation flush arguments missing");
    struct zcl_result result = wallet_sqlite_flush_scope_r(ws, w, true, ndb, pending, NULL);
    if (!result.ok && ws->db && !sqlite3_get_autocommit(ws->db)) {
        LOG_ERROR("wallet_sqlite", "creation flush rollback left a live transaction");
        _Exit(EXIT_FAILURE);
    }
    return result;
}
bool wallet_sqlite_flush(struct wallet_sqlite *ws, struct wallet *w)
{
    struct zcl_result r = wallet_sqlite_flush_r(ws, w);
    if (r.ok) return true;
    LOG_FAIL("wallet_sqlite", "code=%d (%s:%d) %s",
             r.code,
             r.source_file ? r.source_file : "?", r.source_line, r.message);
}

/* ── Health snapshot ───────────────────────────────────────────── */

struct wallet_sqlite_health
wallet_sqlite_get_health(struct wallet_sqlite *ws, int keystore_count)
{
    struct wallet_sqlite_health h;
    memset(&h, 0, sizeof(h));
    h.keystore_count = keystore_count;

    if (!ws) {
        snprintf(h.last_error, sizeof(h.last_error),
                 "wallet_sqlite pointer is NULL");
        return h;
    }

    h.open = ws->open;
    h.canary_ok = ws->canary_ok;
    h.canary_last_ok_ts = ws->canary_last_ok_ts;
    size_t n = sizeof(h.last_error) - 1;
    memcpy(h.last_error, ws->last_error, strnlen(ws->last_error, n));
    h.last_error[n] = '\0';

    if (ws->open && ws->db) {
        sqlite3_stmt *s = NULL;
        if (sqlite3_prepare_v2(ws->db,
                "SELECT COUNT(*) FROM wallet_keys", -1, &s, NULL) == SQLITE_OK
            && s) {
            if (AR_STEP_ROW_READONLY(s) == SQLITE_ROW)
                h.row_count = sqlite3_column_int(s, 0);
            sqlite3_finalize(s);
        }
    }
    h.mismatch = (h.row_count != h.keystore_count);
    return h;
}
