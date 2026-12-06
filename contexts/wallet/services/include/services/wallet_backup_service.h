/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Wallet Backup Service — periodic, rotated, verified backups
 * of the wallet_* tables inside node.db.
 *
 * Invariant
 * ---------
 * node.db and its WAL/SHM sidecar files hold the `wallet_keys` and
 * `wallet_sapling_keys` rows, the sole source of truth for the user's
 * private keys. Deleting node.db (whether by an operator mistake or a
 * crash mid-reimport) wipes those keys; the next boot generates fresh ones
 * and any funds already sent to the original addresses become permanently
 * unspendable.
 *
 * The safety rails (recovery_policy, db_txn,
 * chain_state_repository, block_index_integrity) all make the
 * *running* node safer. None of them defend against an operator
 * mistake that takes the whole database file out of play before
 * the rails get a chance to run. The fix is an always-on,
 * always-external, always-versioned backup of just the wallet
 * tables — a copy the user can restore from even if node.db is
 * gone, corrupt, or deleted by mistake.
 *
 * Design
 * ------
 *
 *   - A background thread started from boot. Every
 *     `interval_seconds` the thread copies the wallet tables listed by
 *     `wallet_backup_tables()` via ATTACH + `CREATE TABLE AS
 *     SELECT` into a `wallet_backup_<unix_ts>.sqlite` file in
 *     `backup_dir`.
 *   - After each write the service reopens the copy and verifies the
 *     row count of EVERY wallet table against the source — not just
 *     wallet_keys. A table the source did not have is recorded, not
 *     skipped in silence. Every backup file also carries a
 *     `wallet_backup_manifest` table (one row per wallet table: was it
 *     in the source, how many rows landed) so a short copy stays
 *     detectable long after the run. The copy is written and verified
 *     under a temporary name (the final name plus `.tmp`) that list,
 *     rotate and restore never treat as a backup. A failure at open,
 *     attach, copy, manifest, close, flush, verify (mismatch) or rename
 *     → EV_WALLET_BACKUP_FAILED naming the step (a mismatch names the
 *     table and both row counts) and the temporary file is REMOVED; a
 *     partial plaintext copy is never left behind. Only a verified file
 *     is renamed to its final name. If the directory flush after that
 *     rename fails, the run fails but the complete, verified file is
 *     kept. A crash leaves at most a temporary file (and its rollback
 *     journal), which rotation sweeps once it is an hour old.
 *   - Rotation: if the count of `wallet_backup_*.sqlite` files in
 *     `backup_dir` exceeds `max_versions`, the oldest is deleted.
 *     The newest is always kept.
 *   - `wallet_backup_now()` runs one backup synchronously. It's
 *     the same code path the thread uses, so RPC callers and the
 *     thread share a single failure mode.
 *
 * Encryption
 * ----------
 * WBE1 wraps the complete snapshot with ChaCha20-Poly1305 under a separate
 * backup password. An encrypted wallet never exports a cleartext snapshot by
 * default: it needs WBE1 or an explicit plaintext opt-in. Plaintext-wallet
 * snapshots retain their existing behavior.
 *
 * Thread safety
 * -------------
 * The service owns its own pthread + a mutex that guards
 * start/stop/now calls. `wallet_backup_now()` is safe to call
 * from any thread and blocks until the one-shot backup completes.
 */

#ifndef ZCL_SERVICES_WALLET_BACKUP_SERVICE_H
#define ZCL_SERVICES_WALLET_BACKUP_SERVICE_H

#include "models/database.h"
#include "util/result.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* ── Tunables ───────────────────────────────────────────────── */

#define WALLET_BACKUP_DEFAULT_INTERVAL_SEC 3600   /* 1 hour */
#define WALLET_BACKUP_DEFAULT_MAX_VERSIONS 168    /* 1 week @ hourly */
#define WALLET_BACKUP_FILENAME_PREFIX "wallet_backup_"
#define WALLET_BACKUP_FILENAME_SUFFIX ".sqlite"
#define WALLET_BACKUP_FILENAME_SUFFIX_ENC ".sqlite.enc"

/* Encrypted file format (phase 2):
 *
 *   offset   len  field
 *   ------   ---  -----
 *        0     4  magic  "WBE1"
 *        4     4  version (u32 LE, = 1)
 *        8     4  iterations (u32 LE, PBKDF2 rounds)
 *       12     4  reserved (u32 LE, 0)
 *       16    16  salt (PBKDF2)
 *       32    12  nonce (ChaCha20-Poly1305)
 *       44     N  ciphertext
 *     44+N    16  Poly1305 tag
 *
 * The 44-byte header is also the AAD for the AEAD, so any
 * tampering with magic, version, iterations, reserved, salt,
 * or nonce fails decryption (tag mismatch). */
#define WALLET_BACKUP_ENC_MAGIC       "WBE1"
#define WALLET_BACKUP_ENC_VERSION     1u
#define WALLET_BACKUP_ENC_HEADER_LEN  44
#define WALLET_BACKUP_ENC_TAG_LEN     16
#define WALLET_BACKUP_ENC_SALT_LEN    16
#define WALLET_BACKUP_ENC_NONCE_LEN   12
#define WALLET_BACKUP_ENC_KEY_LEN     32
#define WALLET_BACKUP_ENC_ITERATIONS  200000u /* PBKDF2 rounds */

/* ── Config ─────────────────────────────────────────────────── */

struct wallet_backup_config {
    const char *backup_dir;        /* absolute path, created 0700 if missing */
    int         interval_seconds;  /* 0 = use default */
    int         max_versions;      /* 0 = use default */
    bool        encrypt;           /* encrypt snapshots (WBE1); requires encrypt_password */
    /* Explicitly permit cleartext snapshots of an encrypted wallet. Ignored
     * when encrypt is active; plaintext-wallet snapshots are unaffected. */
    bool        allow_plaintext;
    /* Borrowed through wallet_backup_start(); the service keeps and retires
     * its own full-length copy while the worker is running. */
    const char *encrypt_password;
};

/* Defaults borrow WALLET_BACKUP_PASSWORD from the process environment.
 * Keep that view valid until start returns; an environment mutation before
 * start requires refreshing defaults. Start retains its own password copy. */
void wallet_backup_config_defaults(struct wallet_backup_config *cfg);

/* Default backup directory choice (pure; no filesystem access).
 * Mainnet (network_id exactly "main"): "<home>/wallet_backups".
 * Any other network: "<home>/wallet_backups/<network_id>", so a test
 * network's rotation can never delete mainnet backups. The id must be
 * 1-15 chars of [a-z0-9] (else false). An empty/NULL home
 * falls back to ".". Returns false if the result does not fit `cap`.
 * `parent_out` (optional) receives the mainnet directory when the result is
 * nested, else "" -- the caller creates it private before the child. */
bool wallet_backup_default_dir(const char *home, const char *network_id,
                               char *out, size_t cap,
                               char *parent_out, size_t parent_cap);

#ifdef ZCL_TESTING
/* Observe the full service-owned allocation after cleansing, before release. */
void wallet_backup_test_password_retirement_reset(void);
bool wallet_backup_test_password_retirement_snapshot(size_t *retired_len);
#endif

/* ── Status snapshot (read-only) ────────────────────────────── */

struct wallet_backup_status {
    bool    running;               /* thread is active */
    int64_t total_runs;            /* successful backups since start */
    int64_t total_failures;        /* emitted EV_WALLET_BACKUP_FAILED */
    int64_t last_run_unix;         /* wall-clock time of last success, 0 if none */
    int64_t last_size_bytes;       /* size of last successful backup */
    int64_t last_key_count;        /* wallet_keys rows in last backup */
    int64_t last_duration_ms;      /* elapsed ms of the last run */
    /* Verification breadth of the last run. The service compares row counts
     * for EVERY wallet table, not just wallet_keys: last_tables_verified is
     * how many matched the source, wallet_table_count is how many exist, and
     * last_missing_tables is the comma-joined names the SOURCE did not have
     * (nothing to copy — recorded, never silently skipped). */
    int     last_tables_verified;
    int     wallet_table_count;
    char    last_missing_tables[256];
    char    last_path[512];        /* absolute path of last backup */
    /* Latest verified ENCRYPTED backup is separate authority. A later
     * scheduled plaintext snapshot must not erase proof that this file still
     * covers the current wallet keys. */
    int64_t last_encrypted_run_unix;
    int64_t last_encrypted_key_count;
    int     last_encrypted_tables_verified;
    char    last_encrypted_path[512];
    char    last_error[256];       /* most recent failure reason */
    bool    key_change_pending;    /* a key change still awaits a good backup */
};

void wallet_backup_status_snapshot(struct wallet_backup_status *out);

#ifdef ZCL_TESTING
/* Test-only: pin the wall clock used for trigger pacing (0 = real clock). */
void wallet_backup_test_set_clock(int64_t now_s);
/* Test-only: called by the worker after each backup run, before the trigger
 * generation is settled; simulates a trigger arriving during the run. */
void wallet_backup_test_set_after_run_hook(void (*fn)(void));
#endif

#ifdef ZCL_TESTING
/* Test-only: seed the latest verified ENCRYPTED backup authority with `path`
 * (must end in ".enc"), stamped at `run_unix` and covering `key_count` keys.
 * tables_verified is set to the current wallet table count. Never called in
 * production. */
void wallet_backup_seed_encrypted_authority_for_test(const char *path,
                                                     int64_t run_unix,
                                                     int64_t key_count);
#endif

/* See CLAUDE.md "Adding state introspection". Reentrant-safe. */
struct json_value;
bool wallet_backup_dump_state_json(struct json_value *out, const char *key);

/* ── Lifecycle ──────────────────────────────────────────────── */

/* Start the background backup thread. `db` is the opened node_db
 * that owns the wallet tables. If the service is already running,
 * this is a no-op and returns ZCL_OK. Returns a non-ok zcl_result on
 * any setup error (missing backup_dir permission, thread create
 * failure, etc) — the .message explains why. Safe to call from any
 * thread. */
struct zcl_result wallet_backup_start(const struct wallet_backup_config *cfg,
                                       struct node_db *db);

/* Stop the background thread. Safe to call even if not running. */
void wallet_backup_stop(void);

/* Run one backup synchronously. Returns ZCL_OK on success, otherwise
 * a non-ok zcl_result whose .message carries the failure reason.
 * Callable whether or not the thread is running. Safe to call from
 * any thread — serialised by the service mutex. */
struct zcl_result wallet_backup_now(void);

/* Run one backup after the caller explicitly confirmed the cleartext
 * exposure. This is the only service-level plaintext opt-in for an encrypted
 * wallet that is not already enabled in the scheduled configuration. */
struct zcl_result wallet_backup_now_allow_plaintext(void);

/* Run one synchronously verified backup with an invocation-scoped second
 * encryption layer. The password is consumed only while the service lock is
 * held; it is never retained in service state after this call returns. This
 * is the safe native-command path for operators who refuse to put
 * WALLET_BACKUP_PASSWORD in a process environment or unit file. */
struct zcl_result wallet_backup_now_encrypted(const char *password);

/* ── Event triggers (debounced) ─────────────────────────────── */

/* Minimum interval between trigger-driven backups. Triggers that
 * arrive inside the window coalesce to one backup at the end of
 * the window, protecting disk from e.g. a 1000-address import
 * script that would otherwise cause 1000 JSON writes. */
#define WALLET_BACKUP_TRIGGER_MIN_INTERVAL_SEC 30

/* Signal the background thread that wallet key state changed and a
 * fresh backup should run soon.
 *
 * Safe to call from any thread. No-op if the backup service is not
 * running (e.g. tests, or before boot finishes). Non-blocking.
 * Rate-limited: at most one backup per
 * WALLET_BACKUP_TRIGGER_MIN_INTERVAL_SEC; later triggers coalesce
 * into a single run.
 *
 * Called by the wallet controller after every successful key
 * persist (importprivkey, getnewaddress, z_getnewaddress, etc.)
 * so the JSON mirror never lags behind the SQLite store by more
 * than the debounce interval. */
void wallet_backup_service_on_key_change(void);

/* Same as on_key_change, but semantically meant for bulk keypool
 * top-ups that happen at boot or after drain. Distinct entry
 * point so tests can count each kind independently; currently
 * both share the same debounce and the same backup run. */
void wallet_backup_service_on_keypool_topup(void);

/* ── The wallet table set ───────────────────────────────────── */

/* The wallet tables a backup captures — and therefore the exact set a
 * restore merges back. ONE list, owned here, so backup and restore can
 * never disagree about what a complete wallet is. Returns a pointer to
 * static storage; *out_count (required) receives the length. */
const char *const *wallet_backup_tables(size_t *out_count);

/* ── Low-level primitive (testable) ─────────────────────────── */

/* Create one backup file in `backup_dir` reading from `db`. On
 * success, writes the full path to `out_path` (if non-NULL) and
 * the wallet_keys row count to `out_key_count` (if non-NULL).
 * Returns ZCL_OK on success or a non-ok zcl_result on any IO/SQL
 * error. This is the single entry point used by both the thread and
 * wallet_backup_now, exposed so tests can call it directly without
 * spinning a thread.
 *
 * err_out/err_cap take a optional caller-provided diagnostic buffer —
 * the same shape as bii_verify — populated with the failure reason on
 * error (a copy of the returned result's .message) so callers that
 * keep the buffer form still work. The returned zcl_result is the
 * source of truth. */
struct zcl_result wallet_backup_run_once(const char *backup_dir,
                             struct node_db *db,
                             char *out_path, size_t out_path_cap,
                             int64_t *out_key_count,
                             char *err_out, size_t err_cap);

/* Explicit cleartext-opt-in form of wallet_backup_run_once. */
struct zcl_result wallet_backup_run_once_allow_plaintext(
                             const char *backup_dir,
                             struct node_db *db,
                             char *out_path, size_t out_path_cap,
                             int64_t *out_key_count,
                             char *err_out, size_t err_cap);

/* Apply rotation in `backup_dir`, deleting the oldest
 * `wallet_backup_<ts>.sqlite` files until count <= max_versions.
 * Returns the number of files deleted. */
int wallet_backup_rotate(const char *backup_dir, int max_versions);

/* List `wallet_backup_<ts>.sqlite` files in `backup_dir`, newest
 * first. `out_paths` is a caller-provided array of `max` strings,
 * each `path_cap` bytes wide. Returns the number written. */
int wallet_backup_list(const char *backup_dir,
                        char (*out_paths)[512], int max);

/* ── Phase 2: encryption helpers ────────────────────────────── */

/* Encrypt `src_path` to `dst_path` using PBKDF2-HMAC-SHA256 to
 * derive a 256-bit ChaCha20-Poly1305 key from `password`. Generates
 * a fresh random salt + nonce and writes the header described
 * above followed by the ciphertext + tag. Returns ZCL_OK on success;
 * on failure a non-ok zcl_result (whose .message explains the cause)
 * and the partial dst file (if any) is removed. Passing NULL or empty
 * `password` is rejected. */
struct zcl_result wallet_backup_encrypt_file(const char *src_path,
                                 const char *dst_path,
                                 const char *password);

/* Decrypt `src_path` to `dst_path`. Returns ZCL_OK only when the
 * header magic, version, AEAD tag, and AAD all verify; otherwise a
 * non-ok zcl_result whose .message explains the failure. On any
 * failure the partial dst file is removed so callers never see
 * half-decrypted bytes. */
struct zcl_result wallet_backup_decrypt_file(const char *src_path,
                                 const char *dst_path,
                                 const char *password);

#endif /* ZCL_SERVICES_WALLET_BACKUP_SERVICE_H */
