/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * ActiveRecord models for ZCL Names (ZNAM).
 *
 * Three sibling models — one per table:
 *   znam_names         (struct znam_entry)
 *   znam_text_records  (struct znam_text_record)
 *   znam_addr_records  (struct znam_addr_record)
 *
 * This file owns the integrity and persistence contract for the three
 * on-chain-derived tables. A malformed znam row at rest means a malformed
 * OP_RETURN was accepted earlier in the pipeline — these validators are the
 * last checkpoint before the row is written. The OP_RETURN parser/builder
 * stays in contexts/naming/modules/znam/src/znam.c. */

#include "models/znam.h"
#include "chain/chainparams.h"
#include "keys/key_io.h"
#include "platform/clock.h"
#include "script/standard.h"
#include "storage/znam_projection.h"
#include "util/ar_step_readonly.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"
#include "zutf8/zutf8.h"

#include <sqlite3.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef ZCL_TESTING
static int (*g_znam_count_step_fn)(void *stmt);

void db_znam_test_set_count_step(int (*step_fn)(void *stmt))
{
    g_znam_count_step_fn = step_fn;
}

#define ZNAM_COUNT_STEP(stmt) \
    (g_znam_count_step_fn ? g_znam_count_step_fn(stmt) \
                          : AR_STEP_ROW_READONLY(stmt))
#else
#define ZNAM_COUNT_STEP(stmt) AR_STEP_ROW_READONLY(stmt)
#endif

static bool znam_copy_text(sqlite3_stmt *s, int col, char *dest, size_t cap)
{
    const unsigned char *p = sqlite3_column_text(s, col);
    int n = sqlite3_column_bytes(s, col);
    if (!p || n < 0 || (size_t)n >= cap ||
        memchr(p, '\0', (size_t)n) != NULL ||
        !zutf8_validate_n((const char *)p, (size_t)n))
        LOG_FAIL("znam", "invalid stored text or insufficient capacity (column %d)", col);
    memcpy(dest, p, (size_t)n);
    dest[n] = '\0';
    return true;
}

static bool znam_read_integer(sqlite3_stmt *s, int col, int64_t min,
                              int64_t max, int64_t *out)
{
    if (sqlite3_column_type(s, col) != SQLITE_INTEGER)
        LOG_FAIL("znam", "invalid stored integer type (column %d)", col);
    int64_t n = sqlite3_column_int64(s, col);
    if (n < min || n > max)
        LOG_FAIL("znam", "invalid stored integer (column %d)", col);
    *out = n;
    return true;
}

static bool read_znam_blob(sqlite3_stmt *s, int col, void *dest,
                           int expected_len, const char *table,
                           const char *column)
{
    int got = sqlite3_column_bytes(s, col);
    const void *blob = sqlite3_column_blob(s, col);
    if (!blob || got != expected_len)
        LOG_FAIL("znam",
                 "%s.%s blob length mismatch: got=%d expected=%d",
                 table, column, got, expected_len);

    AR_READ_BLOB(s, col, dest, expected_len);
    return true;
}

static void znam_entry_after_save(void *record, void *ctx)
{
    const struct znam_entry *entry = record;

    (void)ctx;
    if (!entry || !znam_projection_event_log())
        return;

    /* Projection event emit. Always emit REGISTER — the projection uses
     * INSERT OR REPLACE so re-registers are idempotent and the primary-target
     * fields stay in sync without a separate UPDATE. */
    if (!znam_projection_emit_register(
            entry->name, entry->owner_address, entry->target_type,
            entry->target_value, entry->reg_txid, entry->reg_height,
            (uint32_t)(clock_now_wall_ms() / 1000), entry->expiry_height)) {
        fprintf(stderr,  // obs-ok:znam-projection-emit
                "znam projection emit failed for register\n");
    }
}

static void znam_text_after_save(void *record, void *ctx)
{
    const struct znam_text_record *rec = record;
    static const uint8_t zero_txid[32] = {0};

    (void)ctx;
    if (!rec || !znam_projection_event_log())
        return;

    /* update_txid unknown at this layer; the legacy caller didn't track it,
     * so pass zeros — consumers tolerate it because it only bumps
     * last_update_txid for audit. */
    if (!znam_projection_emit_update_text(rec->name, rec->key,
                                          rec->value, zero_txid)) {
        fprintf(stderr,  // obs-ok:znam-projection-emit
                "znam projection emit failed for text update\n");
    }
}

static void znam_addr_after_save(void *record, void *ctx)
{
    const struct znam_addr_record *rec = record;
    static const uint8_t zero_txid[32] = {0};

    (void)ctx;
    if (!rec || !znam_projection_event_log())
        return;

    if (!znam_projection_emit_update_addr(rec->name, rec->coin_type,
                                          rec->address, zero_txid)) {
        fprintf(stderr,  // obs-ok:znam-projection-emit
                "znam projection emit failed for addr update\n");
    }
}

struct ar_callbacks *db_znam_entry_callbacks(void)
{
    static struct ar_callbacks cbs = {
        .after_save = {znam_entry_after_save},
        .n_after_save = 1,
    };
    return &cbs;
}

struct ar_callbacks *db_znam_text_callbacks(void)
{
    static struct ar_callbacks cbs = {
        .after_save = {znam_text_after_save},
        .n_after_save = 1,
    };
    return &cbs;
}

struct ar_callbacks *db_znam_addr_callbacks(void)
{
    static struct ar_callbacks cbs = {
        .after_save = {znam_addr_after_save},
        .n_after_save = 1,
    };
    return &cbs;
}

bool db_znam_entry_validate(const struct znam_entry *entry,
                            struct ar_errors *errors)
{
    ar_errors_clear(errors);
    if (!entry) {
        ar_errors_add(errors, "entry", "is NULL");
        return false;
    }

    static const uint8_t zero32[32] = {0};

    validates_custom(errors,
        memchr(entry->name, '\0', sizeof(entry->name)) &&
        znam_validate_name(entry->name),
        "name", "is not a valid ZNAM name");
    validates_custom(errors,
        entry->owner_address[0] != '\0' &&
        strnlen(entry->owner_address, sizeof(entry->owner_address)) <
            sizeof(entry->owner_address),
        "owner_address", "is empty or exceeds owner capacity");
    validates_range(errors, entry, target_type,
                    ZNAM_TYPE_ONION, ZNAM_TYPE_CONTENT);
    validates_custom(errors,
        entry->target_value[0] != '\0' &&
        strnlen(entry->target_value, ZNAM_VALUE_MAX + 1) <= ZNAM_VALUE_MAX,
        "target_value", "is empty or exceeds ZNAM_VALUE_MAX");
    validates_custom(errors,
        memcmp(entry->reg_txid, zero32, 32) != 0,
        "reg_txid", "can't be all zero");
    validates_non_negative(errors, entry, reg_height);
    validates_non_negative(errors, entry, expiry_height);
    validates_custom(errors,
        entry->expiry_height == 0 || entry->expiry_height >= entry->reg_height,
        "expiry_height", "precedes registration");

    return !ar_errors_any(errors);
}

bool db_znam_text_validate(const struct znam_text_record *rec,
                           struct ar_errors *errors)
{
    ar_errors_clear(errors);
    if (!rec) {
        ar_errors_add(errors, "rec", "is NULL");
        return false;
    }

    validates_custom(errors,
        memchr(rec->name, '\0', sizeof(rec->name)) &&
        znam_validate_name(rec->name),
        "name", "is not a valid ZNAM name");
    validates_custom(errors, rec->key[0] != '\0', "key", "can't be blank");
    validates_custom(errors,
        strnlen(rec->key, ZNAM_TEXT_KEY_MAX + 1) <= ZNAM_TEXT_KEY_MAX,
        "key", "exceeds ZNAM_TEXT_KEY_MAX");
    /* value may be empty (deletion via empty string) */
    validates_custom(errors,
        strnlen(rec->value, ZNAM_TEXT_VAL_MAX + 1) <= ZNAM_TEXT_VAL_MAX,
        "value", "exceeds ZNAM_TEXT_VAL_MAX");

    return !ar_errors_any(errors);
}

bool db_znam_addr_validate(const struct znam_addr_record *rec,
                           struct ar_errors *errors)
{
    ar_errors_clear(errors);
    if (!rec) {
        ar_errors_add(errors, "rec", "is NULL");
        return false;
    }

    validates_custom(errors,
        memchr(rec->name, '\0', sizeof(rec->name)) &&
        znam_validate_name(rec->name),
        "name", "is not a valid ZNAM name");
    validates_range(errors, rec, coin_type,
                    ZNAM_TYPE_ONION, ZNAM_TYPE_CONTENT);
    validates_custom(errors, rec->address[0] != '\0', "address", "can't be blank");
    validates_custom(errors,
        strnlen(rec->address, ZNAM_VALUE_MAX + 1) <= ZNAM_VALUE_MAX,
        "address", "exceeds ZNAM_VALUE_MAX");

    return !ar_errors_any(errors);
}

bool db_znam_save(struct node_db *ndb, const struct znam_entry *entry)
{
    if (!ndb || !ndb->open) LOG_FAIL("znam", "db_znam_save: db not open");
    if (!entry) LOG_FAIL("znam", "db_znam_save: entry is NULL");

    struct ar_callbacks *cbs = db_znam_entry_callbacks();
    sqlite3_stmt *s = NULL;
    AR_BEGIN_SAVE(cbs, "znam_entry", entry, db_znam_entry_validate);
    AR_PREPARE_BOOL(ndb, s,
        "INSERT OR REPLACE INTO znam_names"
        "(name,owner_address,target_type,target_value,"
        "reg_txid,reg_height,last_update_txid,expiry_height)"
        " VALUES(?,?,?,?,?,?,?,?)");
    bool ok = AR_BIND_TEXT(s, 1, entry->name) == SQLITE_OK &&
        AR_BIND_TEXT(s, 2, entry->owner_address) == SQLITE_OK &&
        AR_BIND_INT(s, 3, entry->target_type) == SQLITE_OK &&
        AR_BIND_TEXT(s, 4, entry->target_value) == SQLITE_OK &&
        AR_BIND_BLOB(s, 5, entry->reg_txid, 32) == SQLITE_OK &&
        AR_BIND_INT(s, 6, entry->reg_height) == SQLITE_OK &&
        AR_BIND_BLOB(s, 7, entry->last_update_txid, 32) == SQLITE_OK &&
        AR_BIND_INT(s, 8, entry->expiry_height) == SQLITE_OK;
    if (ok) AR_FINALIZE_STEP_DONE(s, ok);
    else {
        AR_FINALIZE(s);
        LOG_FAIL("znam", "save: parameter binding failed");
    }
    AR_FINISH_SAVE(cbs, entry, ok);
}

static bool znam_entry_numbers(sqlite3_stmt *s, struct znam_entry *out)
{
    int64_t type, reg, expiry;
    if (!znam_read_integer(s, 2, ZNAM_TYPE_ONION, ZNAM_TYPE_CONTENT, &type) ||
        !znam_read_integer(s, 5, 0, INT32_MAX, &reg) ||
        !znam_read_integer(s, 7, 0, INT32_MAX, &expiry))
        return false;
    if (expiry != 0 && expiry < reg)
        LOG_FAIL("znam", "stored expiry precedes registration");
    out->target_type = (uint8_t)type;
    out->reg_height = (int32_t)reg;
    out->expiry_height = (int32_t)expiry;
    return true;
}

static bool row_to_znam(sqlite3_stmt *s, void *record)
{
    struct znam_entry *out = record;
    memset(out, 0, sizeof(*out));
    if (!znam_copy_text(s, 0, out->name, sizeof(out->name)) ||
        !znam_copy_text(s, 1, out->owner_address, sizeof(out->owner_address)) ||
        !znam_copy_text(s, 3, out->target_value, sizeof(out->target_value)))
        return false;
    if (!znam_validate_name(out->name) || !out->owner_address[0] ||
        !out->target_value[0])
        LOG_FAIL("znam", "invalid stored name, owner or target");
    return znam_entry_numbers(s, out) &&
        read_znam_blob(s, 4, out->reg_txid, 32, "znam_names", "reg_txid") &&
        read_znam_blob(s, 6, out->last_update_txid, 32, "znam_names", "last_update_txid");
}

static bool znam_row_is_tombstone(sqlite3_stmt *s)
{
    return sqlite3_column_type(s, 2) == SQLITE_INTEGER &&
           sqlite3_column_int64(s, 2) == 0 &&
           sqlite3_column_type(s, 3) == SQLITE_TEXT &&
           sqlite3_column_bytes(s, 3) == 0;
}

enum db_znam_read_result db_znam_find_read(struct node_db *ndb,
                                           const char *name,
                                           struct znam_entry *out)
{
    if (!ndb || !ndb->open || !name || !out)
        return DB_ZNAM_READ_ERROR;

    sqlite3_stmt *s = NULL;
    if (sqlite3_prepare_v2(ndb->db,
            "SELECT name,owner_address,target_type,target_value,"
            "reg_txid,reg_height,last_update_txid,expiry_height"
            " FROM znam_names WHERE name=?", -1, &s, NULL) != SQLITE_OK || !s)
        return DB_ZNAM_READ_ERROR;
    if (AR_BIND_TEXT(s, 1, name) != SQLITE_OK) {
        AR_FINALIZE(s);
        return DB_ZNAM_READ_ERROR;
    }

    int rc = AR_STEP_ROW_READONLY(s);
    enum db_znam_read_result result = DB_ZNAM_READ_ERROR;
    if (rc == SQLITE_DONE)
        result = DB_ZNAM_READ_MISSING;
    else if (rc == SQLITE_ROW && znam_row_is_tombstone(s))
        result = DB_ZNAM_READ_REVOKED;
    else if (rc == SQLITE_ROW) {
        struct znam_entry entry;
        result = row_to_znam(s, &entry) ? DB_ZNAM_READ_OK : DB_ZNAM_READ_CORRUPT;
        if (result == DB_ZNAM_READ_OK) *out = entry;
    }
    AR_FINALIZE(s);
    return result;
}

bool db_znam_find(struct node_db *ndb, const char *name,
                  struct znam_entry *out)
{
    return db_znam_find_read(ndb, name, out) == DB_ZNAM_READ_OK;
}

int db_znam_find_by_reg_txid(struct node_db *ndb, const uint8_t reg_txid[32],
                            struct znam_entry *out)
{
    sqlite3_stmt *s = NULL;
    int rc;

    if (!ndb || !ndb->open || !reg_txid || !out)
        LOG_RETURN(-1, "znam", "db_znam_find_by_reg_txid: invalid input");
    if (sqlite3_prepare_v2(
            ndb->db,
            "SELECT name,owner_address,target_type,target_value,"
            "reg_txid,reg_height,last_update_txid,expiry_height"
            " FROM znam_names WHERE reg_txid=? LIMIT 1",
            -1, &s, NULL) != SQLITE_OK || !s)
        LOG_RETURN(-1, "znam", "db_znam_find_by_reg_txid: prepare failed: %s",
                   sqlite3_errmsg(ndb->db));
    if (AR_BIND_BLOB(s, 1, reg_txid, 32) != SQLITE_OK) {
        AR_FINALIZE(s);
        LOG_RETURN(-1, "znam", "db_znam_find_by_reg_txid: bind failed");
    }
    rc = AR_STEP_ROW_READONLY(s);
    if (rc == SQLITE_ROW) {
        bool ok = row_to_znam(s, out);
        AR_FINALIZE(s);
        return ok ? 1 : -1;
    }
    AR_FINALIZE(s);
    if (rc == SQLITE_DONE)
        return 0;
    LOG_RETURN(-1, "znam", "db_znam_find_by_reg_txid: step failed: %s",
               sqlite3_errmsg(ndb->db));
}

bool db_znam_count(struct node_db *ndb, size_t *count_out)
{
    sqlite3_stmt *s = NULL;
    int rc;

    if (count_out)
        *count_out = 0;
    if (!ndb || !ndb->open || !count_out)
        LOG_FAIL("znam", "db_znam_count: invalid input");
    if (sqlite3_prepare_v2(ndb->db, "SELECT COUNT(*) FROM znam_names", -1,
                           &s, NULL) != SQLITE_OK || !s)
        LOG_FAIL("znam", "db_znam_count: prepare failed: %s",
                 sqlite3_errmsg(ndb->db));
    rc = AR_STEP_ROW_READONLY(s);
    if (rc != SQLITE_ROW || sqlite3_column_int64(s, 0) < 0) {
        AR_FINALIZE(s);
        LOG_FAIL("znam", "db_znam_count: step failed: %s",
                 sqlite3_errmsg(ndb->db));
    }
    *count_out = (size_t)sqlite3_column_int64(s, 0);
    AR_FINALIZE(s);
    return true;
}

static bool znam_list_bind(sqlite3_stmt *s, const char *name, size_t max)
{
    if ((name && AR_BIND_TEXT(s, 1, name) != SQLITE_OK) ||
        AR_BIND_INT(s, sqlite3_bind_parameter_count(s), (int)max) != SQLITE_OK)
        LOG_FAIL("znam", "list: parameter binding failed");
    return true;
}

/* Every query passed here has a LIMIT, bound after its optional owner/name.
 * Malformed rows are skipped. A failed step invalidates the entire answer,
 * including any prefix already written; consume only nonnegative counts. */
static int znam_query_list(struct node_db *ndb, const char *sql,
                           const char *name, void *out, size_t max,
                           size_t stride, bool (*read_row)(sqlite3_stmt *, void *))
{
    if (!ndb || !ndb->open || max > (size_t)INT_MAX || (!out && max > 0))
        LOG_RETURN(-1, "znam", "list: invalid database, output or capacity");
    if (max == 0) return 0;
    sqlite3_stmt *s = NULL;
    AR_PREPARE_RET(ndb, s, sql, -1);
    if (!znam_list_bind(s, name, max)) {
        AR_FINALIZE(s);
        return -1;
    }
    int count = 0, rc;
    while ((rc = AR_STEP_ROW_READONLY(s)) == SQLITE_ROW) {
        if ((size_t)count >= max) {
            AR_FINALIZE(s);
            LOG_RETURN(-1, "znam", "list: invalid stored row");
        }
        if (!read_row(s, (unsigned char *)out + (size_t)count * stride))
            continue;
        count++;
    }
    AR_FINALIZE(s);
    if (rc != SQLITE_DONE)
        LOG_RETURN(-1, "znam", "list: step failed rc=%d: %s", rc, sqlite3_errmsg(ndb->db));
    return count;
}

int db_znam_list(struct node_db *ndb, struct znam_entry *out, size_t max)
{
    return znam_query_list(ndb,
        "SELECT name,owner_address,target_type,target_value,"
        "reg_txid,reg_height,last_update_txid,expiry_height"
        " FROM znam_names ORDER BY reg_height DESC LIMIT ?",
        NULL, out, max, sizeof(*out), row_to_znam);
}

int db_znam_list_by_owner(struct node_db *ndb, const char *owner,
                          struct znam_entry *out, size_t max)
{
    if (!owner) LOG_RETURN(-1, "znam", "list by owner: owner is NULL");
    return znam_query_list(ndb,
        "SELECT name,owner_address,target_type,target_value,"
        "reg_txid,reg_height,last_update_txid,expiry_height"
        " FROM znam_names WHERE owner_address=? ORDER BY name LIMIT ?",
        owner, out, max, sizeof(*out), row_to_znam);
}

/* ── Wallet-wide sweep ─────────────────────────────────────────────────
 *
 * znam_names.owner_address is the Base58Check address TEXT an on-chain
 * REGISTER named, while the wallet stores 20-byte hash160 keys — so unlike
 * the ZSLP ledger there is no blob to join on and the wallet's addresses
 * have to be rendered into that text form first. Rendering is one-way and
 * cheap (a keypool is hundreds of entries, and each owner lookup rides the
 * idx_znam_owner index), so the sweep encodes once and then asks the
 * registry per owner rather than materializing the whole registry. */

/* Upper bound on wallet addresses folded by one sweep. A keypool is two
 * orders of magnitude below this; the cap exists so a pathological wallet
 * bounds the scratch allocation instead of the allocation bounding the
 * node. */
#define ZNAM_WALLET_ADDRESS_MAX 4096

typedef char znam_address_text[64]; /* matches znam_entry.owner_address */

/* Base58Check-encode a wallet pubkey hash as this chain's P2PKH address.
 * False when chain params are not selected yet (a pre-boot caller) or the
 * encoding does not fit — either way the sweep fails closed. */
static bool znam_encode_wallet_p2pkh(const uint8_t hash160[20],
                                     znam_address_text out)
{
    const struct chain_params *cp = chain_params_get();
    if (!cp)
        LOG_FAIL("znam", "wallet sweep: chain params not selected");

    size_t pk_len = 0;
    size_t sc_len = 0;
    const unsigned char *pk_pfx =
        chain_params_base58_prefix(cp, B58_PUBKEY_ADDRESS, &pk_len);
    const unsigned char *sc_pfx =
        chain_params_base58_prefix(cp, B58_SCRIPT_ADDRESS, &sc_len);

    struct tx_destination dest;
    memset(&dest, 0, sizeof(dest));
    dest.type = DEST_KEY_ID;
    memcpy(dest.id.key.id.data, hash160, 20);
    if (!encode_destination(&dest, pk_pfx, pk_len, sc_pfx, sc_len,
                            out, sizeof(znam_address_text)))
        LOG_FAIL("znam", "wallet sweep: address encoding overflowed");
    return true;
}

/* Append `addr` unless it is already present. The registry keys a name on
 * exactly one owner, so a duplicate address would list the same name twice
 * (a wallet that imported its own key as watch-only is the ordinary way to
 * get one). */
static bool znam_addr_append_unique(znam_address_text *list, int *count,
                                    int cap, const char *addr)
{
    if (!addr || !addr[0]) LOG_FAIL("znam", "wallet sweep: empty address");
    size_t len = strnlen(addr, sizeof(znam_address_text));
    if (len >= sizeof(znam_address_text))
        LOG_FAIL("znam", "wallet sweep: address exceeds capacity");
    for (int i = 0; i < *count; i++) {
        if (strcmp(list[i], addr) == 0)
            return true;
    }
    if (*count >= cap) LOG_FAIL("znam", "wallet sweep: address limit exceeded");
    memcpy(list[*count], addr, len + 1);
    (*count)++;
    return true;
}

/* Every transparent address this wallet could own a name at: wallet_keys'
 * hashes encoded as P2PKH, plus wallet_watch_only's stored address text
 * verbatim (a watch-only entry may be a P2SH whose hash is a script hash,
 * so re-encoding it as P2PKH would invent an address the wallet does not
 * have). Returns how many were written. */
static bool znam_wallet_address_row(sqlite3_stmt *s, bool keys,
                                    znam_address_text addr)
{
    if (!keys) return znam_copy_text(s, 0, addr, sizeof(znam_address_text));
    uint8_t hash160[20];
    return read_znam_blob(s, 0, hash160, 20, "wallet_keys", "pubkey_hash") &&
        znam_encode_wallet_p2pkh(hash160, addr);
}

static bool znam_wallet_address_rows(struct node_db *ndb, const char *sql,
                                     bool keys, znam_address_text *out,
                                     int *count, int max)
{
    sqlite3_stmt *s = NULL;
    AR_PREPARE_BOOL(ndb, s, sql);
    int rc, rows = 0;
    while ((rc = AR_STEP_ROW_READONLY(s)) == SQLITE_ROW) {
        znam_address_text addr;
        if (++rows > max || !znam_wallet_address_row(s, keys, addr) ||
            !znam_addr_append_unique(out, count, max, addr)) {
            AR_FINALIZE(s);
            LOG_FAIL("znam", "wallet sweep: invalid row or address limit exceeded");
        }
    }
    AR_FINALIZE(s);
    if (rc != SQLITE_DONE)
        LOG_FAIL("znam", "wallet sweep: step failed rc=%d: %s", rc, sqlite3_errmsg(ndb->db));
    return true;
}

static int znam_wallet_addresses(struct node_db *ndb, znam_address_text *out,
                                 int max)
{
    int count = 0;
    if (!znam_wallet_address_rows(ndb, "SELECT pubkey_hash FROM wallet_keys",
                                  true, out, &count, max) ||
        !znam_wallet_address_rows(ndb, "SELECT address FROM wallet_watch_only",
                                  false, out, &count, max))
        return -1;
    return count;
}

int db_znam_list_wallet_owned(struct node_db *ndb, struct znam_entry *out,
                              size_t max)
{
    if (!ndb || !ndb->open || max > (size_t)INT_MAX || (!out && max > 0))
        LOG_RETURN(-1, "znam", "db_znam_list_wallet_owned: invalid input");
    if (max == 0) return 0;

    znam_address_text *addrs =
        zcl_malloc(sizeof(znam_address_text) * ZNAM_WALLET_ADDRESS_MAX,
                   "znam_wallet_addresses");
    if (!addrs)
        LOG_RETURN(-1, "znam",
                   "db_znam_list_wallet_owned: address buffer alloc failed "
                   "(%d entries)", ZNAM_WALLET_ADDRESS_MAX);

    int num_addrs = znam_wallet_addresses(ndb, addrs, ZNAM_WALLET_ADDRESS_MAX);

    int count = num_addrs < 0 ? -1 : 0;
    for (int i = 0; i < num_addrs && (size_t)count < max; i++) {
        int got = db_znam_list_by_owner(ndb, addrs[i], &out[count], max - (size_t)count);
        if (got < 0) {
            count = -1;
            break;
        }
        count += got;
    }

    free(addrs);
    return count;
}

int db_znam_wallet_address_count(struct node_db *ndb)
{
    if (!ndb || !ndb->open) LOG_RETURN(-1, "znam", "wallet address count: db not open");

    znam_address_text *addrs =
        zcl_malloc(sizeof(znam_address_text) * ZNAM_WALLET_ADDRESS_MAX,
                   "znam_wallet_addresses");
    if (!addrs)
        LOG_RETURN(-1, "znam",
                   "db_znam_wallet_address_count: alloc failed (%d entries)",
                   ZNAM_WALLET_ADDRESS_MAX);
    int n = znam_wallet_addresses(ndb, addrs, ZNAM_WALLET_ADDRESS_MAX);
    free(addrs);
    return n;
}

bool db_znam_text_save(struct node_db *ndb, const char *name,
                       const char *key, const char *value)
{
    if (!ndb || !ndb->open) LOG_FAIL("znam", "db_znam_text_save: db not open");
    if (!name || !key) LOG_FAIL("znam", "db_znam_text_save: name/key NULL");
    if (strnlen(name, ZNAM_NAME_MAX + 1) > ZNAM_NAME_MAX)
        LOG_FAIL("znam", "db_znam_text_save: name exceeds ZNAM_NAME_MAX");
    if (strnlen(key, ZNAM_TEXT_KEY_MAX + 1) > ZNAM_TEXT_KEY_MAX)
        LOG_FAIL("znam", "db_znam_text_save: key exceeds ZNAM_TEXT_KEY_MAX");
    if (value && strnlen(value, ZNAM_TEXT_VAL_MAX + 1) > ZNAM_TEXT_VAL_MAX)
        LOG_FAIL("znam", "db_znam_text_save: value exceeds ZNAM_TEXT_VAL_MAX");

    struct znam_text_record rec;
    memset(&rec, 0, sizeof(rec));
    snprintf(rec.name, sizeof(rec.name), "%s", name);
    snprintf(rec.key, sizeof(rec.key), "%s", key);
    if (value) snprintf(rec.value, sizeof(rec.value), "%s", value);

    struct ar_callbacks *cbs = db_znam_text_callbacks();
    sqlite3_stmt *s = NULL;
    AR_BEGIN_SAVE(cbs, "znam_text", &rec, db_znam_text_validate);
    AR_PREPARE_BOOL(ndb, s,
        "INSERT OR REPLACE INTO znam_text_records(name,key,value)"
        " VALUES(?,?,?)");
    bool ok = AR_BIND_TEXT(s, 1, rec.name) == SQLITE_OK &&
        AR_BIND_TEXT(s, 2, rec.key) == SQLITE_OK &&
        AR_BIND_TEXT(s, 3, rec.value) == SQLITE_OK;
    if (ok) AR_FINALIZE_STEP_DONE(s, ok);
    else {
        AR_FINALIZE(s);
        LOG_FAIL("znam", "save: parameter binding failed");
    }
    AR_FINISH_SAVE(cbs, &rec, ok);
}

static int znam_record_bind(sqlite3_stmt *s, const char *name,
                            const char *key, int coin_type)
{
    int rc = AR_BIND_TEXT(s, 1, name);
    if (rc == SQLITE_OK)
        rc = coin_type < 0 ? AR_BIND_TEXT(s, 2, key)
                           : AR_BIND_INT(s, 2, coin_type);
    return rc;
}

static enum db_znam_read_result znam_record_step(sqlite3_stmt *s,
                                                 char *value_out, size_t max)
{
    int rc = AR_STEP_ROW_READONLY(s);
    if (rc == SQLITE_DONE) return DB_ZNAM_READ_MISSING;
    if (rc != SQLITE_ROW) return DB_ZNAM_READ_ERROR;
    return znam_copy_text(s, 0, value_out, max)
        ? DB_ZNAM_READ_OK : DB_ZNAM_READ_CORRUPT;
}

static enum db_znam_read_result znam_record_read(
    struct node_db *ndb, const char *sql, const char *name, const char *key,
    int coin_type, char *value_out, size_t max)
{
    if (!ndb || !ndb->open || !name || !value_out || max == 0 ||
        (coin_type < 0 && !key))
        return DB_ZNAM_READ_ERROR;

    sqlite3_stmt *s = NULL;
    if (sqlite3_prepare_v2(ndb->db, sql, -1, &s, NULL) != SQLITE_OK || !s)
        return DB_ZNAM_READ_ERROR;
    if (znam_record_bind(s, name, key, coin_type) != SQLITE_OK) {
        AR_FINALIZE(s);
        return DB_ZNAM_READ_ERROR;
    }
    enum db_znam_read_result result = znam_record_step(s, value_out, max);
    AR_FINALIZE(s);
    return result;
}

enum db_znam_read_result db_znam_text_read(struct node_db *ndb,
                                           const char *name, const char *key,
                                           char *value_out, size_t max)
{
    return znam_record_read(ndb,
        "SELECT value FROM znam_text_records WHERE name=? AND key=?",
        name, key, -1, value_out, max);
}

bool db_znam_text_get(struct node_db *ndb, const char *name,
                      const char *key, char *value_out, size_t max)
{
    return db_znam_text_read(ndb, name, key, value_out, max) == DB_ZNAM_READ_OK;
}

static bool row_to_znam_text(sqlite3_stmt *s, void *record)
{
    struct znam_text_record *out = record;
    memset(out, 0, sizeof(*out));
    if (!znam_copy_text(s, 0, out->name, sizeof(out->name)) ||
        !znam_copy_text(s, 1, out->key, sizeof(out->key)) ||
        !znam_copy_text(s, 2, out->value, sizeof(out->value)))
        return false;
    if (!znam_validate_name(out->name) || !out->key[0])
        LOG_FAIL("znam", "invalid stored text record name or key");
    return true;
}

int db_znam_text_list(struct node_db *ndb, const char *name,
                      struct znam_text_record *out, size_t max)
{
    if (!name) LOG_RETURN(-1, "znam", "text list: name is NULL");
    return znam_query_list(ndb,
        "SELECT name,key,value FROM znam_text_records"
        " WHERE name=? ORDER BY key LIMIT ?",
        name, out, max, sizeof(*out), row_to_znam_text);
}

int db_znam_text_count(struct node_db *ndb, const char *name)
{
    if (!ndb || !ndb->open)
        LOG_RETURN(-1, "znam", "db_znam_text_count: db not open");
    if (!name) LOG_RETURN(-1, "znam", "db_znam_text_count: name NULL");

    sqlite3_stmt *s = NULL;
    int64_t count = 0;
    AR_PREPARE_RET(ndb, s,
        "SELECT count(*) FROM znam_text_records WHERE name=?", -1);
    int step_rc = AR_BIND_TEXT(s, 1, name);
    if (step_rc == SQLITE_OK) step_rc = ZNAM_COUNT_STEP(s);
    if (step_rc != SQLITE_ROW) {
        AR_FINALIZE(s);
        LOG_RETURN(-1, "znam",
                   "db_znam_text_count: count bind or step failed rc=%d: %s",
                   step_rc, sqlite3_errmsg(ndb->db));
    }
    count = sqlite3_column_int64(s, 0);
    AR_FINALIZE(s);
    return count > INT_MAX ? INT_MAX : (int)count;
}

bool db_znam_addr_save(struct node_db *ndb, const char *name,
                       uint8_t coin_type, const char *address)
{
    if (!ndb || !ndb->open) LOG_FAIL("znam", "db_znam_addr_save: db not open");
    if (!name || !address)
        LOG_FAIL("znam", "db_znam_addr_save: name/address NULL");
    if (strnlen(name, ZNAM_NAME_MAX + 1) > ZNAM_NAME_MAX ||
        strnlen(address, ZNAM_VALUE_MAX + 1) > ZNAM_VALUE_MAX)
        LOG_FAIL("znam", "db_znam_addr_save: name/address exceeds maximum length");

    struct znam_addr_record rec;
    memset(&rec, 0, sizeof(rec));
    snprintf(rec.name, sizeof(rec.name), "%s", name);
    rec.coin_type = coin_type;
    snprintf(rec.address, sizeof(rec.address), "%s", address);

    struct ar_callbacks *cbs = db_znam_addr_callbacks();
    sqlite3_stmt *s = NULL;
    AR_BEGIN_SAVE(cbs, "znam_addr", &rec, db_znam_addr_validate);
    AR_PREPARE_BOOL(ndb, s,
        "INSERT OR REPLACE INTO znam_addr_records(name,coin_type,address)"
        " VALUES(?,?,?)");
    bool ok = AR_BIND_TEXT(s, 1, rec.name) == SQLITE_OK &&
        AR_BIND_INT(s, 2, rec.coin_type) == SQLITE_OK &&
        AR_BIND_TEXT(s, 3, rec.address) == SQLITE_OK;
    if (ok) AR_FINALIZE_STEP_DONE(s, ok);
    else {
        AR_FINALIZE(s);
        LOG_FAIL("znam", "save: parameter binding failed");
    }
    AR_FINISH_SAVE(cbs, &rec, ok);
}

enum db_znam_read_result db_znam_addr_read(struct node_db *ndb,
                                           const char *name, uint8_t coin_type,
                                           char *addr_out, size_t max)
{
    return znam_record_read(ndb,
        "SELECT address FROM znam_addr_records WHERE name=? AND coin_type=?",
        name, NULL, (int)coin_type, addr_out, max);
}

bool db_znam_addr_get(struct node_db *ndb, const char *name,
                      uint8_t coin_type, char *addr_out, size_t max)
{
    return db_znam_addr_read(ndb, name, coin_type, addr_out, max) ==
           DB_ZNAM_READ_OK;
}

static bool row_to_znam_addr(sqlite3_stmt *s, void *record)
{
    struct znam_addr_record *out = record;
    memset(out, 0, sizeof(*out));
    int64_t type;
    if (!znam_copy_text(s, 0, out->name, sizeof(out->name)) ||
        !znam_copy_text(s, 2, out->address, sizeof(out->address)) ||
        !znam_read_integer(s, 1, ZNAM_TYPE_ONION, ZNAM_TYPE_CONTENT, &type))
        return false;
    if (!znam_validate_name(out->name) || !out->address[0])
        LOG_FAIL("znam", "invalid stored address record name or address");
    out->coin_type = (uint8_t)type;
    return true;
}

int db_znam_addr_list(struct node_db *ndb, const char *name,
                      struct znam_addr_record *out, size_t max)
{
    if (!name) LOG_RETURN(-1, "znam", "addr list: name is NULL");
    return znam_query_list(ndb,
        "SELECT name,coin_type,address FROM znam_addr_records"
        " WHERE name=? ORDER BY coin_type LIMIT ?",
        name, out, max, sizeof(*out), row_to_znam_addr);
}

int db_znam_addr_count(struct node_db *ndb, const char *name)
{
    if (!ndb || !ndb->open)
        LOG_RETURN(-1, "znam", "db_znam_addr_count: db not open");
    if (!name) LOG_RETURN(-1, "znam", "db_znam_addr_count: name NULL");

    sqlite3_stmt *s = NULL;
    int64_t count = 0;
    AR_PREPARE_RET(ndb, s,
        "SELECT count(*) FROM znam_addr_records WHERE name=?", -1);
    int step_rc = AR_BIND_TEXT(s, 1, name);
    if (step_rc == SQLITE_OK) step_rc = ZNAM_COUNT_STEP(s);
    if (step_rc != SQLITE_ROW) {
        AR_FINALIZE(s);
        LOG_RETURN(-1, "znam",
                   "db_znam_addr_count: count bind or step failed rc=%d: %s",
                   step_rc, sqlite3_errmsg(ndb->db));
    }
    count = sqlite3_column_int64(s, 0);
    AR_FINALIZE(s);
    return count > INT_MAX ? INT_MAX : (int)count;
}
