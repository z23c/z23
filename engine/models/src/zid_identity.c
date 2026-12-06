/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * ActiveRecord model + resolve API for the sovereign-identity anchor
 * projection (zid_identities) — see models/zid_identity.h for field
 * semantics and the threading contract. Writes go through AR_ADHOC_SAVE;
 * reads through the AR_QUERY_* helpers. No raw sqlite3_step here. */

#include "models/zid_identity.h"

#include "config/runtime.h"
#include "encoding/utilstrencodings.h"
#include "json/json.h"
#include "util/log_macros.h"
#include "util/subsystem_snapshot.h"

#include <pthread.h>
#include <sqlite3.h>
#include <stdatomic.h>
#include <string.h>

#define ZID_IDENTITY_COLS \
    "master_pubkey,anchor_txid,anchor_height,status,successor_pubkey," \
    "source,name,owner_address,updated_height"

struct ar_callbacks *db_zid_identity_callbacks(void)
{
    static struct ar_callbacks callbacks;
    return &callbacks;
}

/* ── Validation ────────────────────────────────────────────────────── */

static bool zid_str_eq(const char *a, const char *b)
{
    return a && b && strcmp(a, b) == 0;
}

static bool zid_blob_is_zero(const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (p[i]) return false;
    return true;
}

bool db_zid_identity_validate(const struct zid_identity *r,
                              struct ar_errors *errors)
{
    ar_errors_clear(errors);
    if (!r) {
        ar_errors_add(errors, "row", "is NULL");
        return false;
    }

    if (!memchr(r->status, '\0', sizeof(r->status)) ||
        !memchr(r->source, '\0', sizeof(r->source)) ||
        !memchr(r->name, '\0', sizeof(r->name)) ||
        !memchr(r->owner_address, '\0', sizeof(r->owner_address))) {
        ar_errors_add(errors, "text fields", "must be NUL-terminated");
        return false;
    }

    const bool rotated = zid_str_eq(r->status, ZID_IDENTITY_STATUS_ROTATED);
    const bool status_known =
        rotated ||
        zid_str_eq(r->status, ZID_IDENTITY_STATUS_ACTIVE) ||
        zid_str_eq(r->status, ZID_IDENTITY_STATUS_REVOKED);
    validates_custom(errors, status_known, "status",
                     "must be active, rotated (key replaced), or revoked (no longer valid)");

    validates_custom(errors, r->has_successor == rotated, "successor_pubkey",
                     "must include a replacement key only when status is 'rotated'; otherwise remove it");
    validates_custom(errors,
                     !r->has_successor ||
                         !zid_blob_is_zero(r->successor_pubkey, 32),
                     "successor_pubkey", "is present but all-zero");

    const bool source_known =
        zid_str_eq(r->source, ZID_IDENTITY_SOURCE_ZNAM_TEXT) ||
        zid_str_eq(r->source, ZID_IDENTITY_SOURCE_ZID_OVERLAY);
    validates_custom(errors, source_known, "source",
                     "must be one of znam_text|zid_overlay");

    validates_non_negative(errors, r, anchor_height);
    validates_non_negative(errors, r, updated_height);

    return !ar_errors_any(errors);
}

/* ── Save ──────────────────────────────────────────────────────────── */

bool db_zid_identity_save(struct node_db *ndb, const struct zid_identity *row)
{
    if (!ndb || !ndb->open)
        LOG_FAIL("zid_identity", "db_zid_identity_save: db not open");
    if (!row)
        LOG_FAIL("zid_identity", "db_zid_identity_save: row is NULL");

    struct ar_callbacks *cbs = db_zid_identity_callbacks();
    sqlite3_stmt *s = NULL;
    AR_ADHOC_SAVE(ndb, s,
        "INSERT OR REPLACE INTO zid_identities(" ZID_IDENTITY_COLS ")"
        " VALUES(?,?,?,?,?,?,?,?,?)",
        cbs, "zid_identity", row, db_zid_identity_validate,
        int rc = SQLITE_OK;
        rc |= AR_BIND_BLOB(s, 1, row->master_pubkey, 32);
        rc |= AR_BIND_BLOB(s, 2, row->anchor_txid, 32);
        rc |= AR_BIND_INT(s, 3, row->anchor_height);
        rc |= AR_BIND_TEXT(s, 4, row->status);
        if (row->has_successor)
            rc |= AR_BIND_BLOB(s, 5, row->successor_pubkey, 32);
        else
            rc |= AR_BIND_NULL(s, 5);
        rc |= AR_BIND_TEXT(s, 6, row->source);
        if (row->name[0])
            rc |= AR_BIND_TEXT(s, 7, row->name);
        else
            rc |= AR_BIND_NULL(s, 7);
        if (row->owner_address[0])
            rc |= AR_BIND_TEXT(s, 8, row->owner_address);
        else
            rc |= AR_BIND_NULL(s, 8);
        rc |= AR_BIND_INT(s, 9, row->updated_height);
        if (rc != SQLITE_OK) {
            AR_FINALIZE(s);
            LOG_FAIL("zid_identity", "Could not bind save values (SQLite %d).", rc);
        });
}

/* ── Read API ──────────────────────────────────────────────────────── */

static bool zid_read_text(sqlite3_stmt *s, int col, char *out, size_t cap, bool nullable)
{
    int type = sqlite3_column_type(s, col);
    if (nullable && type == SQLITE_NULL) {
        out[0] = '\0';
        return true;
    }
    if (type != SQLITE_TEXT)
        return false;
    const char *text = AR_COL_TEXT(s, col);
    int bytes = AR_COL_BYTES(s, col);
    if (!text || (size_t)bytes >= cap || memchr(text, '\0', (size_t)bytes))
        return false;
    memcpy(out, text, (size_t)bytes + 1);
    return true;
}

static bool zid_read_blob(sqlite3_stmt *s, int col, uint8_t out[32])
{
    if (sqlite3_column_type(s, col) != SQLITE_BLOB)
        return false;
    const void *blob = sqlite3_column_blob(s, col);
    if (!blob || AR_COL_BYTES(s, col) != 32)
        return false;
    memcpy(out, blob, 32);
    return true;
}

static bool zid_row_from_stmt(sqlite3_stmt *s, struct zid_identity *out)
{
    memset(out, 0, sizeof(*out));
    if (sqlite3_column_type(s, 2) != SQLITE_INTEGER ||
        sqlite3_column_type(s, 8) != SQLITE_INTEGER)
        LOG_FAIL("zid_identity", "Invalid stored height type.");
    int64_t anchor_height = AR_COL_INT(s, 2);
    int64_t updated_height = AR_COL_INT(s, 8);
    if (!zid_read_text(s, 3, out->status, sizeof(out->status), false) ||
        !zid_read_text(s, 5, out->source, sizeof(out->source), false) ||
        !zid_read_text(s, 6, out->name, sizeof(out->name), true) ||
        !zid_read_text(s, 7, out->owner_address, sizeof(out->owner_address), true) ||
        anchor_height < 0 || anchor_height > INT32_MAX ||
        updated_height < 0 || updated_height > INT32_MAX ||
        !zid_read_blob(s, 0, out->master_pubkey) ||
        !zid_read_blob(s, 1, out->anchor_txid))
        LOG_FAIL("zid_identity", "Invalid stored zid identity row.");
    out->has_successor = sqlite3_column_type(s, 4) != SQLITE_NULL;
    if (out->has_successor && !zid_read_blob(s, 4, out->successor_pubkey))
        LOG_FAIL("zid_identity", "Invalid stored zid identity row.");
    out->anchor_height = (int32_t)anchor_height;
    out->updated_height = (int32_t)updated_height;
    return true;
}

bool db_zid_identity_find(struct node_db *ndb, const uint8_t pubkey[32],
                          struct zid_identity *out)
{
    if (!ndb || !ndb->open)
        LOG_FAIL("zid_identity", "db_zid_identity_find: db not open");
    if (!pubkey || !out)
        LOG_FAIL("zid_identity",
                 "db_zid_identity_find: null arg (pubkey=%p out=%p)",
                 (const void *)pubkey, (void *)out);

    sqlite3_stmt *s = NULL;
    AR_QUERY_ONE_BOOL(ndb, s,
        "SELECT " ZID_IDENTITY_COLS " FROM zid_identities"
        " WHERE master_pubkey=?",
        AR_BIND_BLOB(s, 1, pubkey, 32),
        if (!zid_row_from_stmt(s, out)) { AR_FINALIZE(s); return false; });
}

bool db_zid_identity_find_by_name(struct node_db *ndb, const char *name,
                                  struct zid_identity *out)
{
    if (!ndb || !ndb->open)
        LOG_FAIL("zid_identity", "Cannot look up this identity by name. Open the identity database and try again.");
    if (!name || !name[0] || !out)
        LOG_FAIL("zid_identity",
                 "Cannot look up this identity. Provide a nonempty name and an output record (out=%p).",
                 (void *)out);

    sqlite3_stmt *s = NULL;
    AR_QUERY_ONE_BOOL(ndb, s,
        "SELECT " ZID_IDENTITY_COLS " FROM zid_identities"
        " WHERE name=? ORDER BY anchor_height DESC, master_pubkey ASC"
        " LIMIT 1",
        AR_BIND_TEXT(s, 1, name),
        if (!zid_row_from_stmt(s, out)) { AR_FINALIZE(s); return false; });
}

int db_zid_identity_list(struct node_db *ndb, struct zid_identity *out,
                         int max, int offset)
{
    if (!ndb || !ndb->open)
        LOG_RETURN(0, "zid_identity", "db_zid_identity_list: db not open");
    if (!out)
        LOG_RETURN(0, "zid_identity", "db_zid_identity_list: out is NULL");
    if (max <= 0 || offset < 0)
        LOG_RETURN(0, "zid_identity",
                   "db_zid_identity_list: bad page (max=%d offset=%d)",
                   max, offset);

    sqlite3_stmt *s = NULL;
    AR_QUERY_LIST(ndb, s,
        "SELECT " ZID_IDENTITY_COLS " FROM zid_identities"
        " ORDER BY anchor_height DESC, master_pubkey ASC"
        " LIMIT ? OFFSET ?",
        out, (size_t)max,
        AR_BIND_INT(s, 1, max);
        AR_BIND_INT(s, 2, offset),
        if (!zid_row_from_stmt(s, &out[count])) continue);
}

int64_t db_zid_identity_count(struct node_db *ndb)
{
    if (!ndb || !ndb->open) return 0;
    sqlite3_stmt *s = NULL;
    AR_QUERY_INT64_BOUND(ndb, s, "SELECT COUNT(*) FROM zid_identities",
                         (void)0);
}

int64_t db_zid_identity_count_by_status(struct node_db *ndb,
                                        const char *status)
{
    if (!ndb || !ndb->open || !status || !status[0]) return 0;
    sqlite3_stmt *s = NULL;
    AR_QUERY_INT64_BOUND(ndb, s,
        "SELECT COUNT(*) FROM zid_identities WHERE status=?",
        AR_BIND_TEXT(s, 1, status));
}

bool db_zid_identity_truncate(struct node_db *ndb)
{
    if (!ndb || !ndb->open)
        LOG_FAIL("zid_identity", "db_zid_identity_truncate: db not open");
    if (!node_db_exec(ndb, "DELETE FROM zid_identities"))
        LOG_FAIL("zid_identity", "db_zid_identity_truncate: DELETE failed");
    return true;
}

/* ── `z23 ops state --subsystem=zid_identities` ─────────────── */

static void zid_push_row(struct json_value *out, const struct zid_identity *r)
{
    char hex[65] = {0};
    HexStr(r->master_pubkey, 32, false, hex, sizeof(hex));
    json_push_kv_str(out, "master_pubkey", hex);
    HexStr(r->anchor_txid, 32, false, hex, sizeof(hex));
    json_push_kv_str(out, "anchor_txid", hex);
    json_push_kv_int(out, "anchor_height", r->anchor_height);
    json_push_kv_str(out, "status", r->status);
    if (r->has_successor) {
        HexStr(r->successor_pubkey, 32, false, hex, sizeof(hex));
        json_push_kv_str(out, "successor_pubkey", hex);
    }
    json_push_kv_str(out, "source", r->source);
    json_push_kv_str(out, "name", r->name);
    json_push_kv_str(out, "owner_address", r->owner_address);
    json_push_kv_int(out, "updated_height", r->updated_height);
}

/* ── The anchor-status change signal ───────────────────────────────
 *
 * See models/zid_identity.h for what this is for. The publish envelope is
 * the shared seqlock (util/subsystem_snapshot.h) so the three fields read
 * back coherently; the counter a poller actually watches is one atomic and
 * needs no bracket at all.
 *
 * The seqlock's parity is only coherent with ONE writer in flight. The block
 * fold is single-threaded, so that holds today — but it is enforced with a
 * lock here rather than assumed of every future caller. The lock is held for
 * two atomic stores and is never taken by a reader, so it cannot park the
 * fold and cannot be the thing a poller blocks behind. */
static pthread_mutex_t g_status_pub_lock = PTHREAD_MUTEX_INITIALIZER;
static struct zcl_snapshot_env g_status_env = ZCL_SNAPSHOT_ENV_INIT;

uint64_t zid_identity_status_generation(void)
{
    return atomic_load(&g_status_env.generation);
}

void zid_identity_note_status_change(int height)
{
    pthread_mutex_lock(&g_status_pub_lock);
    zcl_snapshot_publish_begin(&g_status_env);
    zcl_snapshot_publish_end(&g_status_env, (int64_t)height);
    pthread_mutex_unlock(&g_status_pub_lock);
}

void zid_identity_status_signal_read(struct zid_identity_status_signal *out)
{
    if (!out) {
        LOG_WARN("zid_identity", "status_signal_read: out is NULL");
        return;
    }
    memset(out, 0, sizeof(*out));
    out->last_height = -1;

    for (int i = 0; i < ZCL_SNAPSHOT_READ_MAX_RETRIES; i++) {
        uint64_t seq = 0;
        if (!zcl_snapshot_read_try(&g_status_env, &seq))
            continue;
        out->generation   = atomic_load(&g_status_env.generation);
        out->last_height  = atomic_load(&g_status_env.last_height);
        out->published_us = atomic_load(&g_status_env.published_us);
        if (zcl_snapshot_read_ok(&g_status_env, seq))
            return;
    }
    /* A writer kept intervening. The values just read may be torn, so they
     * are reported as the last-known snapshot and the fallback is counted —
     * never a spin, never an empty answer. */
    zcl_snapshot_note_torn(&g_status_env);
}

bool zid_identity_dump_state_json(struct json_value *out, const char *key)
{
    if (!out)
        LOG_FAIL("zid_identity", "dump_state_json: out is NULL");
    json_set_object(out);

    struct node_db *ndb = app_runtime_node_db();
    const bool db_open = ndb && ndb->open;
    json_push_kv_bool(out, "db_open", db_open);

    if (key && key[0]) {
        json_push_kv_str(out, "key", key);
        struct zid_identity row;
        memset(&row, 0, sizeof(row));
        bool found = false;
        if (db_open) {
            uint8_t pk[32];
            if (strlen(key) == 64 && IsHex(key) &&
                ParseHex(key, pk, sizeof(pk)) == 32)
                found = db_zid_identity_find(ndb, pk, &row);
            else
                found = db_zid_identity_find_by_name(ndb, key, &row);
        }
        json_push_kv_bool(out, "found", found);
        if (found) zid_push_row(out, &row);
        return true;
    }

    int64_t total = db_zid_identity_count(ndb);
    json_push_kv_int(out, "total_rows", total);
    json_push_kv_int(out, "active_rows",
                     db_zid_identity_count_by_status(
                         ndb, ZID_IDENTITY_STATUS_ACTIVE));
    json_push_kv_int(out, "rotated_rows",
                     db_zid_identity_count_by_status(
                         ndb, ZID_IDENTITY_STATUS_ROTATED));
    json_push_kv_int(out, "revoked_rows",
                     db_zid_identity_count_by_status(
                         ndb, ZID_IDENTITY_STATUS_REVOKED));
    return true;
}
