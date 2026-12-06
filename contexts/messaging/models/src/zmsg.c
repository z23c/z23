/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * ActiveRecord model: Zmsg (encrypted P2P messages)
 *
 * Wires callbacks, validation, and SQLite persistence for the
 * `zmsg_messages` table. The P2P serialization and in-memory delivery
 * cache live in core/modules/net/src/zmsg.c.
 *
 * Record type is `struct zmsg_message` from net/zmsg.h — reused
 * rather than duplicated so wire / runtime / at-rest representations
 * stay byte-aligned. */

#include "models/zmsg.h"
#include "util/ar_step_readonly.h"
#include "util/log_macros.h"
#include "crypto/sha3.h"
#include "platform/time_compat.h"

#include <sqlite3.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>

DEFINE_MODEL_CALLBACKS(zmsg)

#ifdef ZCL_TESTING
static int (*g_zmsg_count_step_fn)(void *) = NULL;
static int (*g_zmsg_window_step_fn)(void *) = NULL;
void db_zmsg_test_set_count_step(int (*step_fn)(void *stmt))
{
    g_zmsg_count_step_fn = step_fn;
}
void db_zmsg_test_set_window_step(int (*step_fn)(void *stmt))
{
    g_zmsg_window_step_fn = step_fn;
}
#define ZMSG_COUNT_STEP(stmt) \
    (g_zmsg_count_step_fn ? g_zmsg_count_step_fn(stmt) \
                          : AR_STEP_ROW_READONLY(stmt))
#else
#define ZMSG_COUNT_STEP(stmt) AR_STEP_ROW_READONLY(stmt)
#endif

#ifdef ZCL_TESTING
#define ZMSG_WINDOW_STEP(stmt) \
    (g_zmsg_window_step_fn ? g_zmsg_window_step_fn(stmt) \
                           : AR_STEP_ROW_READONLY(stmt))
#else
#define ZMSG_WINDOW_STEP(stmt) AR_STEP_ROW_READONLY(stmt)
#endif

static bool read_zmsg_blob(sqlite3_stmt *s, int col, void *dest,
                           int expected_len, const char *column)
{
    int got = sqlite3_column_bytes(s, col);
    const void *blob = sqlite3_column_blob(s, col);
    if (!blob || got != expected_len)
        LOG_FAIL("zmsg",
                 "zmsg_messages.%s blob length mismatch: got=%d expected=%d",
                 column, got, expected_len);

    AR_READ_BLOB(s, col, dest, expected_len);
    return true;
}

static bool read_zmsg_optional_blob(sqlite3_stmt *s, int col, void *dest,
                                    int expected_len, const char *column)
{
    if (sqlite3_column_type(s, col) == SQLITE_NULL) {
        memset(dest, 0, (size_t)expected_len);
        return true;
    }

    return read_zmsg_blob(s, col, dest, expected_len, column);
}

bool db_zmsg_validate(const struct zmsg_message *msg,
                      struct ar_errors *errors)
{
    ar_errors_clear(errors);
    if (!msg) {
        ar_errors_add(errors, "msg", "is missing; provide a message to save");
        return false;
    }

    static const uint8_t zero32[32] = {0};

    validates_custom(errors,
        memcmp(msg->msg_id, zero32, 32) != 0,
        "msg_id", "is missing; create a message ID before saving");
    validates_custom(errors, msg->sender[0] != '\0', "sender", "can't be blank");
    validates_custom(errors, msg->recipient[0] != '\0', "recipient", "can't be blank");
    validates_custom(errors, msg->body[0] != '\0', "body", "can't be blank");
    validates_inclusion_of(errors, msg, direction,
        ((int[]){ZMSG_INBOUND, ZMSG_OUTBOUND}), 2);
    validates_inclusion_of(errors, msg, channel,
        ((int[]){ZMSG_CHANNEL_ONCHAIN, ZMSG_CHANNEL_P2P}), 2);
    validates_non_negative(errors, msg, timestamp);
    validates_custom(errors,
        strnlen(msg->body, sizeof(msg->body)) < sizeof(msg->body),
        "body", "must be NUL terminated");
    validates_custom(errors,
        strnlen(msg->sender, sizeof(msg->sender)) < sizeof(msg->sender),
        "sender", "must be NUL terminated");
    validates_custom(errors,
        strnlen(msg->recipient, sizeof(msg->recipient)) < sizeof(msg->recipient),
        "recipient", "must be NUL terminated");

    return !ar_errors_any(errors);
}

bool db_zmsg_save(struct node_db *ndb, const struct zmsg_message *msg)
{
    if (!ndb || !ndb->open) LOG_FAIL("zmsg", "db_zmsg_save: db not open");
    if (!msg) LOG_FAIL("zmsg", "db_zmsg_save: msg is NULL");

    struct ar_callbacks *cbs = db_zmsg_callbacks();
    sqlite3_stmt *s = NULL;
    static const uint8_t zero[32] = {0};
    AR_BEGIN_SAVE(cbs, "zmsg", msg, db_zmsg_validate);
    AR_PREPARE_BOOL(ndb, s,
        "INSERT OR IGNORE INTO zmsg_messages"
        "(msg_id,direction,channel,sender,recipient,body,"
        "timestamp,txid,read)"
        " VALUES(?,?,?,?,?,?,?,?,?)");
    bool ok = AR_BIND_BLOB(s, 1, msg->msg_id, 32) == SQLITE_OK &&
        AR_BIND_INT(s, 2, msg->direction) == SQLITE_OK &&
        AR_BIND_INT(s, 3, msg->channel) == SQLITE_OK &&
        AR_BIND_TEXT(s, 4, msg->sender) == SQLITE_OK &&
        AR_BIND_TEXT(s, 5, msg->recipient) == SQLITE_OK &&
        AR_BIND_TEXT(s, 6, msg->body) == SQLITE_OK &&
        AR_BIND_INT(s, 7, msg->timestamp) == SQLITE_OK &&
        (memcmp(msg->txid, zero, 32) == 0
            ? AR_BIND_NULL(s, 8) : AR_BIND_BLOB(s, 8, msg->txid, 32)) == SQLITE_OK &&
        AR_BIND_INT(s, 9, msg->read ? 1 : 0) == SQLITE_OK;
    if (ok) AR_FINALIZE_STEP_DONE(s, ok);
    else {
        AR_FINALIZE(s);
        LOG_FAIL("zmsg", "db_zmsg_save: parameter binding failed");
    }
    AR_FINISH_SAVE(cbs, msg, ok);
}

static bool read_zmsg_text(sqlite3_stmt *s, int col, char *dest, size_t cap)
{
    const unsigned char *text = sqlite3_column_text(s, col);
    int n = sqlite3_column_bytes(s, col);
    if (!text || n < 0 || (size_t)n >= cap)
        LOG_FAIL("zmsg", "zmsg_messages text column %d has invalid length", col);
    if (memchr(text, '\0', (size_t)n))
        LOG_FAIL("zmsg", "zmsg_messages text column %d contains NUL", col);
    memcpy(dest, text, (size_t)n);
    dest[n] = '\0';
    return true;
}

static bool zmsg_read_enums(sqlite3_stmt *s, struct zmsg_message *out)
{
    if (sqlite3_column_type(s, 1) != SQLITE_INTEGER ||
        sqlite3_column_type(s, 2) != SQLITE_INTEGER)
        LOG_FAIL("zmsg", "zmsg_messages direction or channel is not an integer");
    int64_t direction = sqlite3_column_int64(s, 1);
    int64_t channel = sqlite3_column_int64(s, 2);
    if ((direction != ZMSG_INBOUND && direction != ZMSG_OUTBOUND) ||
        (channel != ZMSG_CHANNEL_ONCHAIN && channel != ZMSG_CHANNEL_P2P))
        LOG_FAIL("zmsg", "zmsg_messages direction or channel is invalid");
    out->direction = (int)direction;
    out->channel = (int)channel;
    return true;
}

static bool row_to_zmsg(sqlite3_stmt *s, struct zmsg_message *out)
{
    memset(out, 0, sizeof(*out));
    if (!read_zmsg_blob(s, 0, out->msg_id, 32, "msg_id"))
        LOG_FAIL("zmsg", "zmsg_messages.msg_id rejected");

    if (!zmsg_read_enums(s, out)) return false;

    if (!read_zmsg_text(s, 3, out->sender, sizeof(out->sender)) ||
        !read_zmsg_text(s, 4, out->recipient, sizeof(out->recipient)) ||
        !read_zmsg_text(s, 5, out->body, sizeof(out->body)))
        LOG_FAIL("zmsg", "zmsg_messages text rejected");

    out->timestamp = sqlite3_column_int64(s, 6);

    if (!read_zmsg_optional_blob(s, 7, out->txid, 32, "txid"))
        LOG_FAIL("zmsg", "zmsg_messages.txid rejected");

    out->read = sqlite3_column_int64(s, 8) != 0;
    return true;
}

int db_zmsg_list(struct node_db *ndb, struct zmsg_message *out,
                 size_t max, bool unread_only)
{
    if (!ndb || !ndb->open || !ndb->db) return -1;
    if (max > (size_t)INT_MAX)
        LOG_RETURN(-1, "zmsg", "db_zmsg_list: max exceeds INT_MAX");
    if (!out && max > 0)
        LOG_RETURN(-1, "zmsg", "db_zmsg_list: out is NULL");

    const char *sql = unread_only
        ? "SELECT msg_id,direction,channel,sender,recipient,body,"
          "timestamp,txid,read FROM zmsg_messages "
          "WHERE read=0 ORDER BY timestamp DESC LIMIT ?"
        : "SELECT msg_id,direction,channel,sender,recipient,body,"
          "timestamp,txid,read FROM zmsg_messages "
          "ORDER BY timestamp DESC LIMIT ?";

    sqlite3_stmt *s = NULL;
    AR_PREPARE_RET(ndb, s, sql, -1);
    int rc = sqlite3_bind_int(s, 1, (int)max);
    int count = 0;
    if (rc == SQLITE_OK) {
        while ((rc = AR_STEP_ROW_READONLY(s)) == SQLITE_ROW) {
            if (!row_to_zmsg(s, &out[count])) continue;
            count++;
        }
    }
    AR_FINALIZE(s);
    if (rc != SQLITE_DONE)
        LOG_RETURN(-1, "zmsg", "db_zmsg_list: SQLite read failed rc=%d", rc);
    return count;
}

int db_zmsg_count(struct node_db *ndb, bool unread_only)
{
    if (!ndb || !ndb->open)
        LOG_RETURN(-1, "zmsg", "db_zmsg_count: db not open");

    const char *sql = unread_only
        ? "SELECT count(*) FROM zmsg_messages WHERE read=0"
        : "SELECT count(*) FROM zmsg_messages";

    sqlite3_stmt *s = NULL;
    int64_t count = 0;
    AR_PREPARE_RET(ndb, s, sql, -1);
    if (ZMSG_COUNT_STEP(s) != SQLITE_ROW) {
        AR_FINALIZE(s);
        LOG_RETURN(-1, "zmsg", "db_zmsg_count: count step failed");
    }
    count = sqlite3_column_int64(s, 0);
    AR_FINALIZE(s);
    return count > INT_MAX ? INT_MAX : (int)count;
}

enum zmsg_window_arg_status {
    ZMSG_WINDOW_ARGS_OK = 0,
    ZMSG_WINDOW_ARGS_COUNTS_NULL,
    ZMSG_WINDOW_ARGS_DB_CLOSED,
    ZMSG_WINDOW_ARGS_BAD_MAX,
};

static void zmsg_window_zero_outputs(struct zmsg_message *out, size_t max,
                                     size_t *rows_out, int64_t *total_out)
{
    if (rows_out) *rows_out = 0;
    if (total_out) *total_out = 0;
    if (out && max <= SIZE_MAX / sizeof(*out))
        memset(out, 0, max * sizeof(*out));
}

static enum zmsg_window_arg_status
zmsg_window_check_args(struct node_db *ndb, const struct zmsg_message *out,
                       size_t max, const size_t *rows_out,
                       const int64_t *total_out)
{
    if (!rows_out || !total_out)
        return ZMSG_WINDOW_ARGS_COUNTS_NULL;
    if (!ndb || !ndb->open || !ndb->db)
        return ZMSG_WINDOW_ARGS_DB_CLOSED;
    if ((!out && max > 0) || max > (size_t)INT64_MAX ||
        max > SIZE_MAX / sizeof(*out))
        return ZMSG_WINDOW_ARGS_BAD_MAX;
    return ZMSG_WINDOW_ARGS_OK;
}

static int zmsg_window_bind_params(sqlite3_stmt *s, bool unread_only,
                                   size_t max)
{
    int rc = sqlite3_bind_int(s, 1, unread_only ? 1 : 0);
    if (rc == SQLITE_OK)
        rc = sqlite3_bind_int64(s, 2, (sqlite3_int64)max);
    return rc;
}

static int zmsg_window_step_rows(sqlite3_stmt *s, struct zmsg_message *out,
                                 size_t max, size_t *rows, int64_t *total,
                                 bool *have_total)
{
    int rc;
    while ((rc = ZMSG_WINDOW_STEP(s)) == SQLITE_ROW) {
        if (sqlite3_column_type(s, 9) != SQLITE_INTEGER ||
            sqlite3_column_int64(s, 9) < 0)
            return SQLITE_CORRUPT;
        int64_t row_total = sqlite3_column_int64(s, 9);
        if (*have_total && row_total != *total)
            return SQLITE_CORRUPT;
        *total = row_total;
        *have_total = true;
        if (sqlite3_column_int(s, 11) == 0)
            continue;
        if (*rows >= max || !row_to_zmsg(s, &out[*rows]))
            return *rows >= max ? SQLITE_TOOBIG : SQLITE_CORRUPT;
        (*rows)++;
    }
    return rc;
}

bool db_zmsg_inbox_window(struct node_db *ndb, struct zmsg_message *out,
                          size_t max, bool unread_only, size_t *rows_out,
                          int64_t *total_out)
{
    zmsg_window_zero_outputs(out, max, rows_out, total_out);
    enum zmsg_window_arg_status args =
        zmsg_window_check_args(ndb, out, max, rows_out, total_out);
    if (args == ZMSG_WINDOW_ARGS_COUNTS_NULL)
        LOG_FAIL("zmsg", "db_zmsg_inbox_window: output counts are NULL");
    if (args == ZMSG_WINDOW_ARGS_DB_CLOSED)
        LOG_FAIL("zmsg", "db_zmsg_inbox_window: db not open");
    if (args == ZMSG_WINDOW_ARGS_BAD_MAX)
        LOG_FAIL("zmsg", "db_zmsg_inbox_window: invalid output window max=%zu",
                 max);

    static const char sql[] =
        "WITH filtered AS MATERIALIZED ("
        " SELECT rowid AS zrowid,msg_id,direction,channel,sender,recipient,"
        " body,timestamp,txid,read FROM zmsg_messages"
        " WHERE (?1=0 OR read=0)),"
        " summary AS (SELECT count(*) AS total FROM filtered),"
        " windowed AS ("
        " SELECT msg_id,direction,channel,sender,recipient,body,timestamp,"
        " txid,read,row_number() OVER (ORDER BY timestamp DESC,zrowid DESC)"
        " AS rn FROM filtered ORDER BY timestamp DESC,zrowid DESC LIMIT ?2)"
        " SELECT msg_id,direction,channel,sender,recipient,body,timestamp,"
        " txid,read,summary.total,windowed.rn,1 AS present"
        " FROM summary CROSS JOIN windowed"
        " UNION ALL SELECT NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,"
        " summary.total,0,0 FROM summary"
        " WHERE NOT EXISTS (SELECT 1 FROM windowed)"
        " ORDER BY present DESC,rn ASC";

    sqlite3_stmt *s = NULL;
    int rc = sqlite3_prepare_v2(ndb->db, sql, -1, &s, NULL);
    if (rc != SQLITE_OK || !s) {
        char context[160];
        snprintf(context, sizeof(context), "%s", sqlite3_errmsg(ndb->db));
        if (s) AR_FINALIZE(s);
        LOG_FAIL("zmsg", "db_zmsg_inbox_window: prepare failed rc=%d: %s",
                 rc, context);
    }
    rc = zmsg_window_bind_params(s, unread_only, max);
    if (rc != SQLITE_OK) {
        char context[160];
        snprintf(context, sizeof(context), "%s", sqlite3_errmsg(ndb->db));
        AR_FINALIZE(s);
        LOG_FAIL("zmsg", "db_zmsg_inbox_window: bind failed rc=%d: %s",
                 rc, context);
    }

    size_t rows = 0;
    int64_t total = 0;
    bool have_total = false;
    rc = zmsg_window_step_rows(s, out, max, &rows, &total, &have_total);
    if (rc != SQLITE_DONE || !have_total)
        goto row_failure;
    AR_FINALIZE(s);
    *rows_out = rows;
    *total_out = total;
    return true;

row_failure: {
        char context[160];
        snprintf(context, sizeof(context), "%s", sqlite3_errmsg(ndb->db));
        AR_FINALIZE(s);
        if (out) memset(out, 0, max * sizeof(*out));
        LOG_FAIL("zmsg",
                 "db_zmsg_inbox_window: step/row failed rc=%d rows=%zu: %s",
                 rc, rows, context);
    }
}

/* Tri-state model operation: -1 store failure, 0 absent, 1 marked. */
int db_zmsg_mark_read_status(struct node_db *ndb, const uint8_t msg_id[32]);
int db_zmsg_mark_read_status(struct node_db *ndb, const uint8_t msg_id[32])
{
    if (!ndb || !ndb->open || !ndb->db || !msg_id)
        LOG_RETURN(-1, "zmsg", "db_zmsg_mark_read: invalid database or id");
    sqlite3_stmt *s = NULL;
    AR_PREPARE_RET(ndb, s,
        "UPDATE zmsg_messages SET read=1 WHERE msg_id=?", -1);
    int rc = sqlite3_bind_blob(s, 1, msg_id, 32, SQLITE_TRANSIENT);
    bool ok = false;
    if (rc == SQLITE_OK) AR_FINALIZE_STEP_DONE(s, ok);
    else AR_FINALIZE(s);
    if (!ok) LOG_RETURN(-1, "zmsg", "db_zmsg_mark_read: update failed");
    return sqlite3_changes(ndb->db) > 0 ? 1 : 0;
}

bool db_zmsg_mark_read(struct node_db *ndb, const uint8_t msg_id[32])
{
    return db_zmsg_mark_read_status(ndb, msg_id) > 0;
}

bool zmsg_ingest_onchain_note(struct node_db *ndb,
                              const uint8_t memo[ZMSG_MEMO_LEN],
                              const uint8_t txid[32])
{
    if (!memo || !txid) LOG_FAIL("zmsg", "ingest_onchain_note: NULL arg");

    struct zmsg_memo parsed;
    if (!zmsg_memo_decode(memo, &parsed))
        return false;   // raw-return-ok: memo is not a ZMSG (the common, benign case for every non-ZMSG shielded note); logging here would spam every decrypted memo

    size_t blen = parsed.payload_len;
    if (blen == 0 || blen >= ZMSG_MAX_BODY || memchr(parsed.payload, '\0', blen))
        LOG_FAIL("zmsg", "ingest_onchain_note: memo body cannot be stored as text");

    struct zmsg_message m;
    memset(&m, 0, sizeof(m));
    m.direction = ZMSG_INBOUND;
    m.channel = ZMSG_CHANNEL_ONCHAIN;
    m.timestamp = (int64_t)platform_time_wall_time_t();
    snprintf(m.sender, sizeof(m.sender), "onchain");
    snprintf(m.recipient, sizeof(m.recipient), "self");
    memcpy(m.txid, txid, 32);

    memcpy(m.body, parsed.payload, blen);
    m.body[blen] = '\0';

    /* Deterministic id = SHA3(txid || full 512-byte memo) so a re-scan or
     * reorg re-ingest of the same note maps to the SAME msg_id (both stores
     * dedup on it). Independent of the wall-clock timestamp above, which is
     * display/ordering metadata only. */
    struct sha3_256_ctx sha3;
    sha3_256_init(&sha3);
    sha3_256_write(&sha3, txid, 32);
    sha3_256_write(&sha3, memo, ZMSG_MEMO_LEN);
    sha3_256_finalize(&sha3, m.msg_id);

    if (ndb && !db_zmsg_save(ndb, &m)) return false;
    zmsg_store_add(&m);   /* in-memory store dedups by msg_id */
    return true;
}
