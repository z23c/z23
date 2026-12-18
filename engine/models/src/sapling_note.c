/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * ActiveRecord model: SaplingNote.
 *
 * SaplingNote:
 *   validates :txid, :ivk, :nullifier, :cm, :pk_d, :diversifier, :rcm, presence
 *   validates :value, money_range: [0, MAX_MONEY]
 *   validates :source, inclusion: [local, view]
 *   belongs_to :sapling_key */

#include "platform/time_compat.h"
#include "util/log_macros.h"
#include "util/ar_step_readonly.h"
#include "models/wallet_tx.h"
#include "core/amount.h"
#include "models/ar_after_commit.h"
#include "models/wallet_tx_internal.h"
#include "models/wallet_key.h"
#include "wallet/sapling_keys.h"
#include "chain/chainparams.h"
#include "event/event.h"
#include "storage/wallet_projection.h"
#include "storage/event_log.h"
#include "util/safe_alloc.h"
#include "support/cleanse.h"
#include <limits.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>

/* ── Callbacks ─────────────────────────────────────────────────── */

static struct ar_callbacks sapling_note_callbacks;

struct ar_callbacks *db_sapling_note_callbacks(void)
{
    return &sapling_note_callbacks;
}

static bool sapling_note_source_valid(const char *source)
{
    return source &&
           (strcmp(source, DB_SAPLING_NOTE_SOURCE_LOCAL) == 0 ||
            strcmp(source, DB_SAPLING_NOTE_SOURCE_VIEW) == 0);
}

static void sapling_note_default_source(struct db_sapling_note *n)
{
    if (n && n->source[0] == '\0')
        snprintf(n->source, sizeof(n->source), "%s",
                 DB_SAPLING_NOTE_SOURCE_LOCAL);
}

/* ── Validation ────────────────────────────────────────────────── */

bool db_sapling_note_validate(const struct db_sapling_note *n,
                               struct ar_errors *errors)
{
    ar_errors_clear(errors);
    validates_presence_of(errors, n, txid);
    validates_money_range(errors, n, value, 2100000000000000LL);
    validates_presence_of(errors, n, ivk);
    validates_presence_of(errors, n, nullifier);
    validates_presence_of(errors, n, cm);
    validates_presence_of(errors, n, pk_d);
    validates_presence_of(errors, n, diversifier);
    validates_presence_of(errors, n, rcm);
    validates_max(errors, n, memo_len, 512);
    validates_non_negative(errors, n, block_height);
    validates_string_present(errors, n->source, "source");
    validates_custom(errors, memchr(n->source, 0, sizeof(n->source)) &&
                     sapling_note_source_valid(n->source), "source",
                     "must be local or view");
    validates_custom(errors, memchr(n->address, 0, sizeof(n->address)),
                     "address", "must be NUL-terminated");
    if (n->is_spent) {
        static const uint8_t z[32] = {0};
        if (memcmp(n->spent_txid, z, 32) == 0)
            ar_errors_add(errors, "spent_txid", "can't be blank when spent");
    }
    return !ar_errors_any(errors);
}

/* ── Row Deserialization ──────────────────────────────────────── */

void db_sapling_note_read_row(sqlite3_stmt *s, int col,
                              struct db_sapling_note *out)
{
    memset(out, 0, sizeof(*out));
    AR_READ_BLOB(s, col, out->txid, 32);                   col++;
    out->output_index = (uint32_t)AR_COL_INT(s, col++);
    out->value = AR_COL_INT(s, col++);
    AR_READ_BLOB(s, col, out->rcm, 32);                    col++;
    /* memo: variable-length, capped at 512 */
    {
        int memo_len = AR_COL_BYTES(s, col);
        const void *memo = sqlite3_column_blob(s, col);
        if (memo && memo_len > 0) {
            size_t ml = (size_t)memo_len < 512 ? (size_t)memo_len : 512;
            memcpy(out->memo, memo, ml);
            out->memo_len = ml;
        }
    }
    col++;
    AR_READ_BLOB(s, col, out->ivk, 32);                    col++;
    AR_READ_BLOB(s, col, out->diversifier, 11);             col++;
    AR_READ_BLOB(s, col, out->pk_d, 32);                   col++;
    AR_READ_BLOB(s, col, out->cm, 32);                     col++;
    AR_READ_BLOB(s, col, out->nullifier, 32);              col++;
    if (sqlite3_column_type(s, col) != SQLITE_NULL)
        out->block_height = (int)AR_COL_INT(s, col);
    col++;
    if (col < sqlite3_column_count(s))
        AR_READ_STR(s, col, out->source, sizeof(out->source));
    sapling_note_default_source(out);

    /* Derive bech32 z-address from diversifier+pk_d for in-memory use. */
    const struct chain_params *cp = chain_params_get();
    if (cp)
        sapling_encode_payment_address(out->diversifier, out->pk_d,
            cp->bech32HRPs[BECH32_SAPLING_PAYMENT_ADDRESS],
            out->address, sizeof(out->address));
}

/* Read spent_txid from a column after the standard note columns */
void wallet_tx_read_spent_txid(sqlite3_stmt *s, int col,
                               struct db_sapling_note *n)
{
    const void *st = sqlite3_column_blob(s, col);
    if (st && sqlite3_column_bytes(s, col) >= 32) {
        memcpy(n->spent_txid, st, 32);
        n->is_spent = true;
    }
}

/* ── SaplingNote CRUD ─────────────────────────────────────────── */

struct sapling_replay_event {
    uint8_t txid[32], cm[32];
    uint32_t output_index;
    int64_t value;
    int block_height;
};

static void sapling_replay_after_commit(void *record, void *opaque)
{
    (void)record;
    struct sapling_replay_delivery *delivery = opaque;
    delivery->committed++;
}

static void sapling_rescan_after_commit(void *record, void *opaque)
{
    (void)opaque;
    const struct sapling_replay_event *event = record;
    if (!wallet_projection_emit_note_decrypted(event->txid, event->output_index,
            event->value, event->cm, event->block_height))
        LOG_WARN("wallet_projection", "rescan note projection emit failed");
}

static struct sapling_replay_event sapling_note_event(const struct db_sapling_note *note)
{
    struct sapling_replay_event event = {
        .output_index = note->output_index, .value = note->value,
        .block_height = note->block_height
    };
    memcpy(event.txid, note->txid, 32);
    memcpy(event.cm, note->cm, 32);
    return event;
}

static bool sapling_replay_enqueue_event(const struct db_sapling_note *n,
                                         struct sapling_replay_delivery *delivery)
{
    if (delivery->count == delivery->capacity) {
        size_t next = delivery->capacity ? delivery->capacity * 2 : 8;
        if (next < delivery->capacity || next > SIZE_MAX / sizeof(*delivery->events))
            return false;
        void *grown = zcl_realloc(delivery->events, next * sizeof(*delivery->events),
                                   "sapling replay events");
        if (!grown) return false;
        delivery->events = grown;
        delivery->capacity = next;
    }
    struct sapling_replay_event e = sapling_note_event(n);
    if (!ar_after_commit_enqueue(sapling_replay_after_commit, delivery, &e, sizeof(e))) {
        LOG_ERROR("sapling_note", "cannot enqueue replay projection delivery");
        return false;
    }
    delivery->events[delivery->count++] = e;
    return true;
}

bool db_sapling_replay_delivery_flush(struct sapling_replay_delivery *delivery)
{
    if (!delivery || delivery->failed || delivery->committed != delivery->count)
        return false;
    event_log_t *log = wallet_projection_event_log();
    if (!log) return false;
    for (size_t i = 0; i < delivery->count; i++) {
        const struct sapling_replay_event *e = &delivery->events[i];
        if (wallet_projection_event_log() != log ||
            !wallet_projection_emit_note_decrypted(e->txid, e->output_index,
                                                    e->value, e->cm, e->block_height))
            return false;
    }
    return wallet_projection_event_log() == log && event_log_flush(log);
}

void db_sapling_replay_delivery_clear(struct sapling_replay_delivery *delivery)
{
    if (!delivery) return;
    if (delivery->events)
        memory_cleanse(delivery->events, delivery->count * sizeof(*delivery->events));
    free(delivery->events);
    memset(delivery, 0, sizeof(*delivery));
}

static bool sapling_note_bind_identity(sqlite3_stmt *s, const struct db_sapling_note *n)
{
    return n->memo_len <= sizeof(n->memo) &&
           AR_BIND_BLOB(s, 1, n->txid, 32) == SQLITE_OK &&
           AR_BIND_INT(s, 2, (int)n->output_index) == SQLITE_OK &&
           AR_BIND_INT(s, 3, n->value) == SQLITE_OK &&
           AR_BIND_BLOB(s, 4, n->rcm, 32) == SQLITE_OK &&
           AR_BIND_BLOB(s, 5, n->memo_len ? n->memo : NULL, n->memo_len) == SQLITE_OK &&
           AR_BIND_BLOB(s, 6, n->ivk, 32) == SQLITE_OK &&
           AR_BIND_BLOB(s, 7, n->diversifier, 11) == SQLITE_OK &&
           AR_BIND_BLOB(s, 8, n->pk_d, 32) == SQLITE_OK &&
           AR_BIND_BLOB(s, 9, n->cm, 32) == SQLITE_OK &&
           AR_BIND_BLOB(s, 10, n->nullifier, 32) == SQLITE_OK;
}

static bool sapling_note_bind_state(sqlite3_stmt *s, const struct db_sapling_note *n)
{
    const char *end = memchr(n->address, 0, sizeof(n->address));
    if (!end || !memchr(n->source, 0, sizeof(n->source))) return false;
    int height_rc = n->block_height > 0 ? AR_BIND_INT(s, 11, n->block_height)
                                       : AR_BIND_NULL(s, 11);
    int address_len = (int)(end - n->address);
    return height_rc == SQLITE_OK &&
           AR_BIND_BLOB(s, 12, n->is_spent ? n->spent_txid : NULL, 32) == SQLITE_OK &&
           sqlite3_bind_text(s, 13, address_len ? n->address : NULL,
                             address_len, SQLITE_STATIC) == SQLITE_OK &&
           AR_BIND_TEXT(s, 14, n->source) == SQLITE_OK;
}

static bool sapling_note_save_impl(struct node_db *ndb, const struct db_sapling_note *input,
                                    bool defer_projection, struct sapling_replay_delivery *delivery)
{
    if (!ndb || !ndb->open || !input) return false;
    struct db_sapling_note row = *input;
    struct db_sapling_note *n = &row;
    sapling_note_default_source(n);
    struct ar_callbacks *cbs = db_sapling_note_callbacks();
    AR_BEGIN_SAVE(cbs, "sapling_note", n, db_sapling_note_validate);

    /* Derive bech32 z-address if not already set */
    if (!n->address[0]) {
        const struct chain_params *cp = chain_params_get();
        if (cp)
            sapling_encode_payment_address(n->diversifier, n->pk_d,
                cp->bech32HRPs[BECH32_SAPLING_PAYMENT_ADDRESS],
                n->address, sizeof(n->address));
    }

    sqlite3_stmt *s = NULL;
    AR_WALLET_PREPARE_BOOL(ndb, s,
        "INSERT OR REPLACE INTO wallet_sapling_notes"
        "(txid,output_index,value,rcm,memo,ivk,diversifier,pk_d,cm,"
        "nullifier,block_height,spent_txid,address,source)"
        " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)");
    bool bound = sapling_note_bind_identity(s, n) && sapling_note_bind_state(s, n);
    bool ok = bound && AR_STEP_DONE(s);
    AR_FINALIZE(s);
    if (ok && defer_projection) {
        if (delivery) {
            ok = sapling_replay_enqueue_event(n, delivery);
        } else {
            struct sapling_replay_event event = sapling_note_event(n);
            ok = ar_after_commit_enqueue(sapling_rescan_after_commit, NULL,
                                         &event, sizeof(event));
        }
    } else if (ok && !wallet_projection_emit_note_decrypted(
            n->txid, n->output_index, n->value, n->cm, n->block_height)) {
        LOG_WARN("wallet_projection", "[wallet_projection] note decrypted projection emit failed");
    }
    AR_FINISH_SAVE(cbs, n, ok);
}

bool db_sapling_note_save(struct node_db *ndb, const struct db_sapling_note *n)
{
    return sapling_note_save_impl(ndb, n, false, NULL);
}

/* Replay must preserve an existing note's spent state, nullifier and witness. */
static bool sapling_replay_blob_equal(sqlite3_stmt *s, int col,
                                      const void *bytes, size_t len)
{
    if (len == 0) return sqlite3_column_type(s, col) == SQLITE_NULL;
    if (sqlite3_column_type(s, col) != SQLITE_BLOB) return false;
    const void *stored = sqlite3_column_blob(s, col);
    return stored &&
           sqlite3_column_bytes(s, col) == (int)len &&
           memcmp(stored, bytes, len) == 0;
}

static bool sapling_replay_identity_equal(sqlite3_stmt *s,
                                           const struct db_sapling_note *n)
{
    int height_type = sqlite3_column_type(s, 7);
    bool height_ok = n->block_height == 0 ? height_type == SQLITE_NULL :
        height_type == SQLITE_INTEGER && sqlite3_column_int64(s, 7) == n->block_height;
    return sqlite3_column_type(s, 0) == SQLITE_INTEGER &&
        sqlite3_column_int64(s, 0) == n->value && height_ok &&
        sapling_replay_blob_equal(s, 1, n->rcm, 32) &&
        sapling_replay_blob_equal(s, 2, n->memo, n->memo_len) &&
        sapling_replay_blob_equal(s, 3, n->ivk, 32) &&
        sapling_replay_blob_equal(s, 4, n->diversifier, 11) &&
        sapling_replay_blob_equal(s, 5, n->pk_d, 32) &&
        sapling_replay_blob_equal(s, 6, n->cm, 32);
}

static enum sapling_replay_merge_result sapling_replay_match(
    sqlite3_stmt *stmt, const struct db_sapling_note *note, bool replace_view)
{
    const unsigned char *source = sqlite3_column_text(stmt, 8);
    if (replace_view && source &&
        strcmp((const char *)source, DB_SAPLING_NOTE_SOURCE_VIEW) == 0)
        return SAPLING_REPLAY_MERGE_INSERTED;
    return sapling_replay_identity_equal(stmt, note) ?
        SAPLING_REPLAY_MERGE_EXISTING : SAPLING_REPLAY_MERGE_CONFLICT;
}

static enum sapling_replay_merge_result sapling_replay_lookup(
    struct node_db *ndb, const struct db_sapling_note *note, bool replace_view)
{
    sqlite3_stmt *s = NULL;
    const char *sql = "SELECT value,rcm,memo,ivk,diversifier,pk_d,cm,block_height,source "
                      "FROM wallet_sapling_notes WHERE txid=? AND output_index=?";
    if (sqlite3_prepare_v2(node_db_wallet_sqlite(ndb), sql, -1, &s, NULL) != SQLITE_OK) {
        if (s) sqlite3_finalize(s);
        return SAPLING_REPLAY_MERGE_ERROR;
    }
    bool bound = sqlite3_bind_blob(s, 1, note->txid, 32, SQLITE_TRANSIENT) == SQLITE_OK &&
                 sqlite3_bind_int64(s, 2, note->output_index) == SQLITE_OK;
    int rc = bound ? AR_STEP_ROW_READONLY(s) : SQLITE_ERROR;
    enum sapling_replay_merge_result result = rc == SQLITE_ROW ?
        sapling_replay_match(s, note, replace_view) : SAPLING_REPLAY_MERGE_INSERTED;
    if (rc == SQLITE_ROW && AR_STEP_ROW_READONLY(s) != SQLITE_DONE) rc = SQLITE_ERROR;
    int final_rc = sqlite3_finalize(s);
    if (final_rc != SQLITE_OK || (rc != SQLITE_ROW && rc != SQLITE_DONE))
        return SAPLING_REPLAY_MERGE_ERROR;
    return result;
}

enum sapling_replay_merge_result db_sapling_note_merge_replayed(
    struct node_db *ndb, const struct db_sapling_note *note, struct sapling_replay_delivery *delivery)
{
    if (!ndb || !ndb->open || !node_db_wallet_sqlite(ndb) || !note || !delivery || note->memo_len > sizeof(note->memo) ||
        sqlite3_get_autocommit(node_db_wallet_sqlite(ndb)) != 0 || ar_after_commit_depth() == 0)
        return SAPLING_REPLAY_MERGE_ERROR;
    enum sapling_replay_merge_result result = sapling_replay_lookup(ndb, note, false);
    if (result == SAPLING_REPLAY_MERGE_EXISTING)
        return sapling_replay_enqueue_event(note, delivery) ? result : SAPLING_REPLAY_MERGE_ERROR;
    if (result != SAPLING_REPLAY_MERGE_INSERTED) return result;
    return sapling_note_save_impl(ndb, note, true, delivery) ? SAPLING_REPLAY_MERGE_INSERTED : SAPLING_REPLAY_MERGE_ERROR;
}

enum sapling_replay_merge_result db_sapling_note_merge_rescan(
    struct node_db *ndb, const struct db_sapling_note *note)
{
    if (!ndb || !ndb->open || !node_db_wallet_sqlite(ndb) || !note ||
        note->memo_len > sizeof(note->memo) ||
        sqlite3_get_autocommit(node_db_wallet_sqlite(ndb)) || ar_after_commit_depth() == 0)
        return SAPLING_REPLAY_MERGE_ERROR;
    enum sapling_replay_merge_result result = sapling_replay_lookup(ndb, note, true);
    if (result == SAPLING_REPLAY_MERGE_INSERTED &&
        !sapling_note_save_impl(ndb, note, true, NULL))
        return SAPLING_REPLAY_MERGE_ERROR;
    return result;
}

enum db_mark_spent_result db_sapling_note_mark_spent(
                                struct node_db *ndb,
                                const uint8_t nullifier[32],
                                const uint8_t spent_by[32])
{
    sqlite3_stmt *s = NULL;

    if (!ndb || !ndb->open || !nullifier || !spent_by)
        return DB_MARK_SPENT_ERROR;
    AR_WALLET_PREPARE_RET(ndb, s,
        "UPDATE wallet_sapling_notes SET spent_txid=?"
        " WHERE nullifier=?", DB_MARK_SPENT_ERROR);
    if (AR_BIND_BLOB(s, 1, spent_by, 32) != SQLITE_OK ||
        AR_BIND_BLOB(s, 2, nullifier, 32) != SQLITE_OK) {
        AR_FINALIZE(s);
        return DB_MARK_SPENT_ERROR;
    }
    {
        bool ok = false;
        AR_FINALIZE_STEP_DONE(s, ok);
        /* ok==false  → the UPDATE statement itself failed (busy/error/
         *              corrupt) — a REAL write error, fatal.
         * ok==true but changes()==0 → statement ran fine, no row matched
         *              this nullifier: the note is simply not in our index
         *              (we only track wallet notes). BENIGN — caller skips. */
        if (!ok)
            return DB_MARK_SPENT_ERROR;
        return sqlite3_changes(node_db_wallet_sqlite(ndb)) > 0
            ? DB_MARK_SPENT_OK
            : DB_MARK_SPENT_NOT_FOUND;
    }
}

enum db_mark_spent_result db_sapling_note_reserve_spend(
                                struct node_db *ndb,
                                const uint8_t nullifier[32],
                                const uint8_t spent_by[32])
{
    sqlite3_stmt *s = NULL;

    if (!ndb || !ndb->open || !nullifier || !spent_by)
        return DB_MARK_SPENT_ERROR;
    AR_WALLET_PREPARE_RET(ndb, s,
        "UPDATE wallet_sapling_notes SET spent_txid=?"
        " WHERE nullifier=? AND (spent_txid IS NULL OR spent_txid=?)", DB_MARK_SPENT_ERROR);
    if (AR_BIND_BLOB(s, 1, spent_by, 32) != SQLITE_OK ||
        AR_BIND_BLOB(s, 2, nullifier, 32) != SQLITE_OK ||
        AR_BIND_BLOB(s, 3, spent_by, 32) != SQLITE_OK) {
        AR_FINALIZE(s);
        return DB_MARK_SPENT_ERROR;
    }
    {
        bool ok = false;
        AR_FINALIZE_STEP_DONE(s, ok);
        if (!ok)
            return DB_MARK_SPENT_ERROR;
        return sqlite3_changes(node_db_wallet_sqlite(ndb)) > 0
            ? DB_MARK_SPENT_OK
            : DB_MARK_SPENT_NOT_FOUND;
    }
}

bool db_sapling_note_release_reservation(struct node_db *ndb,
                                         const uint8_t spent_by[32])
{
    if (!ndb || !ndb->open || !spent_by)
        LOG_FAIL("sapling_note", "release reservation: invalid argument");
    sqlite3_stmt *s = NULL;
    AR_WALLET_PREPARE_BOOL(ndb, s,
        "UPDATE wallet_sapling_notes SET spent_txid=NULL WHERE spent_txid=?");
    AR_BIND_BLOB(s, 1, spent_by, 32);
    bool ok = false;
    AR_FINALIZE_STEP_DONE(s, ok);
    return ok;
}

static enum db_sapling_note_reservation_state sapling_reservation_read(
    sqlite3_stmt *s, const uint8_t spending_txid[32])
{
    int type = sqlite3_column_type(s, 0);
    if (type == SQLITE_NULL) return DB_NOTE_RESERVATION_AVAILABLE;
    if (type != SQLITE_BLOB) {
        LOG_ERROR("sapling_note", "reservation probe: non-BLOB spent identity");
        return DB_NOTE_RESERVATION_CONFLICT;
    }
    const uint8_t *spent = sqlite3_column_blob(s, 0);
    int spent_len = sqlite3_column_bytes(s, 0);
    return spent && spent_len == 32 && memcmp(spent, spending_txid, 32) == 0
        ? DB_NOTE_RESERVATION_SAME_TX : DB_NOTE_RESERVATION_CONFLICT;
}

enum db_sapling_note_reservation_state db_sapling_note_reservation_probe(
                                struct node_db *ndb,
                                const uint8_t nullifier[32],
                                const uint8_t spending_txid[32])
{
    if (!ndb || !ndb->open || !nullifier || !spending_txid) {
        LOG_ERROR("sapling_note", "reservation probe: invalid argument");
        return DB_NOTE_RESERVATION_ERROR;
    }
    sqlite3_stmt *s = NULL;
    if (sqlite3_prepare_v2(node_db_wallet_sqlite(ndb),
            "SELECT spent_txid FROM wallet_sapling_notes "
            "WHERE nullifier=? LIMIT 1", -1, &s, NULL) != SQLITE_OK || !s) {
        LOG_ERROR("sapling_note", "reservation probe prepare failed: %s",
                  sqlite3_errmsg(node_db_wallet_sqlite(ndb)));
        if (s) sqlite3_finalize(s);
        return DB_NOTE_RESERVATION_ERROR;
    }
    int rc = sqlite3_bind_blob(s, 1, nullifier, 32, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK) rc = AR_STEP_ROW_READONLY(s);
    enum db_sapling_note_reservation_state state =
        DB_NOTE_RESERVATION_ERROR;
    if (rc == SQLITE_DONE) {
        state = DB_NOTE_RESERVATION_MISSING;
    } else if (rc == SQLITE_ROW) {
        state = sapling_reservation_read(s, spending_txid);
    } else {
        LOG_ERROR("sapling_note", "reservation probe query failed: %s",
                  sqlite3_errmsg(node_db_wallet_sqlite(ndb)));
    }
    return sqlite3_finalize(s) == SQLITE_OK ? state : DB_NOTE_RESERVATION_ERROR;
}

bool db_sapling_note_mark_spent_bool_compat(struct node_db *ndb,
                                const uint8_t nullifier[32],
                                const uint8_t spent_by[32])
{
    return db_sapling_note_mark_spent(ndb, nullifier, spent_by)
           == DB_MARK_SPENT_OK;
}

int64_t db_sapling_note_balance(struct node_db *ndb)
{
    return db_sapling_note_balance_with_count(ndb, NULL);
}

int64_t db_sapling_note_encumbered_balance(struct node_db *ndb)
{
    int64_t total = -1;
    int count = -1;

    (void)wallet_tx_query_total_and_count(ndb,
        "SELECT COALESCE(SUM(n.value),0), COUNT(*) "
        "FROM wallet_sapling_notes n "
        "JOIN wallet_transactions w ON w.txid=n.spent_txid "
        "WHERE n.spent_txid IS NOT NULL "
        "AND (w.block_hash IS NULL OR length(w.block_hash)!=32 "
        "OR w.block_hash=zeroblob(32))",
        NULL, 0, &total, &count);
    return total;
}

int64_t db_sapling_note_balance_with_count(struct node_db *ndb, int *note_count)
{
    int64_t total = -1;
    int count = -1;

    (void)wallet_tx_query_total_and_count(ndb,
        "SELECT COALESCE(SUM(n.value),0), COUNT(*) "
        "FROM wallet_sapling_notes n "
        "WHERE n.spent_txid IS NULL",
        NULL, 0, &total, &count);
    if (note_count)
        *note_count = count;
    return total;
}

static int64_t sapling_balance_query(struct node_db *ndb, const char *sql,
                                     const void *first, int first_len, bool text,
                                     const void *second, int second_len,
                                     bool has_number, int64_t number)
{
    if (!ndb || !ndb->open || !node_db_wallet_sqlite(ndb)) return -1;
    sqlite3_stmt *s = NULL;
    bool ok = sqlite3_prepare_v2(node_db_wallet_sqlite(ndb), sql, -1, &s, NULL) == SQLITE_OK;
    int pos = 1;
    if (ok && first) {
        int rc = text ? sqlite3_bind_text(s, pos++, first, -1, SQLITE_STATIC)
                      : sqlite3_bind_blob(s, pos++, first, first_len, SQLITE_STATIC);
        ok = rc == SQLITE_OK;
    }
    if (ok && second) ok = sqlite3_bind_blob(s, pos++, second, second_len, SQLITE_STATIC) == SQLITE_OK;
    if (ok && has_number) ok = sqlite3_bind_int64(s, pos, number) == SQLITE_OK;
    int64_t total = -1;
    (void)wallet_tx_finish_balance(s, ok, &total, NULL);
    return total;
}

int64_t db_sapling_note_balance_for_ivk(struct node_db *ndb, const uint8_t ivk[32])
{
    if (!ivk) return 0;
    return sapling_balance_query(ndb,
        "SELECT COALESCE(SUM(value),0) FROM wallet_sapling_notes WHERE ivk=? AND spent_txid IS NULL",
        ivk, 32, false, NULL, 0, false, 0);
}

int64_t db_sapling_note_balance_for_ivk_minconf(struct node_db *ndb, const uint8_t ivk[32],
                                                int tip_height, int minconf)
{
    if (!ivk) return 0;
    if (minconf <= 0) return db_sapling_note_balance_for_ivk(ndb, ivk);
    int64_t max_height = (int64_t)tip_height - minconf + 1;
    return sapling_balance_query(ndb,
        "SELECT COALESCE(SUM(value),0) FROM wallet_sapling_notes WHERE ivk=? AND spent_txid IS NULL "
        "AND block_height IS NOT NULL AND block_height >= 1 AND block_height <= ?",
        ivk, 32, false, NULL, 0, true, max_height);
}

int64_t db_sapling_note_balance_for_diversifier_minconf(
    struct node_db *ndb, const uint8_t ivk[32], const uint8_t diversifier[11],
    int tip_height, int minconf)
{
    if (!ivk || !diversifier) return 0;
    const char *sql = minconf <= 0
        ? "SELECT COALESCE(SUM(value),0) FROM wallet_sapling_notes WHERE ivk=? AND diversifier=? AND spent_txid IS NULL"
        : "SELECT COALESCE(SUM(value),0) FROM wallet_sapling_notes WHERE ivk=? AND diversifier=? AND spent_txid IS NULL "
          "AND block_height IS NOT NULL AND block_height >= 1 AND block_height <= ?";
    int64_t max_height = (int64_t)tip_height - minconf + 1;
    return sapling_balance_query(ndb, sql, ivk, 32, false, diversifier, 11, minconf > 0, max_height);
}

int64_t db_sapling_note_balance_for_address(struct node_db *ndb, const char *address)
{
    if (!address || !address[0]) return 0;
    return sapling_balance_query(ndb,
        "SELECT COALESCE(SUM(value),0) FROM wallet_sapling_notes WHERE spent_txid IS NULL AND address=?",
        address, 0, true, NULL, 0, false, 0);
}

int64_t db_sapling_note_balance_for_exact_value(struct node_db *ndb, int64_t value)
{
    if (value <= 0) return 0;
    return sapling_balance_query(ndb,
        "SELECT COALESCE(SUM(value),0) FROM wallet_sapling_notes WHERE spent_txid IS NULL AND value=?",
        NULL, 0, false, NULL, 0, true, value);
}

int db_sapling_note_list_unspent(struct node_db *ndb,
                                 struct db_sapling_note *out, size_t max)
{
    if (!ndb->open) return 0;
    sqlite3_stmt *s = NULL;
    AR_WALLET_QUERY_LIST(ndb, s,
        "SELECT txid,output_index,value,rcm,memo,ivk,diversifier,pk_d,"
        "cm,nullifier,block_height,source"
        " FROM wallet_sapling_notes WHERE spent_txid IS NULL"
        " ORDER BY value DESC",
        out, max,
        (void)0,
        db_sapling_note_read_row(s, 0, &out[count]));
}

int db_sapling_note_count_unspent(struct node_db *ndb)
{
    if (!ndb || !ndb->open) return 0;
    AR_WALLET_QUERY_COUNT_SQL(ndb,
        "SELECT COUNT(*) FROM wallet_sapling_notes WHERE spent_txid IS NULL");
}

int db_sapling_note_count_all(struct node_db *ndb)
{
    if (!ndb || !ndb->open) return 0;
    AR_WALLET_QUERY_COUNT_SQL(ndb, "SELECT COUNT(*) FROM wallet_sapling_notes");
}

static bool sapling_summary_read(sqlite3_stmt *s, struct db_sapling_witness_summary *out)
{
    int counts[4];
    for (int col = 0; col < 4; col++) {
        int64_t count = AR_COL_INT(s, col);
        if (sqlite3_column_type(s, col) != SQLITE_INTEGER ||
            count < 0 || count > INT_MAX)
            return false;
        counts[col] = (int)count;
    }
    if ((int64_t)counts[1] + counts[2] + counts[3] != counts[0]) return false;
    out->local_unspent_notes = counts[0];
    out->ready_notes = counts[1];
    out->missing_notes = counts[2];
    out->stale_notes = counts[3];
    return true;
}

bool db_sapling_note_witness_summary(
    struct node_db *ndb, int tip_height,
    struct db_sapling_witness_summary *out)
{
    sqlite3_stmt *s = NULL;

    if (!out)
        return false;
    memset(out, 0, sizeof(*out));
    out->tip_height = tip_height;
    if (!ndb || !ndb->open || tip_height < 0)
        return false;
    if (sqlite3_prepare_v2(node_db_wallet_sqlite(ndb),
            "SELECT COUNT(*),"
            " COALESCE(SUM(CASE WHEN witness_data IS NOT NULL"
            " AND length(witness_data)>0 AND witness_height=?"
            " THEN 1 ELSE 0 END),0),"
            " COALESCE(SUM(CASE WHEN witness_data IS NULL"
            " OR length(witness_data)=0 THEN 1 ELSE 0 END),0),"
            " COALESCE(SUM(CASE WHEN witness_data IS NOT NULL"
            " AND length(witness_data)>0 AND witness_height!=?"
            " THEN 1 ELSE 0 END),0)"
            " FROM wallet_sapling_notes"
            " WHERE spent_txid IS NULL AND source=?",
            -1, &s, NULL) != SQLITE_OK || !s)
        return false;
    bool bound = AR_BIND_INT(s, 1, tip_height) == SQLITE_OK &&
                 AR_BIND_INT(s, 2, tip_height) == SQLITE_OK &&
                 AR_BIND_TEXT(s, 3, DB_SAPLING_NOTE_SOURCE_LOCAL) == SQLITE_OK;
    struct db_sapling_witness_summary summary = { .tip_height = tip_height };
    bool ok = bound && AR_STEP_ROW(s) && sapling_summary_read(s, &summary);
    if (sqlite3_finalize(s) != SQLITE_OK || !ok) return false;
    *out = summary;
    return true;
}

int db_sapling_note_count_unspent_view_for_address(struct node_db *ndb,
                                                   const char *address)
{
    if (!ndb || !ndb->open || !address || address[0] == '\0')
        return 0;
    sqlite3_stmt *s = NULL;
    AR_WALLET_QUERY_COUNT_BOUND(ndb, s,
        "SELECT COUNT(*) FROM wallet_sapling_notes"
        " WHERE spent_txid IS NULL AND source=? AND address=?",
        AR_BIND_TEXT(s, 1, DB_SAPLING_NOTE_SOURCE_VIEW);
        AR_BIND_TEXT(s, 2, address));
}

static bool sapling_note_grow(struct db_sapling_note **rows, size_t *capacity)
{
    size_t next = *capacity ? *capacity * 2 : 8;
    if (next < *capacity || next > INT_MAX || next > SIZE_MAX / sizeof(**rows))
        return false;
    void *grown = zcl_realloc(*rows, next * sizeof(**rows), "sapling notes unspent");
    if (!grown) return false;
    *rows = grown;
    *capacity = next;
    return true;
}

int db_sapling_note_list_unspent_alloc(struct node_db *ndb,
                                       struct db_sapling_note **out)
{
    if (!out) return -1;
    *out = NULL;
    if (!ndb || !ndb->open || !node_db_wallet_sqlite(ndb)) return -1;
    sqlite3_stmt *s = NULL;
    const char *sql = "SELECT txid,output_index,value,rcm,memo,ivk,diversifier,pk_d,"
                      "cm,nullifier,block_height,source FROM wallet_sapling_notes "
                      "WHERE spent_txid IS NULL ORDER BY value DESC";
    if (sqlite3_prepare_v2(node_db_wallet_sqlite(ndb), sql, -1, &s, NULL) != SQLITE_OK)
    {
        if (s) sqlite3_finalize(s);
        return -1;
    }
    struct db_sapling_note *rows = NULL;
    size_t used = 0, capacity = 0;
    int rc;
    while ((rc = AR_STEP_ROW_READONLY(s)) == SQLITE_ROW) {
        if (used == capacity && !sapling_note_grow(&rows, &capacity)) {
            rc = SQLITE_NOMEM;
            break;
        }
        db_sapling_note_read_row(s, 0, &rows[used++]);
    }
    int final_rc = sqlite3_finalize(s);
    if (rc != SQLITE_DONE || final_rc != SQLITE_OK) {
        free(rows);
        return -1;
    }
    *out = rows;
    return (int)used;
}

int db_sapling_note_list_unspent_for_ivk(struct node_db *ndb,
                                          const uint8_t ivk[32],
                                          struct db_sapling_note *out, size_t max)
{
    if (!ndb->open) return 0;
    sqlite3_stmt *s = NULL;
    AR_WALLET_QUERY_LIST(ndb, s,
        "SELECT txid,output_index,value,rcm,memo,ivk,diversifier,pk_d,"
        "cm,nullifier,block_height,source"
        " FROM wallet_sapling_notes WHERE spent_txid IS NULL AND ivk=?"
        " ORDER BY value DESC",
        out, max,
        AR_BIND_BLOB(s, 1, ivk, 32),
        db_sapling_note_read_row(s, 0, &out[count]));
}

static bool sapling_diagnostic_blob(sqlite3_stmt *s, int col, int size)
{
    return sqlite3_column_type(s, col) == SQLITE_BLOB &&
           sqlite3_column_bytes(s, col) == size && sqlite3_column_blob(s, col);
}

static bool sapling_diagnostic_height(sqlite3_stmt *s)
{
    int type = sqlite3_column_type(s, 10);
    return type == SQLITE_NULL || (type == SQLITE_INTEGER &&
        sqlite3_column_int64(s, 10) >= INT_MIN && sqlite3_column_int64(s, 10) <= INT_MAX);
}

static bool sapling_diagnostic_row(sqlite3_stmt *s)
{
    int spent = sqlite3_column_type(s, 12);
    int memo = sqlite3_column_type(s, 4);
    return sapling_diagnostic_blob(s, 0, 32) &&
           sqlite3_column_type(s, 1) == SQLITE_INTEGER &&
           sqlite3_column_int64(s, 1) >= 0 &&
           sqlite3_column_int64(s, 1) <= UINT32_MAX &&
           sqlite3_column_type(s, 2) == SQLITE_INTEGER &&
           MoneyRange(sqlite3_column_int64(s, 2)) &&
           sapling_diagnostic_blob(s, 6, 11) &&
           sapling_diagnostic_blob(s, 7, 32) &&
           sapling_diagnostic_height(s) &&
           (memo == SQLITE_NULL || (memo == SQLITE_BLOB && sqlite3_column_bytes(s, 4) <= 512)) &&
           (spent == SQLITE_NULL || sapling_diagnostic_blob(s, 12, 32));
}

int db_sapling_note_list_all_checked(struct node_db *ndb,
                                     struct db_sapling_note *out, size_t max)
{
    bool valid = wallet_checked_output_valid(out, max, sizeof(*out));
    if (valid) memset(out, 0, max * sizeof(*out));
    if (!ndb || !ndb->open || !node_db_wallet_sqlite(ndb) || !valid)
        return -1;
    sqlite3_stmt *s = NULL;
    if (sqlite3_prepare_v2(node_db_wallet_sqlite(ndb),
        "SELECT txid,output_index,value,rcm,memo,ivk,diversifier,pk_d,"
        "cm,nullifier,block_height,source,spent_txid"
        " FROM wallet_sapling_notes ORDER BY block_height DESC", -1, &s, NULL) != SQLITE_OK) {
        sqlite3_finalize(s);
        return -1;
    }
    size_t count = 0;
    int rc;
    while ((rc = ar_step_checked(s, "wallet diagnostic notes", NULL)) == ZCL_STEP_ROW) {
        if (count == max || !sapling_diagnostic_row(s)) { rc = ZCL_STEP_ERROR; break; }
        db_sapling_note_read_row(s, 0, &out[count]);
        wallet_tx_read_spent_txid(s, 12, &out[count]);
        count++;
        if (sqlite3_errcode(node_db_wallet_sqlite(ndb)) == SQLITE_NOMEM) { rc = ZCL_STEP_ERROR; break; }
    }
    int final_rc = sqlite3_finalize(s);
    if (rc != ZCL_STEP_DONE || final_rc != SQLITE_OK) {
        memset(out, 0, count * sizeof(*out));
        return -1;
    }
    return (int)count;
}


int db_sapling_note_list_all(struct node_db *ndb,
                              struct db_sapling_note *out, size_t max)
{
    if (!ndb->open) return 0;
    sqlite3_stmt *s = NULL;
    AR_WALLET_QUERY_LIST(ndb, s,
        "SELECT txid,output_index,value,rcm,memo,ivk,diversifier,pk_d,"
        "cm,nullifier,block_height,source,spent_txid"
        " FROM wallet_sapling_notes ORDER BY block_height DESC",
        out, max,
        (void)0,
        db_sapling_note_read_row(s, 0, &out[count]);
        wallet_tx_read_spent_txid(s, 12, &out[count]));
}

/* Read one coinanalysis row. The z-address is derived only when both
 * diversifier and pk_d are present AND correctly sized; malformed rows
 * (NULL or truncated blobs) leave the emitted address empty. */
static void sapling_note_read_analysis_row(sqlite3_stmt *s,
                                            struct db_sapling_note *n)
{
    memset(n, 0, sizeof(*n));
    AR_READ_BLOB(s, 0, n->txid, 32);
    n->output_index = (uint32_t)AR_COL_INT(s, 1);
    n->value = AR_COL_INT(s, 2);
    n->block_height = (int)AR_COL_INT(s, 3);
    wallet_tx_read_spent_txid(s, 4, n);
    const void *ndiv = sqlite3_column_blob(s, 5);
    const void *npkd = sqlite3_column_blob(s, 6);
    AR_READ_BLOB(s, 5, n->diversifier, 11);
    AR_READ_BLOB(s, 6, n->pk_d, 32);
    n->witness_height = (int)AR_COL_INT(s, 7);
    if (ndiv && npkd &&
        sqlite3_column_bytes(s, 5) == 11 && sqlite3_column_bytes(s, 6) == 32)
        sapling_encode_payment_address(n->diversifier, n->pk_d,
                                       "zs", n->address, sizeof(n->address));
}

int db_sapling_note_list_all_analysis(struct node_db *ndb,
                                      struct db_sapling_note *out, size_t max)
{
    if (!ndb->open) return 0;
    sqlite3_stmt *s = NULL;
    AR_WALLET_QUERY_LIST(ndb, s,
        "SELECT txid, output_index, value, block_height, spent_txid,"
        " diversifier, pk_d, witness_height"
        " FROM wallet_sapling_notes ORDER BY block_height",
        out, max,
        (void)0,
        sapling_note_read_analysis_row(s, &out[count]));
}

bool db_sapling_note_save_witness(struct node_db *ndb,
                                   const uint8_t txid[32], uint32_t output_index,
                                   const uint8_t *witness_blob, size_t blob_len,
                                   int height)
{
    if (!ndb || !ndb->open || !txid || blob_len > INT_MAX) return false;
    sqlite3_stmt *s = NULL;
    sqlite3_prepare_v2(node_db_wallet_sqlite(ndb),
        "UPDATE wallet_sapling_notes SET witness_data=?,witness_height=?"
        " WHERE txid=? AND output_index=?",
        -1, &s, NULL);
    if (!s) LOG_FAIL("sapling_note", "prepare failed: %s", sqlite3_errmsg(node_db_wallet_sqlite(ndb)));
    bool bound = AR_BIND_BLOB(s, 1, witness_blob, blob_len) == SQLITE_OK &&
                 AR_BIND_INT(s, 2, height) == SQLITE_OK &&
                 AR_BIND_BLOB(s, 3, txid, 32) == SQLITE_OK &&
                 AR_BIND_INT(s, 4, (int)output_index) == SQLITE_OK;
    bool ok = bound && AR_STEP_DONE(s);
    AR_FINALIZE(s);
    return ok;
}

bool db_sapling_note_advance_witness_height(struct node_db *ndb,
                                            int from_height, int to_height)
{
    if (!ndb || !ndb->open) return false;
    sqlite3_stmt *s = NULL;
    sqlite3_prepare_v2(node_db_wallet_sqlite(ndb),
        "UPDATE wallet_sapling_notes SET witness_height=?"
        " WHERE spent_txid IS NULL AND witness_data IS NOT NULL"
        " AND witness_height=?",
        -1, &s, NULL);
    if (!s) LOG_FAIL("sapling_note", "prepare failed: %s", sqlite3_errmsg(node_db_wallet_sqlite(ndb)));
    AR_BIND_INT(s, 1, to_height);
    AR_BIND_INT(s, 2, from_height);
    bool ok = AR_STEP_DONE(s);
    AR_FINALIZE(s);
    return ok;
}

bool db_sapling_note_clear_witnesses_from(struct node_db *ndb, int from_height)
{
    if (!ndb || !ndb->open) return false;
    sqlite3_stmt *s = NULL;
    sqlite3_prepare_v2(node_db_wallet_sqlite(ndb),
        "UPDATE wallet_sapling_notes SET witness_data=NULL, witness_height=0"
        " WHERE spent_txid IS NULL AND witness_data IS NOT NULL"
        " AND witness_height>=?",
        -1, &s, NULL);
    if (!s) LOG_FAIL("sapling_note", "prepare failed: %s", sqlite3_errmsg(node_db_wallet_sqlite(ndb)));
    AR_BIND_INT(s, 1, from_height);
    bool ok = AR_STEP_DONE(s);
    AR_FINALIZE(s);
    return ok;
}

bool db_sapling_note_clear_witness(struct node_db *ndb, const uint8_t txid[32],
                                   uint32_t output_index)
{
    if (!ndb || !ndb->open || !txid) return false;
    sqlite3_stmt *s = NULL;
    sqlite3_prepare_v2(node_db_wallet_sqlite(ndb),
        "UPDATE wallet_sapling_notes SET witness_data=NULL, witness_height=0"
        " WHERE txid=? AND output_index=?",
        -1, &s, NULL);
    if (!s) LOG_FAIL("sapling_note", "prepare failed: %s", sqlite3_errmsg(node_db_wallet_sqlite(ndb)));
    AR_BIND_BLOB(s, 1, txid, 32);
    AR_BIND_INT(s, 2, (int)output_index);
    bool ok = AR_STEP_DONE(s);
    AR_FINALIZE(s);
    return ok;
}

struct sapling_witness_cursor { // hardening-ok: SQLite keyset position, not a byte reader
    uint8_t txid[32];
    int64_t output_index;
    bool started;
};

static bool sapling_witness_cursor_read(
    sqlite3_stmt *s, struct sapling_witness_cursor *cursor)
{
    if (sqlite3_column_type(s, 0) != SQLITE_BLOB ||
        sqlite3_column_bytes(s, 0) != 32 || !sqlite3_column_blob(s, 0) ||
        sqlite3_column_type(s, 1) != SQLITE_INTEGER ||
        sqlite3_column_int64(s, 1) < 0 ||
        sqlite3_column_int64(s, 1) > UINT32_MAX)
        return false;
    memcpy(cursor->txid, sqlite3_column_blob(s, 0), 32);
    cursor->output_index = sqlite3_column_int64(s, 1);
    cursor->started = true;
    return true;
}

static int sapling_next_witness(struct node_db *ndb, int height,
                                struct sapling_witness_cursor *cursor)
{
    sqlite3_stmt *s = NULL;
    const char *sql = cursor->started
        ? "SELECT txid,output_index FROM wallet_sapling_notes"
          " WHERE spent_txid IS NULL AND witness_data IS NOT NULL"
          " AND witness_height>=?1 AND (txid,output_index)>(?2,?3)"
          " ORDER BY txid,output_index LIMIT 1"
        : "SELECT txid,output_index FROM wallet_sapling_notes"
          " WHERE spent_txid IS NULL AND witness_data IS NOT NULL"
          " AND witness_height>=?1 ORDER BY txid,output_index LIMIT 1";
    int rc = sqlite3_prepare_v2(node_db_wallet_sqlite(ndb), sql, -1, &s, NULL);
    if (rc == SQLITE_OK) rc = sqlite3_bind_int(s, 1, height);
    if (rc == SQLITE_OK && cursor->started)
        rc = sqlite3_bind_blob(s, 2, cursor->txid, 32, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK && cursor->started)
        rc = sqlite3_bind_int64(s, 3, cursor->output_index);
    if (rc == SQLITE_OK) rc = AR_STEP_ROW_READONLY(s);
    int result = -1;
    if (rc == SQLITE_DONE) result = 0;
    else if (rc == SQLITE_ROW && sapling_witness_cursor_read(s, cursor))
        result = 1;
    if (sqlite3_finalize(s) != SQLITE_OK) result = -1;
    return result;
}

static int sapling_witness_txid_compare(const void *key, const void *item)
{
    const struct db_wallet_txid_ref *ref = item;
    return memcmp(key, ref->txid, 32);
}

static bool sapling_clear_cursor_witness(
    struct node_db *ndb, const struct sapling_witness_cursor *cursor)
{
    sqlite3_stmt *s = NULL;
    AR_WALLET_PREPARE_BOOL(ndb, s,
        "UPDATE wallet_sapling_notes SET witness_data=NULL,witness_height=0"
        " WHERE txid=? AND output_index=?");
    bool bound = AR_BIND_BLOB(s, 1, cursor->txid, 32) == SQLITE_OK &&
                 AR_BIND_INT(s, 2, cursor->output_index) == SQLITE_OK;
    bool ok = bound && AR_STEP_DONE(s);
    if (sqlite3_finalize(s) != SQLITE_OK) ok = false;
    return ok;
}

bool db_sapling_note_clear_witnesses_from_except(
    struct node_db *ndb, int from_height,
    const struct db_wallet_txid_ref *excluded, size_t count)
{
    if (!ndb || !ndb->open || !node_db_wallet_sqlite(ndb) || (count && !excluded))
        LOG_FAIL("sapling_note", "clear witnesses: invalid exclusions");
    struct sapling_witness_cursor cursor = {0};
    for (;;) {
        int next = sapling_next_witness(ndb, from_height, &cursor);
        if (next < 0)
            LOG_FAIL("sapling_note", "clear witnesses: reading next note failed");
        if (!next) return true;
        if (count && bsearch(cursor.txid, excluded, count, sizeof(*excluded),
                             sapling_witness_txid_compare))
            continue;
        if (!sapling_clear_cursor_witness(ndb, &cursor))
            LOG_FAIL("sapling_note", "clear witnesses: update failed");
    }
}

bool db_sapling_note_save_witness_and_nullifier(
    struct node_db *ndb, const uint8_t txid[32], uint32_t output_index,
    const uint8_t *witness_blob, size_t blob_len, int height,
    const uint8_t nullifier[32])
{
    if (!ndb || !ndb->open || !txid || !witness_blob || blob_len == 0 ||
        blob_len > INT_MAX || !nullifier)
        return false;
    struct db_sapling_note note;
    sqlite3_stmt *read = NULL;
    AR_WALLET_PREPARE_BOOL(ndb, read,
        "SELECT txid,output_index,value,rcm,memo,ivk,diversifier,pk_d,cm,"
        "nullifier,block_height,source FROM wallet_sapling_notes"
        " WHERE txid=? AND output_index=?");
    AR_BIND_BLOB(read, 1, txid, 32);
    AR_BIND_INT(read, 2, (int)output_index);
    if (!AR_STEP_ROW(read)) {
        AR_FINALIZE(read);
        return false;
    }
    db_sapling_note_read_row(read, 0, &note);
    AR_FINALIZE(read);
    memcpy(note.nullifier, nullifier, sizeof(note.nullifier));

    struct ar_callbacks *cbs = db_sapling_note_callbacks();
    sqlite3_stmt *s = NULL;
    AR_WALLET_ADHOC_SAVE(ndb, s,
        "UPDATE wallet_sapling_notes SET witness_data=?,witness_height=?,"
        " nullifier=? WHERE txid=? AND output_index=?",
        cbs, "sapling_note", &note, db_sapling_note_validate,
        if (AR_BIND_BLOB(s, 1, witness_blob, blob_len) != SQLITE_OK ||
            AR_BIND_INT(s, 2, height) != SQLITE_OK ||
            AR_BIND_BLOB(s, 3, note.nullifier, 32) != SQLITE_OK ||
            AR_BIND_BLOB(s, 4, note.txid, 32) != SQLITE_OK ||
            AR_BIND_INT(s, 5, (int)note.output_index) != SQLITE_OK) {
            AR_FINALIZE(s);
            return false;
        });
}

static bool sapling_witness_columns_valid(sqlite3_stmt *s, const void *data,
                                          int len)
{
    return data && len > 0 && len <= 8192 &&
           sqlite3_column_type(s, 0) == SQLITE_BLOB &&
           sqlite3_column_type(s, 1) == SQLITE_INTEGER;
}

int db_sapling_note_load_witness_checked(struct node_db *ndb,
                                   const uint8_t txid[32], uint32_t output_index,
                                   uint8_t **witness_blob_out, size_t *blob_len_out,
                                   int *height_out)
{
    if (!ndb || !ndb->open || !txid || !witness_blob_out || !blob_len_out)
        return -1;
    sqlite3_stmt *s = NULL;
    int prepared = sqlite3_prepare_v2(node_db_wallet_sqlite(ndb),
        "SELECT witness_data,witness_height FROM wallet_sapling_notes"
        " WHERE txid=? AND output_index=?",
        -1, &s, NULL);
    if (prepared != SQLITE_OK) {
        sqlite3_finalize(s);
        LOG_ERR("sapling_note", "witness prepare failed: %s", sqlite3_errmsg(node_db_wallet_sqlite(ndb)));
    }
    AR_BIND_BLOB(s, 1, txid, 32);
    AR_BIND_INT(s, 2, (int)output_index);
    if (!AR_STEP_ROW(s)) { AR_FINALIZE(s); return -1; }

    if (sqlite3_column_type(s, 0) == SQLITE_NULL) {
        AR_FINALIZE(s);
        return 0;
    }

    int wlen = AR_COL_BYTES(s, 0);
    const void *wdata = sqlite3_column_blob(s, 0);
    if (!sapling_witness_columns_valid(s, wdata, wlen)) {
        AR_FINALIZE(s);
        return -1;
    }

    *witness_blob_out = zcl_malloc((size_t)wlen, "wallet_tx witness blob");
    if (!*witness_blob_out) { AR_FINALIZE(s); return -1; }
    memcpy(*witness_blob_out, wdata, (size_t)wlen);
    *blob_len_out = (size_t)wlen;
    if (height_out)
        *height_out = (int)AR_COL_INT(s, 1);
    AR_FINALIZE(s);
    return 1;
}

bool db_sapling_note_load_witness(struct node_db *ndb,
    const uint8_t txid[32], uint32_t output_index, uint8_t **witness_blob_out,
    size_t *blob_len_out, int *height_out)
{
    return db_sapling_note_load_witness_checked(ndb, txid, output_index,
        witness_blob_out, blob_len_out, height_out) == 1;
}

bool db_sapling_note_delete_all(struct node_db *ndb)
{
    if (!ndb || !ndb->open)
        return false;
    return node_db_wallet_exec(ndb, "DELETE FROM wallet_sapling_notes");
}

bool db_sapling_note_delete(struct node_db *ndb, const uint8_t txid[32],
                            uint32_t output_index)
{
    if (!ndb || !ndb->open || !txid)
        return false; /* raw-return-ok:invalid delete key is caller error */
    struct db_sapling_note note;
    memset(&note, 0, sizeof(note));
    memcpy(note.txid, txid, sizeof(note.txid));
    note.output_index = output_index;
    struct ar_callbacks *cbs = db_sapling_note_callbacks();
    sqlite3_stmt *s = NULL;
    AR_WALLET_ADHOC_DESTROY(ndb, s,
        "DELETE FROM wallet_sapling_notes WHERE txid=? AND output_index=?",
        cbs, &note,
        AR_BIND_BLOB(s, 1, txid, 32);
        AR_BIND_INT(s, 2, (int)output_index));
}

bool db_sapling_note_delete_for_tx(struct node_db *ndb,
                                   const uint8_t txid[32])
{
    if (!ndb || !ndb->open || !txid)
        return false;
    for (;;) {
        sqlite3_stmt *s = NULL;
        AR_WALLET_PREPARE_BOOL(ndb, s,
            "SELECT output_index FROM wallet_sapling_notes"
            " WHERE txid=? LIMIT 1");
        int rc = AR_BIND_BLOB(s, 1, txid, 32);
        if (rc == SQLITE_OK) rc = AR_STEP_ROW_READONLY(s);
        if (rc != SQLITE_ROW) {
            AR_FINALIZE(s);
            return rc == SQLITE_DONE;
        }
        uint32_t output_index = (uint32_t)AR_COL_INT(s, 0);
        AR_FINALIZE(s);
        if (!db_sapling_note_delete(ndb, txid, output_index) ||
            sqlite3_changes(node_db_wallet_sqlite(ndb)) == 0)
            LOG_FAIL("sapling_note", "delete for transaction made no progress");
    }
}

bool db_sapling_note_delete_for_tx_at_height(struct node_db *ndb,
                                             const uint8_t txid[32], int height)
{
    if (!ndb || !ndb->open || !txid || height < 0)
        LOG_FAIL("sapling_note", "delete for transaction at height: invalid argument");
    for (;;) {
        sqlite3_stmt *s = NULL;
        AR_WALLET_PREPARE_BOOL(ndb, s,
            "SELECT output_index FROM wallet_sapling_notes"
            " WHERE txid=? AND block_height=? LIMIT 1");
        int rc = AR_BIND_BLOB(s, 1, txid, 32);
        if (rc == SQLITE_OK) rc = AR_BIND_INT(s, 2, height);
        if (rc == SQLITE_OK) rc = AR_STEP_ROW_READONLY(s);
        if (rc != SQLITE_ROW) {
            AR_FINALIZE(s);
            return rc == SQLITE_DONE;
        }
        uint32_t output_index = (uint32_t)AR_COL_INT(s, 0);
        AR_FINALIZE(s);
        if (!db_sapling_note_delete(ndb, txid, output_index))
            LOG_FAIL("sapling_note", "delete for transaction at height failed");
        if (sqlite3_changes(node_db_wallet_sqlite(ndb)) == 0)
            LOG_FAIL("sapling_note", "delete for transaction at height made no progress");
    }
}

static bool sapling_indices_grow(uint32_t **rows, size_t *capacity)
{
    size_t next = *capacity ? *capacity * 2 : 8;
    if (next < *capacity || next > SIZE_MAX / sizeof(**rows)) return false;
    void *grown = zcl_realloc(*rows, next * sizeof(**rows), "sapling note indices");
    if (!grown) return false;
    *rows = grown;
    *capacity = next;
    return true;
}

static bool sapling_indices_collect(sqlite3_stmt *s, uint32_t **rows,
                                    size_t *used)
{
    size_t capacity = 0;
    int rc;
    while ((rc = AR_STEP_ROW_READONLY(s)) == SQLITE_ROW) {
        int64_t value = sqlite3_column_int64(s, 0);
        if (sqlite3_column_type(s, 0) != SQLITE_INTEGER ||
            value < 0 || value > UINT32_MAX ||
            (*used == capacity && !sapling_indices_grow(rows, &capacity)))
            return false;
        (*rows)[(*used)++] = (uint32_t)value;
    }
    return rc == SQLITE_DONE;
}

bool db_sapling_note_indices_at_height(struct node_db *ndb,
    const uint8_t txid[32], int height, uint32_t **indices, size_t *count)
{
    if (!indices || !count)
        LOG_FAIL("sapling_note", "note indices: missing outputs");
    *indices = NULL;
    *count = 0;
    if (!ndb || !ndb->open || !node_db_wallet_sqlite(ndb) || !txid || height < 0)
        LOG_FAIL("sapling_note", "note indices: invalid arguments");
    sqlite3_stmt *s = NULL;
    int rc = sqlite3_prepare_v2(node_db_wallet_sqlite(ndb),
        "SELECT output_index FROM wallet_sapling_notes"
        " WHERE txid=? AND block_height=? ORDER BY output_index", -1, &s, NULL);
    if (rc == SQLITE_OK) rc = sqlite3_bind_blob(s, 1, txid, 32, SQLITE_STATIC);
    if (rc == SQLITE_OK) rc = sqlite3_bind_int(s, 2, height);
    uint32_t *rows = NULL;
    size_t used = 0;
    bool ok = rc == SQLITE_OK && sapling_indices_collect(s, &rows, &used);
    int final_rc = sqlite3_finalize(s);
    if (!ok || final_rc != SQLITE_OK) {
        free(rows);
        LOG_FAIL("sapling_note", "note indices: read failed h=%d", height);
    }
    *indices = rows;
    *count = used;
    return true;
}

bool db_sapling_note_replace_all(struct node_db *ndb,
                                 const struct db_sapling_note *rows,
                                 size_t count)
{
    size_t i = 0;
    bool ok = true;

    if (!ndb || !ndb->open)
        return false;
    if (count > 0 && !rows)
        return false;

    if (!node_db_wallet_begin(ndb)) return false;
    ok = db_sapling_note_delete_all(ndb);
    for (i = 0; ok && i < count; i++)
        ok = db_sapling_note_save(ndb, &rows[i]);
    if (ok && node_db_wallet_commit(ndb)) return true;
    if (!sqlite3_get_autocommit(node_db_wallet_sqlite(ndb))) node_db_wallet_rollback(ndb);
    else ar_after_commit_note_rollback();
    return false;
}

static bool db_sapling_note_delete_view_rows(struct node_db *ndb)
{
    if (!ndb || !ndb->open)
        return false;
    sqlite3_stmt *s = NULL;
    AR_WALLET_EXEC_BOOL(ndb, s,
        "DELETE FROM wallet_sapling_notes WHERE source=?",
        AR_BIND_TEXT(s, 1, DB_SAPLING_NOTE_SOURCE_VIEW));
}

bool db_sapling_note_replace_view_rows(struct node_db *ndb,
                                       const struct db_sapling_note *rows,
                                       size_t count)
{
    size_t i = 0;
    bool ok = true;

    if (!ndb || !ndb->open)
        return false;
    if (count > 0 && !rows)
        return false;

    if (!node_db_wallet_begin(ndb)) return false;
    ok = db_sapling_note_delete_view_rows(ndb);
    for (i = 0; ok && i < count; i++) {
        struct db_sapling_note row = rows[i];
        snprintf(row.source, sizeof(row.source), "%s",
                 DB_SAPLING_NOTE_SOURCE_VIEW);
        ok = db_sapling_note_save(ndb, &row);
    }
    if (ok && node_db_wallet_commit(ndb)) return true;
    if (!sqlite3_get_autocommit(node_db_wallet_sqlite(ndb))) node_db_wallet_rollback(ndb);
    else ar_after_commit_note_rollback();
    return false;
}

void db_sapling_note_free(struct db_sapling_note *n)
{
    if (!n) return;
    free(n->witness_data);
    n->witness_data = NULL;
    n->witness_data_len = 0;
}

/* ── Relationships ─────────────────────────────────────────────── */

/* SaplingNote belongs_to :sapling_key */
bool db_sapling_note_key(struct node_db *ndb, const struct db_sapling_note *n,
                         struct db_sapling_key *out)
{
    return db_sapling_key_find_by_ivk(ndb, n->ivk, out);
}
