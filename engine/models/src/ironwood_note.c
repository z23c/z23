/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * ActiveRecord persistence for Ironwood (Orchard / PostNu6_3) keys and notes. */

#include "models/ironwood_note.h"
#include "models/activerecord.h"
#include "models/database.h"
#include "models/database_internal.h"
#include "models/query_builder.h"
#include "base/cleanse.h"
#include "base/safe_alloc.h"
#include "util/ar_step_readonly.h"

#include <limits.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static struct ar_callbacks g_iw_key_cbs;
static struct ar_callbacks g_iw_note_cbs;

struct ar_callbacks *db_ironwood_key_callbacks(void) { return &g_iw_key_cbs; }
struct ar_callbacks *db_ironwood_note_callbacks(void) { return &g_iw_note_cbs; }

static const enum qb_column k_iw_key_cols[] = {
    QB_C_wallet_ironwood_keys_ivk,
    QB_C_wallet_ironwood_keys_sk,
    QB_C_wallet_ironwood_keys_ak,
    QB_C_wallet_ironwood_keys_nk,
    QB_C_wallet_ironwood_keys_rivk,
    QB_C_wallet_ironwood_keys_dk,
    QB_C_wallet_ironwood_keys_ovk,
    QB_C_wallet_ironwood_keys_child_index,
    QB_C_wallet_ironwood_keys_next_diversifier,
    QB_C_wallet_ironwood_keys_address,
};

static const enum qb_column k_iw_note_cols[] = {
    QB_C_wallet_ironwood_notes_txid,
    QB_C_wallet_ironwood_notes_action_index,
    QB_C_wallet_ironwood_notes_value,
    QB_C_wallet_ironwood_notes_rho,
    QB_C_wallet_ironwood_notes_rseed,
    QB_C_wallet_ironwood_notes_memo,
    QB_C_wallet_ironwood_notes_ivk,
    QB_C_wallet_ironwood_notes_diversifier,
    QB_C_wallet_ironwood_notes_pk_d,
    QB_C_wallet_ironwood_notes_cmx,
    QB_C_wallet_ironwood_notes_nullifier,
    QB_C_wallet_ironwood_notes_block_height,
    QB_C_wallet_ironwood_notes_spent_txid,
    QB_C_wallet_ironwood_notes_address,
    QB_C_wallet_ironwood_notes_witness_data,
    QB_C_wallet_ironwood_notes_witness_height,
};

static const enum qb_column k_iw_note_pk[] = {
    QB_C_wallet_ironwood_notes_txid,
    QB_C_wallet_ironwood_notes_action_index,
};

static bool all_zero(const uint8_t *p, size_t n)
{
    uint8_t acc = 0;
    for (size_t i = 0; i < n; i++) acc |= p[i];
    return acc == 0;
}

static bool copy_blob_exact(sqlite3_stmt *s, int col, uint8_t *dst, size_t len)
{
    const void *p = sqlite3_column_blob(s, col);
    int n = sqlite3_column_bytes(s, col);
    if (!p || (size_t)n != len) return false;
    memcpy(dst, p, len);
    return true;
}

static size_t copy_opt_blob(sqlite3_stmt *s, int col, uint8_t *dst, size_t max_len)
{
    const void *p = sqlite3_column_blob(s, col);
    int len = sqlite3_column_bytes(s, col);
    if (!p || len <= 0 || (size_t)len > max_len) return 0;
    memcpy(dst, p, (size_t)len);
    return (size_t)len;
}

bool db_ironwood_key_validate(const struct db_ironwood_key *k, struct ar_errors *err)
{
    ar_errors_clear(err);
    if (!k) { ar_errors_add(err, "key", "is null"); return false; }
    validates_custom(err, !all_zero(k->ivk, 32), "ivk", "cannot be zero");
    validates_custom(err, !all_zero(k->ak, 32), "ak", "cannot be zero");
    validates_custom(err, !all_zero(k->dk, 32), "dk", "cannot be zero");
    validates_custom(err, k->sk_len > 0 && k->sk_len <= DB_IRONWOOD_SK_MAX,
                     "sk", "must be 1..DB_IRONWOOD_SK_MAX bytes");
    validates_non_negative(err, k, child_index);
    validates_non_negative(err, k, next_diversifier);
    return err->count == 0;
}

bool db_ironwood_note_validate(const struct db_ironwood_note *n, struct ar_errors *err)
{
    ar_errors_clear(err);
    if (!n) { ar_errors_add(err, "note", "is null"); return false; }
    validates_custom(err, !all_zero(n->txid, 32), "txid", "cannot be zero");
    validates_custom(err, !all_zero(n->ivk, 32), "ivk", "cannot be zero");
    validates_custom(err, !all_zero(n->nullifier, 32), "nullifier", "cannot be zero");
    validates_custom(err, !all_zero(n->cmx, 32), "cmx", "cannot be zero");
    validates_custom(err, !all_zero(n->pk_d, 32), "pk_d", "cannot be zero");
    validates_non_negative(err, n, action_index);
    validates_money_range(err, n, value, 2100000000000000LL);
    validates_custom(err, n->memo_len <= DB_IRONWOOD_MEMO_LEN, "memo", "exceeds 512 bytes");
    validates_custom(err, n->witness_len <= DB_IRONWOOD_WITNESS_MAX, "witness_data", "too large");
    return err->count == 0;
}

bool db_ironwood_key_save(struct node_db *ndb, const struct db_ironwood_key *input)
{
    if (!ndb || !ndb->open || !input) return false;
    struct db_ironwood_key row = *input;
    struct db_ironwood_key *k = &row;
    struct ar_callbacks *cbs = db_ironwood_key_callbacks();
    AR_BEGIN_SAVE(cbs, "ironwood_key", k, db_ironwood_key_validate);

    struct qb q;
    qb_insert(&q, QB_T_wallet_ironwood_keys, QB_INSERT_OR_REPLACE);
    qb_value_blob(&q, QB_C_wallet_ironwood_keys_ivk, k->ivk, 32);
    qb_value_blob(&q, QB_C_wallet_ironwood_keys_sk, k->sk, k->sk_len);
    qb_value_blob(&q, QB_C_wallet_ironwood_keys_ak, k->ak, 32);
    qb_value_blob(&q, QB_C_wallet_ironwood_keys_nk, k->nk, 32);
    qb_value_blob(&q, QB_C_wallet_ironwood_keys_rivk, k->rivk, 32);
    qb_value_blob(&q, QB_C_wallet_ironwood_keys_dk, k->dk, 32);
    qb_value_blob(&q, QB_C_wallet_ironwood_keys_ovk, k->ovk, 32);
    qb_value_int(&q, QB_C_wallet_ironwood_keys_child_index, k->child_index);
    qb_value_int(&q, QB_C_wallet_ironwood_keys_next_diversifier, k->next_diversifier);
    qb_value_text(&q, QB_C_wallet_ironwood_keys_address, k->address);

    sqlite3_stmt *s = NULL;
    bool ok = qb_prepare_db(node_db_wallet_sqlite(ndb), &q, &s) && AR_STEP_DONE(s);
    AR_FINALIZE(s);
    memory_cleanse(&row, sizeof row);
    AR_FINISH_SAVE(cbs, k, ok);
}

static bool read_key_row(sqlite3_stmt *s, struct db_ironwood_key *k)
{
    memset(k, 0, sizeof *k);
    if (!copy_blob_exact(s, 0, k->ivk, 32) || !copy_blob_exact(s, 2, k->ak, 32) ||
        !copy_blob_exact(s, 3, k->nk, 32) || !copy_blob_exact(s, 4, k->rivk, 32) ||
        !copy_blob_exact(s, 5, k->dk, 32) || !copy_blob_exact(s, 6, k->ovk, 32))
        return false;
    k->sk_len = copy_opt_blob(s, 1, k->sk, DB_IRONWOOD_SK_MAX);
    k->child_index = sqlite3_column_int(s, 7);
    k->next_diversifier = sqlite3_column_int64(s, 8);
    const char *addr = (const char *)sqlite3_column_text(s, 9);
    if (addr) snprintf(k->address, sizeof k->address, "%s", addr);
    return true;
}

int db_ironwood_key_list_all(struct node_db *ndb, struct db_ironwood_key **out)
{
    if (!ndb || !ndb->open || !out) return -1;
    *out = NULL;
    struct qb q;
    qb_select(&q, QB_T_wallet_ironwood_keys);
    qb_select_columns(&q, k_iw_key_cols, sizeof(k_iw_key_cols) / sizeof(k_iw_key_cols[0]));
    qb_order_by(&q, QB_C_wallet_ironwood_keys_child_index, QB_ASC);

    sqlite3_stmt *s = NULL;
    if (!qb_prepare_db(node_db_wallet_sqlite(ndb), &q, &s)) return -1;
    size_t count = 0, cap = 0;
    struct db_ironwood_key *arr = NULL;
    int rc;
    while ((rc = AR_STEP_ROW_READONLY(s)) == SQLITE_ROW) {
        if (count == cap) {
            size_t next = cap ? cap * 2 : 4;
            struct db_ironwood_key *grown = zcl_realloc(arr, next * sizeof *arr, "iw_keys");
            if (!grown) { rc = SQLITE_NOMEM; break; }
            arr = grown;
            cap = next;
        }
        if (read_key_row(s, &arr[count])) count++;
    }
    sqlite3_finalize(s);
    if (rc != SQLITE_DONE) {
        if (arr) memory_cleanse(arr, cap * sizeof *arr);
        free(arr);
        return -1;
    }
    *out = arr;
    return (int)count;
}

bool db_ironwood_key_reserve_diversifier(struct node_db *ndb, const uint8_t ivk[32],
                                         uint64_t *index_out)
{
    if (!ndb || !ndb->open || !ivk || !index_out) return false;
    *index_out = 0;
    sqlite3 *conn = node_db_wallet_sqlite(ndb);

    struct qb qsel;
    qb_select(&qsel, QB_T_wallet_ironwood_keys);
    qb_select_column(&qsel, QB_C_wallet_ironwood_keys_next_diversifier);
    qb_where_blob(&qsel, QB_C_wallet_ironwood_keys_ivk, QB_EQ, ivk, 32);
    sqlite3_stmt *sel = NULL;
    if (!qb_prepare_db(conn, &qsel, &sel)) return false;
    int rc = AR_STEP_ROW_READONLY(sel);
    int64_t cur = (rc == SQLITE_ROW) ? sqlite3_column_int64(sel, 0) : -1;
    sqlite3_finalize(sel);
    if (rc != SQLITE_ROW || cur < 0 || cur == INT64_MAX) return false;

    /* Compare-and-swap on next_diversifier so concurrent callers never reuse an index. */
    struct qb qupd;
    qb_update(&qupd, QB_T_wallet_ironwood_keys);
    qb_set_int(&qupd, QB_C_wallet_ironwood_keys_next_diversifier, cur + 1);
    qb_where_blob(&qupd, QB_C_wallet_ironwood_keys_ivk, QB_EQ, ivk, 32);
    qb_where_int(&qupd, QB_C_wallet_ironwood_keys_next_diversifier, QB_EQ, cur);
    sqlite3_stmt *upd = NULL;
    bool ok = qb_prepare_db(conn, &qupd, &upd) && AR_STEP_DONE(upd) &&
              sqlite3_changes(conn) == 1;
    AR_FINALIZE(upd);
    if (ok) *index_out = (uint64_t)cur;
    return ok;
}

static void build_note_insert_part1(struct qb *q, const struct db_ironwood_note *n)
{
    qb_value_blob(q, QB_C_wallet_ironwood_notes_txid, n->txid, 32);
    qb_value_int(q, QB_C_wallet_ironwood_notes_action_index, n->action_index);
    qb_value_int(q, QB_C_wallet_ironwood_notes_value, n->value);
    qb_value_blob(q, QB_C_wallet_ironwood_notes_rho, n->rho, 32);
    qb_value_blob(q, QB_C_wallet_ironwood_notes_rseed, n->rseed, 32);
    if (n->memo_len > 0)
        qb_value_blob(q, QB_C_wallet_ironwood_notes_memo, n->memo, n->memo_len);
    else
        qb_value_null(q, QB_C_wallet_ironwood_notes_memo);
    qb_value_blob(q, QB_C_wallet_ironwood_notes_ivk, n->ivk, 32);
    qb_value_blob(q, QB_C_wallet_ironwood_notes_diversifier, n->diversifier, 11);
}

static void build_note_insert_part2(struct qb *q, const struct db_ironwood_note *n)
{
    qb_value_blob(q, QB_C_wallet_ironwood_notes_pk_d, n->pk_d, 32);
    qb_value_blob(q, QB_C_wallet_ironwood_notes_cmx, n->cmx, 32);
    qb_value_blob(q, QB_C_wallet_ironwood_notes_nullifier, n->nullifier, 32);
    qb_value_int(q, QB_C_wallet_ironwood_notes_block_height, n->block_height);
    if (n->spent)
        qb_value_blob(q, QB_C_wallet_ironwood_notes_spent_txid, n->spent_txid, 32);
    else
        qb_value_null(q, QB_C_wallet_ironwood_notes_spent_txid);
    qb_value_text(q, QB_C_wallet_ironwood_notes_address, n->address);
    if (n->witness_len > 0)
        qb_value_blob(q, QB_C_wallet_ironwood_notes_witness_data, n->witness_data, n->witness_len);
    else
        qb_value_null(q, QB_C_wallet_ironwood_notes_witness_data);
    qb_value_int(q, QB_C_wallet_ironwood_notes_witness_height, n->witness_height);
}

bool db_ironwood_note_save(struct node_db *ndb, const struct db_ironwood_note *input)
{
    if (!ndb || !ndb->open || !input) return false;
    struct db_ironwood_note row = *input;
    struct db_ironwood_note *n = &row;
    struct ar_callbacks *cbs = db_ironwood_note_callbacks();
    AR_BEGIN_SAVE(cbs, "ironwood_note", n, db_ironwood_note_validate);

    /* Upsert on (txid, action_index) without clearing an existing spent_txid on rescan. */
    struct qb q;
    qb_insert(&q, QB_T_wallet_ironwood_notes, QB_INSERT_PLAIN);
    build_note_insert_part1(&q, n);
    build_note_insert_part2(&q, n);
    qb_on_conflict_do_update(&q, k_iw_note_pk, 2);
    qb_conflict_set_excluded(&q, QB_C_wallet_ironwood_notes_block_height);
    qb_conflict_set_excluded(&q, QB_C_wallet_ironwood_notes_address);
    if (n->witness_len > 0) {
        qb_conflict_set_excluded(&q, QB_C_wallet_ironwood_notes_witness_data);
        qb_conflict_set_excluded(&q, QB_C_wallet_ironwood_notes_witness_height);
    }

    sqlite3_stmt *s = NULL;
    bool ok = qb_prepare_db(node_db_wallet_sqlite(ndb), &q, &s) && AR_STEP_DONE(s);
    AR_FINALIZE(s);
    memory_cleanse(&row, sizeof row);
    AR_FINISH_SAVE(cbs, n, ok);
}

bool db_ironwood_note_mark_spent(struct node_db *ndb, const uint8_t nullifier[32],
                                 const uint8_t spent_txid[32])
{
    if (!ndb || !ndb->open || !nullifier || !spent_txid) return false;
    struct qb q;
    qb_update(&q, QB_T_wallet_ironwood_notes);
    qb_set_blob(&q, QB_C_wallet_ironwood_notes_spent_txid, spent_txid, 32);
    qb_where_blob(&q, QB_C_wallet_ironwood_notes_nullifier, QB_EQ, nullifier, 32);

    sqlite3_stmt *s = NULL;
    bool ok = qb_prepare_db(node_db_wallet_sqlite(ndb), &q, &s) && AR_STEP_DONE(s);
    AR_FINALIZE(s);
    return ok;
}

static bool read_note_fixed_blobs(sqlite3_stmt *s, struct db_ironwood_note *n)
{
    return copy_blob_exact(s, 0, n->txid, 32) &&
           copy_blob_exact(s, 3, n->rho, 32) &&
           copy_blob_exact(s, 4, n->rseed, 32) &&
           copy_blob_exact(s, 6, n->ivk, 32) &&
           copy_blob_exact(s, 7, n->diversifier, 11) &&
           copy_blob_exact(s, 8, n->pk_d, 32) &&
           copy_blob_exact(s, 9, n->cmx, 32) &&
           copy_blob_exact(s, 10, n->nullifier, 32);
}

static bool read_note_row(sqlite3_stmt *s, struct db_ironwood_note *n)
{
    memset(n, 0, sizeof *n);
    if (!read_note_fixed_blobs(s, n)) return false;
    n->action_index = sqlite3_column_int(s, 1);
    n->value = sqlite3_column_int64(s, 2);
    n->memo_len = copy_opt_blob(s, 5, n->memo, DB_IRONWOOD_MEMO_LEN);
    n->block_height = sqlite3_column_int(s, 11);
    if (sqlite3_column_type(s, 12) == SQLITE_BLOB && copy_blob_exact(s, 12, n->spent_txid, 32))
        n->spent = true;
    const char *addr = (const char *)sqlite3_column_text(s, 13);
    if (addr) snprintf(n->address, sizeof n->address, "%s", addr);
    n->witness_len = copy_opt_blob(s, 14, n->witness_data, DB_IRONWOOD_WITNESS_MAX);
    n->witness_height = sqlite3_column_int(s, 15);
    return true;
}

static int collect_note_rows(sqlite3_stmt *s, struct db_ironwood_note **out)
{
    size_t count = 0, cap = 0;
    struct db_ironwood_note *arr = NULL;
    int rc;
    while ((rc = AR_STEP_ROW_READONLY(s)) == SQLITE_ROW) {
        if (count == cap) {
            size_t next = cap ? cap * 2 : 8;
            struct db_ironwood_note *grown = zcl_realloc(arr, next * sizeof *arr, "iw_notes");
            if (!grown) { rc = SQLITE_NOMEM; break; }
            arr = grown;
            cap = next;
        }
        if (read_note_row(s, &arr[count])) count++;
    }
    sqlite3_finalize(s);
    if (rc != SQLITE_DONE) { free(arr); return -1; }
    *out = arr;
    return (int)count;
}

int db_ironwood_note_list_unspent_alloc(struct node_db *ndb, struct db_ironwood_note **out)
{
    if (!ndb || !ndb->open || !out) return -1;
    *out = NULL;
    struct qb q;
    qb_select(&q, QB_T_wallet_ironwood_notes);
    qb_select_columns(&q, k_iw_note_cols, sizeof(k_iw_note_cols) / sizeof(k_iw_note_cols[0]));
    qb_where_null(&q, QB_C_wallet_ironwood_notes_spent_txid, true);
    qb_order_by(&q, QB_C_wallet_ironwood_notes_block_height, QB_ASC);

    sqlite3_stmt *s = NULL;
    if (!qb_prepare_db(node_db_wallet_sqlite(ndb), &q, &s)) return -1;
    return collect_note_rows(s, out);
}

int db_ironwood_note_list_by_address_alloc(struct node_db *ndb, const char *address,
                                           struct db_ironwood_note **out)
{
    if (!ndb || !ndb->open || !address || !address[0] || !out) return -1;
    *out = NULL;
    struct qb q;
    qb_select(&q, QB_T_wallet_ironwood_notes);
    qb_select_columns(&q, k_iw_note_cols, sizeof(k_iw_note_cols) / sizeof(k_iw_note_cols[0]));
    qb_where_text(&q, QB_C_wallet_ironwood_notes_address, QB_EQ, address);
    qb_order_by(&q, QB_C_wallet_ironwood_notes_block_height, QB_DESC);

    sqlite3_stmt *s = NULL;
    if (!qb_prepare_db(node_db_wallet_sqlite(ndb), &q, &s)) return -1;
    return collect_note_rows(s, out);
}

bool db_ironwood_note_update_witness(struct node_db *ndb, const uint8_t txid[32],
                                     int action_index, const uint8_t *witness_data,
                                     size_t witness_len, int witness_height)
{
    if (!ndb || !ndb->open || !txid || !witness_data || !witness_len ||
        witness_len > DB_IRONWOOD_WITNESS_MAX)
        return false;
    struct qb q;
    qb_update(&q, QB_T_wallet_ironwood_notes);
    qb_set_blob(&q, QB_C_wallet_ironwood_notes_witness_data, witness_data, witness_len);
    qb_set_int(&q, QB_C_wallet_ironwood_notes_witness_height, witness_height);
    qb_where_blob(&q, QB_C_wallet_ironwood_notes_txid, QB_EQ, txid, 32);
    qb_where_int(&q, QB_C_wallet_ironwood_notes_action_index, QB_EQ, action_index);

    sqlite3_stmt *s = NULL;
    bool ok = qb_prepare_db(node_db_wallet_sqlite(ndb), &q, &s) && AR_STEP_DONE(s);
    AR_FINALIZE(s);
    return ok;
}
