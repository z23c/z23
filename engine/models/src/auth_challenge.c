/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * Auth-challenge model (single-use login nonce). See auth_challenge.h. The
 * consume is one atomic UPDATE with RETURNING, so a nonce can be
 * spent at most once. All writes go through the AR lifecycle. */

#include "util/log_macros.h"
#include "util/ar_step_readonly.h"
#include "models/auth_challenge.h"
#include "models/query_builder.h"
#include "config/runtime.h"
#include "json/json.h"
#include <string.h>

struct ar_callbacks *db_auth_challenge_callbacks(void)
{
    static struct ar_callbacks callbacks;
    return &callbacks;
}

static bool auth_challenge_is_hex(const char *s)
{
    if (!s || !s[0])
        return false;
    for (const char *p = s; *p; p++) {
        char c = *p;
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
              (c >= 'A' && c <= 'F')))
            return false;
    }
    return true;
}

bool db_auth_challenge_validate(const struct db_auth_challenge *c,
                                struct ar_errors *errors)
{
    ar_errors_clear(errors);
    if (!c) {
        validates_custom(errors, false, "record", "is null");
        return false;
    }
    validates_string_present(errors, c->nonce_hex, "nonce_hex");
    validates_string_present(errors, c->address, "address");
    validates_custom(errors, memchr(c->nonce_hex, 0, sizeof(c->nonce_hex)) &&
        auth_challenge_is_hex(c->nonce_hex),
        "nonce_hex", "is not a valid sign-in code; request a new code and try again");
    validates_custom(errors, memchr(c->address, 0, sizeof(c->address)),
        "address", "is too long; check the sign-in address and try again");
    validates_non_negative(errors, c, issued_at);
    validates_custom(errors, c->expires_at > c->issued_at,
        "expires_at", "must be later than the sign-in code's creation time; request a new code");
    return !ar_errors_any(errors);
}

bool db_auth_challenge_save(struct node_db *ndb,
                            const struct db_auth_challenge *c)
{
    struct ar_callbacks *cbs;
    if (!ndb || !ndb->open || !c) {
        LOG_FAIL("model", "db_auth_challenge_save: bad args");
        return false;
    }
    cbs = db_auth_challenge_callbacks();
    AR_BEGIN_SAVE(cbs, "auth_challenge", c, db_auth_challenge_validate);
    struct qb q;
    qb_insert(&q, QB_T_auth_challenges, QB_INSERT_PLAIN);
    qb_value_text(&q, QB_C_auth_challenges_nonce_hex, c->nonce_hex);
    qb_value_text(&q, QB_C_auth_challenges_address, c->address);
    qb_value_int(&q, QB_C_auth_challenges_issued_at, c->issued_at);
    qb_value_int(&q, QB_C_auth_challenges_expires_at, c->expires_at);
    qb_value_int(&q, QB_C_auth_challenges_consumed, c->consumed ? 1 : 0);
    sqlite3_stmt *s = NULL;
    if (!QB_PREPARE(ndb, &q, s))
        LOG_FAIL("model", "db_auth_challenge_save: %s", qb_error(&q));
    bool saved = AR_STEP_DONE(s);
    AR_FINALIZE(s);
    AR_FINISH_SAVE(cbs, c, saved);
}

static bool auth_challenge_read_text(sqlite3_stmt *s, int col,
                                     char *out, size_t capacity)
{
    if (sqlite3_column_type(s, col) != SQLITE_TEXT)
        return false;
    const char *value = AR_COL_TEXT(s, col);
    int len = AR_COL_BYTES(s, col);
    if (!value || len <= 0 || (size_t)len >= capacity ||
        memchr(value, 0, (size_t)len))
        return false;
    memcpy(out, value, (size_t)len + 1);
    return true;
}

static bool auth_challenge_read(sqlite3_stmt *s, struct db_auth_challenge *out)
{
    struct db_auth_challenge row = {0};
    if (!auth_challenge_read_text(s, 0, row.nonce_hex, sizeof(row.nonce_hex)) ||
        !auth_challenge_read_text(s, 1, row.address, sizeof(row.address)))
        return false;
    for (int col = 2; col <= 4; ++col)
        if (sqlite3_column_type(s, col) != SQLITE_INTEGER)
            return false;
    int64_t consumed = AR_COL_INT(s, 4);
    row.issued_at = AR_COL_INT(s, 2);
    row.expires_at = AR_COL_INT(s, 3);
    row.consumed = consumed == 1;
    struct ar_errors errors;
    if ((consumed != 0 && consumed != 1) ||
        !db_auth_challenge_validate(&row, &errors))
        return false;
    *out = row;
    return true;
}

bool db_auth_challenge_find(struct node_db *ndb, const char *nonce_hex,
                            struct db_auth_challenge *out)
{
    if (!ndb || !ndb->open || !nonce_hex || !out) {
        LOG_FAIL("model", "db_auth_challenge_find: bad args");
        return false;
    }
    struct qb q;
    qb_select(&q, QB_T_auth_challenges);
    qb_select_column(&q, QB_C_auth_challenges_nonce_hex);
    qb_select_column(&q, QB_C_auth_challenges_address);
    qb_select_column(&q, QB_C_auth_challenges_issued_at);
    qb_select_column(&q, QB_C_auth_challenges_expires_at);
    qb_select_column(&q, QB_C_auth_challenges_consumed);
    qb_where_text(&q, QB_C_auth_challenges_nonce_hex, QB_EQ, nonce_hex);
    sqlite3_stmt *s = NULL;
    if (!QB_PREPARE(ndb, &q, s))
        LOG_FAIL("model", "db_auth_challenge_find: %s", qb_error(&q));
    bool found = ar_step_checked(s, "find auth challenge", NULL) == ZCL_STEP_ROW &&
        auth_challenge_read(s, out);
    AR_FINALIZE(s);
    return found;
}

bool db_auth_challenge_consume(struct node_db *ndb, const char *nonce_hex,
                               const char *address, int64_t now)
{
    if (!ndb || !ndb->open || !nonce_hex || !address) {
        LOG_FAIL("model", "db_auth_challenge_consume: bad args");
        return false;
    }
    struct db_auth_challenge row;
    if (!db_auth_challenge_find(ndb, nonce_hex, &row) || row.consumed ||
        row.expires_at <= now || strcmp(row.address, address) != 0)
        return false;
    struct qb q;
    qb_update(&q, QB_T_auth_challenges);
    qb_set_int(&q, QB_C_auth_challenges_consumed, 1);
    qb_where_text(&q, QB_C_auth_challenges_nonce_hex, QB_EQ, row.nonce_hex);
    qb_where_text(&q, QB_C_auth_challenges_address, QB_EQ, row.address);
    qb_where_int(&q, QB_C_auth_challenges_consumed, QB_EQ, 0);
    qb_where_int(&q, QB_C_auth_challenges_issued_at, QB_EQ, row.issued_at);
    qb_where_int(&q, QB_C_auth_challenges_expires_at, QB_EQ, row.expires_at);
    qb_returning(&q, QB_C_auth_challenges_consumed);
    sqlite3_stmt *s = NULL;
    if (!QB_PREPARE(ndb, &q, s))
        LOG_FAIL("model", "db_auth_challenge_consume: %s", qb_error(&q));
    bool consumed =
        ar_step_checked(s, "consume auth challenge", NULL) == ZCL_STEP_ROW &&
        ar_step_checked(s, "consume auth challenge", NULL) == ZCL_STEP_DONE;
    AR_FINALIZE(s);
    return consumed;
}

int db_auth_challenge_reap(struct node_db *ndb, int64_t cutoff)
{
    sqlite3_stmt *s = NULL;
    if (!ndb || !ndb->open)
        return 0;
    struct qb q;
    qb_delete(&q, QB_T_auth_challenges);
    qb_group_begin(&q, QB_OR);
    qb_where_int(&q, QB_C_auth_challenges_issued_at, QB_LT, cutoff);
    qb_where_int(&q, QB_C_auth_challenges_consumed, QB_EQ, 1);
    qb_group_end(&q);
    if (!QB_PREPARE(ndb, &q, s)) {
        LOG_WARN("model", "db_auth_challenge_reap: %s", qb_error(&q));
        return 0;
    }
    int removed = 0;
    if (AR_STEP_DONE(s))
        removed = sqlite3_changes(ndb->db);
    AR_FINALIZE(s);
    return removed;
}

int db_auth_challenge_pending_count(struct node_db *ndb)
{
    if (!ndb || !ndb->open)
        return 0;
    struct qb q;
    qb_select(&q, QB_T_auth_challenges);
    qb_select_count_star(&q);
    qb_where_int(&q, QB_C_auth_challenges_consumed, QB_EQ, 0);
    QB_QUERY_COUNT(ndb, &q, s);
}

bool auth_challenge_dump_state_json(struct json_value *out, const char *key)
{
    (void)key;
    struct node_db *ndb = app_runtime_node_db();
    json_push_kv_bool(out, "db_open", ndb && ndb->open);
    json_push_kv_int(out, "pending",
                     ndb && ndb->open ? db_auth_challenge_pending_count(ndb) : 0);
    return true;
}
