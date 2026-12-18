/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * ActiveRecord model: SwapContract (atomic cross-chain HTLC)
 *
 * Owns the integrity and persistence contract for the `zswp_contracts`
 * table. The HTLC script builder/parser lives in core/modules/script/src/htlc.c. */

#include "models/swap_contract.h"
#include "util/log_macros.h"

#include <limits.h>
#include <sqlite3.h>
#include <string.h>

struct ar_callbacks *db_swap_contract_callbacks(void)
{
    static struct ar_callbacks callbacks;
    return &callbacks;
}

static bool read_swap_blob(sqlite3_stmt *s, int col, void *dest,
                           int expected_len, const char *column)
{
    if (sqlite3_column_type(s, col) != SQLITE_BLOB)
        LOG_FAIL("htlc", "zswp_contracts.%s must be a BLOB", column);
    const void *blob = sqlite3_column_blob(s, col);
    int got = sqlite3_column_bytes(s, col);
    if (!blob || got != expected_len)
        LOG_FAIL("htlc",
                 "zswp_contracts.%s blob length mismatch: got=%d expected=%d",
                 column, got, expected_len);

    memcpy(dest, blob, (size_t)expected_len);
    return true;
}

static bool read_swap_optional_blob(sqlite3_stmt *s, int col, void *dest,
                                    int expected_len, const char *column,
                                    bool *present)
{
    *present = false;
    if (sqlite3_column_type(s, col) == SQLITE_NULL) {
        memset(dest, 0, (size_t)expected_len);
        return true;
    }

    if (!read_swap_blob(s, col, dest, expected_len, column))
        LOG_FAIL("htlc", "zswp_contracts.%s rejected", column);

    *present = true;
    return true;
}

static bool is_lowercase_hex(const char *s)
{
    if (!s) return false;
    for (; *s; ++s)
        if (!((*s >= '0' && *s <= '9') || (*s >= 'a' && *s <= 'f')))
            return false;
    return true;
}

bool db_swap_contract_validate(const struct swap_contract *swap,
                               struct ar_errors *errors)
{
    ar_errors_clear(errors);
    if (!swap) {
        ar_errors_add(errors, "swap", "is missing; provide the swap details and try again");
        return false;
    }

    if (!memchr(swap->swap_id, '\0', sizeof(swap->swap_id)) ||
        !memchr(swap->my_address, '\0', sizeof(swap->my_address)) ||
        !memchr(swap->counter_address, '\0', sizeof(swap->counter_address)) ||
        !memchr(swap->p2sh_address, '\0', sizeof(swap->p2sh_address))) {
        ar_errors_add(errors, "text fields", "must be NUL-terminated");
        return false;
    }

    static const uint8_t zero32[32] = {0};

    validates_presence_of(errors, swap, swap_id);
    if (swap->swap_id[0]) {
        validates_custom(errors,
            is_lowercase_hex(swap->swap_id),
            "swap_id", "must use only digits 0-9 and lowercase letters a-f; check the swap ID");
    }
    static const enum swap_role valid_roles[] = {
        SWAP_INITIATOR, SWAP_PARTICIPANT
    };
    static const enum swap_state valid_states[] = {
        SWAP_PENDING, SWAP_FUNDED, SWAP_REDEEMED, SWAP_REFUNDED, SWAP_EXPIRED
    };
    static const enum swap_chain valid_chains[] = {
        SWAP_CHAIN_ZCL, SWAP_CHAIN_BTC, SWAP_CHAIN_LTC, SWAP_CHAIN_DOGE
    };
    validates_inclusion_of(errors, swap, role,  valid_roles,  2);
    validates_inclusion_of(errors, swap, state, valid_states, 5);
    validates_inclusion_of(errors, swap, chain, valid_chains, 4);
    validates_custom(errors,
        memcmp(swap->secret_hash, zero32, 32) != 0,
        "secret_hash", "cannot contain only zeros; check the swap details");
    if (swap->has_secret) {
        validates_custom(errors,
            memcmp(swap->secret, zero32, 32) != 0,
            "secret", "cannot contain only zeros when provided; check the swap details");
    }
    validates_positive(errors, swap, amount);
    validates_not_zero(errors, swap, locktime);
    validates_presence_of(errors, swap, my_address);
    validates_presence_of(errors, swap, counter_address);
    validates_range(errors, swap, redeem_script_len, 1, 256);
    validates_presence_of(errors, swap, p2sh_address);
    validates_non_negative(errors, swap, created_at);

    return !ar_errors_any(errors);
}

/* Single source of truth for the zswp_contracts column list. Position-coupled
 * to row_to_swap() and the db_swap_save() bind sequence (columns 0..15). */
#define SWAP_COLS \
    "swap_id,role,state,chain,secret_hash,secret,amount,locktime," \
    "my_address,counter_address,funding_txid,funding_vout," \
    "redeem_script,redeem_script_len,p2sh_address,created_at"

bool db_swap_save(struct node_db *ndb, const struct swap_contract *swap)
{
    if (!ndb || !ndb->open) LOG_FAIL("htlc", "db_swap_save: db not open");
    if (!swap) LOG_FAIL("htlc", "db_swap_save: swap is NULL");

    struct ar_callbacks *cbs = db_swap_contract_callbacks();
    sqlite3_stmt *s = NULL;
    AR_ADHOC_SAVE(ndb, s,
        "INSERT OR REPLACE INTO zswp_contracts(" SWAP_COLS ")"
        " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        cbs, "swap_contract", swap, db_swap_contract_validate,
        int rc = SQLITE_OK;
        rc |= AR_BIND_TEXT(s, 1, swap->swap_id);
        rc |= AR_BIND_INT(s, 2, swap->role);
        rc |= AR_BIND_INT(s, 3, swap->state);
        rc |= AR_BIND_INT(s, 4, swap->chain);
        rc |= AR_BIND_BLOB(s, 5, swap->secret_hash, 32);
        if (swap->has_secret)
            rc |= AR_BIND_BLOB(s, 6, swap->secret, 32);
        else
            rc |= AR_BIND_NULL(s, 6);
        rc |= AR_BIND_INT(s, 7, swap->amount);
        rc |= AR_BIND_INT(s, 8, swap->locktime);
        rc |= AR_BIND_TEXT(s, 9, swap->my_address);
        rc |= AR_BIND_TEXT(s, 10, swap->counter_address);
        rc |= AR_BIND_BLOB(s, 11, swap->funding_txid, 32);
        rc |= AR_BIND_INT(s, 12, swap->funding_vout);
        rc |= AR_BIND_BLOB(s, 13, swap->redeem_script,
                     (int)swap->redeem_script_len);
        rc |= AR_BIND_INT(s, 14, (int)swap->redeem_script_len);
        rc |= AR_BIND_TEXT(s, 15, swap->p2sh_address);
        rc |= AR_BIND_INT(s, 16, swap->created_at);
        if (rc != SQLITE_OK) {
            AR_FINALIZE(s);
            LOG_FAIL("swap_contract", "Could not bind save values (SQLite %d).", rc);
        });
}

enum swap_column {
    SWAP_COL_ID,
    SWAP_COL_ROLE,
    SWAP_COL_STATE,
    SWAP_COL_CHAIN,
    SWAP_COL_SECRET_HASH,
    SWAP_COL_SECRET,
    SWAP_COL_AMOUNT,
    SWAP_COL_LOCKTIME,
    SWAP_COL_MY_ADDRESS,
    SWAP_COL_COUNTER_ADDRESS,
    SWAP_COL_FUNDING_TXID,
    SWAP_COL_FUNDING_VOUT,
    SWAP_COL_REDEEM_SCRIPT,
    SWAP_COL_REDEEM_SCRIPT_LEN,
    SWAP_COL_P2SH_ADDRESS,
    SWAP_COL_CREATED_AT,
};

static bool swap_read_text(sqlite3_stmt *s, int col, char *out, size_t cap)
{
    int type = sqlite3_column_type(s, col);
    if (type != SQLITE_TEXT)
        return false;
    const char *text = AR_COL_TEXT(s, col);
    int bytes = AR_COL_BYTES(s, col);
    if (!text || (size_t)bytes >= cap || memchr(text, '\0', (size_t)bytes))
        return false;
    memcpy(out, text, (size_t)bytes + 1);
    return true;
}

/* Earlier writers stored the uint32_t fields as signed 32-bit values. */
static bool swap_read_u32(sqlite3_stmt *s, int col, uint32_t *out)
{
    if (sqlite3_column_type(s, col) != SQLITE_INTEGER)
        return false;
    int64_t value = AR_COL_INT(s, col);
    if (value < INT32_MIN || value > UINT32_MAX)
        return false;
    *out = (uint32_t)value;
    return true;
}

static bool swap_read_terms(sqlite3_stmt *s, struct swap_contract *out)
{
    static const int cols[] = {
        SWAP_COL_ROLE, SWAP_COL_STATE, SWAP_COL_CHAIN,
        SWAP_COL_AMOUNT, SWAP_COL_CREATED_AT
    };
    for (size_t i = 0; i < sizeof(cols) / sizeof(cols[0]); i++)
        if (sqlite3_column_type(s, cols[i]) != SQLITE_INTEGER)
            return false;
    int64_t role = AR_COL_INT(s, SWAP_COL_ROLE);
    int64_t state = AR_COL_INT(s, SWAP_COL_STATE);
    int64_t chain = AR_COL_INT(s, SWAP_COL_CHAIN);
    if (role < SWAP_INITIATOR || role > SWAP_PARTICIPANT ||
        state < SWAP_PENDING || state > SWAP_EXPIRED ||
        chain < SWAP_CHAIN_ZCL || chain > SWAP_CHAIN_DOGE)
        return false;
    out->role = (enum swap_role)role;
    out->state = (enum swap_state)state;
    out->chain = (enum swap_chain)chain;
    out->amount = AR_COL_INT(s, SWAP_COL_AMOUNT);
    out->created_at = AR_COL_INT(s, SWAP_COL_CREATED_AT);
    return out->amount > 0 && out->created_at >= 0 &&
           swap_read_u32(s, SWAP_COL_LOCKTIME, &out->locktime) && out->locktime != 0 &&
           swap_read_u32(s, SWAP_COL_FUNDING_VOUT, &out->funding_vout);
}

static bool swap_read_script(sqlite3_stmt *s, struct swap_contract *out)
{
    if (sqlite3_column_type(s, SWAP_COL_REDEEM_SCRIPT_LEN) != SQLITE_INTEGER)
        LOG_FAIL("htlc", "Invalid stored redeem script length type.");
    int64_t len = AR_COL_INT(s, SWAP_COL_REDEEM_SCRIPT_LEN);
    if (len <= 0 || len > (int64_t)sizeof(out->redeem_script))
        LOG_FAIL("htlc", "Invalid stored redeem script length.");
    if (!read_swap_blob(s, SWAP_COL_REDEEM_SCRIPT, out->redeem_script, (int)len, "redeem_script"))
        return false; /* raw-return-ok:blob-decoder-logs-the-rejection */
    out->redeem_script_len = (size_t)len;
    return true;
}

static bool row_to_swap(sqlite3_stmt *s, struct swap_contract *out)
{
    memset(out, 0, sizeof(*out));
    if (!swap_read_text(s, SWAP_COL_ID, out->swap_id, sizeof(out->swap_id)) ||
        !swap_read_text(s, SWAP_COL_MY_ADDRESS, out->my_address, sizeof(out->my_address)) ||
        !swap_read_text(s, SWAP_COL_COUNTER_ADDRESS, out->counter_address, sizeof(out->counter_address)) ||
        !swap_read_text(s, SWAP_COL_P2SH_ADDRESS, out->p2sh_address, sizeof(out->p2sh_address)) ||
        !swap_read_terms(s, out))
        LOG_FAIL("htlc", "Invalid stored swap contract fields.");
    return read_swap_blob(s, SWAP_COL_SECRET_HASH, out->secret_hash, 32, "secret_hash") &&
           read_swap_optional_blob(s, SWAP_COL_SECRET, out->secret, 32, "secret", &out->has_secret) &&
           read_swap_blob(s, SWAP_COL_FUNDING_TXID, out->funding_txid, 32, "funding_txid") &&
           swap_read_script(s, out);
}

bool db_swap_find(struct node_db *ndb, const char *swap_id,
                  struct swap_contract *out)
{
    if (!ndb || !ndb->open) return false;
    if (!swap_id || !out) return false;

    sqlite3_stmt *s = NULL;
    AR_QUERY_ONE_BOOL(ndb, s,
        "SELECT " SWAP_COLS " FROM zswp_contracts WHERE swap_id=?",
        AR_BIND_TEXT(s, 1, swap_id),
        if (!row_to_swap(s, out)) { AR_FINALIZE(s); return false; });
}

int db_swap_list(struct node_db *ndb, struct swap_contract *out,
                 size_t max, int state_filter)
{
    if (!ndb || !ndb->open) return 0;
    if (!max || max > INT_MAX)
        return 0;
    if (!out)
        LOG_RETURN(0, "htlc", "db_swap_list: out is NULL");

    sqlite3_stmt *s = NULL;
    if (state_filter >= 0) {
        AR_QUERY_LIST(ndb, s,
            "SELECT " SWAP_COLS
            " FROM zswp_contracts WHERE state=?"
            " ORDER BY created_at DESC LIMIT ?",
            out, max,
            AR_BIND_INT(s, 1, state_filter);
            AR_BIND_INT(s, 2, max),
            if (!row_to_swap(s, &out[count])) continue);
    }

    AR_QUERY_LIST(ndb, s,
        "SELECT " SWAP_COLS
        " FROM zswp_contracts ORDER BY created_at DESC LIMIT ?",
        out, max,
        AR_BIND_INT(s, 1, max),
        if (!row_to_swap(s, &out[count])) continue);
}

bool db_swap_update_state(struct node_db *ndb, const char *swap_id,
                          enum swap_state state, const uint8_t *secret)
{
    if (!ndb || !ndb->open) return false;
    if (!swap_id || state < SWAP_PENDING || state > SWAP_EXPIRED)
        LOG_FAIL("htlc", "Invalid swap ID or state.");

    sqlite3_stmt *s = NULL;
    const char *sql = secret
        ? "UPDATE zswp_contracts SET state=?1, secret=?3 WHERE swap_id=?2"
        : "UPDATE zswp_contracts SET state=?1 WHERE swap_id=?2";
    AR_EXEC_BOOL(ndb, s, sql,
        int rc = AR_BIND_INT(s, 1, state);
        rc |= AR_BIND_TEXT(s, 2, swap_id);
        if (secret)
            rc |= AR_BIND_BLOB(s, 3, secret, 32);
        if (rc != SQLITE_OK) {
            AR_FINALIZE(s);
            LOG_FAIL("htlc", "Could not bind swap state update (SQLite %d).", rc);
        });
}
