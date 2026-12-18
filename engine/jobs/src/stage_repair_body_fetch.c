/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * stage_repair_body_fetch — body-fetch candidacy detection. When the
 * validate_headers cursor has advanced past the body_fetch cursor but the
 * frontier header validated ok with no body_fetch_log row, a body is missing
 * its HAVE_DATA observation; the body_fetch_missing_have_data Condition uses
 * these read-only predicates to find that gap. This TU also owns the two small
 * progress.kv read helpers (validate-log row, stage cursor) shared with the
 * rewind and clamp TUs via stage_repair_internal.h. Read-only — no rewinds. */

#include "jobs/stage_repair.h"
#include "jobs/stage_repair_internal.h"

#include "storage/progress_store.h"
#include "util/log_macros.h"

#include <sqlite3.h>
#include <limits.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

static bool finish_repair_read(sqlite3 *db, sqlite3_stmt *st,
                               const char *query, int rc)
{
    bool read_ok = rc == SQLITE_ROW || rc == SQLITE_DONE;
    if (!read_ok)
        LOG_WARN("stage_repair", "[stage_repair] %s read failed rc=%d: %s",
                 query, rc, sqlite3_errmsg(db));
    int final_rc = sqlite3_finalize(st);
    if (read_ok && final_rc != SQLITE_OK) {
        LOG_WARN("stage_repair", "[stage_repair] %s finalize failed rc=%d: %s",
                 query, final_rc, sqlite3_errmsg(db));
        return false;
    }
    return read_ok;
}

bool stage_repair_read_validate_row(sqlite3 *db, int height,
                                    struct validate_row *out)
{
    memset(out, 0, sizeof(*out));
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db,
            "SELECT ok, hash, COALESCE(fail_reason,'') "
            "FROM validate_headers_log WHERE height = ?",
            -1, &st, NULL) != SQLITE_OK) {
        LOG_WARN("stage_repair",
                 "[stage_repair] validate row prepare failed: %s",
                 sqlite3_errmsg(db));
        return false;
    }
    int rc = sqlite3_bind_int(st, 1, height);
    if (rc == SQLITE_OK)
        rc = sqlite3_step(st);  // raw-sql-ok:progress-kv-kernel-store
    bool valid = true;
    if (rc == SQLITE_ROW) {
        int verdict_type = sqlite3_column_type(st, 0);
        sqlite3_int64 verdict = sqlite3_column_int64(st, 0);
        valid = verdict_type == SQLITE_INTEGER &&
                (verdict == 0 || verdict == 1);
        if (!valid)
            LOG_WARN("stage_repair",
                     "[stage_repair] malformed validate verdict h=%d", height);
        out->found = true;
        out->ok = verdict == 1;
        const void *hash = sqlite3_column_blob(st, 1);
        int hash_len = sqlite3_column_bytes(st, 1);
        if (hash && hash_len == 32) {
            memcpy(out->hash, hash, 32);
            out->has_hash = true;
        }
        const unsigned char *txt = sqlite3_column_text(st, 2);
        if (txt) {
            snprintf(out->fail_reason, sizeof(out->fail_reason),
                     "%s", (const char *)txt);
        } else {
            LOG_WARN("stage_repair",
                     "[stage_repair] validate reason read failed h=%d: %s",
                     height, sqlite3_errmsg(db));
            valid = false;
        }
    }
    return finish_repair_read(db, st, "validate row", rc) && valid;
}

bool stage_repair_cursor_at_unlocked(sqlite3 *db, const char *name, int *out)
{
    *out = -1;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db,
            "SELECT cursor FROM stage_cursor WHERE name = ?",
            -1, &st, NULL) != SQLITE_OK) {
        LOG_WARN("stage_repair",
                 "[stage_repair] cursor read prepare failed stage=%s: %s",
                 name, sqlite3_errmsg(db));
        return false;
    }
    int rc = sqlite3_bind_text(st, 1, name, -1, SQLITE_STATIC);
    if (rc == SQLITE_OK)
        rc = sqlite3_step(st);  // raw-sql-ok:progress-kv-kernel-store
    bool valid = true;
    if (rc == SQLITE_ROW) {
        int cursor_type = sqlite3_column_type(st, 0);
        sqlite3_int64 cursor = sqlite3_column_int64(st, 0);
        valid = cursor_type == SQLITE_INTEGER &&
                cursor >= INT_MIN && cursor <= INT_MAX;
        if (valid)
            *out = (int)cursor;
        else
            LOG_WARN("stage_repair",
                     "[stage_repair] malformed cursor stage=%s type=%d value=%lld",
                     name, cursor_type, (long long)cursor);
    }
    return finish_repair_read(db, st, name, rc) && valid;
}

static bool body_fetch_row_observed_unlocked(
    sqlite3 *db, int height, const struct uint256 *expected_hash,
    bool *found, bool *observed)
{
    *found = false;
    *observed = false;
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(db,
            "SELECT hash, ok FROM body_fetch_log WHERE height = ?",
            -1, &st, NULL) != SQLITE_OK) {
        LOG_WARN("stage_repair",
                 "[stage_repair] body_fetch observed prepare failed: %s",
                 sqlite3_errmsg(db));
        return false;
    }
    int rc = sqlite3_bind_int(st, 1, height);
    if (rc == SQLITE_OK)
        rc = sqlite3_step(st);  // raw-sql-ok:progress-kv-kernel-store
    if (rc == SQLITE_ROW) {
        *found = true;
        const void *hash = sqlite3_column_blob(st, 0);
        int hash_len = sqlite3_column_bytes(st, 0);
        bool hash_matches = !expected_hash ||
            (hash && hash_len == 32 &&
             memcmp(hash, expected_hash->data, 32) == 0);
        int verdict_type = sqlite3_column_type(st, 1);
        sqlite3_int64 verdict = sqlite3_column_int64(st, 1);
        bool valid = verdict_type == SQLITE_INTEGER &&
                     (verdict == 0 || verdict == 1);
        if (!valid && hash_matches)
            LOG_WARN("stage_repair",
                     "[stage_repair] malformed body_fetch verdict h=%d", height);
        *observed = hash_matches && valid && verdict == 1;
    }
    return finish_repair_read(db, st, "body_fetch observed", rc);
}

bool stage_repair_body_fetch_observed(sqlite3 *db, int height)
{
    return stage_repair_body_fetch_observed_hash(db, height, NULL);
}

bool stage_repair_body_fetch_observed_hash(
    sqlite3 *db, int height, const struct uint256 *expected_hash)
{
    if (!db || height < 0)
        return false;
    progress_store_tx_lock();
    bool found = false;
    bool observed = false;
    bool ok = body_fetch_row_observed_unlocked(
        db, height, expected_hash, &found, &observed);
    progress_store_tx_unlock();
    return ok && found && observed;
}

static bool body_fetch_gap_ready(int body_fetch_cursor, int validate_cursor,
                                 int height, const struct validate_row *vh,
                                 bool body_observed)
{
    return body_fetch_cursor == height &&
           validate_cursor > height &&
           vh->found && vh->has_hash && vh->ok == 1 &&
           !body_observed;
}

static void body_fetch_gap_fill(struct stage_repair_body_fetch_gap *out,
                                const struct validate_row *vh, int height,
                                int validate_cursor, int body_fetch_cursor,
                                bool ready, bool body_observed)
{
    out->ready = ready;
    out->body_observed = body_observed;
    out->has_target_hash = vh->has_hash;
    if (vh->has_hash)
        memcpy(out->target_hash.data, vh->hash, 32);
    out->target_height = height;
    out->validate_cursor = validate_cursor;
    out->body_fetch_cursor = body_fetch_cursor;
}

static bool body_fetch_gap_candidate(
    sqlite3 *db,
    int height,
    bool use_frontier,
    struct stage_repair_body_fetch_gap *out)
{
    if (out)
        memset(out, 0, sizeof(*out));
    if (!db || (!use_frontier && height < 0))
        return false;

    progress_store_tx_lock();
    int validate_cursor = -1;
    int body_fetch_cursor = -1;
    bool ok = stage_repair_cursor_at_unlocked(db, "validate_headers",
                                              &validate_cursor) &&
              stage_repair_cursor_at_unlocked(db, "body_fetch",
                                              &body_fetch_cursor);
    if (use_frontier)
        height = body_fetch_cursor;
    if (!ok || height < 0) {
        progress_store_tx_unlock();
        return false;
    }

    struct validate_row vh;
    if (!stage_repair_read_validate_row(db, height, &vh)) {
        progress_store_tx_unlock();
        return false;
    }

    bool body_row_found = false;
    bool body_observed = false;
    struct uint256 validate_hash;
    const struct uint256 *expected_hash = NULL;
    if (vh.has_hash) {
        memcpy(validate_hash.data, vh.hash, 32);
        expected_hash = &validate_hash;
    }
    if (!body_fetch_row_observed_unlocked(
            db, height, expected_hash, &body_row_found, &body_observed)) {
        progress_store_tx_unlock();
        return false;
    }
    progress_store_tx_unlock();

    bool ready = body_fetch_gap_ready(body_fetch_cursor, validate_cursor,
                                      height, &vh, body_observed);
    if (out)
        body_fetch_gap_fill(out, &vh, height, validate_cursor,
                            body_fetch_cursor, ready, body_observed);
    return ready;
}

bool stage_repair_body_fetch_missing_have_data_candidate(
    sqlite3 *db, int height, struct stage_repair_body_fetch_gap *out)
{
    return body_fetch_gap_candidate(db, height, false, out);
}

bool stage_repair_body_fetch_missing_have_data_frontier_candidate(
    sqlite3 *db,
    struct stage_repair_body_fetch_gap *out)
{
    return body_fetch_gap_candidate(db, -1, true, out);
}
