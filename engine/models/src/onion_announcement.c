/* Copyright 2026 Rhett Creighton - Apache License 2.0 */

#include "platform/time_compat.h"
#include "util/log_macros.h"
#include "models/onion_announcement.h"
#include "models/model_text.h"
#include "models/query_builder.h"
#include "storage/small_projections.h"
#include <limits.h>
#include <string.h>
#include <time.h>

static bool onion_announcement_before_validate(void *record, void *ctx)
{
    struct db_onion_announcement *ann = record;

    (void)ctx;
    if (!ann || !memchr(ann->onion_address, '\0', sizeof(ann->onion_address)) ||
        !memchr(ann->script_hex, '\0', sizeof(ann->script_hex)))
        return false;
    model_trim_ascii(ann->onion_address);
    model_trim_ascii(ann->script_hex);
    model_ascii_downcase(ann->onion_address);
    model_ascii_downcase(ann->script_hex);
    return true;
}

/* Projection emit runs as a registered after_save callback (the
 * wallet_key pattern) so it fires through the AR lifecycle on a successful
 * save instead of as inline post-save code. Best-effort: a failed emit is
 * logged but does not fail the save. */
static void onion_announcement_after_save(void *record, void *ctx)
{
    (void)ctx;
    const struct db_onion_announcement *a = record;
    if (a->announced_at < 0 || a->announced_at > UINT32_MAX ||
        !onion_ann_projection_emit(a->onion_address,
                                   (uint32_t)a->announced_at,
                                   a->script_hex)) {
        LOG_WARN("model", "onion announcement projection emit failed for save");
    }
}

struct ar_callbacks *db_onion_announcement_callbacks(void)
{
    static struct ar_callbacks callbacks = {
        .before_validate = { onion_announcement_before_validate },
        .n_before_validate = 1,
        .after_save = { onion_announcement_after_save },
        .n_after_save = 1,
    };
    return &callbacks;
}

bool db_onion_announcement_validate(const struct db_onion_announcement *a,
                                    struct ar_errors *errors)
{
    size_t alen;

    ar_errors_clear(errors);
    if (!a) {
        ar_errors_add(errors, "record", "is NULL");
        return false;
    }
    if (!memchr(a->onion_address, '\0', sizeof(a->onion_address)) ||
        !memchr(a->script_hex, '\0', sizeof(a->script_hex))) {
        ar_errors_add(errors, "text fields", "must be NUL-terminated");
        return false;
    }
    validates_string_present(errors, a->onion_address, "onion_address");
    validates_non_negative(errors, a, announced_at);
    validates_custom(errors,
        strlen(a->onion_address) <= ONION_ADDRESS_MAX,
        "onion_address", "is too long; shorten it to 127 bytes or fewer");
    validates_custom(errors,
        strlen(a->script_hex) <= ONION_SCRIPT_HEX_MAX,
        "script_hex", "is too long; shorten it to 511 bytes or fewer");
    validates_custom(errors,
        model_string_is_printable(a->onion_address),
        "onion_address", "contains non-printable characters; remove hidden or control characters");
    validates_custom(errors,
        model_string_is_printable(a->script_hex) || a->script_hex[0] == '\0',
        "script_hex", "contains non-printable characters; remove hidden or control characters");
    alen = strlen(a->onion_address);
    validates_custom(errors,
        alen >= 7 &&
        strcmp(a->onion_address + alen - 6, ".onion") == 0,
        "onion_address", "must end with .onion");
    return !ar_errors_any(errors);
}

bool db_onion_announcement_save(struct node_db *ndb,
                                const struct db_onion_announcement *a)
{
    sqlite3_stmt *s = NULL;
    struct ar_callbacks *cbs;

    if (!ndb || !ndb->open || !a)
        return false;
    if (a->announced_at == 0)
        ((struct db_onion_announcement *)a)->announced_at =
            (int64_t)platform_time_wall_time_t();

    cbs = db_onion_announcement_callbacks();
    AR_BEGIN_SAVE(cbs, "onion_announcement", a,
                  db_onion_announcement_validate);

    struct qb q;
    qb_insert(&q, QB_T_onion_announcements, QB_INSERT_OR_REPLACE);
    qb_value_text(&q, QB_C_onion_announcements_onion_address,
                  a->onion_address);
    qb_value_int(&q, QB_C_onion_announcements_announced_at, a->announced_at);
    qb_value_text(&q, QB_C_onion_announcements_script_hex, a->script_hex);
    if (!QB_PREPARE(ndb, &q, s))
        LOG_FAIL("model", "onion_announcement save refused: %s",
                 qb_error(&q));

    if (!AR_STEP_DONE(s)) {
        fprintf(stderr, "onion_announcement save failed: %s\n",
                sqlite3_errmsg(ndb->db));
        AR_FINALIZE(s);
        return false;
    }
    AR_FINALIZE(s);
    AR_FINISH_SAVE(cbs, a, true);
}

bool db_onion_announcement_exists(struct node_db *ndb,
                                  const char *onion_address)
{
    if (!ndb || !ndb->open || !onion_address)
        return false;

    struct qb q;
    qb_select(&q, QB_T_onion_announcements);
    qb_select_one(&q);
    qb_where_text(&q, QB_C_onion_announcements_onion_address, QB_EQ,
                  onion_address);
    QB_QUERY_EXISTS(ndb, &q, s);
}

static bool oa_text_fits(sqlite3_stmt *s, int col, size_t cap)
{
    int type = sqlite3_column_type(s, col);
    if (type != SQLITE_TEXT)
        return false;
    const char *text = AR_COL_TEXT(s, col);
    int bytes = AR_COL_BYTES(s, col);
    if (!text || (size_t)bytes >= cap || memchr(text, '\0', (size_t)bytes))
        return false;
    return true;
}

static bool oa_read_row(sqlite3_stmt *s, struct db_onion_announcement *out)
{
    memset(out, 0, sizeof(*out));
    if (!oa_text_fits(s, 0, sizeof(out->onion_address)) ||
        !oa_text_fits(s, 2, sizeof(out->script_hex)) ||
        sqlite3_column_type(s, 1) != SQLITE_INTEGER)
        LOG_FAIL("onion_announcement", "Invalid stored onion announcement row.");
    AR_READ_STR(s, 0, out->onion_address, sizeof(out->onion_address));
    out->announced_at = AR_COL_INT(s, 1);
    AR_READ_STR(s, 2, out->script_hex, sizeof(out->script_hex));
    return true;
}

int db_onion_announcement_recent(struct node_db *ndb,
                                 struct db_onion_announcement *out,
                                 size_t max)
{
    if (!ndb || !ndb->open || !out || max == 0 || max > INT_MAX)
        return 0;

    struct qb q;
    qb_select(&q, QB_T_onion_announcements);
    qb_select_column(&q, QB_C_onion_announcements_onion_address);
    qb_select_column(&q, QB_C_onion_announcements_announced_at);
    qb_select_column(&q, QB_C_onion_announcements_script_hex);
    qb_order_by(&q, QB_C_onion_announcements_announced_at, QB_DESC);
    qb_order_by(&q, QB_C_onion_announcements_onion_address, QB_ASC);
    qb_limit(&q, (int64_t)max);
    QB_QUERY_LIST(ndb, &q, s, out, max,
        if (!oa_read_row(s, &out[count])) continue);
}
