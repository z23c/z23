/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * codeindex — public lifecycle: open (verify-on-read, lazily rebuild if the
 * source tree changed) and close. Queries live in codeindex_query.c; the
 * rebuild/staleness machinery in codeindex_build.c.
 *
 * A stale open normally rebuilds here. When a resident mind owns the checkout
 * (codeindex_owner.c) it does not: the open is refused with a typed
 * `index_stale` record instead of a second writer racing the owner. */

#include "codeindex_priv.h"
#include "codeindex/codeindex_merkle.h"
#include "codeindex/codeindex_build.h"

#include "platform/time_compat.h"
#include "util/log_macros.h"
#include "util/safe_alloc.h"

#include <errno.h>
#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static struct codeindex *codeindex_alloc(const char *root)
{
    if (!root || !root[0])
        LOG_NULL("codeindex", "null root");

    struct codeindex *ci = zcl_calloc(1, sizeof(*ci), "codeindex");
    if (!ci)
        LOG_NULL("codeindex", "calloc codeindex");

    int n = snprintf(ci->root, sizeof(ci->root), "%s", root);
    if (n <= 0 || (size_t)n >= sizeof(ci->root)) {
        free(ci);
        LOG_NULL("codeindex", "root too long");
    }

    return ci;
}

struct codeindex *codeindex_open_existing(const char *root)
{
    struct codeindex *ci = codeindex_alloc(root);
    if (!ci) return NULL;
    ci->store = ci_store_open(root);
    if (!ci->store) {
        codeindex_close(ci);
        return NULL;
    }
    return ci;
}

/* The one place a reader decides between rebuilding and refusing.
 *
 * `ci` is stale. If a resident mind is heart-beating for this checkout, the
 * rebuild is that resident's job and doing it here would be a second writer
 * on the store — the exact race codeindex_build_store.c already refuses,
 * paid for at query latency. Record the typed refusal and return false so
 * the caller closes and returns NULL; every existing leaf keeps its existing
 * NULL handling and `mind ask` renders the refusal in full. */
static bool ci_refresh_or_refuse(struct codeindex *ci, const char *root)
{
    if (codeindex_owner_is_live(root, (long long)platform_time_wall_time_t())) {
        ci_owner_record_refusal(ci, root);
        return false;
    }
    ci_owner_clear_refusal();
    return ci_codeindex_refresh(ci);
}

static struct codeindex *codeindex_open_full(const char *root, bool one_shot)
{
    struct codeindex *ci = codeindex_alloc(root);
    if (!ci) return NULL;
    ci->one_shot = one_shot;
    bool stale = true;
    ci->store = ci_store_open(root);
    if (ci->store && !codeindex_is_stale(ci, &stale)) {
        /* A derived store with a damaged/unreadable freshness record is not
         * authority. Drop that reader and recompute under the single-flight
         * publication lock instead of failing or repairing in place. */
        ci_store_close(ci->store);
        ci->store = NULL;
        stale = true;
    }
    if (!ci->store || stale) {
        if (!ci_refresh_or_refuse(ci, root)) {
            codeindex_close(ci);
            LOG_NULL("codeindex", "rebuild failed or refused: index_stale");
        }
    } else {
        ci_owner_clear_refusal();
    }
    return ci;
}

struct codeindex *codeindex_open(const char *root)
{ return codeindex_open_full(root, false); }

struct codeindex *codeindex_open_one_shot(const char *root)
{ return codeindex_open_full(root, true); }

struct codeindex *codeindex_open_source_view(const char *root)
{
    struct codeindex *ci = codeindex_alloc(root);
    if (!ci) return NULL;
    bool stale = true;
    ci->store = ci_store_open(root);
    if (ci->store && !ci_codeindex_source_view_is_stale(ci, &stale)) {
        ci_store_close(ci->store);
        ci->store = NULL;
        stale = true;
    }
    if (!ci->store || stale) {
        if (!ci_refresh_or_refuse(ci, root)) {
            codeindex_close(ci);
            LOG_NULL("codeindex",
                     "source-view rebuild failed or refused: index_stale");
        }
    } else {
        ci_owner_clear_refusal();
    }
    return ci;
}

/* Never rebuilds, never refuses: it reports. The mind uses this to decide
 * whether a checkout needs work; a query leaf uses it to answer from the
 * generation it has while saying how old that generation is. */
struct codeindex *codeindex_open_readonly(const char *root, bool *stale_out)
{
    if (stale_out) *stale_out = true;
    struct codeindex *ci = codeindex_open_existing(root);
    if (!ci) return NULL;
    bool stale = true;
    if (!ci_codeindex_source_view_is_stale(ci, &stale))
        stale = true;
    if (stale_out) *stale_out = stale;
    return ci;
}

static struct codeindex *open_checked(const char *root, bool *stale_out, bool one_shot)
{
    if (stale_out) *stale_out = true;
    struct codeindex *ci = codeindex_open_existing(root);
    if (!ci) return NULL;
    ci->one_shot = one_shot;
    bool stale = true;
    if (codeindex_is_stale(ci, &stale) && stale_out) *stale_out = stale;
    return ci;
}

struct codeindex *codeindex_open_readonly_full(const char *root, bool *stale_out)
{
    return open_checked(root, stale_out, true);
}

struct codeindex *codeindex_open_readonly_session(const char *root, bool *stale_out)
{
    return open_checked(root, stale_out, false);
}

struct codeindex *codeindex_open_retrieval_view(const char *root)
{
    struct codeindex *ci = codeindex_open_source_view(root);
    if (!ci) return NULL;
    bool valid = false;
    if (!ci_store_retrieval_projection_is_valid(ci->store, &valid)) {
        codeindex_close(ci);
        return NULL;
    }
    if (!valid) {
        /* Same rule as a stale source open: an invalid projection is the
         * owner's work to redo, not this query's. */
        if (codeindex_owner_is_live(root,
                                    (long long)platform_time_wall_time_t())) {
            ci_owner_record_refusal(ci, root);
            codeindex_close(ci);
            LOG_NULL("codeindex",
                     "retrieval projection refused: index_stale");
        }
        if (!codeindex_rebuild(ci) ||
            !ci_store_retrieval_projection_is_valid(ci->store, &valid) ||
            !valid) {
            codeindex_close(ci);
            LOG_NULL("codeindex", "retrieval projection rebuild failed");
        }
    }
    return ci;
}

void codeindex_close(struct codeindex *ci)
{
    if (!ci) return;
    ci_story_cache_close(ci);
    if (ci->store) ci_store_close(ci->store);
    ci_merkle_free(ci->pending_merkle);
    free(ci);
}

bool codeindex_enable_bulk_reads(struct codeindex *ci)
{
    sqlite3 *db = ci ? ci_store_db(ci->store) : NULL;
    if (!db)
        LOG_FAIL("codeindex", "Cannot prepare code search without an open index database. Open the code index and try again.");
    ci_store_lock(ci->store);
    int rc = sqlite3_exec(db, "PRAGMA cache_size=-8192", NULL, NULL, NULL);
    ci_store_unlock(ci->store);
    if (rc != SQLITE_OK)
        LOG_FAIL("codeindex", "Could not prepare the code search cache. Check that the index database is accessible and try again: %s",
                 sqlite3_errstr(rc));
    return true;
}

bool codeindex_source_root_sha3(struct codeindex *ci, uint8_t out[32])
{
    if (!ci || !ci->store || !out)
        LOG_FAIL("codeindex", "null arg to source_root_sha3");
    size_t len = 0;
    bool found = false;
    if (!ci_store_meta_get(ci->store, "source_root_sha3", out, 32, &len,
                           &found))
        LOG_FAIL("codeindex", "read source_root_sha3");
    if (!found || len != 32)
        LOG_FAIL("codeindex", "The code index has a missing or invalid source fingerprint (source_root_sha3). Rebuild the code index and try again.");
    return true;
}

bool codeindex_dep_root_sha3(struct codeindex *ci, uint8_t out[32])
{
    if (!ci || !ci->store || !out)
        LOG_FAIL("codeindex", "null arg to dep_root_sha3");
    size_t len = 0;
    bool found = false;
    if (!ci_store_meta_get(ci->store, "dep_root_sha3", out, 32, &len, &found))
        LOG_FAIL("codeindex", "read dep_root_sha3");
    if (!found || len != 32)
        LOG_FAIL("codeindex", "invalid dep_root_sha3 metadata");
    return true;
}

static bool ci_receipt_parse_nonneg(const char *text, long long *out);
static bool ci_cold_receipt_usable(bool ms_found, size_t ms_len,
                                   size_t ms_cap, bool files_found,
                                   size_t files_len, size_t files_cap);

bool codeindex_build_cold_ms(struct codeindex *ci, long long *ms_out,
                             long long *files_out)
{
    if (ms_out) *ms_out = 0;
    if (files_out) *files_out = 0;
    if (!ci || !ci->store || !ms_out || !files_out)
        LOG_FAIL("codeindex", "null arg to build_cold_ms");
    char ms_text[24], files_text[24];
    size_t ms_len = 0, files_len = 0;
    bool ms_found = false, files_found = false;
    if (!ci_store_meta_get(ci->store, "build_cold_ms", ms_text,
                           sizeof(ms_text) - 1, &ms_len, &ms_found) ||
        !ci_store_meta_get(ci->store, "build_cold_files", files_text,
                           sizeof(files_text) - 1, &files_len, &files_found))
        LOG_FAIL("codeindex", "read cold-build receipt failed");
    /* Stores built before the self-receipt existed simply lack the keys;
     * that absence is a valid observation of an older generation, not a
     * hard failure. */
    if (!ci_cold_receipt_usable(ms_found, ms_len, sizeof(ms_text),
                               files_found, files_len, sizeof(files_text)))
        return false;
    ms_text[ms_len] = '\0';
    files_text[files_len] = '\0';
    long long ms = 0, files = 0;
    bool ms_ok = ci_receipt_parse_nonneg(ms_text, &ms);
    bool files_ok = ci_receipt_parse_nonneg(files_text, &files);
    if (!ms_ok || !files_ok)
        return false;
    *ms_out = ms;
    *files_out = files;
    return true;
}

static bool ci_receipt_extent_valid(size_t len, size_t capacity)
{
    return len > 0 && len < capacity;
}

/* True when both cold-receipt texts were found and fit their buffers. */
static bool ci_cold_receipt_usable(bool ms_found, size_t ms_len,
                                   size_t ms_cap, bool files_found,
                                   size_t files_len, size_t files_cap)
{
    return ms_found && files_found &&
           ci_receipt_extent_valid(ms_len, ms_cap) &&
           ci_receipt_extent_valid(files_len, files_cap);
}

/* One receipt text to one non-negative integer: strtoll must consume the
 * whole text and a receipt never records a negative timing or file count. */
static bool ci_receipt_parse_nonneg(const char *text, long long *out)
{
    if (text[0] < '0' || text[0] > '9') return false;
    char *end = NULL;
    errno = 0;
    long long v = strtoll(text, &end, 10);
    if (errno == ERANGE || *end != '\0' || v < 0) return false;
    *out = v;
    return true;
}

bool codeindex_seed_receipt(struct codeindex *ci, char kind_out[32],
                            long long *files_out)
{
    if (!ci || !ci->store || !kind_out || !files_out)
        LOG_FAIL("codeindex", "null arg to seed_receipt");
    kind_out[0] = '\0';
    *files_out = 0;
    char kind[32], files_text[24];
    size_t kind_len = 0, files_len = 0;
    bool kind_found = false, files_found = false;
    if (!ci_store_meta_get(ci->store, "build_seed_donor", kind,
                           sizeof(kind) - 1, &kind_len, &kind_found) ||
        !ci_store_meta_get(ci->store, "build_seed_files", files_text,
                           sizeof(files_text) - 1, &files_len, &files_found))
        LOG_FAIL("codeindex", "read seeding receipt failed");
    /* A generation that was built rather than seeded simply has no receipt,
     * and a patched one has had its cleared. Both are honest observations. */
    if (!kind_found || !files_found ||
        !ci_receipt_extent_valid(kind_len, sizeof(kind)) ||
        !ci_receipt_extent_valid(files_len, sizeof(files_text)))
        return false;
    kind[kind_len] = '\0';
    files_text[files_len] = '\0';
    long long files = 0;
    if (!ci_receipt_parse_nonneg(files_text, &files)) return false;
    memcpy(kind_out, kind, kind_len + 1);
    *files_out = files;
    return true;
}

static bool ci_count_sql(struct ci_store *s, const char *sql, int64_t *out)
{
    if (out) *out = 0;
    if (!s || !sql || !out) return false;
    ci_store_lock(s);
    sqlite3_stmt *stmt = NULL;
    sqlite3 *db = ci_store_db(s);
    if (!db || sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        ci_store_unlock(s);
        return false;
    }
    bool ok = sqlite3_step(stmt) == SQLITE_ROW;  // raw-sql-ok:codeindex-derived
    if (ok) *out = sqlite3_column_int64(stmt, 0);
    sqlite3_finalize(stmt);
    ci_store_unlock(s);
    return ok;
}

static bool ci_meta_i64(struct ci_store *s, const char *key, int64_t *out)
{
    char text[32];
    size_t len = 0;
    bool found = false;
    if (!s || !key || !out) return false;
    if (!ci_store_meta_get(s, key, text, sizeof(text) - 1, &len, &found) ||
        !found || len == 0 || len >= sizeof(text))
        return false;
    text[len] = '\0';
    long long v = 0;
    if (!ci_receipt_parse_nonneg(text, &v) || v > INT64_MAX) return false;
    *out = (int64_t)v;
    return true;
}

static bool ci_meta_put_i64(struct ci_store *s, const char *key, int64_t v)
{
    char text[24];
    int n = snprintf(text, sizeof(text), "%lld", (long long)v);
    if (n <= 0 || (size_t)n >= sizeof(text)) return false;
    return ci_store_meta_set(s, key, text, (size_t)n);
}

bool ci_store_write_table_count_meta(struct ci_store *s)
{
    int64_t files = 0, symbols = 0, refs = 0, groups = 0;
    if (!s) return false;
    if (!ci_count_sql(s, "SELECT COUNT(*) FROM files", &files) ||
        !ci_count_sql(s, "SELECT COUNT(*) FROM symbols", &symbols) ||
        !ci_count_sql(s, "SELECT COUNT(*) FROM refs", &refs) ||
        !ci_count_sql(s, "SELECT COUNT(*) FROM groups", &groups))
        return false;
    return ci_meta_put_i64(s, "metrics_n_files", files) &&
           ci_meta_put_i64(s, "metrics_n_symbols", symbols) &&
           ci_meta_put_i64(s, "metrics_n_refs", refs) &&
           ci_meta_put_i64(s, "metrics_n_groups", groups);
}

static bool ci_table_counts_from_meta(struct ci_store *s, int64_t *files,
                                      int64_t *symbols, int64_t *refs,
                                      int64_t *groups)
{
    return ci_meta_i64(s, "metrics_n_files", files) &&
           ci_meta_i64(s, "metrics_n_symbols", symbols) &&
           ci_meta_i64(s, "metrics_n_refs", refs) &&
           ci_meta_i64(s, "metrics_n_groups", groups);
}

static bool ci_table_counts_from_sql(struct ci_store *s, int64_t *files,
                                     int64_t *symbols, int64_t *refs,
                                     int64_t *groups)
{
    if (!ci_count_sql(s, "SELECT COUNT(*) FROM files", files) ||
        !ci_count_sql(s, "SELECT COUNT(*) FROM symbols", symbols) ||
        !ci_count_sql(s, "SELECT COUNT(*) FROM refs", refs) ||
        !ci_count_sql(s, "SELECT COUNT(*) FROM groups", groups))
        LOG_FAIL("codeindex", "count index tables");
    return true;
}

bool codeindex_table_counts(struct codeindex *ci, int64_t *files,
                            int64_t *symbols, int64_t *refs, int64_t *groups)
{
    if (files) *files = 0;
    if (symbols) *symbols = 0;
    if (refs) *refs = 0;
    if (groups) *groups = 0;
    if (!ci || !ci->store || !files || !symbols || !refs || !groups)
        LOG_FAIL("codeindex", "null arg to table_counts");
    if (ci_table_counts_from_meta(ci->store, files, symbols, refs, groups))
        return true;
    return ci_table_counts_from_sql(ci->store, files, symbols, refs, groups);
}

int codeindex_group_metrics(struct codeindex *ci, struct ci_group_metric *out,
                            int cap)
{
    if (!ci || !ci->store || !out || cap <= 0)
        LOG_ERR("codeindex", "bad arg to group_metrics");
    ci_store_lock(ci->store);
    sqlite3_stmt *stmt = NULL;
    sqlite3 *db = ci_store_db(ci->store);
    /* Two GROUP BY aggregations, not a correlated COUNT per group. The
     * correlated form is O(groups × files) and made warm
     * code.index.metrics miss its 750 ms FOREGROUND budget (~1.1 s on a
     * 5k-file index). */
    static const char sql[] =
        "SELECT g.path, COALESCE(fc.n, 0), COALESCE(sc.n, 0) "
        "FROM groups g "
        "LEFT JOIN (SELECT \"group\" AS p, COUNT(*) AS n FROM files "
        "GROUP BY \"group\") fc ON fc.p = g.path "
        "LEFT JOIN (SELECT \"group\" AS p, COUNT(*) AS n FROM symbols "
        "GROUP BY \"group\") sc ON sc.p = g.path "
        "ORDER BY g.path";
    if (!db || sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) {
        ci_store_unlock(ci->store);
        LOG_ERR("codeindex", "prepare group_metrics");
    }
    int n = 0, rc;
    while (n < cap && (rc = sqlite3_step(stmt)) == SQLITE_ROW) {  // raw-sql-ok:codeindex-derived
        memset(&out[n], 0, sizeof(out[n]));
        ci_cpy(out[n].name, sizeof(out[n].name),
               (const char *)sqlite3_column_text(stmt, 0));
        out[n].files = sqlite3_column_int64(stmt, 1);
        out[n].lines = sqlite3_column_int64(stmt, 2);
        n++;
    }
    sqlite3_finalize(stmt);
    ci_store_unlock(ci->store);
    return n;
}

bool codeindex_retrieval_projection_root_sha3(struct codeindex *ci,
                                              uint8_t out[32])
{
    if (!ci || !ci->store || !out)
        LOG_FAIL("codeindex", "null arg to retrieval_projection_root_sha3");
    uint8_t root[32];
    size_t len = 0;
    bool found = false;
    if (!ci_store_meta_get(ci->store, CI_RETRIEVAL_PROJECTION_META, root,
                           sizeof(root), &len, &found))
        LOG_FAIL("codeindex", "read retrieval projection root");
    if (!found || len != sizeof(root))
        LOG_FAIL("codeindex", "invalid retrieval projection root metadata");
    memcpy(out, root, sizeof(root));
    return true;
}

bool codeindex_retrieval_projection_is_current(struct codeindex *ci,
                                               bool *current)
{
    if (current) *current = false;
    if (!ci || !ci->store || !current)
        LOG_FAIL("codeindex", "null arg to retrieval_projection_is_current");
    return ci_store_retrieval_projection_is_valid(ci->store, current);
}
