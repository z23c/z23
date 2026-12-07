/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Read local contribution verdicts and rank contributor impact. */
#include "native_contrib_stats.h"
#include "native_contrib_stats_internal.h"
#include "native_contrib_stats_verify.h"
#include "native_command.h"

#include "json/json.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CS_FILE_MAX (256 * 1024)
#define CS_PATH_MAX 4096
#define CS_SCREEN_MAX 32768

struct cs_query {
    char path[CS_PATH_MAX];
    char handle[33];
    char key[65];
    int limit;
    bool explicit_path;
};

struct cs_view {
    int count;
    int skipped;
    int total_landed;
    int64_t assertions;
    int64_t defects;
    int64_t repros;
};

static void cs_fail(struct zcl_command_reply *reply, const char *code,
                    const char *message, const char *evidence)
{
    zcl_command_reply_fail(reply, ZCL_COMMAND_STATUS_FAILED,
                           ZCL_COMMAND_EXIT_INVALID, code, "execute",
                           false, false, message, evidence);
}

static const char *cs_str(const struct json_value *in, const char *key)
{
    const struct json_value *v = json_get(in, key);
    return v && v->type == JSON_STR ? json_get_str(v) : NULL;
}

static bool cs_path_ok(const char *path)
{
    const unsigned char *p;
    if (!path || !path[0] || strlen(path) >= CS_PATH_MAX) return false;
    for (p = (const unsigned char *)path; *p; p++) {
        if (*p < 0x20 || *p == 0x7f) return false;
    }
    return true;
}

static bool cs_take_limit(const struct json_value *in, int *limit)
{
    const struct json_value *v = json_get(in, "limit");
    int64_t n;
    *limit = 20;
    if (!v) return true;
    if (v->type != JSON_INT) return false;
    n = json_get_int(v);
    if (n < 1 || n > 100) return false;
    *limit = (int)n;
    return true;
}

static bool cs_take_filters(struct cs_query *q, const struct json_value *in)
{
    const char *handle = cs_str(in, "handle");
    const char *key = cs_str(in, "key");
    q->handle[0] = '\0';
    q->key[0] = '\0';
    if (handle) {
        if (!zcl_contrib_stats_handle_ok(handle)) return false;
        memcpy(q->handle, handle, strlen(handle) + 1);
    }
    if (key && !zcl_contrib_stats_key_copy(q->key, sizeof q->key, key))
        return false;
    return cs_take_limit(in, &q->limit);
}

static void cs_default_path(char *dst, size_t cap)
{
    const char *xdg = getenv("XDG_STATE_HOME");
    const char *home = getenv("HOME");
    int n = -1;
    dst[0] = '\0';
    if (xdg && xdg[0])
        n = snprintf(dst, cap, "%s/z23/contrib/verdicts.jsonl", xdg);
    else if (home && home[0])
        n = snprintf(dst, cap, "%s/.local/state/z23/contrib/verdicts.jsonl", home);
    if (n < 0 || (size_t)n >= cap) dst[0] = '\0';
}

static bool cs_take_path(struct cs_query *q, const struct json_value *in)
{
    const char *path = cs_str(in, "verdicts_file");
    q->path[0] = '\0';
    q->explicit_path = path != NULL;
    if (!path) {
        cs_default_path(q->path, sizeof q->path);
        return true;
    }
    if (!cs_path_ok(path)) return false;
    memcpy(q->path, path, strlen(path) + 1);
    return true;
}

static bool cs_read_file(struct zcl_command_reply *reply, const char *path,
                         char **out, size_t *out_len, int *err)
{
    FILE *fp;
    long n = -1;
    char *buf;
    size_t got = 0;
    *out = NULL;
    *out_len = 0;
    *err = 0;
    fp = fopen(path, "rb");
    if (!fp) { *err = errno; return false; }
    if (fseek(fp, 0, SEEK_END) == 0) n = ftell(fp);
    if (n < 0 || n > CS_FILE_MAX || fseek(fp, 0, SEEK_SET) != 0) {
        *err = EIO;
        fclose(fp);
        return false;
    }
    buf = zcl_reply_alloc(reply, (size_t)n + 1, "contrib.stats.file");
    if (!buf) { *err = ENOMEM; fclose(fp); return false; }
    if (n > 0) got = fread(buf, 1, (size_t)n, fp);
    fclose(fp);
    if (got != (size_t)n) { *err = EIO; return false; }
    buf[n] = '\0';
    *out = buf;
    *out_len = (size_t)n;
    return true;
}

static bool cs_ingest(struct zcl_contrib_stats_ledger *ledger,
                      const char *text, size_t len)
{
    const char *p = text;
    size_t n = len;
    while (n && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) {
        p++;
        n--;
    }
    if (n >= 7 && memcmp(p, "COMMIT ", 7) == 0)
        return zcl_contrib_stats_ingest_git_trailers(ledger, text, len);
    return zcl_contrib_stats_ingest_jsonl(ledger, text, len);
}

static bool cs_load(struct zcl_command_reply *reply, const struct cs_query *q,
                    struct zcl_contrib_stats_ledger *ledger)
{
    char *text = NULL;
    size_t len = 0;
    int err = 0;
    zcl_contrib_stats_ledger_reset(ledger);
    if (!q->path[0]) return true;
    if (!cs_read_file(reply, q->path, &text, &len, &err)) {
        if (!q->explicit_path && err == ENOENT) return true;
        return false;
    }
    if (!cs_ingest(ledger, text, len)) return false;
    return zcl_contrib_stats_finalize(ledger);
}

static bool cs_match(const struct zcl_contrib_stats_row *row,
                     const char *handle, const char *key)
{
    if (handle[0] && strcmp(row->handle, handle) != 0) return false;
    if (key[0] && strncmp(row->contributor_key, key, strlen(key)) != 0)
        return false;
    return true;
}

static void cs_tally(const struct zcl_contrib_stats_ledger *ledger,
                     const char *handle, const char *key, struct cs_view *view)
{
    int i;
    memset(view, 0, sizeof *view);
    view->skipped = ledger->skipped_invalid;
    for (i = 0; i < ledger->row_count; i++) {
        const struct zcl_contrib_stats_row *row = &ledger->rows[i];
        if (!cs_match(row, handle, key)) continue;
        view->count++;
        view->total_landed = cs_add_sat_int(view->total_landed, row->landed_slices);
        view->assertions = cs_add_sat_i64(view->assertions, row->assertions_added);
        view->defects = cs_add_sat_i64(view->defects, row->defects_resolved);
        view->repros = cs_add_sat_i64(view->repros, row->commons_repros);
    }
}

static int cs_select(const struct zcl_contrib_stats_ledger *ledger,
                     const char *handle, const char *key, int limit,
                     struct zcl_contrib_stats_row *page)
{
    int i, n = 0;
    for (i = 0; i < ledger->row_count && n < limit; i++) {
        if (!cs_match(&ledger->rows[i], handle, key)) continue;
        page[n++] = ledger->rows[i];
    }
    return n;
}

static bool cs_emit_ids(struct json_value *obj, const struct zcl_contrib_stats_row *row)
{
    return json_push_kv_str(obj, "contributor_key", row->contributor_key) &&
           json_push_kv_str(obj, "display_name", row->display_name) &&
           json_push_kv_str(obj, "handle", row->handle) &&
           json_push_kv_int(obj, "landed_slices", row->landed_slices) &&
           json_push_kv_int(obj, "first_try_lands", row->first_try_lands) &&
           json_push_kv_int(obj, "first_try_pct", row->first_try_pct) &&
           json_push_kv_int(obj, "tier", row->tier) &&
           json_push_kv_str(obj, "tier_name", zcl_contrib_stats_tier_name(row->tier));
}

static bool cs_emit_counts(struct json_value *obj,
                           const struct zcl_contrib_stats_row *row)
{
    return json_push_kv_int(obj, "assertions_added", row->assertions_added) &&
           json_push_kv_int(obj, "defects_resolved", row->defects_resolved) &&
           json_push_kv_int(obj, "commons_repros", row->commons_repros) &&
           json_push_kv_int(obj, "warnings_delta", row->warnings_delta) &&
           json_push_kv_int(obj, "median_turnaround_s", row->median_turnaround_s) &&
           json_push_kv_int(obj, "area_mask", (int64_t)row->area_mask) &&
           json_push_kv_int(obj, "distinct_areas", row->distinct_areas) &&
           json_push_kv_int(obj, "active_weeks", row->active_weeks) &&
           json_push_kv_int(obj, "last_landed_at", row->last_landed_at);
}

static bool cs_emit_one(struct json_value *arr, const struct zcl_contrib_stats_row *row)
{
    struct json_value obj;
    bool ok;
    json_init(&obj);
    json_set_object(&obj);
    ok = cs_emit_ids(&obj, row) && cs_emit_counts(&obj, row) &&
         json_push_back(arr, &obj);
    json_free(&obj);
    return ok;
}

static bool cs_emit_page(struct json_value *arr,
                         const struct zcl_contrib_stats_row *page, int shown)
{
    int i;
    for (i = 0; i < shown; i++) {
        if (!cs_emit_one(arr, &page[i])) return false;
    }
    return true;
}

static bool cs_emit_totals(struct json_value *data, const struct cs_view *view)
{
    return json_push_kv_str(data, "schema", ZCL_CONTRIB_STATS_SCHEMA) &&
           json_push_kv_int(data, "total_contributors", view->count) &&
           json_push_kv_int(data, "total_landed", view->total_landed) &&
           json_push_kv_int(data, "total_assertions", view->assertions) &&
           json_push_kv_int(data, "total_defects", view->defects) &&
           json_push_kv_int(data, "total_repros", view->repros) &&
           json_push_kv_int(data, "skipped_invalid", view->skipped);
}

static bool cs_emit_verify(struct json_value *data,
                           const struct zcl_contrib_stats_verify_out *verify)
{
    if (!verify) return true;
    return json_push_kv_bool(data, "verified", true) &&
           json_push_kv_str(data, "verify_ref", verify->ref) &&
           json_push_kv_int(data, "verify_checked", verify->checked) &&
           json_push_kv_int(data, "verify_passed", verify->passed) &&
           json_push_kv_int(data, "verify_failed", verify->failed) &&
           json_push_kv_int(data, "verify_unverified", verify->unverified);
}

static bool cs_publish(struct zcl_command_reply *reply, const struct cs_view *view,
                       const struct zcl_contrib_stats_row *page, int shown,
                       const struct zcl_contrib_stats_verify_out *verify)
{
    struct json_value arr;
    char *screen;
    bool ok;
    json_init(&arr);
    json_set_array(&arr);
    screen = zcl_reply_alloc(reply, CS_SCREEN_MAX, "contrib.stats.screen");
    if (!screen) { json_free(&arr); return false; }
    zcl_contrib_stats_format_table(page, shown, screen, CS_SCREEN_MAX);
    ok = cs_emit_totals(&reply->data, view) &&
         cs_emit_verify(&reply->data, verify) &&
         cs_emit_page(&arr, page, shown) &&
         json_push_kv(&reply->data, "contributors", &arr) &&
         json_push_kv_str(&reply->data, "screen", screen);
    json_free(&arr);
    return ok;
}

static bool cs_verify_args(struct zcl_command_reply *reply,
                           const struct json_value *in,
                           struct zcl_contrib_stats_verify_out *out, int *on)
{
    int st = zcl_contrib_stats_verify_args(in, out);
    *on = st == 1;
    if (st == 0 || st == 1) return true;
    if (st == 2)
        cs_fail(reply, "BAD_REPO_ROOT",
                "repo_root must be a real git directory with no traversal or symlink.",
                NULL);
    else if (st == 3)
        cs_fail(reply, "BAD_REF",
                "ref must be a safe git ref of at most 128 characters.",
                NULL);
    else
        cs_fail(reply, "VERIFY_FAILED",
                "Could not verify the verdicts file against that repository.",
                NULL);
    return false;
}

static bool cs_verify_file(struct zcl_command_reply *reply, int on,
                           const char *path,
                           struct zcl_contrib_stats_verify_out *out)
{
    if (!on) return true;
    if (zcl_contrib_stats_verify_file(path, out) == 1) return true;
    cs_fail(reply, "VERIFY_FAILED",
            "Could not verify the verdicts file against that repository.",
            path);
    return false;
}

static bool cs_alloc(struct zcl_command_reply *reply, int limit,
                     struct zcl_contrib_stats_ledger **ledger,
                     struct zcl_contrib_stats_row **page)
{
    *ledger = zcl_reply_alloc(reply, sizeof **ledger, "contrib.stats.ledger");
    *page = zcl_reply_alloc(reply, sizeof **page * (size_t)limit, "contrib.stats.page");
    return *ledger && *page;
}

void zcl_native_handle_fleet_contrib_stats(
    const struct zcl_command_request *request, struct zcl_command_reply *reply)
{
    struct cs_query q;
    struct zcl_contrib_stats_verify_out verify;
    struct zcl_contrib_stats_ledger *ledger = NULL;
    struct zcl_contrib_stats_row *page = NULL;
    struct cs_view view;
    int shown;
    int verify_on = 0;
    memset(&q, 0, sizeof q);
    memset(&verify, 0, sizeof verify);
    if (!request || !reply) return;
    if (!cs_take_path(&q, request->input) || !cs_take_filters(&q, request->input)) {
        cs_fail(reply, "CONTRIB_STATS_BAD_FILTER",
                "Use a safe verdicts path, a handle, a hex key prefix and a limit of 1 to 100.",
                NULL);
        return;
    }
    if (!cs_verify_args(reply, request->input, &verify, &verify_on)) return;
    if (!cs_alloc(reply, q.limit, &ledger, &page)) {
        cs_fail(reply, "CONTRIB_STATS_RESULT",
                "Could not build the contributor stats.", NULL);
        return;
    }
    if (!cs_load(reply, &q, ledger)) {
        cs_fail(reply, "CONTRIB_STATS_UNREADABLE",
                "Could not read the verdicts file.", q.path);
        return;
    }
    if (!cs_verify_file(reply, verify_on, q.path, &verify)) return;
    cs_tally(ledger, q.handle, q.key, &view);
    shown = cs_select(ledger, q.handle, q.key, q.limit, page);
    if (!cs_publish(reply, &view, page, shown, verify_on ? &verify : NULL))
        cs_fail(reply, "CONTRIB_STATS_RESULT",
                "Could not build the contributor stats.", NULL);
}
