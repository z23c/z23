/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Public contributor leaderboard and self-rank JSON. */
#include "api_controller_internal.h"
#include "api_controller_contrib_internal.h"
#include "controllers/api_contrib_breakdowns.h"

#include "base/safe_alloc.h"
#include "command/native_contrib_stats.h"
#include "json/json.h"

#include <stdlib.h>
#include <string.h>

static const char ac_board_schema[] = "zcl.contrib_leaderboard_http.v1";
static const char ac_me_schema[] = "zcl.contrib_me_http.v1";
static const char ac_bad_query[] =
    "Use limit 1..100, a handle, and a 64-character lowercase hex key.";
struct ac_board {
    int limit;
    bool me;
    bool saw_limit, saw_handle, saw_key;
    char handle[33];
    char key[65];
};

struct ac_gate { int next, landed, areas, ftp; };
struct ac_tot { int count; int64_t landed, assertions, defects, repros; };
static bool ac_hex_char(char ch)
{
    bool digit = ch >= '0' && ch <= '9';
    bool lower = ch >= 'a' && ch <= 'f';
    return digit || lower;
}

static bool ac_hex64(const char *text)
{
    int i;
    if (!text) return false;
    for (i = 0; i < 64; i++) {
        if (!ac_hex_char(text[i])) return false;
    }
    return text[64] == '\0';
}

static bool ac_once(bool *seen)
{
    if (*seen) return false;
    *seen = true;
    return true;
}

static bool ac_copy_handle(struct ac_board *q, const char *value)
{
    size_t len;
    if (!zcl_contrib_stats_handle_ok(value)) return false;
    len = strlen(value);
    if (len >= sizeof q->handle) return false;
    memcpy(q->handle, value, len + 1);
    return true;
}

static bool ac_copy_key(struct ac_board *q, const char *value)
{
    if (!ac_hex64(value)) return false;
    memcpy(q->key, value, 65);
    return true;
}

static bool ac_key_allowed(const char *field, bool only_key)
{
    if (strcmp(field, "key") == 0) return true;
    if (only_key) return false;
    return strcmp(field, "limit") == 0 || strcmp(field, "handle") == 0;
}

static bool ac_board_apply(void *ctx, const char *key, const char *value)
{
    struct ac_board *q = ctx;
    if (!key || !q || !ac_key_allowed(key, q->me)) return false;
    if (strcmp(key, "limit") == 0)
        return ac_once(&q->saw_limit) &&
               api_contrib_limit_1_100(value, &q->limit);
    if (strcmp(key, "handle") == 0)
        return ac_once(&q->saw_handle) && ac_copy_handle(q, value);
    return ac_once(&q->saw_key) && ac_copy_key(q, value);
}

static void ac_gate_of(int tier, struct ac_gate *gate)
{
    static const struct ac_gate gates[2] = {
        { 1, 3, 0, 0 },
        { 2, 15, 2, 80 },
    };
    *gate = gates[tier >= 1];
}

static bool ac_emit_who(struct json_value *dst,
                        const struct zcl_contrib_stats_row *who)
{
    return json_push_kv_str(dst, "contributor_key", who->contributor_key) &&
           json_push_kv_str(dst, "handle", who->handle) &&
           json_push_kv_int(dst, "tier", who->tier);
}

static bool ac_emit_counts(struct json_value *obj,
                           const struct zcl_contrib_stats_row *row)
{
    return json_push_kv_int(obj, "landed_slices", row->landed_slices) &&
           json_push_kv_int(obj, "first_try_pct", row->first_try_pct) &&
           json_push_kv_int(obj, "median_turnaround_s", row->median_turnaround_s) &&
           json_push_kv_int(obj, "assertions_added", row->assertions_added);
}

static bool ac_emit_rest(struct json_value *obj,
                         const struct zcl_contrib_stats_row *row)
{
    return json_push_kv_int(obj, "defects_resolved", row->defects_resolved) &&
           json_push_kv_int(obj, "warnings_delta", row->warnings_delta) &&
           json_push_kv_int(obj, "commons_repros", row->commons_repros) &&
           json_push_kv_int(obj, "areas_distinct", row->distinct_areas);
}

static bool ac_emit_entry(struct json_value *arr,
                          const struct zcl_contrib_stats_row *row, int rank)
{
    struct json_value obj;
    bool ok;
    json_init(&obj);
    json_set_object(&obj);
    ok = json_push_kv_int(&obj, "rank", rank) && ac_emit_who(&obj, row) &&
         ac_emit_counts(&obj, row) && ac_emit_rest(&obj, row) &&
         json_push_back(arr, &obj);
    json_free(&obj);
    return ok;
}

static bool ac_match(const struct zcl_contrib_stats_row *row,
                     const struct ac_board *q)
{
    bool handle_ok = q->handle[0] == '\0' ||
                     strcmp(row->handle, q->handle) == 0;
    bool key_ok = q->key[0] == '\0' ||
                  strcmp(row->contributor_key, q->key) == 0;
    return handle_ok && key_ok;
}

/* Event metrics are ingest-capped at 1e9 over at most ZCL_CS_MAX_EVENTS
 * events, so matched-row totals cannot reach int64_t bounds; saturating the
 * repros sum keeps it exact and bounded even if that cap ever moves. */
static int64_t ac_sat_add(int64_t sum, int64_t add)
{
    if (add <= 0) return sum;
    return sum > INT64_MAX - add ? INT64_MAX : sum + add;
}

static void ac_tot_add(struct ac_tot *sum,
                       const struct zcl_contrib_stats_row *who)
{
    sum->count++;
    sum->landed += who->landed_slices;
    sum->assertions += who->assertions_added;
    sum->defects += who->defects_resolved;
    sum->repros = ac_sat_add(sum->repros, who->commons_repros);
}

static bool ac_emit_matches(struct json_value *arr,
                            const struct zcl_contrib_stats_ledger *ledger,
                            const struct ac_board *q, struct ac_tot *tot)
{
    int i = 0;
    int shown = 0;
    memset(tot, 0, sizeof *tot);
    while (i < ledger->row_count) {
        const struct zcl_contrib_stats_row *row = &ledger->rows[i];
        i++;
        if (!ac_match(row, q)) continue;
        ac_tot_add(tot, row);
        if (shown >= q->limit) continue;
        if (!ac_emit_entry(arr, row, tot->count)) return false;
        shown++;
    }
    return true;
}

static bool ac_push_totals(struct json_value *dst, const struct ac_tot *sum)
{
    bool ok = json_push_kv_int(dst, "total_contributors", sum->count) &&
              json_push_kv_int(dst, "total_landed_slices", sum->landed) &&
              json_push_kv_int(dst, "total_assertions_added", sum->assertions) &&
              json_push_kv_int(dst, "total_defects_resolved", sum->defects);
    return ok && json_push_kv_int(dst, "total_commons_repros", sum->repros);
}

static bool ac_board_json(struct json_value *out,
                          const struct zcl_contrib_stats_ledger *ledger,
                          const struct ac_board *q)
{
    struct json_value entries;
    struct ac_tot tot;
    bool ok;
    json_set_object(out);
    json_init(&entries);
    json_set_array(&entries);
    ok = ac_emit_matches(&entries, ledger, q, &tot);
    ok = ok && json_push_kv_bool(out, "ok", true);
    ok = ok && json_push_kv_str(out, "schema", ac_board_schema);
    ok = ok && ac_push_totals(out, &tot);
    ok = ok && json_push_kv(out, "entries", &entries);
    ok = ok && api_contrib_emit_areas_summary(out, ledger);
    json_free(&entries);
    return ok;
}

static bool ac_emit_progress(struct json_value *obj, int tier, int landed,
                             int areas, int ftp)
{
    struct json_value prog;
    struct ac_gate gate;
    bool ok;
    ac_gate_of(tier, &gate);
    json_init(&prog);
    json_set_object(&prog);
    ok = json_push_kv_int(&prog, "current_tier", tier) &&
         json_push_kv_int(&prog, "next_tier", gate.next) &&
         json_push_kv_int(&prog, "landed_have", landed) &&
         json_push_kv_int(&prog, "landed_need", gate.landed);
    ok = ok && json_push_kv_int(&prog, "areas_have", areas) &&
         json_push_kv_int(&prog, "areas_need", gate.areas) &&
         json_push_kv_int(&prog, "first_try_pct_have", ftp) &&
         json_push_kv_int(&prog, "first_try_pct_need", gate.ftp) &&
         json_push_kv(obj, "tier_progress", &prog);
    json_free(&prog);
    return ok;
}

static const struct zcl_contrib_stats_row *ac_find(
    const struct zcl_contrib_stats_ledger *ledger, const char *key, int *rank)
{
    int i = 0;
    *rank = 0;
    while (i < ledger->row_count) {
        if (strcmp(ledger->rows[i].contributor_key, key) == 0) {
            *rank = i + 1;
            return &ledger->rows[i];
        }
        i++;
    }
    return NULL;
}

static bool ac_me_new(struct json_value *out, int total)
{
    bool ok = json_push_kv_bool(out, "known", false);
    ok = ok && json_push_kv_int(out, "rank", 0);
    ok = ok && json_push_kv_int(out, "total_ranked", total);
    ok = ok && json_push_kv_int(out, "tier", 0);
    return ok && ac_emit_progress(out, 0, 0, 0, 0);
}

static bool ac_me_known(struct json_value *out,
                        const struct zcl_contrib_stats_row *row, int rank,
                        int total)
{
    struct json_value stats;
    bool ok;
    json_init(&stats);
    json_set_object(&stats);
    ok = ac_emit_who(&stats, row) && ac_emit_counts(&stats, row) &&
         ac_emit_rest(&stats, row);
    ok = ok && json_push_kv_bool(out, "known", true);
    ok = ok && json_push_kv_int(out, "rank", rank);
    ok = ok && json_push_kv_int(out, "total_ranked", total);
    ok = ok && json_push_kv_int(out, "tier", row->tier);
    ok = ok && ac_emit_progress(out, row->tier, row->landed_slices,
                                row->distinct_areas, row->first_try_pct);
    ok = ok && json_push_kv(out, "stats", &stats);
    json_free(&stats);
    return ok;
}

static bool ac_me_json(struct json_value *out,
                       const struct zcl_contrib_stats_ledger *ledger,
                       const struct ac_board *q)
{
    const struct zcl_contrib_stats_row *row;
    int rank = 0;
    bool head;
    json_set_object(out);
    head = json_push_kv_bool(out, "ok", true);
    if (head) head = json_push_kv_str(out, "schema", ac_me_schema);
    if (!head) return false;
    row = ac_find(ledger, q->key, &rank);
    if (row) head = ac_me_known(out, row, rank, ledger->row_count);
    else head = ac_me_new(out, ledger->row_count);
    /* by_area[] and drivers[] stay present (empty) for unknown keys. */
    return head && api_contrib_emit_me_breakdowns(out, ledger, q->key);
}

enum api_contrib_load_kind api_contrib_ledger_fill(
    struct zcl_contrib_stats_ledger *ledger)
{
    char path[API_CONTRIB_PATH_MAX];
    char *text = NULL;
    size_t len = 0;
    enum api_contrib_load_kind kind;
    bool ingested = true;
    zcl_contrib_stats_ledger_reset(ledger);
    api_contrib_verdicts_path(path, sizeof path);
    kind = api_contrib_load(path, &text, &len);
    if (kind == API_CONTRIB_LOAD_OOM) return kind;
    if (text) ingested = zcl_contrib_stats_ingest_jsonl(ledger, text, len);
    free(text);
    if (!ingested || !zcl_contrib_stats_finalize(ledger))
        zcl_contrib_stats_ledger_reset(ledger);
    return API_CONTRIB_LOAD_OK;
}

static size_t ac_oom(uint8_t *response, size_t response_max)
{
    return api_json_error(response, response_max, JSON_500_HEADERS,
                          "Out of memory");
}

size_t api_contrib_serve_stats(const char *query, bool me, uint8_t *response,
                             size_t response_max)
{
    struct ac_board q;
    struct zcl_contrib_stats_ledger *ledger;
    struct json_value out;
    enum api_contrib_load_kind kind;
    bool built;
    size_t n;
    memset(&q, 0, sizeof q);
    q.limit = 50;
    q.me = me;
    if (!api_contrib_query_walk(query, ac_board_apply, &q) || (me && !q.saw_key))
        return api_contrib_reject(response, response_max, ac_bad_query);
    ledger = zcl_malloc(sizeof *ledger, "api.contrib.ledger");
    if (!ledger) return ac_oom(response, response_max);
    kind = api_contrib_ledger_fill(ledger);
    if (kind == API_CONTRIB_LOAD_OOM) {
        free(ledger);
        return ac_oom(response, response_max);
    }
    json_init(&out);
    built = me ? ac_me_json(&out, ledger, &q) : ac_board_json(&out, ledger, &q);
    free(ledger);
    if (!built) {
        json_free(&out);
        return api_json_error(response, response_max, JSON_500_HEADERS,
                              "Could not build the contributor response.");
    }
    n = api_contrib_send(response, response_max, "200 OK", &out, NULL);
    json_free(&out);
    return n;
}
