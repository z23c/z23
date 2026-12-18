/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Read-only contributor leaderboard and self-rank for Agent REST. */
#include "config/boot_agent_rest.h"
#include "boot_agent_rest_contrib_stats_internal.h"
#include "controllers/api_contrib_breakdowns.h"

#include "base/safe_alloc.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CS_PATH 4096
#define CS_LIMIT_DEFAULT 50

static const char cs_board_schema[] = "zcl.contrib_leaderboard_http.v1";
static const char cs_me_schema[] = "zcl.contrib_me_http.v1";
static const char cs_bad_query[] =
    "Use limit 1..100, a handle, and a 64-character lowercase hex key.";

struct cs_q { int limit; bool me; char handle[33]; char key[65]; };
struct cs_seen { bool limit, handle, key; };
struct cs_gate { int next, landed, areas, ftp; };
struct cs_tot { int count; int64_t landed, assertions, defects, repros; };

static bool cs_fail(struct rpc_http_rest_response *resp, const char *path)
{
    fprintf(stderr, "[agent_rest] contributor stats unreadable: %s\n",
            path && path[0] ? path : "(none)");
    return boot_agent_rest_error(resp, 500, "CONTRIB_STATS_FAILED",
                                 "Could not read contributor stats.");
}
static bool cs_route(const char *path, bool *me)
{
    if (!path) return false;
    if (strcmp(path, "/api/v1/contrib/leaderboard") == 0) { *me = false; return true; }
    if (strcmp(path, "/api/v1/contrib/me") == 0) { *me = true; return true; }
    return false;
}
static bool cs_read_method(const char *method)
{
    if (!method) return false;
    return strcmp(method, "GET") == 0 || strcmp(method, "HEAD") == 0;
}
static bool cs_hex_char(char c)
{
    if (c >= '0' && c <= '9') return true;
    return c >= 'a' && c <= 'f';
}
static bool cs_hex64(const char *text)
{
    int i;
    if (!text) return false;
    for (i = 0; i < 64; i++) if (!cs_hex_char(text[i])) return false;
    return text[64] == '\0';
}
static bool cs_limit_text(const char *text, int *out)
{
    size_t n = 0;
    int v = 0;
    if (!text || text[0] < '1' || text[0] > '9') return false;
    while (text[n]) {
        if (text[n] < '0' || text[n] > '9' || n >= 3) return false;
        v = v * 10 + (text[n] - '0');
        n++;
    }
    if (v < 1 || v > 100) return false;
    *out = v;
    return true;
}

static bool cs_key_allowed(const char *key, bool me)
{
    if (strcmp(key, "key") == 0) return true;
    if (me) return false;
    return strcmp(key, "limit") == 0 || strcmp(key, "handle") == 0;
}

static bool cs_copy_handle(struct cs_q *q, const char *value)
{
    size_t n;
    if (!zcl_contrib_stats_handle_ok(value)) return false;
    n = strlen(value);
    if (n >= sizeof q->handle) return false;
    memcpy(q->handle, value, n + 1);
    return true;
}

static bool cs_copy_key(struct cs_q *q, const char *value)
{
    if (!cs_hex64(value)) return false;
    memcpy(q->key, value, 65);
    return true;
}

static bool cs_once(bool *seen)
{
    if (*seen) return false;
    *seen = true;
    return true;
}

static bool cs_apply_one(struct cs_q *q, struct cs_seen *seen, const char *key, const char *value)
{
    if (!key || !cs_key_allowed(key, q->me)) return false;
    if (strcmp(key, "limit") == 0)
        return cs_once(&seen->limit) && cs_limit_text(value, &q->limit);
    if (strcmp(key, "handle") == 0)
        return cs_once(&seen->handle) && cs_copy_handle(q, value);
    return cs_once(&seen->key) && cs_copy_key(q, value);
}

static bool cs_take(const struct json_value *query, struct cs_q *q)
{
    struct cs_seen seen = {0};
    size_t i;
    if (!query || query->type != JSON_OBJ) return false;
    for (i = 0; i < query->num_children; i++) {
        const char *k = query->keys ? query->keys[i] : NULL;
        if (!k || !cs_apply_one(q, &seen, k, json_get_str(&query->children[i]))) return false;
    }
    return !q->me || q->key[0] != '\0';
}

static bool cs_query(const char *text, bool me, struct cs_q *q)
{
    struct json_value query;
    bool ok;
    memset(q, 0, sizeof *q);
    q->limit = CS_LIMIT_DEFAULT;
    q->me = me;
    json_init(&query);
    ok = boot_agent_rest_query(text ? text : "", &query) && cs_take(&query, q);
    json_free(&query);
    return ok;
}

static void cs_gate_of(int tier, struct cs_gate *gate)
{
    if (tier >= 1) {
        gate->next = 2; gate->landed = 15; gate->areas = 2; gate->ftp = 80;
        return;
    }
    gate->next = 1; gate->landed = 3; gate->areas = 0; gate->ftp = 0;
}

static bool cs_emit_who(struct json_value *obj, const struct zcl_contrib_stats_row *row)
{
    return json_push_kv_str(obj, "contributor_key", row->contributor_key) &&
           json_push_kv_str(obj, "handle", row->handle) &&
           json_push_kv_int(obj, "tier", row->tier);
}

static bool cs_emit_nums(struct json_value *obj, const struct zcl_contrib_stats_row *row)
{
    return json_push_kv_int(obj, "landed_slices", row->landed_slices) &&
           json_push_kv_int(obj, "first_try_pct", row->first_try_pct) &&
           json_push_kv_int(obj, "median_turnaround_s", row->median_turnaround_s) &&
           json_push_kv_int(obj, "assertions_added", row->assertions_added) &&
           json_push_kv_int(obj, "defects_resolved", row->defects_resolved) &&
           json_push_kv_int(obj, "warnings_delta", row->warnings_delta) &&
           json_push_kv_int(obj, "commons_repros", row->commons_repros) &&
           json_push_kv_int(obj, "areas_distinct", row->distinct_areas);
}

static bool cs_emit_entry(struct json_value *arr, const struct zcl_contrib_stats_row *row, int rank)
{
    struct json_value obj;
    bool ok;
    json_init(&obj);
    json_set_object(&obj);
    ok = json_push_kv_int(&obj, "rank", rank) && cs_emit_who(&obj, row) &&
         cs_emit_nums(&obj, row) && json_push_back(arr, &obj);
    json_free(&obj);
    return ok;
}

static bool cs_match(const struct zcl_contrib_stats_row *row, const struct cs_q *q)
{
    if (q->handle[0] && strcmp(row->handle, q->handle) != 0) return false;
    if (q->key[0] && strcmp(row->contributor_key, q->key) != 0) return false;
    return true;
}

/* Event metrics are ingest-capped at 1e9 over at most ZCL_CS_MAX_EVENTS
 * events, so matched-row totals cannot reach int64_t bounds; saturating the
 * repros sum keeps it exact and bounded even if that cap ever moves. */
static int64_t cs_sat_add(int64_t sum, int64_t add)
{
    int64_t room;
    if (add < 1) return sum;
    room = INT64_MAX - add;
    return sum > room ? INT64_MAX : sum + add;
}

static void cs_tot_add(struct cs_tot *tot, const struct zcl_contrib_stats_row *row)
{
    tot->count++;
    tot->landed += row->landed_slices;
    tot->assertions += row->assertions_added;
    tot->defects += row->defects_resolved;
    tot->repros = cs_sat_add(tot->repros, row->commons_repros);
}

static bool cs_emit_matches(struct json_value *arr, const struct zcl_contrib_stats_ledger *ledger,
                            const struct cs_q *q, struct cs_tot *tot)
{
    int i, shown = 0;
    memset(tot, 0, sizeof *tot);
    for (i = 0; i < ledger->row_count; i++) {
        const struct zcl_contrib_stats_row *row = &ledger->rows[i];
        if (!cs_match(row, q)) continue;
        cs_tot_add(tot, row);
        if (shown >= q->limit) continue;
        if (!cs_emit_entry(arr, row, tot->count)) return false;
        shown++;
    }
    return true;
}

/* The four aggregate sums; kept beside the count wrapper so both bodies
 * stay small and separately readable. */
static bool cs_push_sums(struct json_value *out, const struct cs_tot *tot)
{
    return json_push_kv_int(out, "total_landed_slices", tot->landed) &&
           json_push_kv_int(out, "total_assertions_added", tot->assertions) &&
           json_push_kv_int(out, "total_defects_resolved", tot->defects) &&
           json_push_kv_int(out, "total_commons_repros", tot->repros);
}

static bool cs_push_totals(struct json_value *out, const struct cs_tot *tot)
{
    if (!json_push_kv_int(out, "total_contributors", tot->count)) return false;
    return cs_push_sums(out, tot);
}

static bool cs_board_json(struct json_value *out, const struct zcl_contrib_stats_ledger *ledger,
                          const struct cs_q *q)
{
    struct json_value entries;
    struct cs_tot tot;
    bool ok;
    json_set_object(out);
    json_init(&entries);
    json_set_array(&entries);
    ok = cs_emit_matches(&entries, ledger, q, &tot) &&
         json_push_kv_bool(out, "ok", true) &&
         json_push_kv_str(out, "schema", cs_board_schema) &&
         cs_push_totals(out, &tot) && json_push_kv(out, "entries", &entries) &&
         api_contrib_emit_areas_summary(out, ledger);
    json_free(&entries);
    return ok;
}

static bool cs_emit_progress(struct json_value *obj, int tier, int landed, int areas, int ftp)
{
    struct json_value prog;
    struct cs_gate gate;
    bool ok;
    cs_gate_of(tier, &gate);
    json_init(&prog);
    json_set_object(&prog);
    ok = json_push_kv_int(&prog, "current_tier", tier) &&
         json_push_kv_int(&prog, "next_tier", gate.next) &&
         json_push_kv_int(&prog, "landed_have", landed) &&
         json_push_kv_int(&prog, "landed_need", gate.landed) &&
         json_push_kv_int(&prog, "areas_have", areas) &&
         json_push_kv_int(&prog, "areas_need", gate.areas) &&
         json_push_kv_int(&prog, "first_try_pct_have", ftp) &&
         json_push_kv_int(&prog, "first_try_pct_need", gate.ftp) &&
         json_push_kv(obj, "tier_progress", &prog);
    json_free(&prog);
    return ok;
}

static const struct zcl_contrib_stats_row *cs_find(const struct zcl_contrib_stats_ledger *ledger,
                                                   const char *key, int *rank)
{
    int i;
    for (i = 0; i < ledger->row_count; i++) {
        if (strcmp(ledger->rows[i].contributor_key, key) != 0) continue;
        *rank = i + 1;
        return &ledger->rows[i];
    }
    *rank = 0;
    return NULL;
}

static bool cs_me_new(struct json_value *out, int total)
{
    return json_push_kv_bool(out, "known", false) && json_push_kv_int(out, "rank", 0) &&
           json_push_kv_int(out, "total_ranked", total) && json_push_kv_int(out, "tier", 0) &&
           cs_emit_progress(out, 0, 0, 0, 0);
}

static bool cs_me_known(struct json_value *out, const struct zcl_contrib_stats_row *row,
                        int rank, int total)
{
    struct json_value stats;
    bool ok;
    json_init(&stats);
    json_set_object(&stats);
    ok = cs_emit_who(&stats, row) && cs_emit_nums(&stats, row) &&
         json_push_kv_bool(out, "known", true) && json_push_kv_int(out, "rank", rank) &&
         json_push_kv_int(out, "total_ranked", total) && json_push_kv_int(out, "tier", row->tier) &&
         cs_emit_progress(out, row->tier, row->landed_slices, row->distinct_areas,
                          row->first_try_pct) &&
         json_push_kv(out, "stats", &stats);
    json_free(&stats);
    return ok;
}

static bool cs_me_json(struct json_value *out, const struct zcl_contrib_stats_ledger *ledger,
                       const struct cs_q *q)
{
    const struct zcl_contrib_stats_row *row;
    int rank = 0;
    json_set_object(out);
    if (!json_push_kv_bool(out, "ok", true) || !json_push_kv_str(out, "schema", cs_me_schema))
        return false;
    row = cs_find(ledger, q->key, &rank);
    if (!row) {
        if (!cs_me_new(out, ledger->row_count)) return false;
    } else if (!cs_me_known(out, row, rank, ledger->row_count)) {
        return false;
    }
    /* by_area[] and drivers[] stay present (empty) for unknown keys. */
    return api_contrib_emit_me_breakdowns(out, ledger, q->key);
}

static bool cs_answer(const struct rpc_http_rest_request *req,
                      struct rpc_http_rest_response *resp, bool me)
{
    struct cs_q q;
    char path[CS_PATH] = "";
    struct zcl_contrib_stats_ledger *ledger;
    struct json_value out;
    bool built, answered;
    if (!boot_agent_rest_contrib_stats_path(req, path, sizeof path)) return cs_fail(resp, path);
    if (!cs_query(req->query, me, &q))
        return boot_agent_rest_error(resp, 400, "INVALID_QUERY", cs_bad_query);
    ledger = zcl_malloc(sizeof *ledger, "contrib.rest.ledger");
    if (!ledger) return cs_fail(resp, path);
    json_init(&out);
    built = boot_agent_rest_contrib_stats_snapshot(path, ledger) &&
            (me ? cs_me_json(&out, ledger, &q) : cs_board_json(&out, ledger, &q));
    free(ledger);
    answered = built ? boot_agent_rest_json(resp, 200, &out) : cs_fail(resp, path);
    json_free(&out);
    return answered;
}

bool boot_agent_rest_contrib_stats(const struct rpc_http_rest_request *req,
                                   struct rpc_http_rest_response *resp)
{
    bool me = false;
    if (!req || !resp || !cs_route(req->path, &me)) return false;
    if (!cs_read_method(req->method))
        return boot_agent_rest_error(resp, 405, "METHOD_NOT_ALLOWED", "Use GET for this route");
    if (!(req->caps & RPC_REST_CAP_PUBLIC_READ))
        return boot_agent_rest_require_denied(req, resp, "public_read");
    return cs_answer(req, resp, me);
}
