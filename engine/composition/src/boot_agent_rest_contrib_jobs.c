/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: GET /api/v1/contrib/jobs with filters, ETag and 304. */
#include "config/boot_agent_rest.h"
#include "config/boot_agent_rest_contrib_jobs.h"
#include "boot_agent_rest_contrib_jobs_internal.h"

#include "base/hex.h"
#include "base/safe_alloc.h"
#include "platform/clock.h"
#include "sha3/sha3.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CJ_PATH 4096
#define CJ_ETAG 20
#define CJ_LIMIT_DEFAULT 50
#define CJ_TIER_DEFAULT 2

static const char cj_schema[] = "zcl.contrib_jobs_http.v1";
static const char cj_bad_query[] = "Use area, tier_max 0..2, and limit 1..100.";
static const char *const cj_areas[] = {
    "crypto-tests", "codecs-parsers", "commons-packages", "cli-ux",
    "rest-api", "docs-claims", "win32-portability", "review-audit"
};

static_assert(sizeof cj_areas / sizeof cj_areas[0] == ZCL_CONTRIB_AREA_COUNT,
              "area names");

struct cj_q {
    int limit;
    int tier_max;
    int area;
};
struct cj_seen { bool area, tier, limit; };
struct cj_view { size_t open, shown; };

static bool cj_fail(struct rpc_http_rest_response *resp, const char *path)
{
    fprintf(stderr, "[agent_rest] contribution jobs unreadable: %s\n",
            path && path[0] ? path : "(none)");
    return boot_agent_rest_error(resp, 500, "CONTRIB_JOBS_FAILED",
                                 "Could not read contribution jobs.");
}

static bool cj_route(const char *path)
{
    return path && strcmp(path, "/api/v1/contrib/jobs") == 0;
}

static int cj_area_of(const char *text)
{
    int i;
    if (!text || !text[0]) return -1;
    for (i = 0; i < (int)ZCL_CONTRIB_AREA_COUNT; i++)
        if (strcmp(text, cj_areas[i]) == 0) return i;
    return -1;
}

static const char *cj_area_name(int area)
{
    if (area < 0 || area >= (int)ZCL_CONTRIB_AREA_COUNT) return NULL;
    return cj_areas[area];
}

static const char *cj_diff_name(int diff)
{
    static const char *const names[] = { "S", "M", "L" };
    if (diff < 0 || diff >= (int)ZCL_CONTRIB_DIFF_COUNT) return NULL;
    return names[diff];
}

static bool cj_limit_text(const char *text, int *out)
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

static bool cj_tier_text(const char *text, int *out)
{
    if (!text || text[0] < '0' || text[0] > '2' || text[1] != '\0') return false;
    *out = text[0] - '0';
    return true;
}

static bool cj_once(bool *seen)
{
    if (*seen) return false;
    *seen = true;
    return true;
}

static bool cj_set_area(struct cj_q *q, const char *value)
{
    int area = cj_area_of(value);
    if (area < 0) return false;
    q->area = area;
    return true;
}

static bool cj_apply(struct cj_q *q, struct cj_seen *seen,
                     const char *key, const char *value)
{
    if (!key) return false;
    if (strcmp(key, "area") == 0)
        return cj_once(&seen->area) && cj_set_area(q, value);
    if (strcmp(key, "tier_max") == 0)
        return cj_once(&seen->tier) && cj_tier_text(value, &q->tier_max);
    if (strcmp(key, "limit") == 0)
        return cj_once(&seen->limit) && cj_limit_text(value, &q->limit);
    return false;
}

static bool cj_take(const struct json_value *query, struct cj_q *q)
{
    struct cj_seen seen = {0};
    size_t i;
    if (!query || query->type != JSON_OBJ) return false;
    for (i = 0; i < query->num_children; i++) {
        const char *k = query->keys ? query->keys[i] : NULL;
        const char *v = json_get_str(&query->children[i]);
        if (!k || !cj_apply(q, &seen, k, v)) return false;
    }
    return true;
}

static bool cj_query(const char *text, struct cj_q *q)
{
    struct json_value query;
    bool ok;
    memset(q, 0, sizeof *q);
    q->limit = CJ_LIMIT_DEFAULT;
    q->tier_max = CJ_TIER_DEFAULT;
    q->area = -1;
    json_init(&query);
    ok = boot_agent_rest_query(text ? text : "", &query) && cj_take(&query, q);
    json_free(&query);
    return ok;
}

static int64_t cj_now(void)
{
    int64_t ms = clock_now_wall_ms();
    if (ms < 0) return 0;
    return ms / 1000;
}

static bool cj_open(const struct zcl_contrib_job *job, const struct cj_q *q, int64_t now)
{
    if (job->expires_at > 0 && job->expires_at < now) return false;
    if (q->area >= 0 && (int)job->area != q->area) return false;
    if ((int)job->difficulty > q->tier_max) return false;
    return true;
}

static bool cj_put_strs(struct json_value *obj, const char *key,
                        const char *base, size_t stride, size_t n)
{
    struct json_value arr;
    size_t i;
    bool ok = true;
    json_init(&arr);
    json_set_array(&arr);
    for (i = 0; ok && i < n; i++) {
        struct json_value item;
        json_init(&item);
        json_set_str(&item, base + i * stride);
        ok = item.type == JSON_STR && json_push_back(&arr, &item);
        json_free(&item);
    }
    ok = ok && json_push_kv(obj, key, &arr);
    json_free(&arr);
    return ok;
}

static bool cj_job_ids(struct json_value *obj, const struct zcl_contrib_job *job,
                       const char *area, const char *diff)
{
    if (!area || !diff) return false;
    return json_push_kv_str(obj, "card_id", job->card_id) &&
           json_push_kv_str(obj, "area", area) &&
           json_push_kv_str(obj, "difficulty", diff) &&
           json_push_kv_str(obj, "base_commit", job->base_commit) &&
           cj_put_strs(obj, "owned_paths", job->owned_paths[0],
                       sizeof job->owned_paths[0], job->owned_path_count) &&
           json_push_kv_str(obj, "test_group", job->test_group);
}

static bool cj_job_tail(struct json_value *obj, const struct zcl_contrib_job *job)
{
    return json_push_kv_bool(obj, "offload_ok", job->offload_ok) &&
           json_push_kv_int(obj, "est_tokens", job->est_tokens) &&
           json_push_kv_str(obj, "summary", job->summary) &&
           cj_put_strs(obj, "focus_ranges", job->focus_ranges[0],
                       sizeof job->focus_ranges[0], job->focus_count) &&
           json_push_kv_str(obj, "reserved_for", job->reserved_for) &&
           json_push_kv_int(obj, "expires_at", job->expires_at);
}

static bool cj_job_emit(struct json_value *arr, const struct zcl_contrib_job *job)
{
    struct json_value obj;
    const char *area = cj_area_name((int)job->area);
    const char *diff = cj_diff_name((int)job->difficulty);
    bool ok;
    json_init(&obj);
    json_set_object(&obj);
    ok = cj_job_ids(&obj, job, area, diff) && cj_job_tail(&obj, job) &&
         json_push_back(arr, &obj);
    json_free(&obj);
    return ok;
}

static bool cj_list(struct json_value *arr, const struct zcl_contrib_job *jobs,
                    size_t n, const struct cj_q *q, int64_t now, struct cj_view *view)
{
    size_t i;
    view->open = 0;
    view->shown = 0;
    for (i = 0; i < n; i++) {
        if (!cj_open(&jobs[i], q, now)) continue;
        view->open++;
        if (view->shown >= (size_t)q->limit) continue;
        if (!cj_job_emit(arr, &jobs[i])) return false;
        view->shown++;
    }
    return true;
}

static bool cj_norm(struct json_value *obj, const struct cj_view *view,
                    const struct json_value *jobs)
{
    return json_push_kv_str(obj, "schema", cj_schema) &&
           json_push_kv_int(obj, "total_open", (int64_t)view->open) &&
           json_push_kv_int(obj, "returned", (int64_t)view->shown) &&
           json_push_kv(obj, "jobs", jobs);
}

static bool cj_final(struct json_value *obj, const struct cj_view *view,
                     const char *etag, const struct json_value *jobs)
{
    return json_push_kv_str(obj, "schema", cj_schema) &&
           json_push_kv_int(obj, "total_open", (int64_t)view->open) &&
           json_push_kv_int(obj, "returned", (int64_t)view->shown) &&
           json_push_kv_str(obj, "etag", etag) &&
           json_push_kv(obj, "jobs", jobs);
}

/* Quoted 16-hex SHA3-256 prefix of the projection before etag is inserted. */
static bool cj_hash(const struct json_value *body, char etag[CJ_ETAG])
{
    unsigned char dig[32];
    char hex[17];
    char *buf;
    size_t need, n;
    need = json_write(body, NULL, 0);
    if (need == 0 || need > (1024u * 1024u)) return false;
    buf = zcl_malloc(need + 1, "contrib.jobs.hash");
    if (!buf) return false;
    n = json_write(body, buf, need + 1);
    if (n != need) {
        free(buf);
        return false;
    }
    zcl_sha3_256((const unsigned char *)buf, n, dig);
    free(buf);
    zcl_hex_encode(dig, 8, hex);
    etag[0] = '"';
    memcpy(etag + 1, hex, 16);
    etag[17] = '"';
    etag[18] = '\0';
    return true;
}

static bool cj_document(struct json_value *out, const struct zcl_contrib_job *jobs,
                        size_t n, const struct cj_q *q, int64_t now, char etag[CJ_ETAG])
{
    struct json_value list, norm;
    struct cj_view view;
    bool ok;
    json_init(&list);
    json_init(&norm);
    json_set_array(&list);
    ok = cj_list(&list, jobs, n, q, now, &view);
    json_set_object(&norm);
    ok = ok && cj_norm(&norm, &view, &list) && cj_hash(&norm, etag);
    json_set_object(out);
    ok = ok && cj_final(out, &view, etag, &list);
    json_free(&list);
    json_free(&norm);
    return ok;
}

static void cj_stamp(struct rpc_http_rest_response *resp, const char *etag)
{
    size_t n = strlen(etag);
    if (n >= sizeof resp->etag) n = sizeof resp->etag - 1;
    memcpy(resp->etag, etag, n);
    resp->etag[n] = '\0';
}

static const char *cj_skip(const char *p, size_t *n)
{
    while (*n && (*p == ' ' || *p == '\t')) {
        p++;
        (*n)--;
    }
    return p;
}

static bool cj_one_match(const char *p, size_t n, const char *etag)
{
    size_t en = strlen(etag);
    if (n >= 2 && p[0] == 'W' && p[1] == '/') {
        p += 2;
        n -= 2;
    }
    p = cj_skip(p, &n);
    if (n == 1 && p[0] == '*') return true;
    return n == en && memcmp(p, etag, en) == 0;
}

static const char *cj_ltrim(const char *p)
{
    while (*p == ' ' || *p == '\t') p++;
    return p;
}

static size_t cj_rtrim(const char *p, size_t n)
{
    while (n && (p[n - 1] == ' ' || p[n - 1] == '\t')) n--;
    return n;
}

static bool cj_inm(const char *got, const char *etag)
{
    if (!got || !etag || !etag[0]) return false;
    while (*got) {
        size_t n;
        const char *comma;
        const char *p = cj_ltrim(got);
        if (*p == '\0') return false;
        comma = strchr(p, ',');
        n = comma ? (size_t)(comma - p) : strlen(p);
        n = cj_rtrim(p, n);
        if (n && cj_one_match(p, n, etag)) return true;
        if (!comma) return false;
        got = comma + 1;
    }
    return false;
}

static bool cj_304(struct rpc_http_rest_response *resp, const char *etag)
{
    char *empty = zcl_malloc(1, "contrib.jobs.not_modified");
    if (!empty)
        return boot_agent_rest_error(resp, 500, "CONTRIB_JOBS_FAILED",
                                    "Could not read contribution jobs.");
    empty[0] = '\0';
    resp->status_code = 304;
    resp->status_text = "Not Modified";
    resp->body = empty;
    resp->body_len = 0;
    cj_stamp(resp, etag);
    return true;
}

static bool cj_send(struct rpc_http_rest_response *resp,
                    const struct json_value *out, const char *etag)
{
    if (!boot_agent_rest_json(resp, 200, out)) return false;
    if (resp->status_code == 200 && resp->body) cj_stamp(resp, etag);
    return true;
}

static bool cj_answer(const struct rpc_http_rest_request *req,
                      struct rpc_http_rest_response *resp)
{
    struct cj_q q;
    char path[CJ_PATH];
    char etag[CJ_ETAG];
    struct zcl_contrib_job *jobs = NULL;
    struct json_value out;
    size_t count = 0;
    bool built, answered;
    path[0] = '\0';
    if (!boot_agent_rest_contrib_jobs_path(req, path, sizeof path))
        return cj_fail(resp, path);
    if (!cj_query(req->query, &q))
        return boot_agent_rest_error(resp, 400, "INVALID_QUERY", cj_bad_query);
    if (!boot_agent_rest_contrib_jobs_snapshot(path, &jobs, &count)) {
        free(jobs);
        return cj_fail(resp, path);
    }
    json_init(&out);
    built = cj_document(&out, jobs, count, &q, cj_now(), etag);
    free(jobs);
    if (!built) {
        json_free(&out);
        return cj_fail(resp, path);
    }
    if (cj_inm(req->if_none_match, etag)) {
        json_free(&out);
        return cj_304(resp, etag);
    }
    answered = cj_send(resp, &out, etag);
    json_free(&out);
    return answered;
}

bool boot_agent_rest_contrib_jobs(const struct rpc_http_rest_request *req,
                                  struct rpc_http_rest_response *resp)
{
    const char *method;
    if (!req || !resp || !cj_route(req->path)) return false;
    method = req->method ? req->method : "";
    if (strcmp(method, "GET") != 0)
        return boot_agent_rest_error(resp, 405, "METHOD_NOT_ALLOWED",
                                    "Use GET for this route");
    if (!(req->caps & RPC_REST_CAP_PUBLIC_READ))
        return boot_agent_rest_require_denied(req, resp, "public_read");
    return cj_answer(req, resp);
}
