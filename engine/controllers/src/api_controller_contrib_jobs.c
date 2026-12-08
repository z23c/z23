/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Read-only public open volunteer-compute job list. */
#include "api_controller_internal.h"
#include "api_controller_contrib_internal.h"

#include "base/hex.h"
#include "base/safe_alloc.h"
#include "command/native_contrib_schema.h"
#include "json/json.h"
#include "platform/clock.h"
#include "sha3/sha3.h"

#include <stdlib.h>
#include <string.h>

static const char acj_schema[] = "zcl.contrib_jobs_http.v1";
static const char acj_bad_query[] =
    "Use area, tier_max 0..2, and limit 1..100.";
static const char *const acj_areas[] = {
    "crypto-tests", "codecs-parsers", "commons-packages", "cli-ux",
    "rest-api", "docs-claims", "win32-portability", "review-audit"
};

static_assert(sizeof acj_areas / sizeof acj_areas[0] == ZCL_CONTRIB_AREA_COUNT,
              "area names");

struct ac_jq {
    int limit;
    int tier_max;
    int area;
    bool saw_area, saw_tier, saw_limit;
};

struct ac_jview { size_t open, shown; };

static int64_t acj_now(void)
{
    int64_t wall = clock_now_wall_ms();
    if (wall < 0) return 0;
    return wall / 1000;
}

static bool acj_area_of(const char *text, int *out)
{
    int i;
    if (!text || !text[0] || !out) return false;
    for (i = 0; i < (int)ZCL_CONTRIB_AREA_COUNT; i++) {
        if (strcmp(text, acj_areas[i]) != 0) continue;
        *out = i;
        return true;
    }
    return false;
}

static const char *acj_area_name(int area)
{
    if (area < 0 || area >= (int)ZCL_CONTRIB_AREA_COUNT) return NULL;
    return acj_areas[area];
}

static const char *acj_diff_name(int rank)
{
    static const char *const labels[] = { "S", "M", "L" };
    if (rank < 0 || rank >= (int)ZCL_CONTRIB_DIFF_COUNT) return NULL;
    return labels[rank];
}

static bool acj_tier_text(const char *s, int *dst)
{
    if (!s || s[0] < '0' || s[0] > '2' || s[1] != '\0') return false;
    *dst = s[0] - '0';
    return true;
}

static bool acj_once(bool *seen)
{
    if (*seen) return false;
    *seen = true;
    return true;
}

static bool acj_set_area(struct ac_jq *q, const char *value)
{
    int area = 0;
    if (!acj_area_of(value, &area)) return false;
    q->area = area;
    return true;
}

static bool acj_apply(void *ctx, const char *key, const char *value)
{
    struct ac_jq *q = ctx;
    if (!key || !q) return false;
    if (strcmp(key, "area") == 0)
        return acj_once(&q->saw_area) && acj_set_area(q, value);
    if (strcmp(key, "tier_max") == 0)
        return acj_once(&q->saw_tier) && acj_tier_text(value, &q->tier_max);
    if (strcmp(key, "limit") == 0)
        return acj_once(&q->saw_limit) &&
               api_contrib_limit_1_100(value, &q->limit);
    return false;
}

static bool acj_open(const struct zcl_contrib_job *job, const struct ac_jq *q,
                     int64_t now)
{
    bool fresh = job->expires_at <= 0 || job->expires_at >= now;
    bool area_ok = q->area < 0 || (int)job->area == q->area;
    bool tier_ok = (int)job->difficulty <= q->tier_max;
    return fresh && area_ok && tier_ok;
}

static bool acj_put_strs(struct json_value *obj, const char *key,
                         const char *base, size_t stride, size_t n)
{
    struct json_value arr;
    size_t i = 0;
    bool ok = true;
    json_init(&arr);
    json_set_array(&arr);
    while (ok && i < n) {
        struct json_value item;
        const char *text = base + i * stride;
        json_init(&item);
        json_set_str(&item, text);
        ok = item.type == JSON_STR;
        if (ok) ok = json_push_back(&arr, &item);
        json_free(&item);
        i++;
    }
    if (ok) ok = json_push_kv(obj, key, &arr);
    json_free(&arr);
    return ok;
}

static bool acj_job_ids(struct json_value *obj, const struct zcl_contrib_job *job,
                        const char *area, const char *diff)
{
    bool ok;
    if (!area || !diff) return false;
    ok = json_push_kv_str(obj, "card_id", job->card_id);
    ok = ok && json_push_kv_str(obj, "area", area);
    ok = ok && json_push_kv_str(obj, "difficulty", diff);
    ok = ok && json_push_kv_str(obj, "base_commit", job->base_commit);
    ok = ok && acj_put_strs(obj, "owned_paths", job->owned_paths[0],
                            sizeof job->owned_paths[0], job->owned_path_count);
    return ok && json_push_kv_str(obj, "test_group", job->test_group);
}

static bool acj_job_tail(struct json_value *obj, const struct zcl_contrib_job *job)
{
    bool ok = json_push_kv_bool(obj, "offload_ok", job->offload_ok);
    ok = ok && json_push_kv_int(obj, "est_tokens", job->est_tokens);
    ok = ok && json_push_kv_str(obj, "summary", job->summary);
    ok = ok && acj_put_strs(obj, "focus_ranges", job->focus_ranges[0],
                            sizeof job->focus_ranges[0], job->focus_count);
    ok = ok && json_push_kv_str(obj, "reserved_for", job->reserved_for);
    return ok && json_push_kv_int(obj, "expires_at", job->expires_at);
}

static bool acj_job_emit(struct json_value *arr, const struct zcl_contrib_job *job)
{
    struct json_value obj;
    const char *area = acj_area_name((int)job->area);
    const char *diff = acj_diff_name((int)job->difficulty);
    bool ok;
    json_init(&obj);
    json_set_object(&obj);
    ok = acj_job_ids(&obj, job, area, diff);
    if (ok) ok = acj_job_tail(&obj, job);
    if (ok) ok = json_push_back(arr, &obj);
    json_free(&obj);
    return ok;
}

static bool acj_list(struct json_value *arr, const struct zcl_contrib_job *jobs,
                     size_t n, const struct ac_jq *q, int64_t now,
                     struct ac_jview *view)
{
    size_t i = 0;
    view->open = 0;
    view->shown = 0;
    while (i < n) {
        const struct zcl_contrib_job *job = &jobs[i];
        i++;
        if (!acj_open(job, q, now)) continue;
        view->open++;
        if (view->shown >= (size_t)q->limit) continue;
        if (!acj_job_emit(arr, job)) return false;
        view->shown++;
    }
    return true;
}

static bool acj_norm(struct json_value *obj, const struct ac_jview *view,
                     const struct json_value *jobs)
{
    bool ok = json_push_kv_str(obj, "schema", acj_schema);
    ok = ok && json_push_kv_int(obj, "total_open", (int64_t)view->open);
    ok = ok && json_push_kv_int(obj, "returned", (int64_t)view->shown);
    return ok && json_push_kv(obj, "jobs", jobs);
}

static bool acj_final(struct json_value *obj, const struct ac_jview *view,
                      const char *etag, const struct json_value *jobs)
{
    bool ok = json_push_kv_str(obj, "schema", acj_schema);
    ok = ok && json_push_kv_int(obj, "total_open", (int64_t)view->open);
    ok = ok && json_push_kv_int(obj, "returned", (int64_t)view->shown);
    ok = ok && json_push_kv_str(obj, "etag", etag);
    return ok && json_push_kv(obj, "jobs", jobs);
}

static void acj_quote_etag(char etag[API_CONTRIB_ETAG], const char *hex)
{
    etag[0] = '"';
    memcpy(etag + 1, hex, 16);
    etag[17] = '"';
    etag[18] = '\0';
}

static bool acj_hash(const struct json_value *body, char etag[API_CONTRIB_ETAG])
{
    unsigned char dig[32];
    char hex[17];
    char *buf;
    size_t need;
    size_t wrote;
    need = json_write(body, NULL, 0);
    if (need == 0) return false;
    if (need > (1024u * 1024u)) return false;
    buf = zcl_malloc(need + 1, "api.contrib.jobs.hash");
    if (!buf) return false;
    wrote = json_write(body, buf, need + 1);
    if (wrote != need) {
        free(buf);
        return false;
    }
    zcl_sha3_256((const unsigned char *)buf, wrote, dig);
    free(buf);
    zcl_hex_encode(dig, 8, hex);
    acj_quote_etag(etag, hex);
    return true;
}

static bool acj_document(struct json_value *out, const struct zcl_contrib_job *jobs,
                         size_t n, const struct ac_jq *q, int64_t now,
                         char etag[API_CONTRIB_ETAG])
{
    struct json_value list, norm;
    struct ac_jview view;
    bool ok;
    json_init(&list);
    json_init(&norm);
    json_set_array(&list);
    ok = acj_list(&list, jobs, n, q, now, &view);
    if (!ok) {
        json_free(&list);
        json_free(&norm);
        return false;
    }
    json_set_object(&norm);
    ok = acj_norm(&norm, &view, &list);
    if (ok) ok = acj_hash(&norm, etag);
    json_set_object(out);
    if (ok) ok = acj_final(out, &view, etag, &list);
    json_free(&list);
    json_free(&norm);
    return ok;
}

static size_t acj_find(const struct zcl_contrib_job *jobs, size_t n, const char *id)
{
    size_t i;
    for (i = 0; i < n; i++) {
        if (strcmp(jobs[i].card_id, id) == 0) return i;
    }
    return n;
}

static bool acj_line(const char *p, size_t n, struct zcl_contrib_job *job)
{
    struct json_value obj;
    char err[64];
    bool parsed;
    json_init(&obj);
    parsed = json_read(&obj, p, n);
    if (parsed) parsed = obj.type == JSON_OBJ;
    if (parsed) parsed = zcl_contrib_job_parse(&obj, job, err, sizeof err);
    json_free(&obj);
    return parsed;
}

static bool acj_take(struct zcl_contrib_job *jobs, size_t *n, const char *p,
                     size_t len)
{
    struct zcl_contrib_job job;
    size_t at;
    memset(&job, 0, sizeof job);
    if (!len || !acj_line(p, len, &job)) return true;
    at = acj_find(jobs, *n, job.card_id);
    if (at < *n) {
        jobs[at] = job;
        return true;
    }
    /* Past the cap, keep the cards already stored and still refresh them. */
    if (*n >= API_CONTRIB_JOBS_MAX) return true;
    jobs[*n] = job;
    (*n)++;
    return true;
}

static int acj_ord(int left, int right)
{
    return (left > right) - (left < right);
}

static int acj_cmp(const void *va, const void *vb)
{
    const struct zcl_contrib_job *left = va;
    const struct zcl_contrib_job *right = vb;
    int diff = acj_ord((int)left->difficulty, (int)right->difficulty);
    if (diff != 0) return diff;
    diff = acj_ord(left->est_tokens, right->est_tokens);
    if (diff != 0) return diff;
    return strcmp(left->card_id, right->card_id);
}

static bool acj_ingest(struct zcl_contrib_job *jobs, size_t *n, const char *text,
                       size_t len)
{
    size_t i = 0;
    *n = 0;
    while (i < len) {
        const char *nl = memchr(text + i, '\n', len - i);
        size_t raw = nl ? (size_t)(nl - (text + i)) : len - i;
        size_t nlen = raw;
        if (nlen && text[i + nlen - 1] == '\r') nlen--;
        if (!acj_take(jobs, n, text + i, nlen)) return false;
        i += raw;
        if (nl) i++;
    }
    if (*n > 1) qsort(jobs, *n, sizeof *jobs, acj_cmp);
    return true;
}

static int acj_slots(struct zcl_contrib_job **jobs, size_t *count, char *text,
                     size_t len)
{
    *jobs = NULL;
    *count = 0;
    if (!text || len == 0) return 0;
    *jobs = zcl_malloc(API_CONTRIB_JOBS_MAX * sizeof **jobs, "api.contrib.jobs");
    if (!*jobs) return 1;
    if (!acj_ingest(*jobs, count, text, len)) {
        free(*jobs);
        *jobs = NULL;
        *count = 0;
    }
    return 0;
}

enum api_contrib_load_kind api_contrib_jobs_snapshot(
    struct zcl_contrib_job **jobs, size_t *count)
{
    char path[API_CONTRIB_PATH_MAX];
    char *text = NULL;
    size_t len = 0;
    enum api_contrib_load_kind kind;
    int slots;
    if (!jobs || !count) return API_CONTRIB_LOAD_OOM;
    *jobs = NULL;
    *count = 0;
    api_contrib_jobs_path(path, sizeof path);
    kind = api_contrib_load(path, &text, &len);
    if (kind == API_CONTRIB_LOAD_OOM) return kind;
    slots = acj_slots(jobs, count, text, len);
    free(text);
    if (slots != 0) return API_CONTRIB_LOAD_OOM;
    return API_CONTRIB_LOAD_OK;
}

static size_t acj_fail(uint8_t *response, size_t response_max, const char *msg)
{
    return api_json_error(response, response_max, JSON_500_HEADERS, msg);
}

size_t api_serve_contrib_jobs(const char *query, uint8_t *response,
                              size_t response_max)
{
    struct ac_jq q;
    char etag[API_CONTRIB_ETAG];
    struct zcl_contrib_job *jobs = NULL;
    struct json_value out;
    size_t count = 0, n;
    enum api_contrib_load_kind kind;
    bool built;
    memset(&q, 0, sizeof q);
    q.limit = 50;
    q.tier_max = 2;
    q.area = -1;
    if (!api_contrib_query_walk(query, acj_apply, &q))
        return api_contrib_reject(response, response_max, acj_bad_query);
    kind = api_contrib_jobs_snapshot(&jobs, &count);
    if (kind == API_CONTRIB_LOAD_OOM)
        return acj_fail(response, response_max, "Out of memory");
    json_init(&out);
    built = acj_document(&out, jobs, count, &q, acj_now(), etag);
    free(jobs);
    if (!built) {
        json_free(&out);
        return acj_fail(response, response_max,
                        "Could not build the contributor response.");
    }
    n = api_contrib_send(response, response_max, "200 OK", &out, etag);
    json_free(&out);
    return n;
}
