/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: GET /api/v1/contrib/missions from jobs.jsonl and verdicts.jsonl. */
#include "config/boot_agent_rest.h"
#include "boot_agent_rest_contrib_jobs_internal.h"
#include "boot_agent_rest_contrib_stats_internal.h"

#include "base/hex.h"
#include "base/safe_alloc.h"
#include "json/json.h"
#include "platform/clock.h"
#include "sha3/sha3.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CM_N 7
#define CM_ETAG 24
#define CM_PATH 4096
#define CM_JOIN 96
#define CM_BADGE 80

enum {
    CM_CRYPTO = 1u << ZCL_CONTRIB_AREA_CRYPTO_TESTS,
    CM_CODECS = 1u << ZCL_CONTRIB_AREA_CODECS_PARSERS,
    CM_COMMONS = 1u << ZCL_CONTRIB_AREA_COMMONS_PACKAGES,
    CM_CLI = 1u << ZCL_CONTRIB_AREA_CLI_UX,
    CM_REST = 1u << ZCL_CONTRIB_AREA_REST_API,
    CM_DOCS = 1u << ZCL_CONTRIB_AREA_DOCS_CLAIMS,
    CM_WIN32 = 1u << ZCL_CONTRIB_AREA_WIN32_PORTABILITY,
    CM_REVIEW = 1u << ZCL_CONTRIB_AREA_REVIEW_AUDIT
};

static const char cm_route_path[] = "/api/v1/contrib/missions";
static const char cm_schema[] = "zcl.contrib_missions_http.v1";
static const char cm_cache[] = "Cache-Control: public, max-age=120\r\n";
static const char cm_bad_query[] = "This route takes no query parameters.";
static const char *const cm_areas[] = {
    "crypto-tests", "codecs-parsers", "commons-packages", "cli-ux",
    "rest-api", "docs-claims", "win32-portability", "review-audit"
};
static const struct cm_spec {
    const char *id;
    const char *title;
    const char *primary;
    unsigned mask;
    bool tier0_only;
} cm_specs[CM_N] = {
    {"windows-exe", "Windows executable", "win32-portability", CM_WIN32, false},
    {"fresh-sync-2x", "Fresh sync twice as fast", "codecs-parsers",
     CM_CODECS | CM_CRYPTO, false},
    {"fortress-node", "Fortress node", "review-audit", CM_REVIEW, false},
    {"volunteer-ux", "Volunteer experience", "cli-ux", CM_CLI | CM_REST | CM_DOCS, false},
    {"zero-warnings", "Zero warnings", "commons-packages", CM_COMMONS, false},
    {"cpu-verifier", "CPU verifier", "", 0, true},
    {"independent-reviewer", "Independent reviewer", "", 0, false},
};
static_assert(sizeof cm_areas / sizeof cm_areas[0] == ZCL_CONTRIB_AREA_COUNT, "areas");
static_assert(sizeof cm_specs / sizeof cm_specs[0] == CM_N, "missions");

static bool cm_fail(struct rpc_http_rest_response *resp, const char *path)
{
    fprintf(stderr, "[agent_rest] contribution missions unreadable: %s\n",
            path && path[0] ? path : "(none)");
    return boot_agent_rest_error(resp, 500, "CONTRIB_MISSIONS_FAILED",
                                 "Could not read contribution missions.");
}
static int64_t cm_now(void)
{
    int64_t ms = clock_now_wall_ms();
    return ms < 0 ? 0 : ms / 1000;
}

static int cm_bps(int landed, int open_n)
{
    long long den = (long long)landed + (long long)open_n;
    if (den < 1) den = 1;
    return (int)(((long long)landed * 10000LL) / den);
}

static int cm_area_bit(const char *area)
{
    int i;
    if (!area) return -1;
    for (i = 0; i < (int)ZCL_CONTRIB_AREA_COUNT; i++)
        if (strcmp(area, cm_areas[i]) == 0) return i;
    return -1;
}

static int cm_live(const struct zcl_contrib_job *job, int64_t now)
{
    if (job->expires_at > 0 && job->expires_at < now) return 0;
    return 1;
}

/* Tier-0 is the pure-CPU mission: a zero est_tokens estimate means the
 * card needs no AI tokens, so tier0 specs match every area but only those
 * jobs; other specs match by area mask. */
static int cm_job_hit(const struct zcl_contrib_job *job, unsigned mask,
                      bool tier0)
{
    unsigned area;
    if (tier0) return job->est_tokens == 0;
    if (mask == 0) return 1;
    area = (unsigned)job->area;
    if (area >= (unsigned)ZCL_CONTRIB_AREA_COUNT) return 0;
    return (mask & (1u << area)) != 0;
}

static int cm_open_sum(const struct zcl_contrib_job *jobs, size_t n,
                       unsigned mask, bool tier0, int64_t now)
{
    size_t i;
    int count = 0;
    for (i = 0; i < n; i++) {
        if (!cm_live(&jobs[i], now) ||
            !cm_job_hit(&jobs[i], mask, tier0)) continue;
        count++;
    }
    return count;
}

/* A Tier-0 landed slice reproduced work on pure CPU: commons_repros > 0.
 * Commons package reproduction is the canonical Tier-0 card, so those
 * events carry repros; any area that reproduced counts as well. */
static int cm_event_hit(const struct zcl_contrib_stat_event *ev,
                        unsigned mask, bool tier0)
{
    int bit;
    if (tier0) return ev->commons_repros > 0;
    if (mask == 0) return 1;
    bit = cm_area_bit(ev->area);
    if (bit < 0) return 0;
    return (mask & (1u << (unsigned)bit)) != 0;
}

static int cm_landed_sum(const struct zcl_contrib_stats_ledger *ledger,
                         unsigned mask, bool tier0)
{
    int i;
    int count = 0;
    if (!ledger) return 0;
    if (mask == 0 && !tier0) return ledger->total_landed;
    for (i = 0; i < ledger->event_count; i++) {
        if (!cm_event_hit(&ledger->events[i], mask, tier0)) continue;
        count++;
    }
    return count;
}

static bool cm_join(char *dst, size_t cap, const char *id)
{
    int n;
    if (!dst || !id || id[0] == '\0') return false;
    n = snprintf(dst, cap, "z23 contrib init --mission=%s", id);
    return n > 0 && (size_t)n < cap;
}

static bool cm_badge(char *dst, size_t cap, const char *id)
{
    int n = snprintf(dst, cap, "/api/v1/contrib/badge.svg?mission=%s", id);
    return n > 0 && (size_t)n < cap;
}

static bool cm_emit(struct json_value *arr, const struct cm_spec *spec,
                    int open_n, int landed)
{
    struct json_value obj;
    char badge[CM_BADGE];
    char join[CM_JOIN];
    bool ok;
    badge[0] = '\0';
    join[0] = '\0';
    json_init(&obj);
    json_set_object(&obj);
    ok = cm_badge(badge, sizeof badge, spec->id) &&
         cm_join(join, sizeof join, spec->id) &&
         json_push_kv_str(&obj, "mission_id", spec->id) &&
         json_push_kv_str(&obj, "title", spec->title) &&
         json_push_kv_str(&obj, "primary_area", spec->primary) &&
         json_push_kv_int(&obj, "open_cards", open_n) &&
         json_push_kv_int(&obj, "landed_slices", landed) &&
         json_push_kv_int(&obj, "progress_bps", cm_bps(landed, open_n)) &&
         json_push_kv_str(&obj, "badge_url", badge) &&
         json_push_kv_str(&obj, "join_cmd", join) &&
         json_push_back(arr, &obj);
    json_free(&obj);
    return ok;
}

static bool cm_hash(const struct json_value *body, char etag[CM_ETAG])
{
    unsigned char dig[32];
    char hex[17];
    char *buf;
    size_t need;
    size_t n;
    need = json_write(body, NULL, 0);
    if (need == 0 || need > (64u * 1024u)) return false;
    buf = zcl_malloc(need + 1, "contrib.missions.hash");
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

static bool cm_fill(struct json_value *out, const struct zcl_contrib_job *jobs,
                    size_t n, const struct zcl_contrib_stats_ledger *ledger,
                    int64_t now, char etag[CM_ETAG])
{
    struct json_value arr;
    int i;
    bool ok = true;
    json_init(&arr);
    json_set_array(&arr);
    for (i = 0; ok && i < CM_N; i++) {
        int open_n = cm_open_sum(jobs, n, cm_specs[i].mask,
                                 cm_specs[i].tier0_only, now);
        int landed = cm_landed_sum(ledger, cm_specs[i].mask,
                                   cm_specs[i].tier0_only);
        ok = cm_emit(&arr, &cm_specs[i], open_n, landed);
    }
    json_set_object(out);
    ok = ok && json_push_kv_bool(out, "ok", true) &&
         json_push_kv_str(out, "schema", cm_schema) &&
         json_push_kv_int(out, "total_open", cm_open_sum(jobs, n, 0, false, now)) &&
         json_push_kv_int(out, "tier0_open", cm_open_sum(jobs, n, 0, true, now)) &&
         json_push_kv_int(out, "total_landed", ledger->total_landed) &&
         json_push_kv(out, "missions", &arr) && cm_hash(out, etag);
    json_free(&arr);
    return ok;
}

static const char *cm_trim(const char *p, size_t *n)
{
    while (*n > 0 && (*p == ' ' || *p == '\t')) {
        p++;
        (*n)--;
    }
    while (*n > 0 && (p[*n - 1] == ' ' || p[*n - 1] == '\t')) (*n)--;
    return p;
}

static bool cm_inm(const char *got, const char *etag)
{
    size_t en;
    if (!got || !etag || etag[0] == '\0') return false;
    en = strlen(etag);
    while (*got != '\0') {
        const char *comma = strchr(got, ',');
        size_t n = comma ? (size_t)(comma - got) : strlen(got);
        const char *p = cm_trim(got, &n);
        if (n == en && memcmp(p, etag, en) == 0) return true;
        if (!comma) return false;
        got = comma + 1;
    }
    return false;
}

static bool cm_put_etag(struct rpc_http_rest_response *resp, const char *etag)
{
    int n = snprintf(resp->etag, sizeof resp->etag, "%s", etag ? etag : "");
    if (n < 0) resp->etag[0] = '\0';
    return n > 0;
}

static bool cm_304(struct rpc_http_rest_response *resp, const char *etag)
{
    char *empty = zcl_malloc(1, "contrib.missions.not_modified");
    if (!empty) return cm_fail(resp, NULL);
    empty[0] = '\0';
    resp->status_code = 304;
    resp->status_text = "Not Modified";
    resp->body = empty;
    resp->body_len = 0;
    resp->extra_headers = cm_cache;
    (void)cm_put_etag(resp, etag);
    return true;
}

static bool cm_send(struct rpc_http_rest_response *resp,
                    const struct json_value *out, const char *etag)
{
    if (!boot_agent_rest_json(resp, 200, out)) return false;
    if (resp->status_code == 200 && resp->body) {
        resp->extra_headers = cm_cache;
        (void)cm_put_etag(resp, etag);
    }
    return true;
}

static bool cm_answer(const struct rpc_http_rest_request *req,
                      struct rpc_http_rest_response *resp)
{
    char path[CM_PATH];
    char etag[CM_ETAG];
    struct zcl_contrib_job *jobs = NULL;
    struct zcl_contrib_stats_ledger *ledger;
    struct json_value out;
    size_t count = 0;
    bool built;
    bool sent;
    path[0] = '\0';
    etag[0] = '\0';
    if (req->query && req->query[0] != '\0')
        return boot_agent_rest_error(resp, 400, "INVALID_QUERY", cm_bad_query);
    ledger = zcl_malloc(sizeof *ledger, "contrib.missions.ledger");
    if (!ledger) return cm_fail(resp, path);
    if (!boot_agent_rest_contrib_jobs_path(req, path, sizeof path) ||
        !boot_agent_rest_contrib_jobs_snapshot(path, &jobs, &count) ||
        !boot_agent_rest_contrib_stats_load(req, ledger)) {
        free(jobs);
        free(ledger);
        return cm_fail(resp, path);
    }
    json_init(&out);
    built = cm_fill(&out, jobs, count, ledger, cm_now(), etag);
    free(jobs);
    free(ledger);
    if (!built) {
        json_free(&out);
        return cm_fail(resp, path);
    }
    if (cm_inm(req->if_none_match, etag)) {
        json_free(&out);
        return cm_304(resp, etag);
    }
    sent = cm_send(resp, &out, etag);
    json_free(&out);
    return sent;
}

bool boot_agent_rest_contrib_missions(const struct rpc_http_rest_request *req,
                                      struct rpc_http_rest_response *resp)
{
    const char *method;
    if (!req || !resp || !req->path || strcmp(req->path, cm_route_path) != 0)
        return false;
    method = req->method ? req->method : "";
    if (strcmp(method, "GET") != 0)
        return boot_agent_rest_error(resp, 405, "METHOD_NOT_ALLOWED",
                                    "Use GET for this route");
    if (!(req->caps & RPC_REST_CAP_PUBLIC_READ))
        return boot_agent_rest_require_denied(req, resp, "public_read");
    return cm_answer(req, resp);
}
