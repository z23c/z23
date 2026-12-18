/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Public missions JSON and a static hardened contributor badge. */
#include "api_controller_internal.h"
#include "api_controller_contrib_internal.h"
#include "base/hex.h"
#include "base/safe_alloc.h"
#include "command/native_contrib_policy_sim.h"
#include "command/native_contrib_schema.h"
#include "command/native_contrib_stats.h"
#include "json/json.h"
#include "platform/clock.h"
#include "sha3/sha3.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ACM_N 7
#define ACM_BY_KEY 1
#define ACM_BY_MISSION 2
enum {
    ACM_CRYPTO = 1u << ZCL_CONTRIB_AREA_CRYPTO_TESTS,
    ACM_CODECS = 1u << ZCL_CONTRIB_AREA_CODECS_PARSERS,
    ACM_COMMONS = 1u << ZCL_CONTRIB_AREA_COMMONS_PACKAGES,
    ACM_CLI = 1u << ZCL_CONTRIB_AREA_CLI_UX,
    ACM_REST = 1u << ZCL_CONTRIB_AREA_REST_API,
    ACM_DOCS = 1u << ZCL_CONTRIB_AREA_DOCS_CLAIMS,
    ACM_WIN32 = 1u << ZCL_CONTRIB_AREA_WIN32_PORTABILITY,
    ACM_REVIEW = 1u << ZCL_CONTRIB_AREA_REVIEW_AUDIT
};
static const char acm_schema[] = "zcl.contrib_missions_http.v1";
static const char acm_bad_mission[] = "This route takes no query parameters.";
static const char acm_bad_badge[] =
    "Use one 64-character lowercase hex key or one catalog mission slug.";
/* tier0_only cards count pure-CPU work only: live jobs with est_tokens 0
 * and landed verdict events with commons_repros above zero. */
static const struct acm_spec {
    const char *id, *title, *primary;
    unsigned mask;
    bool tier0_only;
} acm_specs[ACM_N] = {
    {"windows-exe", "Windows executable", "win32-portability", ACM_WIN32,
     false},
    {"fresh-sync-2x", "Fresh sync twice as fast", "codecs-parsers",
     ACM_CODECS | ACM_CRYPTO, false},
    {"fortress-node", "Fortress node", "review-audit", ACM_REVIEW, false},
    {"volunteer-ux", "Volunteer experience", "cli-ux",
     ACM_CLI | ACM_REST | ACM_DOCS, false},
    {"zero-warnings", "Zero warnings", "commons-packages", ACM_COMMONS,
     false},
    {"cpu-verifier", "CPU verifier", "", 0, true},
    {"independent-reviewer", "Independent reviewer", "", 0, false},
};
struct acm_pick { int kind, mission; char key[65]; };
struct acm_out { char mem[1600]; size_t used; };

static int64_t acm_now(void)
{
    int64_t ms = clock_now_wall_ms();
    int64_t sec = 0;
    if (ms > 0) sec = ms / 1000;
    return sec;
}
static int acm_bps(int landed, int open_cards)
{
    int64_t span = (int64_t)landed + (int64_t)open_cards;
    if (span < 1) span = 1;
    return (int)(((int64_t)landed * 10000) / span);
}
static bool acm_job_in(const struct zcl_contrib_job *job, unsigned mask)
{
    unsigned area = (unsigned)job->area;
    if (mask == 0) return true;
    if (area >= (unsigned)ZCL_CONTRIB_AREA_COUNT) return false;
    return (mask & (1u << area)) != 0u;
}
static int acm_open(const struct zcl_contrib_job *jobs, size_t count,
                    unsigned mask, bool tier0, int64_t now)
{
    size_t i = 0;
    int n = 0;
    if (!jobs) return 0;
    while (i < count) {
        const struct zcl_contrib_job *job = &jobs[i];
        int fresh = job->expires_at <= 0 || job->expires_at >= now;
        bool pure = !tier0 || job->est_tokens == 0;
        if (fresh && pure && acm_job_in(job, mask)) n++;
        i++;
    }
    return n;
}
static int acm_bit(const char *area)
{
    unsigned i = 0;
    if (!area || area[0] == '\0') return -1; /* raw-return-ok:unknown-area */
    while (i < (unsigned)ZCL_CONTRIB_AREA_COUNT) {
        const char *name =
            zcl_contrib_policy_area_name((enum zcl_contrib_area)i);
        if (name && strcmp(name, area) == 0) return (int)i;
        i++;
    }
    return -1; /* raw-return-ok:unknown-area */
}
static int acm_landed(const struct zcl_contrib_stats_ledger *ledger,
                      unsigned mask, bool tier0)
{
    int i = 0, n = 0;
    if (!ledger) return 0;
    if (mask == 0 && !tier0) return ledger->total_landed;
    while (i < ledger->event_count) {
        const struct zcl_contrib_stat_event *ev = &ledger->events[i];
        int bit = acm_bit(ev->area);
        bool hit = mask == 0 || (bit >= 0 &&
                                 (mask & (1u << (unsigned)bit)) != 0u);
        if (hit && (!tier0 || ev->commons_repros > 0)) n++;
        i++;
    }
    return n;
}
static bool acm_join(char *dst, size_t cap, const char *id)
{
    int wrote;
    if (!dst || !id || id[0] == '\0') return false;
    wrote = snprintf(dst, cap, "z23 contrib init --mission=%s", id);
    return wrote > 0 && (size_t)wrote < cap;
}
static bool acm_push(struct json_value *arr, const struct acm_spec *spec,
                     int open_n, int landed)
{
    struct json_value obj;
    char badge[96], join[96];
    int wrote;
    bool ok = true;
    json_init(&obj);
    json_set_object(&obj);
    wrote = snprintf(badge, sizeof badge,
                     "/api/v1/contrib/badge.svg?mission=%s", spec->id);
    if (wrote < 1 || (size_t)wrote >= sizeof badge) ok = false;
    if (ok) ok = acm_join(join, sizeof join, spec->id);
    if (ok) ok = json_push_kv_str(&obj, "mission_id", spec->id);
    if (ok) ok = json_push_kv_str(&obj, "title", spec->title);
    if (ok) ok = json_push_kv_str(&obj, "primary_area", spec->primary);
    if (ok) ok = json_push_kv_int(&obj, "open_cards", open_n);
    if (ok) ok = json_push_kv_int(&obj, "landed_slices", landed);
    if (ok) ok = json_push_kv_int(&obj, "progress_bps", acm_bps(landed, open_n));
    if (ok) ok = json_push_kv_str(&obj, "badge_url", badge);
    if (ok) ok = json_push_kv_str(&obj, "join_cmd", join);
    if (ok) ok = json_push_back(arr, &obj);
    json_free(&obj);
    return ok;
}
static void acm_seal(char tag[API_CONTRIB_ETAG], const void *bytes, size_t n)
{
    unsigned char sum[32];
    char hex[17];
    int wrote;
    tag[0] = '\0';
    if (!bytes && n > 0) return;
    zcl_sha3_256((const unsigned char *)bytes, n, sum);
    zcl_hex_encode(sum, 8, hex);
    wrote = snprintf(tag, API_CONTRIB_ETAG, "\"%s\"", hex);
    if (wrote != 18) tag[0] = '\0';
}
static bool acm_document(struct json_value *out,
                         const struct zcl_contrib_job *jobs, size_t count,
                         const struct zcl_contrib_stats_ledger *ledger,
                         int64_t now, char etag[API_CONTRIB_ETAG])
{
    struct json_value arr;
    char raw[8192];
    size_t need;
    int i = 0, open_all, open_t0;
    bool ok = true;
    json_init(&arr);
    json_set_array(&arr);
    while (ok && i < ACM_N) {
        ok = acm_push(&arr, &acm_specs[i],
                      acm_open(jobs, count, acm_specs[i].mask,
                               acm_specs[i].tier0_only, now),
                      acm_landed(ledger, acm_specs[i].mask,
                                 acm_specs[i].tier0_only));
        i++;
    }
    open_all = acm_open(jobs, count, 0, false, now);
    open_t0 = acm_open(jobs, count, 0, true, now);
    json_set_object(out);
    if (ok) ok = json_push_kv_bool(out, "ok", true);
    if (ok) ok = json_push_kv_str(out, "schema", acm_schema);
    if (ok) ok = json_push_kv_int(out, "total_open", open_all);
    if (ok) ok = json_push_kv_int(out, "tier0_open", open_t0);
    if (ok) ok = json_push_kv_int(out, "total_landed", ledger->total_landed);
    if (ok) ok = json_push_kv(out, "missions", &arr);
    json_free(&arr);
    if (!ok) return false;
    need = json_write(out, NULL, 0);
    if (need == 0 || need >= sizeof raw) return false;
    if (json_write(out, raw, sizeof raw) != need) return false;
    acm_seal(etag, raw, need);
    return etag[0] == '"';
}
static size_t acm_fail(uint8_t *response, size_t response_max, const char *msg)
{
    return api_json_error(response, response_max, JSON_500_HEADERS, msg);
}
size_t api_serve_contrib_missions(const char *query, uint8_t *response,
                                  size_t response_max)
{
    struct zcl_contrib_job *jobs = NULL;
    struct zcl_contrib_stats_ledger *ledger;
    struct json_value out;
    char etag[API_CONTRIB_ETAG];
    size_t count = 0, n;
    enum api_contrib_load_kind kind;
    bool built;
    if (query && query[0] != '\0')
        return api_contrib_reject(response, response_max, acm_bad_mission);
    ledger = zcl_malloc(sizeof *ledger, "api.contrib.missions.ledger");
    if (!ledger) return acm_fail(response, response_max, "Out of memory");
    kind = api_contrib_jobs_snapshot(&jobs, &count);
    if (kind != API_CONTRIB_LOAD_OOM)
        kind = api_contrib_ledger_fill(ledger);
    if (kind == API_CONTRIB_LOAD_OOM) {
        free(jobs);
        free(ledger);
        return acm_fail(response, response_max, "Out of memory");
    }
    json_init(&out);
    built = acm_document(&out, jobs, count, ledger, acm_now(), etag);
    free(jobs);
    free(ledger);
    if (!built) {
        json_free(&out);
        return acm_fail(response, response_max,
                        "Could not build the contributor response.");
    }
    n = api_contrib_send(response, response_max, "200 OK", &out, etag);
    json_free(&out);
    return n;
}
static bool acm_pick_query(const char *query, struct acm_pick *pick)
{
    uint8_t raw[32];
    int i = 0;
    pick->kind = 0;
    pick->mission = -1;
    pick->key[0] = '\0';
    if (!query || query[0] == '\0') return false;
    if (strncmp(query, "key=", 4) == 0) {
        if (!zcl_hex_decode_exact(query + 4, raw, 32, false)) return false;
        memcpy(pick->key, query + 4, 64);
        pick->key[64] = '\0';
        pick->kind = ACM_BY_KEY;
        return true;
    }
    if (strncmp(query, "mission=", 8) != 0) return false;
    while (i < ACM_N) {
        if (strcmp(query + 8, acm_specs[i].id) == 0) {
            pick->mission = i;
            pick->kind = ACM_BY_MISSION;
            return true;
        }
        i++;
    }
    return false;
}
static const struct zcl_contrib_stats_row *acm_row(
    const struct zcl_contrib_stats_ledger *book, const char *hexkey)
{
    int at = 0;
    while (at < book->row_count) {
        const struct zcl_contrib_stats_row *row = &book->rows[at];
        if (strcmp(hexkey, row->contributor_key) == 0) return row;
        at++;
    }
    return NULL;
}
static int64_t acm_slice_total(const struct zcl_contrib_stats_ledger *book)
{
    int64_t sum = 0;
    int at = 0;
    while (at < book->row_count) {
        int slices = book->rows[at].landed_slices;
        if (slices > 0) sum += slices;
        at++;
    }
    return sum;
}
static bool acm_fmt_key(char *dst, size_t cap,
                        const struct zcl_contrib_stats_row *row)
{
    int wrote;
    bool quiet = !row || row->landed_slices <= 0;
    if (quiet) wrote = snprintf(dst, cap, "ready to contribute");
    else wrote = snprintf(dst, cap, "%d landed &#183; %lld assertions",
                          row->landed_slices, (long long)row->assertions_added);
    return wrote > 0 && (size_t)wrote < cap;
}
static bool acm_fmt_mission(char *dst, size_t cap, int64_t landed)
{
    int wrote;
    if (landed <= 0) wrote = snprintf(dst, cap, "active");
    else wrote = snprintf(dst, cap, "%lld landed slices", (long long)landed);
    return wrote > 0 && (size_t)wrote < cap;
}
static int acm_span(const char *text)
{
    size_t n = text ? strlen(text) : 0;
    if (n > 64) n = 64;
    return (int)n * 7 + 14;
}
static bool acm_picture(struct acm_out *o, const char *left,
                        const char *right, const char *fill)
{
    int lw = acm_span(left), rw = acm_span(right), width = lw + rw;
    int n = snprintf(o->mem, sizeof o->mem,
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"%d\" height=\"20\" role=\"img\"><title>%s</title><clipPath id=\"z23b\"><rect width=\"%d\" height=\"20\" rx=\"3\"/></clipPath><g clip-path=\"url(#z23b)\"><rect width=\"%d\" height=\"20\" fill=\"#0b1f3a\"/><rect x=\"%d\" width=\"%d\" height=\"20\" fill=\"%s\"/></g><g fill=\"#fff\" text-anchor=\"middle\" font-family=\"Verdana,Geneva,sans-serif\" font-size=\"11\"><text x=\"%d\" y=\"14\">%s</text><text x=\"%d\" y=\"14\">%s</text></g></svg>",
        width, left, width, lw, lw, rw, fill, lw / 2, left,
        lw + rw / 2, right);
    if (n < 1 || (size_t)n >= sizeof o->mem) return false;
    o->used = (size_t)n;
    return true;
}
static bool acm_compose(const struct acm_pick *pick,
                        const struct zcl_contrib_stats_ledger *ledger,
                        struct acm_out *svg)
{
    char right[96], label[64];
    const char *left = "";
    const char *color = "#6b7280";
    bool ok = false;
    if (pick->kind == ACM_BY_KEY) {
        const struct zcl_contrib_stats_row *row = acm_row(ledger, pick->key);
        left = "Z23 Verified";
        if (row && row->landed_slices > 0) color = "#1f8a4c";
        ok = acm_fmt_key(right, sizeof right, row);
    } else {
        int wrote = snprintf(label, sizeof label, "Z23 Mission: %s",
                             acm_specs[pick->mission].id);
        left = label;
        color = "#c5a017";
        ok = wrote > 0 && (size_t)wrote < sizeof label;
        if (ok) ok = acm_fmt_mission(right, sizeof right, acm_slice_total(ledger));
    }
    if (!ok) return false;
    return acm_picture(svg, left, right, color);
}
static size_t acm_image(uint8_t *response, size_t cap, const char *svg,
                        const char *etag)
{
    char head[640];
    size_t body_n = strlen(svg), head_n;
    int wrote = snprintf(head, sizeof head,
        "HTTP/1.1 200 OK\r\nContent-Type: image/svg+xml; charset=utf-8\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'none'; style-src 'unsafe-inline'\r\nCache-Control: public, max-age=300\r\nAccess-Control-Allow-Origin: *\r\nETag: %s\r\nConnection: close\r\nContent-Length: %zu\r\n\r\n",
        etag, body_n);
    if (wrote < 0 || (size_t)wrote >= sizeof head) return 0;
    head_n = (size_t)wrote;
    if (head_n + body_n + 1 > cap) return 0;
    memcpy(response, head, head_n);
    memcpy(response + head_n, svg, body_n + 1);
    return head_n + body_n;
}
size_t api_serve_contrib_badge(const char *query, uint8_t *response,
                               size_t response_max)
{
    struct acm_pick pick;
    struct zcl_contrib_stats_ledger *ledger;
    struct acm_out svg;
    char etag[API_CONTRIB_ETAG];
    enum api_contrib_load_kind kind;
    if (!acm_pick_query(query, &pick))
        return api_contrib_reject(response, response_max, acm_bad_badge);
    ledger = zcl_malloc(sizeof *ledger, "api.contrib.badge.ledger");
    if (!ledger) return acm_fail(response, response_max, "Out of memory");
    kind = api_contrib_ledger_fill(ledger);
    if (kind == API_CONTRIB_LOAD_OOM) {
        free(ledger);
        return acm_fail(response, response_max, "Out of memory");
    }
    if (!acm_compose(&pick, ledger, &svg)) {
        free(ledger);
        return acm_fail(response, response_max, "Could not build the contributor response.");
    }
    free(ledger);
    acm_seal(etag, svg.mem, svg.used);
    if (etag[0] != '"')
        return acm_fail(response, response_max, "Could not build the contributor response.");
    return acm_image(response, response_max, svg.mem, etag);
}
