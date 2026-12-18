/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: GET /api/v1/contrib/badge.svg, a pure-ASCII shields SVG.
 * Query text is accepted or rejected as a whole. Only static catalog
 * strings and formatted integers are written into the image. */
#include "config/boot_agent_rest.h"
#include "boot_agent_rest_contrib_stats_internal.h"

#include "base/hex.h"
#include "base/safe_alloc.h"
#include "sha3/sha3.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CB_SVG 1536
#define CB_RIGHT 96
#define CB_ETAG 24
#define CB_MISSIONS 7

static const char cb_path[] = "/api/v1/contrib/badge.svg";
static const char cb_type[] = "image/svg+xml; charset=utf-8";
static const char cb_headers[] =
    "X-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'none'; style-src 'unsafe-inline'\r\nCache-Control: public, max-age=300\r\n";
static const char cb_bad[] =
    "Use one 64-character lowercase hex key or one catalog mission slug.";
static const char cb_navy[] = "#0b1f3a";
static const char cb_emerald[] = "#1f8a4c";
static const char cb_gold[] = "#c5a017";
static const char cb_slate[] = "#6b7280";
static const char cb_verified[] = "Z23 Verified";
static const char cb_ready[] = "ready to contribute";
static const char cb_active[] = "active";

static const struct {
    const char *slug;
    const char *label;
} cb_missions[CB_MISSIONS] = {
    {"windows-exe", "Z23 Mission: windows-exe"},
    {"fresh-sync-2x", "Z23 Mission: fresh-sync-2x"},
    {"fortress-node", "Z23 Mission: fortress-node"},
    {"volunteer-ux", "Z23 Mission: volunteer-ux"},
    {"zero-warnings", "Z23 Mission: zero-warnings"},
    {"cpu-verifier", "Z23 Mission: cpu-verifier"},
    {"independent-reviewer", "Z23 Mission: independent-reviewer"},
};

struct cb_q {
    int mission;
    char key[65];
    bool by_key;
};

static bool cb_fail(struct rpc_http_rest_response *resp)
{
    fprintf(stderr, "[agent_rest] contributor badge failed\n");
    return boot_agent_rest_error(resp, 500, "CONTRIB_BADGE_FAILED",
                                 "Could not render the contribution badge.");
}

static bool cb_route(const char *path)
{
    return path && strcmp(path, cb_path) == 0;
}

static bool cb_hex64(const char *text)
{
    int i;
    if (!text) return false;
    for (i = 0; i < 64; i++) {
        char c = text[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return text[64] == '\0';
}

static int cb_mission_index(const char *value)
{
    int i;
    if (!value) return -1;
    for (i = 0; i < CB_MISSIONS; i++)
        if (strcmp(value, cb_missions[i].slug) == 0) return i;
    return -1;
}

static bool cb_query(const char *text, struct cb_q *q)
{
    memset(q, 0, sizeof *q);
    q->mission = -1;
    if (!text || text[0] == '\0') return false;
    if (strncmp(text, "key=", 4) == 0) {
        if (!cb_hex64(text + 4)) return false;
        memcpy(q->key, text + 4, 65);
        q->by_key = true;
        return true;
    }
    if (strncmp(text, "mission=", 8) == 0) {
        q->mission = cb_mission_index(text + 8);
        return q->mission >= 0;
    }
    return false;
}

static const struct zcl_contrib_stats_row *cb_find(
    const struct zcl_contrib_stats_ledger *ledger, const char *key)
{
    int i;
    for (i = 0; i < ledger->row_count; i++)
        if (strcmp(ledger->rows[i].contributor_key, key) == 0)
            return &ledger->rows[i];
    return NULL;
}

static long long cb_sum(const struct zcl_contrib_stats_ledger *ledger)
{
    long long n = 0;
    int i;
    for (i = 0; i < ledger->row_count; i++)
        if (ledger->rows[i].landed_slices > 0)
            n += ledger->rows[i].landed_slices;
    return n;
}

static bool cb_copy(char *dst, size_t cap, const char *text)
{
    size_t n = strlen(text);
    if (n >= cap) return false;
    memcpy(dst, text, n + 1);
    return true;
}

static bool cb_right_key(char *dst, size_t cap, const struct zcl_contrib_stats_row *row)
{
    int n;
    if (!row || row->landed_slices <= 0) return cb_copy(dst, cap, cb_ready);
    n = snprintf(dst, cap, "%d landed &#183; %lld assertions",
                 row->landed_slices, (long long)row->assertions_added);
    return n > 0 && (size_t)n < cap;
}

static bool cb_right_mission(char *dst, size_t cap, long long landed)
{
    int n;
    if (landed <= 0) return cb_copy(dst, cap, cb_active);
    n = snprintf(dst, cap, "%lld landed slices", landed);
    return n > 0 && (size_t)n < cap;
}

static int cb_px(const char *text)
{
    size_t n = 0;
    while (text[n] != '\0' && n < 64) n++;
    return (int)n * 7 + 14;
}

static bool cb_emit(char *dst, size_t cap, const char *left, const char *right,
                    const char *color)
{
    int lw = cb_px(left);
    int rw = cb_px(right);
    int width = lw + rw;
    int n = snprintf(dst, cap,
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"%d\" height=\"20\" role=\"img\">"
        "<title>%s</title>"
        "<clipPath id=\"z23b\"><rect width=\"%d\" height=\"20\" rx=\"3\"/></clipPath>"
        "<g clip-path=\"url(#z23b)\">"
        "<rect width=\"%d\" height=\"20\" fill=\"%s\"/>"
        "<rect x=\"%d\" width=\"%d\" height=\"20\" fill=\"%s\"/>"
        "</g>"
        "<g fill=\"#fff\" text-anchor=\"middle\" font-family=\"Verdana,Geneva,sans-serif\" font-size=\"11\">"
        "<text x=\"%d\" y=\"14\">%s</text>"
        "<text x=\"%d\" y=\"14\">%s</text>"
        "</g></svg>",
        width, left, width, lw, cb_navy, lw, rw, color,
        lw / 2, left, lw + rw / 2, right);
    return n > 0 && (size_t)n < cap;
}

static void cb_etag(const char *svg, char etag[CB_ETAG])
{
    unsigned char dig[32];
    char hex[17];
    size_t n = strlen(svg);
    zcl_sha3_256((const unsigned char *)svg, n, dig);
    zcl_hex_encode(dig, 8, hex);
    etag[0] = '"';
    memcpy(etag + 1, hex, 16);
    etag[17] = '"';
    etag[18] = '\0';
}

static bool cb_inm(const char *got, const char *etag)
{
    size_t en;
    if (!got || !etag || etag[0] == '\0') return false;
    en = strlen(etag);
    while (*got != '\0') {
        const char *comma = strchr(got, ',');
        size_t n = comma ? (size_t)(comma - got) : strlen(got);
        if (n == en && memcmp(got, etag, en) == 0) return true;
        if (!comma) return false;
        got = comma + 1;
    }
    return false;
}

static bool cb_finish(struct rpc_http_rest_response *resp, int status,
                      const char *svg, const char *etag)
{
    size_t n = status == 304 ? 0 : strlen(svg);
    char *body = zcl_malloc(n + 1, "contrib.badge.svg");
    if (!body) return cb_fail(resp);
    if (n) memcpy(body, svg, n);
    body[n] = '\0';
    resp->status_code = status;
    resp->status_text = status == 304 ? "Not Modified" : "OK";
    resp->content_type = cb_type;
    resp->extra_headers = cb_headers;
    resp->body = body;
    resp->body_len = n;
    memcpy(resp->etag, etag, strlen(etag) + 1);
    return true;
}

static bool cb_paint(const struct cb_q *q, const struct zcl_contrib_stats_ledger *ledger,
                     char *svg, size_t cap)
{
    char right[CB_RIGHT];
    const char *left;
    const char *color;
    bool ok;
    if (q->by_key) {
        const struct zcl_contrib_stats_row *row = cb_find(ledger, q->key);
        left = cb_verified;
        color = (row && row->landed_slices > 0) ? cb_emerald : cb_slate;
        ok = cb_right_key(right, sizeof right, row);
    } else {
        left = cb_missions[q->mission].label;
        color = cb_gold;
        ok = cb_right_mission(right, sizeof right, cb_sum(ledger));
    }
    return ok && cb_emit(svg, cap, left, right, color);
}

static bool cb_answer(const struct rpc_http_rest_request *req,
                      struct rpc_http_rest_response *resp, const struct cb_q *q)
{
    struct zcl_contrib_stats_ledger *ledger;
    char svg[CB_SVG];
    char etag[CB_ETAG];
    bool ok;
    svg[0] = '\0';
    etag[0] = '\0';
    ledger = zcl_malloc(sizeof *ledger, "contrib.badge.ledger");
    if (!ledger) return cb_fail(resp);
    ok = boot_agent_rest_contrib_stats_load(req, ledger) &&
         cb_paint(q, ledger, svg, sizeof svg);
    free(ledger);
    if (!ok) return cb_fail(resp);
    cb_etag(svg, etag);
    if (cb_inm(req->if_none_match, etag)) return cb_finish(resp, 304, svg, etag);
    return cb_finish(resp, 200, svg, etag);
}

bool boot_agent_rest_contrib_badge(const struct rpc_http_rest_request *req,
                                   struct rpc_http_rest_response *resp)
{
    struct cb_q q;
    if (!req || !resp || !cb_route(req->path)) return false;
    if (!req->method || strcmp(req->method, "GET") != 0)
        return boot_agent_rest_error(resp, 405, "METHOD_NOT_ALLOWED",
                                    "Use GET for this route");
    if (!(req->caps & RPC_REST_CAP_PUBLIC_READ))
        return boot_agent_rest_require_denied(req, resp, "public_read");
    if (!cb_query(req->query, &q))
        return boot_agent_rest_error(resp, 400, "INVALID_QUERY", cb_bad);
    return cb_answer(req, resp, &q);
}
