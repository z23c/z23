/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: parse volunteer git trailers into one verdict JSONL line. */
#include "command/native_dev_contrib_sync_cmd.h"
#include "command/native_contrib_schema.h"
#include "command/native_contrib_stats.h"
#include "base/hex.h"
#include "json/json.h"
#include <limits.h>
#include <string.h>

enum {
    SY_KEY = 1u << 0, SY_FP = 1u << 1, SY_CARD = 1u << 2, SY_AREA = 1u << 3,
    SY_HANDLE = 1u << 4, SY_SUB = 1u << 5, SY_REV = 1u << 6, SY_DRV = 1u << 7,
    SY_CO = 1u << 8, SY_ATT = 1u << 9, SY_TURN = 1u << 10, SY_ASRT = 1u << 11,
    SY_DEF = 1u << 12, SY_REPRO = 1u << 13, SY_WARN = 1u << 14, SY_SEQ = 1u << 15
};
static const char k_tok[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-";
static const char *const k_area[8] = {
    "crypto-tests", "codecs-parsers", "commons-packages", "cli-ux",
    "rest-api", "docs-claims", "win32-portability", "review-audit"
};

static int sy_i64(const char *s, int64_t *out, int neg_ok)
{
    int neg = 0;
    int64_t v = 0;
    if (!s || s[0] == '\0') return 0;
    if (*s == '+' || *s == '-') {
        if (*s == '-' && !neg_ok) return 0;
        neg = *s == '-';
        s++;
    }
    if (*s == '\0') return 0;
    for (; *s; s++) {
        int d;
        if (*s < '0' || *s > '9') return 0;
        d = *s - '0';
        if (v > (INT64_MAX - d) / 10) return 0;
        v = v * 10 + d;
    }
    *out = neg ? -v : v;
    return 1;
}

static int sy_hex(const char *s, size_t n)
{
    uint8_t raw[32];
    if (!s || strlen(s) != n || n > 64 || (n & 1u) != 0) return 0;
    return zcl_hex_decode_lower(s, raw, n / 2) ? 1 : 0;
}

static int sy_token(const char *s)
{
    size_t n = strlen(s);
    size_t i;
    if (n < 1 || n > 64) return 0;
    for (i = 0; i < n; i++)
        if (!strchr(k_tok, s[i])) return 0;
    return 1;
}

static int sy_print(const char *s, size_t lo, size_t hi)
{
    size_t n = strlen(s);
    size_t i;
    if (n < lo || n > hi) return 0;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20u || c > 0x7eu) return 0;
    }
    return 1;
}

static int sy_card(const char *s)
{
    size_t n = strlen(s);
    size_t i;
    if (n < 3 || n > 64) return 0;
    for (i = 0; i < n; i++) {
        char c = s[i];
        if (c >= 'a' && c <= 'z') continue;
        if (c >= '0' && c <= '9') continue;
        if (c == '-') continue;
        return 0;
    }
    return 1;
}

static int sy_area_ok(const char *s)
{
    size_t i;
    for (i = 0; i < 8; i++)
        if (strcmp(s, k_area[i]) == 0) return 1;
    return 0;
}

static int sy_id(const char *k)
{
    static const struct { const char *n; int id; } map[] = {
        {"Z23-Contrib-Key", 1}, {"Contributor-Key", 1},
        {"Z23-Card", 2}, {"Contrib-Card", 2}, {"Card-Id", 2},
        {"Z23-Area", 3}, {"Contrib-Area", 3},
        {"Z23-Handle", 4}, {"Contrib-Handle", 4},
        {"Z23-Attempt", 5}, {"Contrib-Attempt", 5},
        {"Z23-Assertions", 6}, {"Contrib-Assertions", 6},
        {"Z23-Defects", 7}, {"Contrib-Defects", 7},
        {"Z23-Warnings-Delta", 8}, {"Contrib-Warnings-Delta", 8},
        {"Z23-Turnaround-S", 9}, {"Contrib-Turnaround-S", 9},
        {"Z23-Land-Seq", 10}, {"Contrib-Land-Seq", 10},
        {"Z23-Submission-Sha256", 11}, {"Z23-Reviewer", 12},
        {"Z23-Driver", 13}, {"Contrib-Driver", 13},
        {"Co-Authored-By", 14}, {"Z23-Repros", 15}, {"Contrib-Repros", 15}
    };
    size_t i;
    for (i = 0; i < sizeof map / sizeof map[0]; i++)
        if (strcmp(k, map[i].n) == 0) return map[i].id;
    return 0;
}

static int sy_store(char *dst, size_t cap, unsigned *set, unsigned bit, const char *val)
{
    if ((*set & bit) != 0) return strcmp(dst, val) == 0;
    if (strlen(val) + 1 > cap) return 0;
    memcpy(dst, val, strlen(val) + 1);
    *set |= bit;
    return 1;
}

static int sy_slot(struct zcl_dev_contrib_sync_row *r, int64_t *slot, unsigned bit, const char *v,
                   int64_t lo, int64_t hi, int neg)
{
    int64_t n = 0;
    if (!sy_i64(v, &n, neg) || n < lo || n > hi) return 0;
    if ((r->set & bit) != 0) return *slot == n;
    *slot = n;
    r->set |= bit;
    return 1;
}

static int sy_on_key(struct zcl_dev_contrib_sync_row *r, const char *v)
{
    size_t n = strlen(v);
    if (n == 64 && sy_hex(v, 64))
        return sy_store(r->key, sizeof r->key, &r->set, SY_KEY, v);
    if (n == 16 && sy_hex(v, 16))
        return sy_store(r->fp, sizeof r->fp, &r->set, SY_FP, v);
    return 0;
}

static int sy_num2(struct zcl_dev_contrib_sync_row *r, int id, const char *v)
{
    if (id == 9) return sy_slot(r, &r->turn, SY_TURN, v, 0, 1000000000, 0);
    if (id == 10) return sy_slot(r, &r->land_seq, SY_SEQ, v, 0, INT64_MAX, 0);
    if (id == 15) return sy_slot(r, &r->repros, SY_REPRO, v, 0, 1000000000, 0);
    return 0;
}

static int sy_num(struct zcl_dev_contrib_sync_row *r, int id, const char *v)
{
    if (id == 5) return sy_slot(r, &r->attempt, SY_ATT, v, 1, 5, 0);
    if (id == 6) return sy_slot(r, &r->asserts, SY_ASRT, v, 0, 1000000000, 0);
    if (id == 7) return sy_slot(r, &r->defects, SY_DEF, v, 0, 1000000000, 0);
    if (id == 8)
        return sy_slot(r, &r->warns, SY_WARN, v, -1000000000, 1000000000, 1);
    return sy_num2(r, id, v);
}

static int sy_text2(struct zcl_dev_contrib_sync_row *r, int id, const char *v)
{
    if (id == 11)
        return sy_hex(v, 64) && sy_store(r->sub, sizeof r->sub, &r->set, SY_SUB, v);
    if (id == 12)
        return sy_token(v) &&
               sy_store(r->reviewer, sizeof r->reviewer, &r->set, SY_REV, v);
    if (id == 13)
        return sy_print(v, 1, 64) &&
               sy_store(r->driver, sizeof r->driver, &r->set, SY_DRV, v);
    if (id == 14)
        return sy_print(v, 1, 120) &&
               sy_store(r->coauthor, sizeof r->coauthor, &r->set, SY_CO, v);
    return sy_num(r, id, v);
}

static int sy_text(struct zcl_dev_contrib_sync_row *r, int id, const char *v)
{
    if (id == 1) return sy_on_key(r, v);
    if (id == 2)
        return sy_card(v) && sy_store(r->card, sizeof r->card, &r->set, SY_CARD, v);
    if (id == 3)
        return sy_area_ok(v) && sy_store(r->area, sizeof r->area, &r->set, SY_AREA, v);
    if (id == 4)
        return zcl_contrib_stats_handle_ok(v) &&
               sy_store(r->handle, sizeof r->handle, &r->set, SY_HANDLE, v);
    return sy_text2(r, id, v);
}

static void sy_line(struct zcl_dev_contrib_sync_row *r, char *line)
{
    char *colon;
    char *val;
    char *end;
    int id;
    while (*line == ' ' || *line == '\t') line++;
    if (*line == '\0') return;
    colon = strchr(line, ':');
    if (!colon || colon == line) return;
    *colon = '\0';
    val = colon + 1;
    if (*val == ' ') val++;
    end = val + strlen(val);
    while (end > val) {
        char c = end[-1];
        int tail = c == ' ' || c == '\t' || c == '\r';
        if (!tail) break;
        *--end = '\0';
    }
    id = sy_id(line);
    if (id == 0) return;
    if (!sy_text(r, id, val)) r->bad = 1;
}

static void sy_long(struct zcl_dev_contrib_sync_row *r, const char *s, size_t n)
{
    char key[40];
    size_t i = 0;
    while (i < n && i + 1 < sizeof key && s[i] != ':') {
        key[i] = s[i];
        i++;
    }
    key[i] = '\0';
    if (i < n && s[i] == ':' && sy_id(key) != 0) r->bad = 1;
}

void zcl_dev_contrib_sync_row_read(struct zcl_dev_contrib_sync_row *r,
                                   const char *body, size_t n)
{
    size_t i = 0;
    while (i < n) {
        size_t nl = i;
        char buf[256];
        size_t len;
        while (nl < n && body[nl] != '\n') nl++;
        len = nl - i;
        if (len > 0 && body[i + len - 1] == '\r') len--;
        if (len > 0 && len < sizeof buf) {
            memcpy(buf, body + i, len);
            buf[len] = '\0';
            sy_line(r, buf);
        } else if (len >= sizeof buf) {
            sy_long(r, body + i, len);
        }
        i = nl < n ? nl + 1 : n;
    }
}

static int sy_scrub(const char *src, char *dst, size_t cap)
{
    size_t n = 0;
    size_t i;
    for (i = 0; src[i] != '\0' && n + 1 < cap; i++)
        if (strchr(k_tok, src[i])) dst[n++] = src[i];
    dst[n] = '\0';
    return n > 0 && n <= 64;
}

static int sy_reviewer(struct zcl_dev_contrib_sync_row *r)
{
    if ((r->set & SY_REV) != 0) return 1;
    if ((r->set & SY_CO) == 0) return 0;
    return sy_scrub(r->coauthor, r->reviewer, sizeof r->reviewer);
}

static void sy_defaults(struct zcl_dev_contrib_sync_row *r)
{
    if ((r->set & SY_DRV) == 0 && (r->set & SY_CO) != 0 &&
        sy_print(r->coauthor, 1, 64))
        memcpy(r->driver, r->coauthor, strlen(r->coauthor) + 1);
    if ((r->set & SY_HANDLE) == 0) {
        memcpy(r->handle, r->key, 8);
        r->handle[8] = '\0';
    }
    if ((r->set & SY_ATT) == 0) r->attempt = 1;
}

int zcl_dev_contrib_sync_row_ready(struct zcl_dev_contrib_sync_row *r)
{
    if (r->bad || (r->set & SY_KEY) == 0) return 0;
    if ((r->set & SY_FP) != 0 && memcmp(r->key, r->fp, 16) != 0) return 0;
    if ((r->set & SY_CARD) == 0 || (r->set & SY_AREA) == 0) return 0;
    if ((r->set & SY_SUB) == 0 || !sy_reviewer(r)) return 0;
    sy_defaults(r);
    return 1;
}

static int sy_extra(struct json_value *doc, const struct zcl_dev_contrib_sync_row *r, int64_t when)
{
    if (!json_push_kv_str(doc, "schema", ZCL_CONTRIB_VERDICT_SCHEMA)) return 0;
    if (!json_push_kv_str(doc, "contributor_key", r->key)) return 0;
    if (!json_push_kv_str(doc, "handle", r->handle)) return 0;
    if (!json_push_kv_str(doc, "area", r->area)) return 0;
    if (!json_push_kv_int(doc, "landed_at", when)) return 0;
    if (!json_push_kv_int(doc, "decided_at_unix", when)) return 0;
    if (!json_push_kv_str(doc, "reason_code", "git_sync")) return 0;
    if (!json_push_kv_str(doc, "outcome", "landed")) return 0;
    if (r->driver[0] != '\0' && !json_push_kv_str(doc, "driver", r->driver)) return 0;
    return 1;
}

int zcl_dev_contrib_sync_row_emit(const struct zcl_dev_contrib_sync_row *r,
                                  const char *sha, int64_t when,
                                  char *buf, size_t cap)
{
    struct zcl_contrib_verdict v;
    struct zcl_contrib_verdict back;
    struct json_value doc;
    char err[64];
    size_t n;
    memset(&v, 0, sizeof v);
    memcpy(v.card_id, r->card, strlen(r->card) + 1);
    memcpy(v.claimant_pubkey, r->key, 65);
    memcpy(v.submission_sha256, r->sub, 65);
    v.attempt = (int)r->attempt;
    v.status = ZCL_CONTRIB_STATUS_LANDED;
    v.review_verdict = ZCL_CONTRIB_REVIEW_APPROVE;
    memcpy(v.reviewer_model, r->reviewer, strlen(r->reviewer) + 1);
    memcpy(v.landed_commit, sha, 41);
    v.land_seq = r->land_seq;
    v.turnaround_s = r->turn;
    v.assertions_added = r->asserts;
    v.defects_resolved = r->defects;
    v.commons_repros = r->repros;
    v.warnings_delta = (int)r->warns;
    json_init(&doc);
    if (!zcl_contrib_verdict_to_json(&v, &doc) || !sy_extra(&doc, r, when) ||
        !zcl_contrib_verdict_parse(&doc, &back, err, sizeof err)) {
        json_free(&doc);
        return 0;
    }
    n = json_write(&doc, buf, cap);
    json_free(&doc);
    if (n == 0 || n + 2 > cap) return 0;
    if (memchr(buf, '\n', n) != NULL || memchr(buf, '\r', n) != NULL) return 0;
    buf[n] = '\n';
    buf[n + 1] = '\0';
    return 1;
}
