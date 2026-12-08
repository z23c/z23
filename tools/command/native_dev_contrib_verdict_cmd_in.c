/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: validate dev.fleet.contrib.verdict fields. */
#include "command/native_dev_contrib_verdict_cmd.h"
#include "command/native_contrib_stats.h"
#include "base/hex.h"
#include "json/json.h"
#include "platform/clock.h"
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int vc_ctrl(const char *s)
{
    size_t i;
    if (!s) return 1;
    for (i = 0; s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 32u || c == 127u) return 1;
    }
    return 0;
}

/* Empty and ".." components fail. One leading separator stays allowed. */
static int vc_dotdot(const char *s)
{
    size_t i = 0;
    size_t start;
    if (!s || s[0] == '\0') return 1;
    if (s[0] == '/' || s[0] == '\\') i = 1;
    start = i;
    while (s[i] != '\0') {
        if (s[i] != '/' && s[i] != '\\') {
            i++;
            continue;
        }
        if (i == start) return 1;
        if (i == start + 2 && s[start] == '.' && s[start + 1] == '.') return 1;
        i++;
        start = i;
    }
    if (i == start + 2 && s[start] == '.' && s[start + 1] == '.') return 1;
    return 0;
}

static int vc_path_ok(const char *s)
{
    if (!s || s[0] == '\0' || strlen(s) > 4095) return 0;
    if (vc_ctrl(s) || vc_dotdot(s)) return 0;
    return 1;
}

static int vc_copy(char *dst, size_t cap, const char *s)
{
    size_t n;
    if (!s || !dst || cap == 0) return 0;
    n = strlen(s);
    if (n == 0 || n + 1 > cap) return 0;
    memcpy(dst, s, n + 1);
    return 1;
}

static int vc_env_path(char *dst, size_t cap)
{
    const char *env = getenv("Z23_CONTRIB_VERDICTS_FILE");
    const char *base;
    int n;
    if (env && env[0] != '\0') {
        if (!vc_copy(dst, cap, env)) return 0;
        return vc_path_ok(dst);
    }
    base = getenv("XDG_STATE_HOME");
    if (!base || base[0] == '\0') {
        base = getenv("HOME");
        if (!base || base[0] == '\0') return 0;
        n = snprintf(dst, cap, "%s/.local/state/z23/contrib-verdicts.jsonl", base);
    } else {
        n = snprintf(dst, cap, "%s/z23/contrib-verdicts.jsonl", base);
    }
    if (n < 1 || (size_t)n >= cap) return 0;
    return vc_path_ok(dst);
}

static int vc_resolve(const struct json_value *v, char *dst, size_t cap)
{
    const char *s;
    if (!v) return vc_env_path(dst, cap);
    if (v->type != JSON_STR) return 0;
    s = json_get_str(v);
    if (!vc_copy(dst, cap, s) || !vc_path_ok(dst)) return 0;
    return 1;
}

static int vc_known(const char *k)
{
    static const char *const names[] = {
        "verdicts_file", "card_id", "area", "contributor_key", "handle",
        "status", "landed_commit", "land_seq", "attempt", "turnaround_s",
        "assertions_added", "defects_resolved", "commons_repros",
        "warnings_delta", "reviewer_model", "driver", "reason_code",
        "decided_at_unix", "dry_run"
    };
    size_t i;
    for (i = 0; i < sizeof names / sizeof names[0]; i++)
        if (strcmp(k, names[i]) == 0) return 1;
    return 0;
}

static int vc_keys(const struct json_value *in)
{
    size_t i, j;
    if (!in->keys && in->num_children > 0) return 0;
    for (i = 0; i < in->num_children; i++) {
        if (!in->keys[i] || !vc_known(in->keys[i])) return 0;
        for (j = i + 1; j < in->num_children; j++)
            if (in->keys[j] && strcmp(in->keys[i], in->keys[j]) == 0) return 0;
    }
    return 1;
}

static int vc_hex(const char *s, size_t n)
{
    uint8_t raw[32];
    if (!s || strlen(s) != n || n > 64) return 0;
    return zcl_hex_decode_lower(s, raw, n / 2) ? 1 : 0;
}

static int vc_token(const char *s, size_t lo, size_t hi)
{
    static const char ok[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-";
    size_t n, i;
    if (!s) return 0;
    n = strlen(s);
    if (n < lo || n > hi) return 0;
    for (i = 0; i < n; i++)
        if (!strchr(ok, s[i])) return 0;
    return 1;
}

static int vc_card(const char *s, char *dst)
{
    size_t n, i;
    if (!s) return 0;
    n = strlen(s);
    if (n < 1 || n > 63) return 0;
    for (i = 0; i < n; i++) {
        char c = s[i];
        if (c >= 'a' && c <= 'z') continue;
        if (c >= '0' && c <= '9') continue;
        if (c != '-') return 0;
    }
    memcpy(dst, s, n + 1);
    return 1;
}

static int vc_area(const char *s, char *dst)
{
    static const char *const names[8] = {
        "crypto-tests", "codecs-parsers", "commons-packages", "cli-ux",
        "rest-api", "docs-claims", "win32-portability", "review-audit"
    };
    size_t i;
    if (!s) return 0;
    for (i = 0; i < 8; i++) {
        if (strcmp(s, names[i]) != 0) continue;
        memcpy(dst, s, strlen(s) + 1);
        return 1;
    }
    return 0;
}

static int vc_need_str(const struct json_value *v, char *dst, int (*ok)(const char *, char *))
{
    if (!v || v->type != JSON_STR) return 0;
    return ok(json_get_str(v), dst);
}

static int vc_key(const struct json_value *v, char *dst)
{
    const char *s;
    if (!v || v->type != JSON_STR) return 0;
    s = json_get_str(v);
    if (!vc_hex(s, 64)) return 0;
    memcpy(dst, s, 65);
    return 1;
}

static int vc_handle(const struct json_value *v, const char *key, char *dst)
{
    const char *s;
    if (!v) {
        memcpy(dst, key, 8);
        dst[8] = '\0';
        return 1;
    }
    if (v->type != JSON_STR) return 0;
    s = json_get_str(v);
    if (!zcl_contrib_stats_handle_ok(s)) return 0;
    memcpy(dst, s, strlen(s) + 1);
    return 1;
}

static int vc_status(const struct json_value *v, char *dst, int *landed)
{
    const char *s;
    if (!v) {
        memcpy(dst, "landed", 7);
        *landed = 1;
        return 1;
    }
    if (v->type != JSON_STR) return 0;
    s = json_get_str(v);
    if (!s) return 0;
    if (strcmp(s, "landed") != 0 && strcmp(s, "needs_repair") != 0 &&
        strcmp(s, "rejected") != 0)
        return 0;
    memcpy(dst, s, strlen(s) + 1);
    *landed = strcmp(s, "landed") == 0;
    return 1;
}

static int vc_reviewer(const struct json_value *v, char *dst)
{
    const char *s;
    if (!v) {
        memcpy(dst, "cli", 4);
        return 1;
    }
    if (v->type != JSON_STR) return 0;
    s = json_get_str(v);
    if (!vc_token(s, 1, 64)) return 0;
    memcpy(dst, s, strlen(s) + 1);
    return 1;
}

static int vc_driver(const struct json_value *v, char *dst)
{
    const char *s;
    size_t i, n;
    dst[0] = '\0';
    if (!v) return 1;
    if (v->type != JSON_STR) return 0;
    s = json_get_str(v);
    if (!s) return 0;
    n = strlen(s);
    if (n < 1 || n > 64) return 0;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20u || c > 0x7eu) return 0;
    }
    memcpy(dst, s, n + 1);
    return 1;
}

static int vc_reason(const struct json_value *v, int landed, char *dst)
{
    const char *s;
    if (!v) {
        if (!landed) return 0;
        memcpy(dst, "LANDED", 7);
        return 1;
    }
    if (v->type != JSON_STR) return 0;
    s = json_get_str(v);
    if (!vc_token(s, 1, 64)) return 0;
    memcpy(dst, s, strlen(s) + 1);
    return 1;
}

static int vc_text(const struct json_value *in, struct zcl_dev_contrib_verdict_req *r)
{
    if (!vc_resolve(json_get(in, "verdicts_file"), r->path, sizeof r->path)) return 0;
    if (!vc_need_str(json_get(in, "card_id"), r->card, vc_card)) return 0;
    if (!vc_need_str(json_get(in, "area"), r->area, vc_area)) return 0;
    if (!vc_key(json_get(in, "contributor_key"), r->key)) return 0;
    if (!vc_handle(json_get(in, "handle"), r->key, r->handle)) return 0;
    if (!vc_status(json_get(in, "status"), r->status, &r->landed)) return 0;
    if (!vc_reviewer(json_get(in, "reviewer_model"), r->reviewer)) return 0;
    if (!vc_driver(json_get(in, "driver"), r->driver)) return 0;
    if (!vc_reason(json_get(in, "reason_code"), r->landed, r->reason)) return 0;
    return 1;
}

static int vc_i64(const struct json_value *v, int64_t def, int64_t lo,
                  int64_t hi, int64_t *out)
{
    if (!v) {
        *out = def;
        return 1;
    }
    if (v->type != JSON_INT) return 0;
    if (v->val.i < lo || v->val.i > hi) return 0;
    *out = v->val.i;
    return 1;
}

static int vc_land_seq(const struct json_value *v, int landed, int64_t *out)
{
    if (!v) {
        *out = 0;
        return landed ? 0 : 1;
    }
    return vc_i64(v, 0, 1, INT64_MAX, out);
}

static int vc_when(const struct json_value *v, int64_t *out)
{
    int64_t ms;
    if (v) return vc_i64(v, 0, 1, INT64_MAX, out);
    ms = clock_now_wall_ms();
    if (ms < 1000) return 0;
    *out = ms / 1000;
    return 1;
}

static int vc_bool(const struct json_value *v, int *out)
{
    if (!v) {
        *out = 0;
        return 1;
    }
    if (v->type != JSON_BOOL) return 0;
    *out = v->val.b ? 1 : 0;
    return 1;
}

static int vc_commit(const struct json_value *v, int landed, char *dst)
{
    const char *s;
    dst[0] = '\0';
    if (!v) return landed ? 0 : 1;
    if (v->type != JSON_STR) return 0;
    s = json_get_str(v);
    if (!s || s[0] == '\0') return landed ? 0 : 1;
    if (!landed) return 0;
    if (!vc_hex(s, 40)) return 0;
    memcpy(dst, s, 41);
    return 1;
}

static int vc_nums(const struct json_value *in, struct zcl_dev_contrib_verdict_req *r)
{
    int64_t attempt = 1;
    int64_t warnings = 0;
    if (!vc_i64(json_get(in, "attempt"), 1, 1, 5, &attempt)) return 0;
    r->attempt = (int)attempt;
    if (!vc_i64(json_get(in, "turnaround_s"), 0, 0, INT64_MAX, &r->turnaround))
        return 0;
    if (!vc_i64(json_get(in, "assertions_added"), 0, 0, 1000000000, &r->assertions))
        return 0;
    if (!vc_i64(json_get(in, "defects_resolved"), 0, 0, 1000000000, &r->defects))
        return 0;
    if (!vc_i64(json_get(in, "commons_repros"), 0, 0, 1000000000, &r->repros))
        return 0;
    if (!vc_i64(json_get(in, "warnings_delta"), 0, -1000000000, 1000000000, &warnings))
        return 0;
    r->warnings = (int)warnings;
    if (!vc_land_seq(json_get(in, "land_seq"), r->landed, &r->land_seq)) return 0;
    if (!vc_when(json_get(in, "decided_at_unix"), &r->decided)) return 0;
    if (!vc_bool(json_get(in, "dry_run"), &r->dry_run)) return 0;
    if (!vc_commit(json_get(in, "landed_commit"), r->landed, r->commit)) return 0;
    return 1;
}

int zcl_dev_contrib_verdict_bind(const struct json_value *in,
                                 struct zcl_dev_contrib_verdict_req *r)
{
    if (!in || in->type != JSON_OBJ) return 0;
    if (!vc_keys(in)) return 0;
    if (!vc_text(in, r)) return 0;
    if (!vc_nums(in, r)) return 0;
    return 1;
}
