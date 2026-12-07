/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Parse landed contribution verdicts from JSONL and git trailers. */
#include "native_contrib_stats_internal.h"
#include "json/json.h"
#include <string.h>

enum {
    CS_F_COMMIT = 1u << 0,
    CS_F_TIME = 1u << 1,
    CS_F_KEY = 1u << 2,
    CS_F_HANDLE = 1u << 3,
    CS_F_CARD = 1u << 4,
    CS_F_AREA = 1u << 5,
    CS_F_ATTEMPT = 1u << 6,
    CS_F_TURN = 1u << 7,
    CS_F_ASSERT = 1u << 8,
    CS_F_DEFECT = 1u << 9,
    CS_F_REPRO = 1u << 10
};

#define CS_NEED (CS_F_COMMIT | CS_F_TIME | CS_F_KEY | CS_F_CARD | CS_F_AREA | \
                 CS_F_ATTEMPT | CS_F_TURN | CS_F_ASSERT | CS_F_DEFECT | CS_F_REPRO)

struct cs_block {
    struct zcl_contrib_stat_event e;
    unsigned have;
    bool bad;
    bool any;
};

struct cs_kv {
    char key[40];
    char *val;
};

static bool cs_copy_str(const char *src, char *dst, size_t cap)
{
    size_t n;
    if (!src || !dst || cap == 0) return false;
    n = strlen(src);
    if (n + 1 > cap) return false;
    memcpy(dst, src, n + 1);
    return true;
}

static bool cs_jstr_req(const struct json_value *obj, const char *key,
                        char *dst, size_t cap)
{
    const struct json_value *v = json_get(obj, key);
    if (!v || v->type != JSON_STR) return false;
    return cs_copy_str(json_get_str(v), dst, cap);
}

static bool cs_jstr_opt(const struct json_value *obj, const char *key,
                        char *dst, size_t cap)
{
    const struct json_value *v = json_get(obj, key);
    if (dst && cap > 0) dst[0] = '\0';
    if (!v || v->type == JSON_NULL) return true;
    if (v->type != JSON_STR) return false;
    return cs_copy_str(json_get_str(v), dst, cap);
}

static bool cs_jhex(const struct json_value *obj, const char *key,
                    char *dst, size_t n)
{
    char raw[80];
    if (!cs_jstr_req(obj, key, raw, n + 1)) return false;
    return cs_hex_copy(dst, n, raw);
}

static bool cs_jint(const struct json_value *obj, const char *key,
                    int64_t *out, bool optional)
{
    const struct json_value *v = json_get(obj, key);
    if (!v || v->type == JSON_NULL) {
        *out = 0;
        return optional;
    }
    if (v->type != JSON_INT) return false;
    *out = json_get_int(v);
    return true;
}

/* Optional "driver" is attribution metadata, never a line verdict: absent,
 * null, non-string, control-character, or oversized values sanitize to an
 * empty field (long names truncate) so legacy lines without a driver still
 * ingest and a corrupt one never drops a landed slice. */
static void cs_fill_driver(const struct json_value *obj,
                           struct zcl_contrib_stat_event *e)
{
    const struct json_value *v = json_get(obj, "driver");
    const char *s;
    size_t i = 0;
    e->driver[0] = '\0';
    if (!v || v->type != JSON_STR) return;
    s = json_get_str(v);
    if (!s) return;
    for (; s[i]; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c == 0x7f) return;
    }
    for (i = 0; s[i] && i + 1 < sizeof e->driver; i++) e->driver[i] = s[i];
    e->driver[i] = '\0';
}

static bool cs_fill_ids(const struct json_value *obj,
                        struct zcl_contrib_stat_event *e)
{
    if (!cs_jhex(obj, "contributor_key", e->contributor_key, 64)) return false;
    if (!cs_jstr_opt(obj, "handle", e->handle, sizeof e->handle)) return false;
    if (!cs_jstr_req(obj, "card_id", e->card_id, sizeof e->card_id)) return false;
    if (!cs_jstr_req(obj, "area", e->area, sizeof e->area)) return false;
    if (!cs_jhex(obj, "landed_commit", e->landed_commit, 40)) return false;
    cs_fill_driver(obj, e);
    return true;
}

static bool cs_fill_counts(const struct json_value *obj,
                           struct zcl_contrib_stat_event *e)
{
    int64_t attempt = 0;
    if (!cs_jint(obj, "landed_at", &e->landed_at, false)) return false;
    if (!cs_jint(obj, "attempt", &attempt, false)) return false;
    if (!cs_jint(obj, "turnaround_s", &e->turnaround_s, false)) return false;
    if (!cs_jint(obj, "assertions_added", &e->assertions_added, false)) return false;
    if (!cs_jint(obj, "defects_resolved", &e->defects_resolved, false)) return false;
    if (!cs_jint(obj, "commons_repros", &e->commons_repros, false)) return false;
    if (!cs_jint(obj, "warnings_delta", &e->warnings_delta, true)) return false;
    if (attempt < 1 || attempt > 5) return false;
    e->attempt = (int)attempt;
    return true;
}

static int cs_one_json(struct zcl_contrib_stats_ledger *ledger, const char *line)
{
    struct json_value v;
    struct zcl_contrib_stat_event e;
    const char *schema;
    const char *status;
    int code = 2;
    json_init(&v);
    if (!json_read(&v, line, strlen(line)) || v.type != JSON_OBJ) {
        json_free(&v);
        return 2;
    }
    schema = json_get_str(json_get(&v, "schema"));
    status = json_get_str(json_get(&v, "status"));
    if (!schema || strcmp(schema, ZCL_CONTRIB_VERDICT_SCHEMA) != 0 || !status)
        code = 2;
    else if (strcmp(status, "landed") != 0)
        code = 4;
    else {
        memset(&e, 0, sizeof e);
        if (!cs_fill_ids(&v, &e) || !cs_fill_counts(&v, &e)) code = 2;
        else code = cs_add(ledger, &e);
    }
    json_free(&v);
    return code;
}

static char *cs_line(const char *text, size_t len, size_t *at,
                     char *buf, size_t cap, bool *too_long)
{
    size_t i = *at;
    size_t span;
    size_t copy;
    const char *nl;
    *too_long = false;
    if (i >= len || cap == 0) return NULL;
    nl = memchr(text + i, '\n', len - i);
    span = nl ? (size_t)(nl - (text + i)) : len - i;
    copy = span;
    if (copy + 1 > cap || memchr(text + i, '\0', span) != NULL) {
        *too_long = true;
        if (copy + 1 > cap) copy = cap - 1;
    }
    if (copy > 0) memcpy(buf, text + i, copy);
    buf[copy] = '\0';
    *at = nl ? (size_t)(nl - text) + 1 : len;
    return buf;
}

static char *cs_trim(char *s)
{
    char *end;
    while (*s == ' ' || *s == '\t' || *s == '\r') s++;
    end = s + strlen(s);
    while (end > s && (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\r'))
        *--end = '\0';
    return s;
}
bool zcl_contrib_stats_ingest_jsonl(struct zcl_contrib_stats_ledger *ledger,
                                    const char *text, size_t len)
{
    char buf[8192];
    size_t at = 0;
    if (!ledger || (!text && len > 0)) return false;
    if (!text || len == 0) return true;
    while (at < len) {
        bool too_long = false;
        char *line = cs_line(text, len, &at, buf, sizeof buf, &too_long);
        if (!line) break;
        if (too_long) {
            ledger->skipped_invalid++;
            continue;
        }
        line = cs_trim(line);
        if (!line[0]) continue;
        cs_note(ledger, cs_one_json(ledger, line));
    }
    return true;
}

static int cs_field_id(const char *key)
{
    if (strcmp(key, "COMMIT") == 0) return 1;
    if (strcmp(key, "TIME") == 0) return 2;
    if (strcmp(key, "Z23-Contrib-Key") == 0) return 3;
    if (strcmp(key, "Z23-Handle") == 0) return 4;
    if (strcmp(key, "Z23-Card") == 0) return 5;
    if (strcmp(key, "Z23-Area") == 0) return 6;
    return 0;
}

static int cs_field_num(const char *key)
{
    if (strcmp(key, "Z23-Attempt") == 0) return 7;
    if (strcmp(key, "Z23-Turnaround-S") == 0) return 8;
    if (strcmp(key, "Z23-Assertions") == 0) return 9;
    if (strcmp(key, "Z23-Defects") == 0) return 10;
    if (strcmp(key, "Z23-Repros") == 0) return 11;
    return 0;
}

static void cs_rtrim(char *s)
{
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t' || s[n - 1] == '\r'))
        s[--n] = '\0';
}

static void cs_set_text(struct cs_block *b, int id, const char *val)
{
    char *dst = NULL;
    size_t n = 0;
    unsigned bit = 0;
    if (id == 1) { dst = b->e.landed_commit; n = 40; bit = CS_F_COMMIT; }
    else if (id == 3) { dst = b->e.contributor_key; n = 64; bit = CS_F_KEY; }
    else if (id == 4) { dst = b->e.handle; n = 32; bit = CS_F_HANDLE; }
    else if (id == 5) { dst = b->e.card_id; n = 64; bit = CS_F_CARD; }
    else if (id == 6) { dst = b->e.area; n = 23; bit = CS_F_AREA; }
    if (!dst) return;
    if (id == 1 || id == 3) {
        if (!cs_hex_copy(dst, n, val)) b->bad = true;
        else b->have |= bit;
        return;
    }
    if (!val[0] || strlen(val) > n) { b->bad = true; return; }
    memcpy(dst, val, strlen(val) + 1);
    b->have |= bit;
}

static void cs_set_num(struct cs_block *b, int id, const char *val)
{
    int64_t v = 0;
    if (id == 2) {
        if (!cs_i64(val, &v, false)) b->bad = true;
        else { b->e.landed_at = v; b->have |= CS_F_TIME; }
        return;
    }
    if (id == 7) {
        if (!cs_i64(val, &v, false) || v < 1 || v > 5) b->bad = true;
        else { b->e.attempt = (int)v; b->have |= CS_F_ATTEMPT; }
        return;
    }
    if (!cs_i64(val, &v, false)) { b->bad = true; return; }
    if (id == 8) { b->e.turnaround_s = v; b->have |= CS_F_TURN; }
    else if (id == 9) { b->e.assertions_added = v; b->have |= CS_F_ASSERT; }
    else if (id == 10) { b->e.defects_resolved = v; b->have |= CS_F_DEFECT; }
    else if (id == 11) { b->e.commons_repros = v; b->have |= CS_F_REPRO; }
    else b->bad = true;
}

static int cs_split_kv(char *line, struct cs_kv *kv)
{
    char *sep;
    size_t klen;
    memset(kv, 0, sizeof *kv);
    if (!line[0]) return 0;
    if (strncmp(line, "COMMIT ", 7) == 0) {
        memcpy(kv->key, "COMMIT", 7);
        kv->val = line + 7;
        return 1;
    }
    if (strncmp(line, "TIME ", 5) == 0) {
        memcpy(kv->key, "TIME", 5);
        kv->val = line + 5;
        return 1;
    }
    sep = strchr(line, ':');
    if (!sep) return 2;
    klen = (size_t)(sep - line);
    if (klen == 0 || klen >= sizeof kv->key) return 3;
    memcpy(kv->key, line, klen);
    kv->key[klen] = '\0';
    kv->val = sep + 1;
    while (*kv->val == ' ') kv->val++;
    return 1;
}

static void cs_apply_line(struct cs_block *b, char *line)
{
    struct cs_kv kv;
    int kind = cs_split_kv(line, &kv);
    int id;
    if (kind == 0) return;
    b->any = true;
    if (kind == 2) return;
    if (kind != 1 || !kv.val) { b->bad = true; return; }
    cs_rtrim(kv.val);
    id = cs_field_id(kv.key);
    if (!id) id = cs_field_num(kv.key);
    if (!id) return;
    if (id == 2 || id > 6) cs_set_num(b, id, kv.val);
    else cs_set_text(b, id, kv.val);
}

static void cs_flush(struct zcl_contrib_stats_ledger *ledger, struct cs_block *b)
{
    int code;
    if (!b->any) {
        memset(b, 0, sizeof *b);
        return;
    }
    if (b->bad || (b->have & CS_NEED) != CS_NEED) code = 2;
    else code = cs_add(ledger, &b->e);
    cs_note(ledger, code);
    memset(b, 0, sizeof *b);
}

bool zcl_contrib_stats_ingest_git_trailers(struct zcl_contrib_stats_ledger *ledger,
                                           const char *text, size_t len)
{
    char buf[1024];
    struct cs_block block;
    size_t at = 0;
    memset(&block, 0, sizeof block);
    if (!ledger || (!text && len > 0)) return false;
    if (!text || len == 0) return true;
    while (at < len) {
        bool too_long = false;
        char *line = cs_line(text, len, &at, buf, sizeof buf, &too_long);
        if (!line) break;
        if (too_long) {
            block.bad = true;
            block.any = true;
            continue;
        }
        line = cs_trim(line);
        if (strcmp(line, "---") == 0) {
            cs_flush(ledger, &block);
            continue;
        }
        cs_apply_line(&block, line);
    }
    cs_flush(ledger, &block);
    return true;
}
