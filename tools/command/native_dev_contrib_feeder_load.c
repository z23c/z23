/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: parse a backlog catalog and a board snapshot into feeder scratch. */
#include "command/native_dev_contrib_feeder_parse.h"
#include "command/native_dev_intake_contrib.h"

#include "base/hex.h"

#include <limits.h>
#include <string.h>

static const char *const k_card_keys[] = {
    "card_id", "area", "difficulty", "est_tokens", "owned_paths",
    "test_group", "focus_ranges", "summary", "offload_ok",
    "lease_ttl_s", "priority"
};
static const char *const k_backlog_keys[] = { "schema", "cards" };
static const char *const k_stamp_keys[] = {
    "card_id", "area", "difficulty", "est_tokens", "owned_paths",
    "test_group", "focus_ranges", "summary", "offload_ok", "lease_ttl_s"
};

static bool feed_commit(const char *s, char *dst)
{
    uint8_t raw[20];
    if (!s || strlen(s) != 40) return false;
    if (!zcl_hex_decode_lower(s, raw, 20)) return false;
    memcpy(dst, s, 41);
    return true;
}

static bool feed_span(int v, int zero_default, int lo, int hi, int *out)
{
    if (v == 0) {
        *out = zero_default;
        return true;
    }
    if (v < lo || v > hi) return false;
    *out = v;
    return true;
}

static bool feed_expires(int64_t now, int ttl, int64_t *out)
{
    if (now < 0 || ttl < 0) return false;
    if (now > INT64_MAX - (int64_t)ttl) return false;
    *out = now + (int64_t)ttl;
    return *out >= 1;
}

static bool feed_pin_add(struct feed_mem *m, const char *tok, size_t n)
{
    char buf[65];
    uint8_t raw[32];
    int i;
    if (n != 64 || m->npins >= FEED_PINS_MAX) return false;
    memcpy(buf, tok, 64);
    buf[64] = '\0';
    if (!zcl_hex_decode_lower(buf, raw, 32)) return false;
    for (i = 0; i < m->npins; i++)
        if (strcmp(m->pins[i], buf) == 0) return false;
    memcpy(m->pins[m->npins], buf, 65);
    m->npins++;
    return true;
}

static bool feed_pins(struct feed_mem *m, const char *pinned)
{
    const char *p;
    if (!pinned || !pinned[0]) return true;
    p = pinned;
    while (*p) {
        size_t n = 0;
        while (p[n] && p[n] != ',') n++;
        if (!feed_pin_add(m, p, n)) return false;
        p += n;
        if (*p == ',') {
            p++;
            if (!*p) return false;
        }
    }
    return m->npins > 0;
}

static bool feed_args(const struct zcl_dev_contrib_feeder_in *req,
                      struct zcl_dev_contrib_feeder_out *out,
                      struct feed_mem *m)
{
    int ttl = 0;
    int target = 0;
    if (!feed_commit(req->base_commit, out->base_commit))
        return feed_fail(out, "bad_commit");
    if (!feed_span(req->ttl_s, ZCL_DEV_CONTRIB_FEEDER_TTL_DEFAULT, 300, 604800, &ttl))
        return feed_fail(out, "bad_ttl");
    if (!feed_span(req->target_open, ZCL_DEV_CONTRIB_FEEDER_TARGET_DEFAULT, 1, 32, &target))
        return feed_fail(out, "bad_target");
    if (!feed_expires(req->now, ttl, &m->expires)) return feed_fail(out, "bad_now");
    out->now = req->now;
    out->target_open = target;
    if (!feed_area_name(req->area, &m->area_filter)) return feed_fail(out, "bad_area");
    if (!feed_pins(m, req->pinned)) return feed_fail(out, "bad_pins");
    return true;
}

static bool feed_dotdot(const char *s)
{
    size_t i;
    for (i = 0; s[i] != '\0'; i++)
        if (s[i] == '.' && s[i + 1] == '.') return true;
    return false;
}

static bool feed_restricted_path(const char *path)
{
    if (!path || path[0] == '\0') return true;
    if (path[0] == '/' || path[0] == '\\') return true;
    if (feed_dotdot(path)) return true;
    return zcl_dev_intake_contrib_restricted(path);
}

static bool feed_paths_restricted(const struct json_value *card)
{
    const struct json_value *arr = json_get(card, "owned_paths");
    size_t i;
    if (!arr || arr->type != JSON_ARR) return false;
    for (i = 0; i < arr->num_children; i++) {
        const struct json_value *c = &arr->children[i];
        if (!c || c->type != JSON_STR || !c->val.s) continue;
        if (feed_restricted_path(c->val.s)) return true;
    }
    return false;
}

static void feed_take_id(const struct json_value *card, char *dst)
{
    const struct json_value *v = json_get(card, "card_id");
    size_t n;
    dst[0] = '\0';
    if (!v || v->type != JSON_STR || !v->val.s) return;
    n = strlen(v->val.s);
    if (n == 0 || n > ZCL_CONTRIB_ID_MAX) return;
    memcpy(dst, v->val.s, n + 1);
}

static bool feed_dup_id(const struct feed_mem *m, const char *id)
{
    int i;
    if (!id || !id[0]) return false;
    for (i = 0; i < m->ncards; i++)
        if (m->cards[i].card_id[0] && strcmp(m->cards[i].card_id, id) == 0)
            return true;
    return false;
}

static bool feed_priority(const struct json_value *card, int *pri)
{
    const struct json_value *v = json_get(card, "priority");
    *pri = 100;
    if (!v) return true;
    if (v->type != JSON_INT) return false;
    if (v->val.i < INT_MIN || v->val.i > INT_MAX) return false;
    *pri = (int)v->val.i;
    return true;
}

static bool feed_stamp(struct json_value *dst, const struct json_value *card,
                       const char *commit, int64_t expires)
{
    size_t i;
    json_set_object(dst);
    for (i = 0; i < sizeof k_stamp_keys / sizeof k_stamp_keys[0]; i++) {
        const struct json_value *v = json_get(card, k_stamp_keys[i]);
        if (!v || !json_push_kv(dst, k_stamp_keys[i], v)) return false;
    }
    if (!json_push_kv_str(dst, "base_commit", commit)) return false;
    if (!json_push_kv_int(dst, "max_attempts", 3)) return false;
    if (!json_push_kv_str(dst, "reserved_for", "")) return false;
    return json_push_kv_int(dst, "expires_at", expires);
}

static int feed_verify(struct feed_mem *m, struct json_value *job,
                       struct zcl_contrib_job *parsed)
{
    struct json_value again;
    struct json_value round;
    char err[40];
    size_t n;
    int rc = 1;
    json_init(&again);
    json_init(&round);
    if (!zcl_contrib_job_parse(job, parsed, err, sizeof err)) goto done;
    if (!zcl_contrib_job_to_json(parsed, &again)) goto done;
    n = json_write(&again, m->verify, sizeof m->verify);
    if (n == 0 || n >= sizeof m->verify) {
        rc = 2;
        goto done;
    }
    if (!json_read(&round, m->verify, n)) goto done;
    if (!zcl_contrib_job_parse(&round, parsed, err, sizeof err)) goto done;
    rc = 0;
done:
    json_free(&again);
    json_free(&round);
    return rc;
}

static bool feed_mark(struct feed_card *c, int klass, int *ncards)
{
    c->klass = klass;
    *ncards += 1;
    return true;
}

static bool feed_one_card(struct feed_mem *m, const struct json_value *card,
                          const struct zcl_dev_contrib_feeder_out *out)
{
    struct feed_card *c;
    struct json_value job;
    int pr = 100;
    int rc;
    if (m->ncards >= FEED_CARDS_MAX) return false;
    c = &m->cards[m->ncards];
    memset(c, 0, sizeof *c);
    feed_take_id(card, c->card_id);
    if (feed_paths_restricted(card)) return feed_mark(c, FEED_RESTRICTED, &m->ncards);
    if (!feed_keys_exact(card, k_card_keys, sizeof k_card_keys / sizeof k_card_keys[0]) ||
        !feed_priority(card, &pr) || feed_dup_id(m, c->card_id))
        return feed_mark(c, FEED_INVALID, &m->ncards);
    json_init(&job);
    if (!feed_stamp(&job, card, out->base_commit, m->expires)) {
        json_free(&job);
        return feed_mark(c, FEED_INVALID, &m->ncards);
    }
    rc = feed_verify(m, &job, &c->job);
    json_free(&job);
    if (rc == 2) return false;
    if (rc != 0) return feed_mark(c, FEED_INVALID, &m->ncards);
    c->priority = pr;
    memcpy(c->card_id, c->job.card_id, sizeof c->card_id);
    c->klass = FEED_POOL;
    if (m->area_filter >= 0 && (int)c->job.area != m->area_filter)
        c->klass = FEED_FILTER;
    m->ncards++;
    return true;
}

static bool feed_schema_is(const struct json_value *obj, const char *name)
{
    const struct json_value *schema = json_get(obj, "schema");
    if (!schema || schema->type != JSON_STR || !schema->val.s) return false;
    return strcmp(schema->val.s, name) == 0;
}

static bool feed_load_backlog(struct feed_mem *m,
                              const struct zcl_dev_contrib_feeder_in *req,
                              struct zcl_dev_contrib_feeder_out *out)
{
    const struct json_value *cards;
    size_t i;
    if (!req->backlog || req->backlog_len == 0) return feed_fail(out, "bad_backlog");
    if (memchr(req->backlog, '\0', req->backlog_len))
        return feed_fail(out, "embedded_nul");
    if (!feed_parse(m, req->backlog, req->backlog_len))
        return feed_fail(out, "bad_backlog");
    if (!feed_keys_exact(&m->doc, k_backlog_keys, 2))
        return feed_fail(out, "bad_backlog");
    if (!feed_schema_is(&m->doc, "zcl.contrib_backlog.v1"))
        return feed_fail(out, "bad_backlog");
    cards = json_get(&m->doc, "cards");
    if (!cards || cards->type != JSON_ARR) return feed_fail(out, "bad_backlog");
    if (cards->num_children > FEED_CARDS_MAX)
        return feed_fail(out, "backlog_too_many");
    for (i = 0; i < cards->num_children; i++)
        if (!feed_one_card(m, &cards->children[i], out))
            return feed_fail(out, "no_memory");
    return true;
}

bool zcl_dev_contrib_feeder_load(struct feed_mem *m,
                                 const struct zcl_dev_contrib_feeder_in *req,
                                 struct zcl_dev_contrib_feeder_out *out)
{
    if (!feed_args(req, out, m)) return false;
    if (!feed_load_backlog(m, req, out)) return false;
    return zcl_dev_contrib_feeder_load_board(m, req, out);
}
