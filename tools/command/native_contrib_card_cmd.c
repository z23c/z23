/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: fleet.contrib.card reads verdicts and renders a shareable card.
 * It creates nothing: an absent state directory stays absent. */
#include "native_contrib_cli_priv.h"
#include "native_contrib_card.h"
#include "native_contrib_stats.h"

#include <stdio.h>
#include <string.h>

enum { CC_TOP = 4, CC_BUCKET = 128, CC_CARD_MAX = 8192 };
struct cc_q {
    char state[4096];
    char verdicts[4096];
    char config[4096];
    char key[65];
    char handle[33];
    int has_state;
    int has_verdicts;
    int has_config;
    enum zcl_contrib_card_format fmt;
};
struct cc_bucket {
    char name[24];
    int landed;
    int extra;
    int used;
};
static int cc_fmt(const char *text, enum zcl_contrib_card_format *fmt)
{
    if (!text || strcmp(text, "ascii") == 0) {
        *fmt = ZCL_CCARD_ASCII;
        return 0;
    }
    if (strcmp(text, "markdown") == 0) {
        *fmt = ZCL_CCARD_MARKDOWN;
        return 0;
    }
    return 1;
}
static const char *cc_fmt_name(enum zcl_contrib_card_format fmt)
{
    if (fmt == ZCL_CCARD_MARKDOWN) return "markdown";
    return "ascii";
}
static int cc_idents(const char *key, const char *handle)
{
    if (key && !ccl_key64(key)) return 1;
    if (handle && !zcl_contrib_stats_handle_ok(handle)) return 1;
    return 0;
}
static int cc_file(const char *src, char *dst, size_t cap, int *flag)
{
    *flag = 0;
    if (!src) return 0;
    if (!ccl_store_path(dst, cap, src)) return 1;
    if (ccl_kind(dst) != CCL_KIND_FILE) return 2;
    *flag = 1;
    return 0;
}
static int cc_state(const char *src, char *dst, size_t cap, int *flag)
{
    int kind;
    *flag = 0;
    dst[0] = '\0';
    if (!src) return 0;
    if (!ccl_store_path(dst, cap, src)) return 1;
    kind = ccl_kind(dst);
    if (kind != CCL_KIND_ABSENT && kind != CCL_KIND_DIR) return 2;
    *flag = 1;
    return 0;
}
static int cc_take(const struct json_value *input, struct cc_q *q)
{
    const char *format = NULL, *state = NULL, *verd = NULL;
    const char *key = NULL, *handle = NULL, *cfg = NULL;
    int err;
    memset(q, 0, sizeof *q);
    if (!ccl_opt_str(input, "format", &format)) return 1;
    if (!ccl_opt_str(input, "state_dir", &state)) return 1;
    if (!ccl_opt_str(input, "verdicts_file", &verd)) return 1;
    if (!ccl_opt_str(input, "key", &key)) return 1;
    if (!ccl_opt_str(input, "handle", &handle)) return 1;
    if (!ccl_opt_str(input, "config", &cfg)) return 1;
    if (cc_fmt(format, &q->fmt)) return 1;
    err = cc_state(state, q->state, sizeof q->state, &q->has_state);
    if (err) return err;
    err = cc_file(verd, q->verdicts, sizeof q->verdicts, &q->has_verdicts);
    if (err) return err;
    err = cc_file(cfg, q->config, sizeof q->config, &q->has_config);
    if (err) return err;
    if (cc_idents(key, handle)) return 1;
    if (key) snprintf(q->key, sizeof q->key, "%s", key);
    if (handle) snprintf(q->handle, sizeof q->handle, "%s", handle);
    return 0;
}
static int cc_slurp_ok(struct zcl_command_reply *reply, const struct cc_q *q)
{
    char *text = NULL;
    size_t n = 0;
    if (!q->has_config) return 0;
    if (!ccl_slurp(reply, q->config, &text, &n)) return 2;
    return 0;
}
static int cc_load(struct zcl_command_reply *reply, const char *path,
                   struct zcl_contrib_stats_ledger **led)
{
    char *text = NULL;
    size_t n = 0;
    *led = zcl_reply_alloc(reply, sizeof **led, "contrib.card.ledger");
    if (!*led || !ccl_slurp(reply, path, &text, &n)) return 2;
    zcl_contrib_stats_ledger_reset(*led);
    if (!zcl_contrib_stats_ingest_jsonl(*led, text, n)) return 2;
    if (!zcl_contrib_stats_finalize(*led)) return 2;
    return 0;
}
static const struct zcl_contrib_stats_row *
cc_find(const struct zcl_contrib_stats_ledger *led, const char *key,
        const char *handle)
{
    int i;
    if (!led || (!key[0] && !handle[0])) return NULL;
    for (i = 0; i < led->row_count; i++) {
        const struct zcl_contrib_stats_row *row = &led->rows[i];
        if (key[0] && strcmp(row->contributor_key, key) != 0) continue;
        if (handle[0] && strcmp(row->handle, handle) != 0) continue;
        return row;
    }
    return NULL;
}
static int cc_extra(int64_t v)
{
    if (v <= 0) return 0;
    if (v > 1000000000) return 1000000000;
    return (int)v;
}
static void cc_bump(struct cc_bucket *b, int extra)
{
    if (b->landed < 1000000) b->landed++;
    if (extra > 0 && b->extra <= 1000000000 - extra) b->extra += extra;
}
static void cc_add_bucket(struct cc_bucket *b, int *n, const char *name,
                          int extra)
{
    int i;
    if (!name || name[0] == '\0') return;
    for (i = 0; i < *n; i++) {
        if (strcmp(b[i].name, name) != 0) continue;
        cc_bump(&b[i], extra);
        return;
    }
    if (*n >= CC_BUCKET) return;
    memset(&b[*n], 0, sizeof b[*n]);
    snprintf(b[*n].name, sizeof b[*n].name, "%s", name);
    b[*n].landed = 1;
    b[*n].extra = extra > 0 ? extra : 0;
    (*n)++;
}
static int cc_better(const struct cc_bucket *a, const struct cc_bucket *b)
{
    int d = a->landed - b->landed;
    if (!d) d = a->extra - b->extra;
    return d ? d > 0 : strcmp(a->name, b->name) < 0;
}
static int cc_best(const struct cc_bucket *b, int n)
{
    int i, best = -1;
    for (i = 0; i < n; i++) {
        if (b[i].used || b[i].name[0] == '\0') continue;
        if (best < 0 || cc_better(&b[i], &b[best])) best = i;
    }
    return best;
}
static int cc_pick(struct cc_bucket *b, int n, char *name, size_t cap,
                   int *landed, int *extra)
{
    int best = cc_best(b, n);
    if (best < 0) return 0;
    b[best].used = 1;
    snprintf(name, cap, "%s", b[best].name);
    *landed = b[best].landed;
    *extra = b[best].extra;
    return 1;
}
static void cc_areas(struct zcl_contrib_card_input *in,
                     const struct zcl_contrib_stats_ledger *led,
                     const char *key)
{
    struct cc_bucket b[CC_BUCKET];
    int n = 0, i;
    memset(b, 0, sizeof b);
    for (i = 0; i < led->event_count; i++) {
        const struct zcl_contrib_stat_event *e = &led->events[i];
        if (strcmp(e->contributor_key, key) != 0) continue;
        cc_add_bucket(b, &n, e->area, cc_extra(e->assertions_added));
    }
    for (i = 0; i < CC_TOP; i++) {
        int landed = 0, extra = 0;
        if (!cc_pick(b, n, in->areas[i].area, sizeof in->areas[i].area,
                     &landed, &extra))
            break;
        in->areas[i].landed = landed;
        in->areas[i].assertions = extra;
        in->area_count++;
    }
}
static void cc_insert(int64_t *v, int n)
{
    int i;
    for (i = 1; i < n; i++) {
        int64_t x = v[i];
        int j = i;
        while (j > 0 && v[j - 1] > x) {
            v[j] = v[j - 1];
            j--;
        }
        v[j] = x;
    }
}
static int64_t cc_median(int64_t *v, int n)
{
    int64_t a, b;
    if (n <= 0) return 0;
    cc_insert(v, n);
    if (n % 2) return v[n / 2];
    a = v[n / 2 - 1];
    b = v[n / 2];
    return a + (b - a) / 2;
}
static int64_t cc_driver_median(const struct zcl_contrib_stats_ledger *led,
                                const char *key, const char *driver)
{
    int64_t v[ZCL_CS_MAX_EVENTS];
    int n = 0, i;
    for (i = 0; i < led->event_count && n < ZCL_CS_MAX_EVENTS; i++) {
        const struct zcl_contrib_stat_event *e = &led->events[i];
        if (strcmp(e->contributor_key, key) != 0) continue;
        if (strcmp(e->driver, driver) != 0) continue;
        v[n++] = e->turnaround_s;
    }
    return cc_median(v, n);
}
static void cc_drivers(struct zcl_contrib_card_input *in,
                       const struct zcl_contrib_stats_ledger *led,
                       const char *key)
{
    struct cc_bucket b[CC_BUCKET];
    int n = 0, i;
    memset(b, 0, sizeof b);
    for (i = 0; i < led->event_count; i++) {
        const struct zcl_contrib_stat_event *e = &led->events[i];
        if (strcmp(e->contributor_key, key) != 0) continue;
        cc_add_bucket(b, &n, e->driver, 0);
    }
    for (i = 0; i < CC_TOP; i++) {
        int landed = 0, extra = 0;
        if (!cc_pick(b, n, in->drivers[i].driver, sizeof in->drivers[i].driver,
                     &landed, &extra))
            break;
        in->drivers[i].landed = landed;
        in->drivers[i].median_s = cc_driver_median(led, key, in->drivers[i].driver);
        in->driver_count++;
    }
}
static void cc_from_row(struct zcl_contrib_card_input *in,
                        const struct zcl_contrib_stats_row *row,
                        const struct zcl_contrib_stats_ledger *led)
{
    snprintf(in->pubkey_hex, sizeof in->pubkey_hex, "%s", row->contributor_key);
    snprintf(in->handle, sizeof in->handle, "%s", row->handle);
    in->tier = row->tier;
    in->landed_slices = row->landed_slices;
    in->first_try_pct = row->first_try_pct;
    in->assertions_added = row->assertions_added;
    in->defects_resolved = row->defects_resolved;
    in->commons_repros = row->commons_repros;
    cc_areas(in, led, row->contributor_key);
    cc_drivers(in, led, row->contributor_key);
}
static int cc_fill(struct zcl_command_reply *reply, const struct cc_q *q,
                   struct zcl_contrib_card_input *in, int *known)
{
    struct zcl_contrib_stats_ledger *led = NULL;
    const struct zcl_contrib_stats_row *row = NULL;
    *known = 0;
    memset(in, 0, sizeof *in);
    if (q->has_verdicts) {
        int err = cc_load(reply, q->verdicts, &led);
        if (err) return err;
        row = cc_find(led, q->key, q->handle);
    }
    if (q->key[0]) snprintf(in->pubkey_hex, sizeof in->pubkey_hex, "%s", q->key);
    if (q->handle[0]) snprintf(in->handle, sizeof in->handle, "%s", q->handle);
    if (!row) return 0;
    *known = 1;
    cc_from_row(in, row, led);
    return 0;
}
static int cc_emit(struct json_value *data, const struct zcl_contrib_card_input *in,
                   const char *fmt, int known, const char *card)
{
    return json_push_kv_str(data, "schema", "zcl.contrib_card.v1") &&
           json_push_kv_str(data, "format", fmt) &&
           json_push_kv_bool(data, "known", known != 0) &&
           json_push_kv_str(data, "pubkey", in->pubkey_hex) &&
           json_push_kv_str(data, "handle", in->handle) &&
           json_push_kv_int(data, "landed_slices", in->landed_slices) &&
           json_push_kv_str(data, "card", card);
}
static int cc_render(struct zcl_command_reply *reply,
                     const struct zcl_contrib_card_input *in,
                     enum zcl_contrib_card_format fmt, int known)
{
    char card[CC_CARD_MAX];
    size_t n = zcl_contrib_card_format(in, fmt, card, sizeof card);
    if (n == 0 || card[0] == '\0') return 3;
    if (!cc_emit(&reply->data, in, cc_fmt_name(fmt), known, card)) return 3;
    return 0;
}
static int cc_run(struct zcl_command_reply *reply, const struct json_value *input)
{
    struct cc_q q;
    struct zcl_contrib_card_input card_in;
    int known = 0, err;
    err = cc_take(input, &q);
    if (err) return err;
    err = cc_slurp_ok(reply, &q);
    if (err) return err;
    err = cc_fill(reply, &q, &card_in, &known);
    if (err) return err;
    return cc_render(reply, &card_in, q.fmt, known);
}
void zcl_native_handle_fleet_contrib_card(const struct zcl_command_request *request,
                                          struct zcl_command_reply *reply)
{
    int err;
    if (!request || !reply) return;
    reply->data_schema = "zcl.contrib_card.v1";
    err = cc_run(reply, request->input);
    if (err == 1) {
        ccl_fail(reply, "INVALID_INPUT",
                 "format must be ascii or markdown; a key must be 64 lowercase hex; paths refuse '..' and control characters.");
        return;
    }
    if (err)
        ccl_fail(reply, "CONTRIB_CARD_UNREADABLE",
                 err == 2 ? "Could not read verdicts, config, or the state directory. Symlinks are refused."
                          : "Could not build the volunteer impact card.");
}
