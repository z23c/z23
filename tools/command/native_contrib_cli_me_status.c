/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: hydrate contrib me from the autopilot live status.json.
 * Rank, tier, landed commits, and the 24h counters stay with the caller. */
#include "native_contrib_cli_priv.h"
#include "native_contrib_stats.h"

#include "json/json.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>

static int live_open(const char *dir, char *path, size_t cap)
{
    int kind;
    if (!ccl_join(path, cap, dir, "status.json")) return 2;
    kind = ccl_kind(path);
    if (kind == CCL_KIND_ABSENT) return 0;
    if (kind != CCL_KIND_FILE) return 2;
    return 1;
}

static int live_read(struct zcl_command_reply *reply, const char *path,
                     struct json_value *doc)
{
    char *text = NULL;
    size_t n = 0;
    if (!ccl_slurp(reply, path, &text, &n)) return 0;
    if (!json_read(doc, text, n) || doc->type != JSON_OBJ) return 0;
    return 1;
}

static void live_copy(char *dst, size_t cap, const struct json_value *doc,
                      const char *key)
{
    const struct json_value *v = json_get(doc, key);
    const char *s;
    if (!v || v->type != JSON_STR || cap == 0) return;
    s = json_get_str(v);
    size_t i;
    if (!s || !s[0]) return;
    for (i = 0; s[i]; i++) {
        unsigned char ch = (unsigned char)s[i];
        if (ch < 0x20 || ch == 0x7f) return;
    }
    snprintf(dst, cap, "%s", s);
}

static int64_t live_nonneg(const struct json_value *doc, const char *key,
                           int64_t cur)
{
    const struct json_value *v = json_get(doc, key);
    int64_t n;
    if (!v || v->type != JSON_INT) return cur;
    n = json_get_int(v);
    if (n < 0) return 0;
    return n;
}

static void live_state(struct zcl_contrib_live_status *st,
                       const struct json_value *doc, int paused)
{
    const struct json_value *v;
    const char *s;
    int i;
    if (paused) {
        st->state = ZCL_CFSM_PAUSED;
        return;
    }
    v = json_get(doc, "state");
    if (!v || v->type != JSON_STR) return;
    s = json_get_str(v);
    for (i = 0; i < (int)ZCL_CFSM_COUNT; i++) {
        enum zcl_contrib_fsm_state fsm = (enum zcl_contrib_fsm_state)i;
        if (strcmp(s, zcl_contrib_fsm_name(fsm)) == 0) {
            st->state = fsm;
            return;
        }
    }
}

static void live_id(struct zcl_contrib_live_status *st,
                   const struct json_value *doc, int skip, int pubkey)
{
    const struct json_value *v;
    const char *s;
    const char *key = pubkey ? "pubkey" : "handle";
    if (skip) return;
    v = json_get(doc, key);
    if (!v || v->type != JSON_STR) return;
    s = json_get_str(v);
    if (pubkey) {
        if (!ccl_key64(s)) return;
        snprintf(st->pubkey, sizeof st->pubkey, "%s", s);
        return;
    }
    if (!zcl_contrib_stats_handle_ok(s)) return;
    snprintf(st->handle, sizeof st->handle, "%s", s);
}

static void live_fill(struct zcl_contrib_live_status *st,
                      const struct json_value *doc, int paused,
                      int have_key, int have_handle)
{
    int64_t fails;
    live_copy(st->driver, sizeof st->driver, doc, "driver");
    live_copy(st->compute_mode, sizeof st->compute_mode, doc, "compute_mode");
    live_copy(st->active_card_id, sizeof st->active_card_id, doc, "active_card_id");
    st->preflight_caught_total =
        live_nonneg(doc, "preflight_caught_total", st->preflight_caught_total);
    fails = live_nonneg(doc, "consecutive_local_fails", st->consecutive_local_fails);
    if (fails > INT_MAX) fails = INT_MAX;
    st->consecutive_local_fails = (int)fails;
    live_state(st, doc, paused);
    live_id(st, doc, have_key, 1);
    live_id(st, doc, have_handle, 0);
}

int ccl_me_live_apply(struct zcl_command_reply *reply, const char *dir,
                      struct zcl_contrib_live_status *st, int paused,
                      int have_key, int have_handle)
{
    char path[4096];
    struct json_value doc;
    int kind;
    if (!reply || !st) return 2;
    kind = live_open(dir, path, sizeof path);
    if (kind != 1) return kind;
    json_init(&doc);
    if (!live_read(reply, path, &doc)) {
        json_free(&doc);
        return 2;
    }
    live_fill(st, &doc, paused, have_key, have_handle);
    json_free(&doc);
    return 0;
}
