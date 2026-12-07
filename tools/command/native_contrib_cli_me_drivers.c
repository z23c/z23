/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: per-driver rollup for zcl.contrib_me.v1 from a caller-owned spool. */
#include "native_contrib_cli_priv.h"

#include "json/json.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

enum { CCL_ME_DRIVER_CAP = 16, CCL_ME_DRIVER_NAME = 16 };

/* Outcome kinds from zcl_contrib_telemetry_outcome_kind. Kind 4 is split:
 * rejected counts as failed; yielded and yielded_tie count as yielded. */
enum {
    CCL_ME_KIND_SUCCESS = 1,
    CCL_ME_KIND_FAIL = 2,
    CCL_ME_KIND_HOLD = 4
};

struct ccl_me_drv {
    char name[CCL_ME_DRIVER_NAME];
    int64_t runs;
    int64_t succeeded;
    int64_t failed;
    int64_t yielded;
    int64_t tokens;
    int64_t elapsed_s;
};

static void drv_sat(int64_t *acc, int64_t v)
{
    if (!acc || v <= 0) return;
    if (*acc < 0) *acc = 0;
    if (v > INT64_MAX - *acc) *acc = INT64_MAX;
    else *acc += v;
}

static int drv_ok(const char *s)
{
    size_t i;
    int any = 0;
    if (!s) return 0;
    for (i = 0; i < CCL_ME_DRIVER_NAME; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == 0) return any;
        if (c < 0x20 || c == 0x7f) return 0;
        any = 1;
    }
    return 0;
}

static int drv_slot(const struct ccl_me_drv *rows, int n, const char *name)
{
    int i;
    for (i = 0; i < n; i++)
        if (strcmp(rows[i].name, name) == 0) return i;
    return -1;
}

static int drv_ensure(struct ccl_me_drv *rows, int *n, const char *name)
{
    int slot = drv_slot(rows, *n, name);
    if (slot >= 0) return slot;
    if (*n >= CCL_ME_DRIVER_CAP) return -1;
    memset(&rows[*n], 0, sizeof rows[*n]);
    snprintf(rows[*n].name, sizeof rows[*n].name, "%s", name);
    *n += 1;
    return *n - 1;
}

static void drv_class(struct ccl_me_drv *row, int kind, const char *outcome)
{
    if (kind == CCL_ME_KIND_SUCCESS) {
        drv_sat(&row->succeeded, 1);
        return;
    }
    if (kind == CCL_ME_KIND_FAIL) {
        drv_sat(&row->failed, 1);
        return;
    }
    if (kind != CCL_ME_KIND_HOLD || !outcome) return;
    if (strcmp(outcome, "rejected") == 0) {
        drv_sat(&row->failed, 1);
        return;
    }
    if (strcmp(outcome, "yielded") == 0 || strcmp(outcome, "yielded_tie") == 0)
        drv_sat(&row->yielded, 1);
}

static void drv_fold(struct ccl_me_drv *rows, int *n,
                     const struct zcl_contrib_telemetry_event *ev, size_t n_ev)
{
    size_t i;
    if (!ev) return;
    for (i = 0; i < n_ev; i++) {
        int slot;
        if (!drv_ok(ev[i].driver)) continue;
        slot = drv_ensure(rows, n, ev[i].driver);
        if (slot < 0) continue;
        drv_sat(&rows[slot].runs, 1);
        drv_class(&rows[slot], zcl_contrib_telemetry_outcome_kind(ev[i].outcome),
                  ev[i].outcome);
        drv_sat(&rows[slot].tokens, ev[i].tokens_used);
        drv_sat(&rows[slot].elapsed_s, ev[i].elapsed_s);
    }
}

static int drv_earlier(const struct ccl_me_drv *key, const struct ccl_me_drv *prev)
{
    int by_runs = key->runs != prev->runs;
    int by_wins = key->succeeded != prev->succeeded;
    if (by_runs) return key->runs > prev->runs;
    if (by_wins) return key->succeeded > prev->succeeded;
    return strcmp(key->name, prev->name) < 0;
}

static void drv_sort(struct ccl_me_drv *rows, int n)
{
    int i;
    for (i = 1; i < n; i++) {
        struct ccl_me_drv key = rows[i];
        int j = i;
        while (j > 0 && drv_earlier(&key, &rows[j - 1])) {
            rows[j] = rows[j - 1];
            j--;
        }
        rows[j] = key;
    }
}

static int drv_emit_one(struct json_value *arr, const struct ccl_me_drv *row)
{
    struct json_value obj;
    int ok;
    json_init(&obj);
    json_set_object(&obj);
    ok = json_push_kv_str(&obj, "driver", row->name) &&
         json_push_kv_int(&obj, "runs", row->runs) &&
         json_push_kv_int(&obj, "succeeded", row->succeeded) &&
         json_push_kv_int(&obj, "failed", row->failed) &&
         json_push_kv_int(&obj, "yielded", row->yielded) &&
         json_push_kv_int(&obj, "tokens", row->tokens) &&
         json_push_kv_int(&obj, "elapsed_s", row->elapsed_s) &&
         json_push_back(arr, &obj);
    json_free(&obj);
    return ok;
}

int ccl_me_emit_drivers(struct json_value *data,
                        const struct zcl_contrib_telemetry_event *ev, size_t n_ev)
{
    struct ccl_me_drv rows[CCL_ME_DRIVER_CAP];
    struct json_value arr;
    int n = 0;
    int i;
    int ok = 1;
    if (!data) return 0;
    drv_fold(rows, &n, ev, n_ev);
    drv_sort(rows, n);
    json_init(&arr);
    json_set_array(&arr);
    for (i = 0; i < n && ok; i++) ok = drv_emit_one(&arr, &rows[i]);
    if (ok) ok = json_push_kv(data, "drivers", &arr) ? 1 : 0;
    json_free(&arr);
    return ok;
}
