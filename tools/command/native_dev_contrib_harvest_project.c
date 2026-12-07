/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: project rich scanner cards onto the feeder's backlog card keys.
 * Shared by dev.fleet.contrib.harvest and dev.fleet.contrib.feed so both
 * commands stamp identical lease_ttl_s bytes. */
#include "command/native_dev_contrib_harvest.h"

#include "json/json.h"

#include <string.h>

enum { HV_LEASE_S = 1800 };

static const char *const k_keep[] = {
    "card_id", "area", "difficulty", "est_tokens", "owned_paths",
    "test_group", "focus_ranges", "summary", "offload_ok", "priority"
};

static int hv_copy_key(struct json_value *dst, const struct json_value *src,
                       const char *key)
{
    const struct json_value *v = json_get(src, key);
    if (!v) return 0;
    if (!json_push_kv(dst, key, v)) return 0;
    return 1;
}

static int hv_project_one(struct json_value *arr, const struct json_value *card)
{
    struct json_value obj;
    size_t i;
    int ok = 1;
    json_init(&obj);
    json_set_object(&obj);
    for (i = 0; i < sizeof k_keep / sizeof k_keep[0] && ok; i++) {
        if (!hv_copy_key(&obj, card, k_keep[i])) ok = 0;
    }
    if (ok && !json_push_kv_int(&obj, "lease_ttl_s", HV_LEASE_S)) ok = 0;
    if (ok && !json_push_back(arr, &obj)) ok = 0;
    json_free(&obj);
    return ok;
}

static int hv_project_cards(struct json_value *dst, const struct json_value *src)
{
    const struct json_value *cards = json_get(src, "cards");
    struct json_value arr;
    size_t i;
    int ok = 1;
    if (!cards || cards->type != JSON_ARR) return 0;
    json_init(&arr);
    json_set_array(&arr);
    for (i = 0; i < cards->num_children && ok; i++) {
        if (!hv_project_one(&arr, &cards->children[i])) ok = 0;
    }
    if (ok && !json_push_kv_str(dst, "schema", "zcl.contrib_backlog.v1")) ok = 0;
    if (ok && !json_push_kv(dst, "cards", &arr)) ok = 0;
    json_free(&arr);
    return ok;
}

bool zcl_harvest_project_backlog(const char *rich, char *text, size_t cap,
                                 struct json_value *backlog)
{
    struct json_value src;
    struct json_value out;
    size_t wrote;
    bool ok;
    if (!rich || !text || cap == 0) return false;
    json_init(&src);
    if (!json_read(&src, rich, strlen(rich))) {
        json_free(&src);
        return false;
    }
    json_init(&out);
    json_set_object(&out);
    ok = hv_project_cards(&out, &src);
    json_free(&src);
    if (!ok) {
        json_free(&out);
        return false;
    }
    wrote = json_write(&out, text, cap);
    if (wrote == 0 || wrote >= cap) {
        json_free(&out);
        return false;
    }
    if (backlog) *backlog = out;
    else json_free(&out);
    return true;
}
