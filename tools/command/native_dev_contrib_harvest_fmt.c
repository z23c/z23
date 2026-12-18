/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: emit zcl.contrib_backlog.v1 JSON for harvested cards. */
#include "command/native_dev_contrib_harvest.h"

#include "json/json.h"

#include <string.h>

static bool hv_obj_ids(struct json_value *o, const struct zcl_harvest_card *c)
{
    bool ok = true;
    const char *key = zcl_harvest_signal_key(c->signal);
    ok = ok && json_push_kv_str(o, "card_id", c->card_id);
    ok = ok && json_push_kv_str(o, "fingerprint", c->fingerprint);
    ok = ok && json_push_kv_str(o, "area", c->area);
    ok = ok && json_push_kv_str(o, "difficulty", c->difficulty);
    ok = ok && json_push_kv_str(o, "signal", key ? key : "");
    ok = ok && json_push_kv_str(o, "symbol", c->symbol);
    ok = ok && json_push_kv_str(o, "owned_path", c->owned_path);
    ok = ok && json_push_kv_str(o, "focus_range", c->focus_range);
    ok = ok && json_push_kv_str(o, "summary", c->summary);
    ok = ok && json_push_kv_str(o, "test_group", c->test_group);
    return ok;
}

static bool hv_obj_nums(struct json_value *o, const struct zcl_harvest_card *c)
{
    bool ok = true;
    ok = ok && json_push_kv_int(o, "est_tokens", c->est_tokens);
    ok = ok && json_push_kv_int(o, "priority", c->priority);
    ok = ok && json_push_kv_bool(o, "offload_ok", c->offload_ok);
    ok = ok && json_push_kv_int(o, "metric_value", c->metric_value);
    return ok;
}

static bool hv_arr_one(struct json_value *o, const char *key, const char *item)
{
    struct json_value arr;
    struct json_value s;
    bool ok;
    json_init(&arr);
    json_init(&s);
    json_set_array(&arr);
    json_set_str(&s, item ? item : "");
    ok = json_push_back(&arr, &s);
    if (ok) ok = json_push_kv(o, key, &arr);
    json_free(&s);
    json_free(&arr);
    return ok;
}

static bool hv_one(struct json_value *arr, const struct zcl_harvest_card *c)
{
    struct json_value o;
    bool ok;
    json_init(&o);
    json_set_object(&o);
    ok = hv_obj_ids(&o, c);
    if (ok) ok = hv_obj_nums(&o, c);
    if (ok) ok = hv_arr_one(&o, "owned_paths", c->owned_path);
    if (ok) ok = hv_arr_one(&o, "focus_ranges", c->focus_range);
    if (ok) ok = json_push_back(arr, &o);
    json_free(&o);
    return ok;
}

static bool hv_cards(struct json_value *root, const struct zcl_harvest_card *c,
                     size_t n)
{
    struct json_value arr;
    size_t i;
    bool ok = true;
    json_init(&arr);
    json_set_array(&arr);
    for (i = 0; i < n && ok; i++) ok = hv_one(&arr, &c[i]);
    if (ok) ok = json_push_kv(root, "cards", &arr);
    json_free(&arr);
    return ok;
}

bool zcl_harvest_format_backlog_json(const struct zcl_harvest_card *cards,
                                     size_t n, char *out, size_t cap)
{
    struct json_value root;
    size_t wrote;
    if (!out || cap == 0) return false;
    out[0] = '\0';
    if (n && !cards) return false;
    json_init(&root);
    json_set_object(&root);
    if (!json_push_kv_str(&root, "schema", "zcl.contrib_backlog.v1")) goto fail;
    if (!hv_cards(&root, cards, n)) goto fail;
    wrote = json_write(&root, out, cap);
    json_free(&root);
    if (wrote == 0 || wrote >= cap) {
        out[0] = '\0';
        return false;
    }
    return true;
fail:
    json_free(&root);
    out[0] = '\0';
    return false;
}
