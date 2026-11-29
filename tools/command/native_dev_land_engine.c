/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: validate the bounded role, attempt and receipt fields offered
 * to dev.land.submit. The durable row stores a scalar for legacy readers. */
#include "native_dev_land_engine.h"
#include "base/hex.h"
#include <stdio.h>
#include <string.h>

static bool ref_hash(const struct json_value *v)
{
    uint8_t bytes[32];
    return v && v->type == JSON_STR && zcl_hex_decode_lower(json_get_str(v), bytes, sizeof(bytes));
}

static bool ref_role(const struct json_value *v)
{
    if (!v || v->type != JSON_STR) return false;
    const char *s = json_get_str(v);
    return !strcmp(s, "write") || !strcmp(s, "repair") || !strcmp(s, "review");
}

static bool ref_item(const struct json_value *row, const char **id)
{
    if (!row || row->type != JSON_OBJ || row->num_children != 4) return false;
    const struct json_value *attempt = json_get(row, "attempt_id");
    if (!ref_role(json_get(row, "role")) || !ref_hash(attempt)) return false;
    *id = json_get_str(attempt);
    const struct json_value *task = json_get(row, "task_sha3");
    const struct json_value *receipt = json_get(row, "receipt_sha3");
    if (!task || !receipt) return false;
    if (task->type == JSON_NULL) return receipt->type == JSON_NULL;
    return ref_hash(task) && ref_hash(receipt);
}

static bool ref_pack_array(const struct json_value *v, char out[DL_ENGINE_REFS_CAP])
{
    const char *ids[3];
    if (!v || v->type != JSON_ARR || !v->num_children || v->num_children > 3) return false;
    for (size_t i = 0; i < v->num_children; i++) {
        if (!ref_item(json_at(v, i), &ids[i])) return false;
        for (size_t j = 0; j < i; j++)
            if (!strcmp(ids[i], ids[j])) return false;
    }
    return json_write(v, out, DL_ENGINE_REFS_CAP) < DL_ENGINE_REFS_CAP;
}

bool dl_engine_refs_pack(const struct json_value *field, char out[DL_ENGINE_REFS_CAP])
{
    out[0] = 0;
    if (!field) return true;
    if (field->type != JSON_STR) return ref_pack_array(field, out);
    const char *s = json_get_str(field);
    size_t n = strlen(s);
    struct json_value v;
    json_init(&v);
    bool ok = n < DL_ENGINE_REFS_CAP && json_read(&v, s, n) && ref_pack_array(&v, out);
    json_free(&v);
    return ok;
}

bool dl_engine_refs_render(struct json_value *out, const char *packed)
{
    if (!*packed) return true;
    struct json_value v;
    json_init(&v);
    bool ok = json_read(&v, packed, strlen(packed)) && json_push_kv(out, "engine_attempts", &v);
    json_free(&v);
    return ok;
}

bool dl_engine_refs_member(const char *packed, char *out, size_t cap)
{
    out[0] = 0;
    if (!*packed) return true;
    struct json_value v;
    json_init(&v);
    char escaped[2 * DL_ENGINE_REFS_CAP + 2];
    json_set_str(&v, packed);
    bool ok = v.type == JSON_STR && v.val.s && !strcmp(v.val.s, packed) &&
              json_write(&v, escaped, sizeof(escaped)) < sizeof(escaped);
    json_free(&v);
    if (!ok) return false;
    int n = snprintf(out, cap, ",\"engine_attempts_json\":%s", escaped);
    return n > 0 && (size_t)n < cap;
}
