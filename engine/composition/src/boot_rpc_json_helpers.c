/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Shared JSON input and error adapters for the resident RPC
 * verbs in engine/composition/src: first-parameter object selection,
 * typed field reads, and the one refusal reply shape. */
#include "boot_rpc_json_helpers.h"

#include "base/hex.h"

#include <string.h>

const struct json_value *boot_rpc_input_obj(const struct json_value *params)
{
    const struct json_value *first =
        params && json_size(params) ? json_at(params, 0) : NULL;
    return first && first->type == JSON_OBJ ? first : NULL;
}

void boot_rpc_error(struct json_value *result, const char *code,
                    const char *message)
{
    json_set_object(result);
    json_push_kv_bool(result, "ok", false);
    json_push_kv_str(result, "code", code);
    json_push_kv_str(result, "message", message);
}

const char *boot_rpc_input_str(const struct json_value *in, const char *key)
{
    const struct json_value *value = in ? json_get(in, key) : NULL;
    return value && value->type == JSON_STR ? json_get_str(value) : NULL;
}

bool boot_rpc_input_hex32(const struct json_value *in, const char *key,
                          uint8_t out[32])
{
    const char *hex = boot_rpc_input_str(in, key);
    memset(out, 0, 32);
    return hex && strlen(hex) == 64 && zcl_hex_decode_lower(hex, out, 32);
}
