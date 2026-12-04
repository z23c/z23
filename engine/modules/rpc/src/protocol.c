/* Copyright (c) 2010 Satoshi Nakamoto
 * Copyright (c) 2009-2014 The Bitcoin Core developers
 * Copyright 2026 Rhett Creighton - Apache License 2.0
 * Distributed under the MIT software license, see the accompanying
 * file COPYING or http://www.opensource.org/licenses/mit-license.php. */

#include "rpc/protocol.h"
#include <stdio.h>
#include <string.h>

size_t json_rpc_request(const char *method,
                        const struct json_value *params,
                        const struct json_value *id,
                        char *out, size_t out_size)
{
    if (!out || out_size == 0) return 0;
    out[0] = '\0';
    if (!method || !params || !id || out_size < 3) return 0;
    /* Borrow only for serialization: no copies, allocations or ownership transfer. */
    char *keys[] = { "method", "params", "id" };
    struct json_value values[] = {
        { .type = JSON_STR, .val.s = (char *)method }, *params, *id
    };
    const struct json_value req = {
        .type = JSON_OBJ, .keys = keys, .children = values, .num_children = 3
    };
    size_t n = json_write(&req, out, out_size - 1);
    if (n >= out_size - 1) {
        out[0] = '\0';
        return 0;
    }
    out[n] = '\n';
    out[n + 1] = '\0';
    return n + 1;
}

void json_rpc_error(struct json_value *out, int code, const char *message)
{
    json_init(out);
    json_set_object(out);
    json_push_kv_int(out, "code", code);
    json_push_kv_str(out, "message", message);
}

void json_rpc_error_full(struct json_value *out, int code,
                         const char *message, const char *method)
{
    json_init(out);
    json_set_object(out);
    json_push_kv_int(out, "code", code);
    json_push_kv_str(out, "message", message);
    if (method)
        json_push_kv_str(out, "method", method);
}

size_t json_rpc_error_response(char *buf, size_t buflen, int code,
                               const char *message, const char *method,
                               const char *id_json)
{
    if (!buf || buflen == 0) return 0;
    buf[0] = '\0';
    const char *raw_id = id_json ? id_json : "null";
    size_t id_len = strlen(raw_id);
    if (!json_valid(raw_id, id_len)) return 0;
    char *error_keys[] = { "code", "message", "method" };
    struct json_value error_values[] = {
        { .type = JSON_INT, .val.i = code },
        { .type = JSON_STR, .val.s = (char *)(message ? message : "") },
        { .type = JSON_STR, .val.s = (char *)method }
    };
    char *keys[] = { "result", "error" };
    struct json_value values[] = {
        { .type = JSON_NULL },
        { .type = JSON_OBJ, .keys = error_keys, .children = error_values,
          .num_children = method ? 3 : 2 }
    };
    const struct json_value response = {
        .type = JSON_OBJ, .keys = keys, .children = values, .num_children = 2
    };
    size_t n = json_write(&response, buf, buflen);
    /* Replace the final brace with the validated raw id and closing brace.
     * Subtract only after checking; retain room for the final NUL. */
    if (n >= buflen || buflen - n <= 6 || id_len >= buflen - n - 6) {
        buf[0] = '\0';
        return 0;
    }
    memcpy(buf + n - 1, ",\"id\":", 6);
    memcpy(buf + n + 5, raw_id, id_len);
    n += 5 + id_len;
    buf[n++] = '}';
    buf[n] = '\0';
    return n;
}

