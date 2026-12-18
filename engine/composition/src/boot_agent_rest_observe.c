/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Public read-only mempool and peer summaries for Agent REST. */
#include "config/boot_agent_rest.h"

#include <string.h>

static const char rest_observe_detail[] =
    "Chain status unavailable. Retry after node warmup.";

static bool rest_hidden_key(const char *key)
{
    return strncmp(key, "addr", 4) == 0 ||
        strstr(key, "balance") != NULL || strstr(key, "seed") != NULL ||
        strstr(key, "phrase") != NULL || strstr(key, "private") != NULL ||
        strstr(key, "secret") != NULL || strstr(key, "wallet") != NULL;
}

static bool rest_reserved_key(const char *key)
{
    static const char *const names[] = {
        "ok", "serving", "phase", "progress_pct", "api_sock",
        "principal", "caps", "unix_socket", "message", "peers",
    };
    for (size_t i = 0; i < sizeof(names) / sizeof(*names); i++)
        if (strcmp(key, names[i]) == 0)
            return true;
    return false;
}

static bool rest_copy_safe(struct json_value *dst, const struct json_value *src,
                           bool envelope)
{
    if (!src || src->type != JSON_OBJ)
        return false;
    for (size_t i = 0; i < src->num_children; i++) {
        const char *key = src->keys ? src->keys[i] : NULL;
        if (!key || !key[0] || rest_hidden_key(key) ||
            (envelope && rest_reserved_key(key)))
            continue;
        if (!json_push_kv(dst, key, &src->children[i]))
            return false;
    }
    return true;
}

static bool rest_project_peers(struct json_value *dst, const struct json_value *rows)
{
    struct json_value list = {0};
    json_set_array(&list);
    bool ok = true;
    for (size_t i = 0; ok && i < rows->num_children; i++) {
        struct json_value item = {0};
        json_set_object(&item);
        ok = rows->children[i].type == JSON_OBJ &&
            rest_copy_safe(&item, &rows->children[i], false) &&
            json_push_back(&list, &item);
        json_free(&item);
    }
    ok = ok && json_push_kv(dst, "peers", &list);
    json_free(&list);
    return ok;
}

static bool rest_observe_base(const struct rpc_http_rest_request *req,
                              struct json_value *out, char *phase, bool ready)
{
    struct json_value chain = {0};
    bool ok = boot_agent_rest_access(req, out) &&
        boot_agent_rest_snapshot_status(out, phase, ready, false, &chain) &&
        json_push_kv_bool(out, "ok", ready) &&
        json_push_kv_str(out, "api_sock",
            req->unix_socket_path ? req->unix_socket_path : "");
    json_free(&chain);
    return ok;
}

static bool rest_observe_answer(const struct rpc_http_rest_request *req,
                                struct rpc_http_rest_response *resp,
                                const char *rpc_method, enum json_type type)
{
    struct json_value rpc = {0}, out = {0};
    char phase[256];
    bool warming = rpc_is_in_warmup(phase, sizeof(phase));
    bool ready = !warming &&
        boot_agent_rest_snapshot_rpc(req, rpc_method, &rpc, type);
    json_set_object(&out);
    bool ok = rest_observe_base(req, &out, warming ? phase : NULL, ready);
    if (ok && !ready)
        ok = json_push_kv_str(&out, "message", rest_observe_detail);
    else if (ok && type == JSON_OBJ)
        ok = rest_copy_safe(&out, &rpc, true);
    else if (ok)
        ok = rest_project_peers(&out, &rpc);
    bool answered = ok ? boot_agent_rest_json(resp, ready ? 200 : 503, &out)
        : boot_agent_rest_error(resp, 500, "OBSERVE_FAILED",
                                "Could not build node observation");
    json_free(&out);
    json_free(&rpc);
    return answered;
}

bool boot_agent_rest_observe(const struct rpc_http_rest_request *req,
                             struct rpc_http_rest_response *resp)
{
    bool mempool = strcmp(req->path, "/api/v1/mempool") == 0;
    bool peers = strcmp(req->path, "/api/v1/peers") == 0;
    if (!mempool && !peers)
        return false;
    if (strcmp(req->method, "GET") != 0)
        return boot_agent_rest_error(resp, 405, "METHOD_NOT_ALLOWED",
                                     "Use GET for this route");
    if (!(req->caps & RPC_REST_CAP_PUBLIC_READ))
        return boot_agent_rest_require_denied(req, resp, "public_read");
    return rest_observe_answer(req, resp,
        mempool ? "getmempoolinfo" : "getpeerinfo",
        mempool ? JSON_OBJ : JSON_ARR);
}
