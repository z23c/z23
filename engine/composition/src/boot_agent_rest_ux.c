/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Compact Agent REST discovery and dedicated node, work and wiki reads. */
#include "config/boot_agent_rest.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#define STATUS "/api/v1/status"
#define WORK "/api/v1/work"
#define WIKI "/api/v1/wiki"

static const char *rest_principal_name(enum rpc_rest_principal principal)
{
    switch (principal) {
    case RPC_REST_PRINCIPAL_PEERCRED: return "peercred";
    case RPC_REST_PRINCIPAL_LEGACY_COOKIE: return "legacy_cookie";
    default: return "public";
    }
}

bool boot_agent_rest_access(const struct rpc_http_rest_request *req,
                            struct json_value *out)
{
    static const struct { uint64_t bit; const char *name; } caps[] = {
        {RPC_REST_CAP_PUBLIC_READ, "public_read"},
        {RPC_REST_CAP_OPERATOR_READ, "operator_read"},
        {RPC_REST_CAP_COMMONS_WRITE, "commons_write"},
        {RPC_REST_CAP_TX_INTENT, "tx_intent"},
    };
    struct json_value array = {0}, item = {0};
    json_set_array(&array);
    bool ok = true;
    for (size_t i = 0; ok && i < sizeof(caps) / sizeof(*caps); i++) {
        if (req->caps & caps[i].bit) {
            json_set_str(&item, caps[i].name);
            ok = item.type == JSON_STR && json_push_back(&array, &item);
        }
    }
    ok = ok && json_push_kv_str(out, "principal", rest_principal_name(req->principal)) &&
        json_push_kv(out, "caps", &array);
    if (ok && req->unix_socket_path && req->unix_socket_path[0])
        ok = json_push_kv_str(out, "unix_socket", req->unix_socket_path);
    json_free(&item);
    json_free(&array);
    return ok;
}

static bool rest_status(const struct rpc_http_rest_request *req,
                        struct rpc_http_rest_response *resp)
{
    static const char *const keys[] = {"chain", "blocks", "headers", "initialblockdownload"};
    struct json_value params = {0}, chain = {0}, out = {0};
    json_set_array(&params);
    json_set_object(&out);
    bool ready = req->rpc_table &&
        rpc_table_execute(req->rpc_table, "getblockchaininfo", &params, &chain) &&
        chain.type == JSON_OBJ;
    bool ok = boot_agent_rest_access(req, &out) &&
        json_push_kv_bool(&out, "ok", ready) &&
        json_push_kv_str(&out, "api_sock", req->unix_socket_path ? req->unix_socket_path : "");
    for (size_t i = 0; ready && ok && i < sizeof(keys) / sizeof(*keys); i++) {
        const struct json_value *value = json_get(&chain, keys[i]);
        if (value)
            ok = json_push_kv(&out, keys[i], value);
    }
    if (ok && !ready)
        ok = json_push_kv_str(&out, "message", "Chain status unavailable. Retry after node warmup.");
    bool answered = ok ? boot_agent_rest_json(resp, ready ? 200 : 503, &out)
        : boot_agent_rest_error(resp, 500, "STATUS_FAILED", "Could not build node status");
    json_free(&out);
    json_free(&chain);
    json_free(&params);
    return answered;
}

static bool rest_positive_limit(struct json_value *input, const struct json_value *limit)
{
    if (!limit)
        return true;
    const char *text = json_get_str(limit);
    if (!*text || text[strspn(text, "0123456789")])
        return false;
    errno = 0;
    long long n = strtoll(text, NULL, 10);
    return errno != ERANGE && n > 0 && json_push_kv_int(input, "limit", n);
}

static bool rest_work_list(const struct rpc_http_rest_request *req,
                           struct rpc_http_rest_response *resp,
                           const struct json_value *query)
{
    struct json_value input = {0};
    json_set_object(&input);
    const struct json_value *level = json_get(query, "level");
    bool ok = (!level || json_push_kv(&input, "level", level)) &&
        rest_positive_limit(&input, json_get(query, "limit"));
    bool answered = ok ? boot_agent_rest_run(req, resp, "work.list", &input)
        : boot_agent_rest_error(resp, 400, "BAD_QUERY", "Use a positive integer limit");
    json_free(&input);
    return answered;
}

static bool rest_run_detail(const struct rpc_http_rest_request *req,
                            struct rpc_http_rest_response *resp, const char *command,
                            const char *field, const char *value, const char *scope)
{
    if (!*value || strchr(value, '/'))
        return boot_agent_rest_error(resp, 400, "BAD_PATH", "Use one id or slug from the route index");
    struct json_value input = {0};
    json_set_object(&input);
    bool ok = json_push_kv_str(&input, field, value) &&
        (!scope || json_push_kv_str(&input, "scope", scope));
    bool answered = ok ? boot_agent_rest_run(req, resp, command, &input)
        : boot_agent_rest_error(resp, 500, "INPUT_FAILED", "Could not build command input");
    json_free(&input);
    return answered;
}

static bool rest_wiki(const struct rpc_http_rest_request *req,
                      struct rpc_http_rest_response *resp,
                      const struct json_value *query)
{
    const struct json_value *scope_value = json_get(query, "scope");
    const char *scope = scope_value ? json_get_str(scope_value) : "public";
    if (!(req->caps & RPC_REST_CAP_OPERATOR_READ) && strcmp(scope, "public") != 0)
        return boot_agent_rest_auth_required(resp);
    if (strcmp(req->path, WIKI) != 0)
        return rest_run_detail(req, resp, "fleet.wiki.read", "slug",
                               req->path + sizeof(WIKI), scope);
    const struct json_value *q = json_get(query, "q");
    const struct json_value *topic = json_get(query, "topic");
    struct json_value input = {0};
    json_set_object(&input);
    bool ok = json_push_kv_str(&input, "scope", scope) &&
        (!q || json_push_kv(&input, "q", q)) &&
        (!topic || json_push_kv(&input, "topic", topic));
    bool answered = ok ? boot_agent_rest_run(req, resp,
        q || topic ? "fleet.wiki.find" : "fleet.wiki.list", &input)
        : boot_agent_rest_error(resp, 500, "INPUT_FAILED", "Could not build wiki query");
    json_free(&input);
    return answered;
}

static bool rest_resource(const char *path, const char *base)
{
    size_t len = strlen(base);
    return strncmp(path, base, len) == 0 && (path[len] == '\0' || path[len] == '/');
}

bool boot_agent_rest_ux(const struct rpc_http_rest_request *req,
                        struct rpc_http_rest_response *resp)
{
    bool status = strcmp(req->path, STATUS) == 0;
    bool work = rest_resource(req->path, WORK);
    bool wiki = rest_resource(req->path, WIKI);
    if (!status && !work && !wiki)
        return false;
    if (strcmp(req->method, "GET") != 0)
        return boot_agent_rest_error(resp, 405, "METHOD_NOT_ALLOWED", "Use GET for this route");
    if (status)
        return rest_status(req, resp);
    if (work && strcmp(req->path, WORK) != 0)
        return rest_run_detail(req, resp, "work.show", "id",
                               req->path + sizeof(WORK), NULL);
    struct json_value query = {0};
    bool answered;
    if (!boot_agent_rest_query(req->query, &query))
        answered = boot_agent_rest_error(resp, 400, "BAD_QUERY", "Use percent-encoded name=value pairs");
    else if (work)
        answered = rest_work_list(req, resp, &query);
    else
        answered = rest_wiki(req, resp, &query);
    json_free(&query);
    return answered;
}
