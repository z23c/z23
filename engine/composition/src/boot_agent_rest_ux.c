/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Compact Agent REST discovery and dedicated node, work and wiki reads. */
#include "config/boot_agent_rest.h"

#include "platform/time_compat.h"
#include "support/cleanse.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#define STATUS "/api/v1/status"
#define HEALTH "/api/v1/health"
#define WORK "/api/v1/work"
#define WIKI "/api/v1/wiki"
static const char rest_health_detail[] =
    "Chain status unavailable. Retry after node warmup.";

static const char *rest_principal_name(enum rpc_rest_principal principal)
{
    switch (principal) {
    case RPC_REST_PRINCIPAL_PEERCRED: return "peercred";
    case RPC_REST_PRINCIPAL_LEGACY_COOKIE: return "legacy_cookie";
    case RPC_REST_PRINCIPAL_ZCAP: return "zcap";
    default: return "public";
    }
}

static const struct { uint64_t bit; const char *name; } rest_caps[] = {
    {RPC_REST_CAP_PUBLIC_READ, "public_read"},
    {RPC_REST_CAP_OPERATOR_READ, "operator_read"},
    {RPC_REST_CAP_COMMONS_WRITE, "commons_write"},
    {RPC_REST_CAP_TX_INTENT, "tx_intent"},
};

static bool rest_caps_json(struct json_value *out, uint64_t caps)
{
    struct json_value array = {0}, item = {0};
    json_set_array(&array);
    bool ok = true;
    for (size_t i = 0; ok && i < sizeof(rest_caps) / sizeof(*rest_caps); i++) {
        if (caps & rest_caps[i].bit) {
            json_set_str(&item, rest_caps[i].name);
            ok = item.type == JSON_STR && json_push_back(&array, &item);
        }
    }
    ok = ok && json_push_kv(out, "caps", &array);
    json_free(&item);
    json_free(&array);
    return ok;
}

bool boot_agent_rest_access(const struct rpc_http_rest_request *req, struct json_value *out)
{
    bool ok = json_push_kv_str(out, "principal", rest_principal_name(req->principal)) &&
        rest_caps_json(out, req->caps);
    if (ok && req->unix_socket_path && req->unix_socket_path[0])
        ok = json_push_kv_str(out, "unix_socket", req->unix_socket_path);
    return ok;
}

static bool rest_status_chain(struct json_value *out, const struct json_value *chain)
{
    static const char *const keys[] = {"chain", "blocks", "headers", "initialblockdownload"};
    for (size_t i = 0; i < sizeof(keys) / sizeof(*keys); ++i) {
        const struct json_value *value = json_get(chain, keys[i]);
        if (value && !json_push_kv(out, keys[i], value))
            return false;
    }
    return true;
}

static bool rest_status(const struct rpc_http_rest_request *req,
                        struct rpc_http_rest_response *resp)
{
    struct json_value chain = {0}, out = {0};
    char phase[256];
    bool warming = rpc_is_in_warmup(phase, sizeof(phase));
    bool ready = !warming && boot_agent_rest_snapshot_rpc(req, "getblockchaininfo", &chain, JSON_OBJ);
    bool ibd = !ready || json_get_bool(json_get(&chain, "initialblockdownload"));
    json_set_object(&out);
    bool ok = boot_agent_rest_access(req, &out) &&
        boot_agent_rest_snapshot_status(&out, warming ? phase : NULL, ready, ibd, &chain) &&
        json_push_kv_bool(&out, "ok", ready) &&
        json_push_kv_str(&out, "api_sock", req->unix_socket_path ? req->unix_socket_path : "");
    ok = ok && (ready ? rest_status_chain(&out, &chain) :
        json_push_kv_str(&out, "message", "Chain status unavailable. Retry after node warmup."));
    bool answered = ok ? boot_agent_rest_json(resp, ready ? 200 : 503, &out)
        : boot_agent_rest_error(resp, 500, "STATUS_FAILED", "Could not build node status");
    json_free(&out);
    json_free(&chain);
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
    if (strcmp(scope, "public") != 0) {
        if (!(req->caps & RPC_REST_CAP_OPERATOR_READ))
            return boot_agent_rest_require_denied(req, resp, "operator_read");
    } else if (!(req->caps & RPC_REST_CAP_PUBLIC_READ)) {
        return boot_agent_rest_require_denied(req, resp, "public_read");
    }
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

static int64_t rest_health_count(const struct json_value *value)
{
    int64_t count = json_get_int(value);
    return count > 0 ? count : 0;
}

static bool rest_health_metrics(const struct rpc_http_rest_request *req,
                                const struct json_value *chain, struct json_value *out)
{
    struct json_value peers = {0};
    if (chain->type == JSON_OBJ)
        (void)boot_agent_rest_snapshot_rpc(req, "getconnectioncount", &peers, JSON_INT);
    bool ok = json_push_kv_int(out, "height", rest_health_count(json_get(chain, "blocks"))) &&
        json_push_kv_int(out, "headers", rest_health_count(json_get(chain, "headers"))) &&
        json_push_kv_int(out, "peers", rest_health_count(&peers)) &&
        json_push_kv_str(out, "network", json_get_str(json_get(chain, "chain")));
    json_free(&peers);
    return ok;
}

static bool rest_health_head(struct json_value *out, bool ok, bool ready, const char *phase)
{
    return json_push_kv_bool(out, "ok", ok) &&
        json_push_kv_bool(out, "ready", ready) &&
        json_push_kv_str(out, "phase", phase);
}

/* `phase` borrows `status` until the caller frees it. */
static const char *rest_health_phase(struct json_value *status, char *warmup,
                                     bool serving, bool ibd, const struct json_value *chain)
{
    json_set_object(status);
    if (!boot_agent_rest_snapshot_status(status, warmup, serving, ibd, chain))
        return NULL;
    return json_get_str(json_get(status, "phase"));
}

static bool rest_health_unavailable(struct rpc_http_rest_response *resp, const char *phase)
{
    struct json_value out = {0};
    json_set_object(&out);
    bool ok = rest_health_head(&out, false, false, phase) &&
        json_push_kv_str(&out, "detail", rest_health_detail);
    bool answered = ok ? boot_agent_rest_json(resp, 503, &out)
        : boot_agent_rest_error(resp, 500, "HEALTH_FAILED", "Could not build node health");
    json_free(&out);
    return answered;
}

static bool rest_health_serve(const struct rpc_http_rest_request *req,
                              struct rpc_http_rest_response *resp,
                              const struct json_value *chain, const char *phase, bool ready)
{
    struct json_value out = {0};
    json_set_object(&out);
    bool ok = rest_health_head(&out, true, ready, phase) &&
        rest_health_metrics(req, chain, &out);
    bool answered = ok ? boot_agent_rest_json(resp, 200, &out)
        : boot_agent_rest_error(resp, 500, "HEALTH_FAILED", "Could not build node health");
    json_free(&out);
    return answered;
}

static bool rest_health(const struct rpc_http_rest_request *req,
                        struct rpc_http_rest_response *resp)
{
    struct json_value chain = {0}, status = {0};
    char phase_buf[256];
    bool warming = rpc_is_in_warmup(phase_buf, sizeof(phase_buf));
    bool chain_ok = !warming &&
        boot_agent_rest_snapshot_rpc(req, "getblockchaininfo", &chain, JSON_OBJ);
    bool ibd = !chain_ok || json_get_bool(json_get(&chain, "initialblockdownload"));
    const char *phase = rest_health_phase(&status, warming ? phase_buf : NULL,
                                          chain_ok, ibd, &chain);
    bool answered;
    if (!phase)
        answered = boot_agent_rest_error(resp, 500, "HEALTH_FAILED", "Could not build node health");
    else if (!chain_ok)
        answered = rest_health_unavailable(resp, phase);
    else
        answered = rest_health_serve(req, resp, &chain, phase, !ibd);
    json_free(&status);
    json_free(&chain);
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
    bool health = strcmp(req->path, HEALTH) == 0;
    bool work = rest_resource(req->path, WORK);
    bool wiki = rest_resource(req->path, WIKI);
    if (!status && !health && !work && !wiki)
        return false;
    if (strcmp(req->method, "GET") != 0)
        return boot_agent_rest_error(resp, 405, "METHOD_NOT_ALLOWED", "Use GET for this route");
    if (!wiki && !(req->caps & RPC_REST_CAP_PUBLIC_READ))
        return boot_agent_rest_require_denied(req, resp, "public_read");
    if (health)
        return rest_health(req, resp);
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

static bool rest_cap_mask(const struct json_value *array, uint64_t *mask)
{
    if (array->type != JSON_ARR || json_size(array) > 3)
        return false;
    for (size_t i = 0; i < json_size(array); ++i) {
        const char *name = json_get_str(json_at(array, i));
        uint64_t bit = 0;
        for (size_t j = 0; j < sizeof(rest_caps) / sizeof(*rest_caps); ++j)
            if (strcmp(name, rest_caps[j].name) == 0)
                bit = rest_caps[j].bit;
        if (!(bit & RPC_REST_ZCAP_CAPS))
            return false;
        *mask |= bit;
    }
    return true;
}

static bool rest_cap_text(const struct json_value *value, char *out, size_t capacity)
{
    if (!value)
        return true;
    if (value->type != JSON_STR)
        return false;
    const char *text = json_get_str(value);
    size_t len = strnlen(text, capacity);
    if (len == capacity)
        return false;
    memcpy(out, text, len + 1);
    return true;
}

static int64_t rest_cap_expiry(const struct json_value *ttl, int64_t now)
{
    if (ttl && ttl->type != JSON_INT)
        return -1;
    int64_t seconds = ttl ? json_get_int(ttl) : 3600;
    if (seconds < 60)
        seconds = 60;
    if (seconds > 86400)
        seconds = 86400;
    return now >= 0 && now <= INT64_MAX - seconds ? now + seconds : -1;
}

static bool rest_cap_response(struct rpc_http_rest_response *resp, int status,
                              const char *token, const struct rpc_http_cap *cap)
{
    struct json_value out = {0}, secret = {0};
    json_set_object(&out);
    json_set_str(&secret, token);
    bool ok = secret.type == JSON_STR && json_push_kv_bool(&out, "ok", true) &&
        json_push_kv(&out, "token", &secret) && rest_caps_json(&out, cap->caps) &&
        json_push_kv_int(&out, "expires_at", cap->expires_at) &&
        json_push_kv_str(&out, "agent", cap->agent_id) &&
        json_push_kv_str(&out, "path_prefix", cap->path_prefix);
    bool answered = ok ? boot_agent_rest_json(resp, status, &out) :
        boot_agent_rest_error(resp, 500, "RESPONSE_FAILED", "Could not construct capability response");
    json_cleanse_strings(&out);
    json_free(&out);
    json_cleanse_strings(&secret);
    json_free(&secret);
    return answered;
}

static bool rest_cap_mint(struct rpc_http_rest_response *resp, const struct json_value *body)
{
    struct rpc_http_cap cap = {
        .expires_at = rest_cap_expiry(json_get(body, "ttl_s"), platform_time_wall_unix()),
    };
    const struct json_value *caps = json_get(body, "caps");
    if (!caps || !rest_cap_mask(caps, &cap.caps))
        return boot_agent_rest_error(resp, 400, "INVALID_CAP",
            "Use a caps array containing public_read, operator_read or commons_write");
    char token[RPC_HTTP_CAP_TOKEN_SIZE];
    bool ok = rest_cap_text(json_get(body, "agent"), cap.agent_id, sizeof(cap.agent_id)) &&
        rest_cap_text(json_get(body, "path_prefix"), cap.path_prefix, sizeof(cap.path_prefix)) &&
        rpc_http_cap_mint(&cap, token);
    bool answered = ok ? rest_cap_response(resp, 201, token, &cap) :
        boot_agent_rest_error(resp, 400, "INVALID_SCOPE", "Use an integer ttl_s and valid agent and path strings");
    memory_cleanse(token, sizeof(token));
    return answered;
}

static unsigned rest_cap_limits(const struct json_value *body, int64_t now,
                                const struct rpc_http_cap *cap, struct rpc_http_cap *limits)
{
    const struct json_value *caps = json_get(body, "caps");
    const struct json_value *ttl = json_get(body, "ttl_s");
    const struct json_value *agent = json_get(body, "agent");
    const struct json_value *path = json_get(body, "path_prefix");
    unsigned fields = 0;
    if (caps) {
        if (!rest_cap_mask(caps, &limits->caps))
            return 0;
        fields |= RPC_HTTP_CAP_MASK;
    }
    if (ttl) {
        int64_t exp = rest_cap_expiry(ttl, now);
        if (exp < 0)
            return 0;
        limits->expires_at = exp < cap->expires_at ? exp : cap->expires_at;
        fields |= RPC_HTTP_CAP_EXP;
    }
    if (!rest_cap_text(agent, limits->agent_id, sizeof(limits->agent_id)) ||
        !rest_cap_text(path, limits->path_prefix, sizeof(limits->path_prefix)))
        return 0;
    if (agent)
        fields |= RPC_HTTP_CAP_AGENT;
    if (path)
        fields |= RPC_HTTP_CAP_PATH;
    return fields;
}

static bool rest_cap_attenuate(const struct rpc_http_rest_request *req,
                                struct rpc_http_rest_response *resp, const struct json_value *body)
{
    const struct json_value *provided = json_get(body, "token");
    const char *source = provided ? json_get_str(provided) : req->bearer_token;
    int64_t now = platform_time_wall_unix();
    struct rpc_http_cap cap, limits = {0};
    if (!rpc_http_cap_verify(source, now, &cap))
        return boot_agent_rest_error(resp, 401, "UNAUTHORIZED", "Use a valid, unexpired capability token");
    unsigned fields = rest_cap_limits(body, now, &cap, &limits);
    char token[RPC_HTTP_CAP_TOKEN_SIZE];
    bool ok = fields && rpc_http_cap_attenuate(source, &limits, fields, token) &&
        rpc_http_cap_verify(token, now, &cap);
    bool answered = ok ? rest_cap_response(resp, 200, token, &cap) :
        boot_agent_rest_error(resp, 400, "INVALID_CAVEAT",
            "Supply narrower caps, ttl_s, path_prefix or agent within token size and caveat limits");
    memory_cleanse(token, sizeof(token));
    return answered;
}

bool boot_agent_rest_auth_route(const struct rpc_http_rest_request *req,
                                struct rpc_http_rest_response *resp)
{
    bool mint = strcmp(req->path, "/api/v1/auth/mint") == 0;
    if (!mint && strcmp(req->path, "/api/v1/auth/attenuate") != 0)
        return false;
    if (strcmp(req->method, "POST") != 0)
        return boot_agent_rest_error(resp, 405, "METHOD_NOT_ALLOWED", "Use POST for this route");
    if (mint && (req->principal != RPC_REST_PRINCIPAL_PEERCRED || !req->via_unix_socket))
        return boot_agent_rest_error(resp, 403, "PEERCRED_REQUIRED",
            "Mint through the node owner's local AF_UNIX api.sock");
    struct json_value body = {0};
    bool answered;
    if (!boot_agent_rest_body(req, &body))
        answered = boot_agent_rest_error(resp, 400, "BAD_JSON", "Use a JSON object");
    else
        answered = mint ? rest_cap_mint(resp, &body) : rest_cap_attenuate(req, resp, &body);
    json_cleanse_strings(&body);
    json_free(&body);
    return answered;
}
