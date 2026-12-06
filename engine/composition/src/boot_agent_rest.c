/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Agent REST discovery, command execution and response rendering. */

#include "config/boot_agent_rest.h"
#include "config/command_catalog.h"
#include "controllers/rpc_client.h"
#include "rpc/protocol.h"
#include "util/safe_alloc.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#define API "/api/v1"
#define COMMANDS API "/commands"
#define OPENAPI API "/openapi.json"
#define OPENAPI_LIMIT (256u * 1024u)

static const struct {
    const char *path, *get, *post, *parameter;
} routes[] = {
    {API, "Discover the REST API", NULL, NULL},
    {API "/status", "Read compact node status", NULL, NULL},
    {API "/work", "List public work cards", NULL, NULL},
    {API "/work/{id}", "Read a public work card", NULL, "id"},
    {API "/wiki", "List or search wiki pages", NULL, NULL},
    {API "/wiki/{slug}", "Read a wiki page", NULL, "slug"},
    {OPENAPI, "Get the OpenAPI document", NULL, NULL},
    {API "/board/posts", "List board posts", "Create a board post", NULL},
    {API "/board/posts/{id_or_prefix}", "Read a board post", NULL, "id_or_prefix"},
    {API "/board/status", "Read board status", NULL, NULL},
    {API "/contrib/status", "Read contributor status", NULL, NULL},
    {API "/contrib/agree", NULL, "Sign a contributor agreement", NULL},
    {API "/contrib/submit", NULL, "Submit a contribution", NULL},
    {COMMANDS, "List READY commands", NULL, NULL},
    {COMMANDS "/{path}", "Describe a command", "Run a command", "path"},
};

static const char *rest_reason(int status)
{
    switch (status) {
    case 200: return "OK";
    case 201: return "Created";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 409: return "Conflict";
    case 413: return "Payload Too Large";
    case 415: return "Unsupported Media Type";
    case 503: return "Service Unavailable";
    default: return "Internal Server Error";
    }
}

static bool rest_fail(struct rpc_http_rest_response *resp)
{
    resp->status_code = 500;
    resp->status_text = rest_reason(500);
    return true; /* The transport supplies an allocation-free error body. */
}

bool boot_agent_rest_json(struct rpc_http_rest_response *resp, int status,
                          const struct json_value *value)
{
    resp->status_code = status;
    resp->status_text = rest_reason(status);
    if (!rpc_http_test_serialize_response(value, &resp->body, &resp->body_len))
        return rest_fail(resp);
    return true;
}

bool boot_agent_rest_error(struct rpc_http_rest_response *resp, int status,
                           const char *code, const char *message)
{
    struct json_value error = {0}, out = {0};
    json_set_object(&error);
    json_set_object(&out);
    bool ok = json_push_kv_str(&error, "code", code) &&
              json_push_kv_str(&error, "message", message) &&
              (status != 401 || json_push_kv_str(&error, "hint",
                  "Use curl --unix-socket <datadir>/api.sock http://localhost/api/v1/... for zero-cookie local access")) &&
              json_push_kv_bool(&out, "ok", false) &&
              json_push_kv(&out, "error", &error);
    if (ok)
        boot_agent_rest_json(resp, status, &out);
    json_free(&error);
    json_free(&out);
    return ok ? true : rest_fail(resp);
}

bool boot_agent_rest_auth_required(struct rpc_http_rest_response *resp)
{
    return boot_agent_rest_error(resp, 401, "AUTH_REQUIRED",
        "Write and private routes require local AF_UNIX api.sock or Basic auth");
}

bool boot_agent_rest_body(const struct rpc_http_rest_request *req,
                          struct json_value *out)
{
    if (!req->body_len) {
        json_set_object(out);
        return true;
    }
    return !memchr(req->body, '\0', req->body_len) &&
           json_read(out, req->body, req->body_len) && out->type == JSON_OBJ;
}

static char *rest_rpc(const char *method, const char *params_json, void *user_ctx)
{
    const struct rpc_table *table = user_ctx;
    struct json_value params = {0}, result = {0};
    const char *text = params_json && *params_json ? params_json : "[]";
    if (!json_read(&params, text, strlen(text))) {
        json_rpc_error_full(&result, RPC_INVALID_PARAMS, "Invalid parameters", method);
    } else if (table) {
        /* The socket client unwraps both the result and the RPC error object. */
        (void)rpc_table_execute(table, method, &params, &result);
    } else {
        json_rpc_error_full(&result, RPC_INTERNAL_ERROR, "RPC table unavailable", method);
    }
    char *out = NULL;
    size_t len = 0;
    (void)rpc_http_test_serialize_response(&result, &out, &len);
    rpc_http_retire_response_copies(method, &result, NULL, NULL, 0);
    json_free(&params);
    json_free(&result);
    return out;
}

static int rest_command_status(enum zcl_command_exit status)
{
    switch (status) {
    case ZCL_COMMAND_EXIT_OK: return 200;
    case ZCL_COMMAND_EXIT_FAILED:
    case ZCL_COMMAND_EXIT_INVALID: return 400;
    case ZCL_COMMAND_EXIT_DENIED: return 403;
    case ZCL_COMMAND_EXIT_BLOCKED: return 409;
    case ZCL_COMMAND_EXIT_TRANSIENT: return 503;
    default: return 500;
    }
}

/* These CLI handlers select mainnet process-wide, even on a running node. */
static bool rest_needs_separate_process(const char *path)
{
    return strncmp(path, "ops.telemetry.sync.", sizeof("ops.telemetry.sync.") - 1) == 0 ||
           strcmp(path, "ops.telemetry.watch") == 0 ||
           strcmp(path, "core.sync.frontier.offline") == 0 ||
           strcmp(path, "zcode.contributor.show") == 0 ||
           strcmp(path, "zcode.package.resolve") == 0;
}

bool boot_agent_rest_run(const struct rpc_http_rest_request *req,
                         struct rpc_http_rest_response *resp, const char *path,
                         const struct json_value *input)
{
    const struct zcl_command_registry *catalog = zcl_command_catalog();
    bool alias = false;
    const struct zcl_command_spec *spec = zcl_command_registry_find(catalog, path, &alias);
    if (!spec)
        return boot_agent_rest_error(resp, 404, "NOT_FOUND", "Command not found");
    if (spec->mode == ZCL_COMMAND_MODE_BRANCH)
        return boot_agent_rest_error(resp, 405, "METHOD_NOT_ALLOWED", "Only command leaves can run");
    if (spec->risk == ZCL_COMMAND_RISK_WALLET ||
        (spec->traits & ZCL_COMMAND_TRAIT_SECRET_OUTPUT))
        return boot_agent_rest_error(resp, 403, "CUSTODY_DENIED",
                                     "This command requires the native custody interface");
    if (rest_needs_separate_process(spec->path))
        return boot_agent_rest_error(resp, 409, "SEPARATE_PROCESS_REQUIRED",
                                     "Run this command from a separate Z23 CLI process");
    const struct zcl_command_context context = {
        .registry = catalog,
        .operator_lane = "canonical",
        .authority_ceiling = ZCL_COMMAND_AUTH_OPERATOR,
        .granted_capabilities = ZCL_COMMAND_CAP_DEV_STATE_READ | ZCL_COMMAND_CAP_DEV_STATE_WRITE,
        .agent_session = NULL,
        .machine_output = true,
#ifdef ZCL_DEV_BUILD
        .dev_build = true,
#endif
    };
    const size_t cap = ZCL_COMMAND_LARGE_LIST_BUDGET + 1;
    char *out = zcl_malloc(cap, "rpc.rest.command");
    if (!out)
        return rest_fail(resp);
    enum zcl_command_exit exit_code = ZCL_COMMAND_EXIT_INTERNAL;
    node_rpc_client_set_thread_inprocess(rest_rpc, (void *)req->rpc_table);
    size_t len = zcl_command_registry_execute_json(catalog, spec, &context, input,
        alias, path, NULL, 0, 0, NULL, out, cap, &exit_code);
    node_rpc_client_set_thread_inprocess(NULL, NULL);
    if (!len || len >= cap) {
        free(out);
        return boot_agent_rest_error(resp, 500, "EXECUTE_FAILED",
                                     "Command produced no bounded result");
    }
    resp->body = out;
    resp->body_len = len;
    resp->status_code = rest_command_status(exit_code);
    resp->status_text = rest_reason(resp->status_code);
    return true;
}

static bool ready_leaf(const struct zcl_command_spec *spec)
{
    return spec->availability == ZCL_COMMAND_READY && spec->mode != ZCL_COMMAND_MODE_BRANCH;
}

static bool push_string(struct json_value *list, const char *text)
{
    struct json_value item = {0};
    json_set_str(&item, text);
    bool ok = item.type == JSON_STR && json_push_back(list, &item);
    json_free(&item);
    return ok;
}

static bool rest_endpoints(struct json_value *list)
{
    json_set_array(list);
    for (size_t i = 0; i < sizeof(routes) / sizeof(routes[0]); i++) {
        char endpoint[128];
        if (routes[i].get) {
            snprintf(endpoint, sizeof(endpoint), "GET %s", routes[i].path);
            if (!push_string(list, endpoint))
                return false;
        }
        if (routes[i].post) {
            snprintf(endpoint, sizeof(endpoint), "POST %s", routes[i].path);
            if (!push_string(list, endpoint))
                return false;
        }
    }
    return true;
}

static bool rest_index(const struct rpc_http_rest_request *req,
                       struct rpc_http_rest_response *resp)
{
    const struct zcl_command_registry *catalog = zcl_command_catalog();
    size_t count = 0;
    for (size_t i = 0; i < catalog->count; i++)
        if (ready_leaf(&catalog->commands[i]))
            count++;
    struct json_value out = {0}, endpoints = {0};
    json_set_object(&out);
    bool ok = rest_endpoints(&endpoints) &&
        json_push_kv_bool(&out, "ok", true) &&
        json_push_kv_str(&out, "api", "z23.agent_rest.v1") &&
        boot_agent_rest_access(req, &out) &&
        json_push_kv_str(&out, "openapi", OPENAPI) &&
        json_push_kv(&out, "endpoints", &endpoints) &&
        json_push_kv_int(&out, "commands_count", (int64_t)count);
    if (ok)
        boot_agent_rest_json(resp, 200, &out);
    json_free(&endpoints);
    json_free(&out);
    return ok ? true : rest_fail(resp);
}

static bool openapi_operation(struct json_value *item, const char *method,
                              const char *summary, bool created, bool raw)
{
    static const char response[] =
        "{\"description\":\"Successful response\",\"content\":"
        "{\"application/json\":{\"schema\":{\"type\":\"object\"}}}}";
    static const char request[] =
        "{\"content\":{\"application/json\":{\"schema\":{\"type\":\"object\"}}}}";
    static const char upload[] =
        "{\"content\":{\"application/json\":{\"schema\":{\"type\":\"object\"}},"
        "\"application/octet-stream\":{\"schema\":{\"type\":\"string\",\"format\":\"binary\"}}}}";
    struct json_value op = {0}, responses = {0}, schema = {0}, body = {0};
    json_set_object(&op);
    json_set_object(&responses);
    bool ok = json_read(&schema, response, sizeof(response) - 1) &&
        json_push_kv(&responses, created ? "201" : "200", &schema) &&
        json_push_kv_str(&op, "summary", summary) &&
        json_push_kv(&op, "responses", &responses);
    if (ok && strcmp(method, "post") == 0) {
        const char *definition = raw ? upload : request;
        ok = json_read(&body, definition, strlen(definition)) &&
             json_push_kv(&op, "requestBody", &body);
    }
    if (ok)
        ok = json_push_kv(item, method, &op);
    json_free(&body);
    json_free(&schema);
    json_free(&responses);
    json_free(&op);
    return ok;
}

static bool openapi_parameter(struct json_value *item, const char *param)
{
    char text[160];
    int len = snprintf(text, sizeof(text),
        "[{\"name\":\"%s\",\"in\":\"path\",\"required\":true,\"schema\":{\"type\":\"string\"}}]", param);
    struct json_value parameters = {0};
    bool ok = len > 0 && (size_t)len < sizeof(text) &&
        json_read(&parameters, text, (size_t)len) && json_push_kv(item, "parameters", &parameters);
    json_free(&parameters);
    return ok;
}

static bool openapi_paths(struct json_value *paths)
{
    json_set_object(paths);
    for (size_t i = 0; i < sizeof(routes) / sizeof(routes[0]); i++) {
        struct json_value item = {0};
        json_set_object(&item);
        bool ok = (!routes[i].get || openapi_operation(&item, "get", routes[i].get, false, false)) &&
            (!routes[i].post || openapi_operation(&item, "post", routes[i].post,
                strcmp(routes[i].path, API "/board/posts") == 0,
                strcmp(routes[i].path, API "/contrib/submit") == 0)) &&
            (!routes[i].parameter || openapi_parameter(&item, routes[i].parameter)) &&
            json_push_kv(paths, routes[i].path, &item);
        json_free(&item);
        if (!ok)
            return false;
    }
    return true;
}

static bool rest_openapi(struct rpc_http_rest_response *resp)
{
    static const char base[] =
        "{\"openapi\":\"3.1.0\",\"info\":{\"title\":\"Z23 Agent REST API\",\"version\":\"1.0.0\"},"
        "\"components\":{\"securitySchemes\":{\"basicAuth\":{\"type\":\"http\",\"scheme\":\"basic\"}}},"
        "\"security\":[{},{\"basicAuth\":[]}],"
        "\"x-z23-access\":["
        "\"curl --unix-socket ~/.zclassic-c23/api.sock http://localhost/api/v1\","
        "\"curl http://127.0.0.1:8023/api/v1 (use the running node's RPC port)\","
        "\"Legacy Basic auth on loopback TCP for private reads and writes\"]}";
    const struct zcl_command_registry *catalog = zcl_command_catalog();
    struct json_value out = {0}, paths = {0}, commands = {0};
    json_set_array(&commands);
    bool ok = json_read(&out, base, sizeof(base) - 1) && openapi_paths(&paths);
    for (size_t i = 0; ok && i < catalog->count; i++)
        if (ready_leaf(&catalog->commands[i]))
            ok = push_string(&commands, catalog->commands[i].path);
    ok = ok && json_push_kv(&out, "paths", &paths) &&
        json_push_kv(&out, "x-z23-commands", &commands) &&
        json_write(&out, NULL, 0) < OPENAPI_LIMIT;
    if (ok)
        boot_agent_rest_json(resp, 200, &out);
    json_free(&out);
    json_free(&paths);
    json_free(&commands);
    return ok ? true : rest_fail(resp);
}

static bool rest_command_item(struct json_value *list, const struct zcl_command_spec *spec)
{
    struct json_value item = {0};
    json_set_object(&item);
    bool ok = json_push_kv_str(&item, "path", spec->path) &&
        json_push_kv_str(&item, "summary", spec->summary) &&
        json_push_kv_str(&item, "risk", zcl_command_risk_name(spec->risk)) &&
        json_push_kv_str(&item, "effect", zcl_command_effect_name(spec->effect)) &&
        json_push_kv_str(&item, "confirmation", zcl_command_confirmation_name(spec->confirmation)) &&
        json_push_kv_str(&item, "input_keys", spec->input_keys) &&
        json_push_kv_str(&item, "example", spec->example) &&
        json_push_back(list, &item);
    json_free(&item);
    return ok;
}

static bool command_limit(const struct json_value *query, size_t *limit)
{
    const struct json_value *value = json_get(query, "limit");
    if (!value)
        return true;
    const char *text = json_get_str(value);
    char *end;
    errno = 0;
    long long count = strtoll(text, &end, 10);
    if (!*text || *end || errno == ERANGE || count < 1)
        return false;
    if ((unsigned long long)count < *limit)
        *limit = (size_t)count;
    return true;
}

static bool command_selection(const struct json_value *query, struct json_value *items,
                              size_t limit)
{
    const struct zcl_command_registry *catalog = zcl_command_catalog();
    const char *prefix = json_get_str(json_get(query, "prefix"));
    const char *q = json_get_str(json_get(query, "q"));
    size_t prefix_len = strlen(prefix);
    json_set_array(items);
    for (size_t i = 0; i < catalog->count && json_size(items) < limit; i++) {
        const struct zcl_command_spec *s = &catalog->commands[i];
        if (ready_leaf(s) && strncmp(s->path, prefix, prefix_len) == 0 &&
            (strstr(s->path, q) || strstr(s->summary, q)) && !rest_command_item(items, s))
            return false;
    }
    return true;
}

static bool rest_commands(const struct rpc_http_rest_request *req,
                          struct rpc_http_rest_response *resp)
{
    struct json_value out = {0}, list = {0}, query = {0};
    size_t limit = zcl_command_catalog()->count;
    bool valid = boot_agent_rest_query(req->query, &query) && command_limit(&query, &limit);
    json_set_object(&out);
    bool ok = valid && command_selection(&query, &list, limit) &&
        json_push_kv_bool(&out, "ok", true) && json_push_kv(&out, "commands", &list);
    if (ok)
        boot_agent_rest_json(resp, 200, &out);
    json_free(&query);
    json_free(&list);
    json_free(&out);
    if (!valid)
        return boot_agent_rest_error(resp, 400, "BAD_QUERY", "Use valid query fields and a positive limit");
    return ok ? true : rest_fail(resp);
}

static bool rest_describe(const struct zcl_command_spec *spec, struct rpc_http_rest_response *resp)
{
    char text[ZCL_COMMAND_SPEC_BUDGET + 1];
    size_t len = zcl_command_registry_describe_json(zcl_command_catalog(), spec->path,
                                                    text, sizeof(text));
    struct json_value out = {0}, command = {0};
    json_set_object(&out);
    bool ok = len && len < sizeof(text) && json_read(&command, text, len) &&
        json_push_kv_bool(&out, "ok", true) && json_push_kv(&out, "command", &command);
    if (ok)
        boot_agent_rest_json(resp, 200, &out);
    json_free(&command);
    json_free(&out);
    return ok ? true : rest_fail(resp);
}

static bool rest_command(const struct rpc_http_rest_request *req,
                         struct rpc_http_rest_response *resp, const char *path)
{
    const struct zcl_command_spec *spec = zcl_command_registry_find(zcl_command_catalog(), path, NULL);
    if (!spec)
        return boot_agent_rest_error(resp, 404, "NOT_FOUND", "Command not found");
    if (strcmp(req->method, "GET") == 0)
        return rest_describe(spec, resp);

    struct json_value input = {0};
    bool ok = boot_agent_rest_body(req, &input)
        ? boot_agent_rest_run(req, resp, path, &input)
        : boot_agent_rest_error(resp, 400, "BAD_JSON", "The request body must be a JSON object");
    json_free(&input);
    return ok;
}

static bool rest_discovery(const struct rpc_http_rest_request *req,
                           struct rpc_http_rest_response *resp)
{
    const char *path = req->path;
    bool get = strcmp(req->method, "GET") == 0;
    if (get && (strcmp(path, API) == 0 || strcmp(path, API "/") == 0))
        return rest_index(req, resp);
    if (get && strcmp(path, OPENAPI) == 0)
        return rest_openapi(resp);
    if (get && strcmp(path, COMMANDS) == 0)
        return rest_commands(req, resp);
    if (strcmp(path, API) == 0 || strcmp(path, API "/") == 0 ||
        strcmp(path, OPENAPI) == 0 || strcmp(path, COMMANDS) == 0)
        return boot_agent_rest_error(resp, 405, "METHOD_NOT_ALLOWED", "Use GET for this route");
    return false;
}

bool boot_agent_rest_handle(const struct rpc_http_rest_request *req,
                            struct rpc_http_rest_response *resp, void *user_ctx)
{
    (void)user_ctx;
    const char *path = req->path;
    if (strcmp(req->method, "POST") == 0 && !(req->caps & RPC_REST_CAP_COMMONS_WRITE))
        return boot_agent_rest_auth_required(resp);
    if (strcmp(path, API "/contrib/status") == 0 && !(req->caps & RPC_REST_CAP_OPERATOR_READ))
        return boot_agent_rest_auth_required(resp);
    if (strncmp(path, COMMANDS "/", sizeof(COMMANDS)) == 0)
        return rest_command(req, resp, path + sizeof(COMMANDS));
    if (strcmp(path, API "/contrib/status") == 0 ||
        strcmp(path, API "/contrib/agree") == 0 ||
        strcmp(path, API "/contrib/submit") == 0)
        return boot_agent_rest_contrib(req, resp);
    if (strncmp(path, API "/board/", sizeof(API "/board/") - 1) == 0)
        return boot_agent_rest_board(req, resp);
    return boot_agent_rest_ux(req, resp) || rest_discovery(req, resp);
}
