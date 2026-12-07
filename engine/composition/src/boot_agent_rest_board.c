/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Agent REST board reads, prefix resolution and post creation. */
#include "config/boot_agent_rest.h"

#include "base/hex.h"
#include "controllers/web_form.h"
#include "json/json.h"
#include "rpc/protocol.h"
#include "rpc/server.h"
#include "session/fleet_board_proto.h"
#include "util/parse_num.h"

#include <string.h>

#define BOARD_POSTS_PATH "/api/v1/board/posts"
#define BOARD_STATUS_PATH "/api/v1/board/status"
#define BOARD_SCAN_LIMIT 200

static bool query_pair(const char *start, size_t len, struct json_value *out)
{
    char key[128], value[4096];
    const char *equals = memchr(start, '=', len);
    if (!equals || !web_form_url_decode(key, sizeof(key), start, equals - start) ||
        json_get(out, key))
        return false;
    size_t value_len = len - (size_t)(equals - start) - 1;
    value[0] = '\0';
    if (value_len && !web_form_url_decode(value, sizeof(value), equals + 1, value_len))
        return false;
    return json_push_kv_str(out, key, value);
}

bool boot_agent_rest_query(const char *query, struct json_value *out)
{
    json_set_object(out);
    while (query && *query) {
        size_t len = strcspn(query, "&");
        if (!query_pair(query, len, out))
            return false;
        query += len;
        if (*query)
            ++query;
    }
    return true;
}

/* All board operations go through the registered RPC readiness gates. */
static int board_rpc(const struct rpc_http_rest_request *req,
                     const struct json_value *input, struct json_value *result)
{
    struct json_value params;
    json_init(&params);
    json_set_array(&params);
    bool packed = json_push_back(&params, input);
    bool executed = packed && req->rpc_table &&
                    rpc_table_execute(req->rpc_table, "fleet_board", &params, result);
    json_free(&params);
    if (!executed)
        return json_get_int(json_get(result, "code")) == RPC_IN_WARMUP ? 503 : 500;
    if (json_get_bool(json_get(result, "ok")))
        return 200;
    const char *code = json_get_str(json_get(result, "code"));
    if (!strcmp(code, "NOT_FOUND"))
        return 404;
    if (!strcmp(code, "NODE_DB_UNAVAILABLE") || !strcmp(code, "BOARD_BUSY"))
        return 503;
    if (!strncmp(code, "BAD_", 4) || !strcmp(code, "MISSING_TEXT") ||
        !strcmp(code, "TEXT_TOO_LONG") || !strcmp(code, "CREATED_AT_EXPIRED") ||
        !strcmp(code, "BOARD_REFUSED"))
        return 400;
    return 500;
}

static bool board_error(struct rpc_http_rest_response *resp, int status,
                        const struct json_value *result)
{
    const char *code = json_get_str(json_get(result, "code"));
    const char *message = json_get_str(json_get(result, "message"));
    if (!*code)
        code = status == 503 ? "BOARD_UNAVAILABLE" : "BOARD_RPC_FAILED";
    if (!*message)
        message = "The board RPC could not complete this request";
    return boot_agent_rest_error(resp, status, code, message);
}

static bool board_reply(const struct rpc_http_rest_request *req,
                        struct rpc_http_rest_response *resp,
                        const struct json_value *input, int success)
{
    struct json_value result;
    json_init(&result);
    int status = board_rpc(req, input, &result);
    bool answered;
    if (status != 200)
        answered = board_error(resp, status, &result);
    else if (success == 201 && req->principal == RPC_REST_PRINCIPAL_ZCAP &&
             !json_push_kv_str(&result, "principal", "zcap"))
        answered = boot_agent_rest_error(resp, 500, "RESPONSE_FAILED", "Could not label board response");
    else
        answered = boot_agent_rest_json(resp, success, &result);
    json_free(&result);
    return answered;
}

static bool board_copy_fields(const struct json_value *source,
                              struct json_value *input,
                              const char *const *fields, size_t count,
                              enum json_type type)
{
    for (size_t i = 0; i < count; i++) {
        const struct json_value *v = json_get(source, fields[i]);
        if (v && (v->type != type || !json_push_kv(input, fields[i], v)))
            return false;
    }
    return true;
}

static bool board_view(const struct json_value *query, struct json_value *input)
{
    const struct json_value *scope_value = json_get(query, "scope");
    const char *scope = scope_value ? json_get_str(scope_value) : "public";
    const char *room = json_get_str(json_get(query, "room"));
    uint8_t parsed;
    if (strcmp(scope, "all") && !fleet_board_scope_from_name(scope, &parsed))
        return false;
    if (*room && !fleet_board_room_valid(room))
        return false;
    return json_push_kv_str(input, "scope", scope) &&
           (!*room || json_push_kv_str(input, "room", room));
}

static bool board_query_int(const struct json_value *query, const char *key,
                            struct json_value *input)
{
    const struct json_value *v = json_get(query, key);
    int64_t value;
    return !v || (zcl_parse_i64(json_get_str(v), &value) &&
                  json_push_kv_int(input, key, value));
}

static bool board_query_open(const struct json_value *query,
                             struct json_value *input)
{
    const struct json_value *v = json_get(query, "open");
    if (!v)
        return true;
    const char *open = json_get_str(v);
    if (!strcmp(open, "true") || !strcmp(open, "1"))
        return json_push_kv_bool(input, "open", true);
    if (!strcmp(open, "false") || !strcmp(open, "0"))
        return json_push_kv_bool(input, "open", false);
    return false;
}

static bool board_list_input(const struct json_value *query,
                             struct json_value *input)
{
    int64_t limit = 20;
    const struct json_value *v = json_get(query, "limit");
    if (v && !zcl_parse_i64(json_get_str(v), &limit))
        return false;
    if (limit < 1)
        limit = 1;
    if (limit > 100)
        limit = 100;
    static const char *const fields[] = {"kind", "host", "before_id"};
    return json_push_kv_str(input, "op", "list") &&
           json_push_kv_int(input, "limit", limit) &&
           json_push_kv_str(input, "exclude_room", "none") &&
           board_view(query, input) &&
           board_copy_fields(query, input, fields, sizeof(fields) / sizeof(*fields), JSON_STR) &&
           board_query_int(query, "since", input) &&
           board_query_int(query, "before_created_at", input) &&
           board_query_open(query, input);
}

static bool board_list(const struct rpc_http_rest_request *req,
                       struct rpc_http_rest_response *resp,
                       const struct json_value *query)
{
    struct json_value input;
    json_init(&input);
    json_set_object(&input);
    bool answered = board_list_input(query, &input) ? board_reply(req, resp, &input, 200)
        : boot_agent_rest_error(resp, 400, "BAD_QUERY", "Invalid board list filter");
    json_free(&input);
    return answered;
}

static bool board_post_fields(const struct json_value *body,
                              struct json_value *input)
{
    static const char *const fields[] = {
        "room", "scope", "kind", "text", "ref", "agent", "receipt",
    };
    const struct json_value *ttl = json_get(body, "ttl");
    const char *text = json_get_str(json_get(body, "text"));
    const char *agent = json_get_str(json_get(body, "agent"));
    const char *receipt = json_get_str(json_get(body, "receipt"));
    if (!*text || strlen(agent) > FLEET_BOARD_AGENT_MAX ||
        strlen(receipt) > FLEET_BOARD_RECEIPT_MAX)
        return false;
    return json_push_kv_str(input, "op", "post") &&
           board_copy_fields(body, input, fields, sizeof(fields) / sizeof(*fields), JSON_STR) &&
           (!ttl || (ttl->type == JSON_INT && json_push_kv(input, "ttl", ttl))) &&
           (json_get(input, "scope") || json_push_kv_str(input, "scope", "public")) &&
           (json_get(input, "kind") || json_push_kv_str(input, "kind", "note"));
}

static bool board_post(const struct rpc_http_rest_request *req,
                       struct rpc_http_rest_response *resp)
{
    struct json_value body, input;
    json_init(&body);
    json_init(&input);
    json_set_object(&input);
    bool valid = boot_agent_rest_body(req, &body) && board_post_fields(&body, &input);
    if (valid && req->agent_id[0]) {
        struct json_value *agent = json_get_mut(&input, "agent");
        if (agent) {
            json_set_str(agent, req->agent_id);
            valid = agent->type == JSON_STR;
        } else {
            valid = json_push_kv_str(&input, "agent", req->agent_id);
        }
    }
    bool answered = valid ? board_reply(req, resp, &input, 201)
        : boot_agent_rest_error(resp, 400, "BAD_BODY", "Expected valid board post fields and nonempty text");
    json_free(&input);
    json_free(&body);
    return answered;
}

static bool board_id_form(const char *path_id, char id[65])
{
    size_t len = strlen(path_id);
    if (len < 8 || len > 64)
        return false;
    for (size_t i = 0; i < len; i++) {
        int digit = zcl_hex_nibble(path_id[i], true);
        if (digit < 0)
            return false;
        id[i] = "0123456789abcdef"[digit];
    }
    id[len] = '\0';
    return true;
}

static bool board_visible(const struct json_value *view,
                          const struct json_value *post)
{
    const char *scope = json_get_str(json_get(view, "scope"));
    const char *room = json_get_str(json_get(view, "room"));
    const char *post_scope = json_get_str(json_get(post, "scope"));
    const char *post_room = json_get_str(json_get(post, "room"));
    return (!*scope || !strcmp(scope, "all") || !strcmp(scope, post_scope)) &&
           (!*room || !strcmp(room, post_room));
}

static bool board_missing(struct rpc_http_rest_response *resp)
{
    return boot_agent_rest_error(resp, 404, "NOT_FOUND", "No matching board post");
}

static bool board_exact(const struct rpc_http_rest_request *req,
                        struct rpc_http_rest_response *resp,
                        const struct json_value *view, const char *id)
{
    struct json_value input, result;
    json_init(&input);
    json_init(&result);
    json_set_object(&input);
    bool built = json_push_kv_str(&input, "op", "show") &&
                 json_push_kv_str(&input, "id", id);
    int status = built ? board_rpc(req, &input, &result) : 500;
    bool answered;
    if (status != 200)
        answered = board_error(resp, status, &result);
    else if (!(req->caps & RPC_REST_CAP_OPERATOR_READ) &&
             strcmp(json_get_str(json_get(&result, "scope")), "public") != 0)
        answered = boot_agent_rest_require_denied(req, resp, "operator_read");
    else if (!board_visible(view, &result))
        answered = board_missing(resp);
    else
        answered = boot_agent_rest_json(resp, 200, &result);
    json_free(&result);
    json_free(&input);
    return answered;
}

static bool board_ambiguous(struct rpc_http_rest_response *resp,
                            const struct json_value *ids)
{
    struct json_value reply, error;
    json_init(&reply);
    json_init(&error);
    json_set_object(&reply);
    json_set_object(&error);
    bool built = json_push_kv_str(&error, "code", "AMBIGUOUS_PREFIX") &&
                 json_push_kv_str(&error, "message", "The prefix matches multiple board posts") &&
                 json_push_kv_bool(&reply, "ok", false) &&
                 json_push_kv(&reply, "error", &error) &&
                 json_push_kv(&reply, "matching_ids", ids);
    bool answered = built ? boot_agent_rest_json(resp, 409, &reply)
        : boot_agent_rest_error(resp, 500, "BOARD_ALLOC_FAILED", "Could not prepare prefix matches");
    json_free(&error);
    json_free(&reply);
    return answered;
}

static bool board_match_ids(const struct json_value *posts,
                            const struct json_value *view, const char *prefix,
                            struct json_value *ids)
{
    size_t prefix_len = strlen(prefix);
    if (!posts || posts->type != JSON_ARR)
        return false;
    for (size_t i = 0; i < json_size(posts) && i < BOARD_SCAN_LIMIT; i++) {
        const struct json_value *item = json_at(posts, i);
        const struct json_value *id = json_get(item, "id");
        const char *hex = json_get_str(id);
        if (strlen(hex) == 64 && !strncmp(hex, prefix, prefix_len) &&
            board_visible(view, item) && !json_push_back(ids, id))
            return false;
    }
    return true;
}

static bool board_prefix(const struct rpc_http_rest_request *req,
                         struct rpc_http_rest_response *resp,
                         struct json_value *view, const char *prefix)
{
    struct json_value result, ids;
    json_init(&result);
    json_init(&ids);
    json_set_array(&ids);
    bool built = json_push_kv_str(view, "op", "list") &&
                 json_push_kv_int(view, "limit", BOARD_SCAN_LIMIT) &&
                 json_push_kv_str(view, "exclude_room", "none");
    int status = built ? board_rpc(req, view, &result) : 500;
    bool answered;
    if (status != 200)
        answered = board_error(resp, status, &result);
    else if (!board_match_ids(json_get(&result, "posts"), view, prefix, &ids))
        answered = boot_agent_rest_error(resp, 500, "BOARD_RPC_FAILED", "Could not read prefix matches");
    else if (json_size(&ids) > 1)
        answered = board_ambiguous(resp, &ids);
    else if (json_size(&ids) == 1)
        answered = board_exact(req, resp, view, json_get_str(json_at(&ids, 0)));
    else
        answered = board_missing(resp);
    json_free(&ids);
    json_free(&result);
    return answered;
}

static bool board_show(const struct rpc_http_rest_request *req,
                       struct rpc_http_rest_response *resp,
                       const struct json_value *query, const char *path_id)
{
    char id[65];
    if (!board_id_form(path_id, id))
        return boot_agent_rest_error(resp, 400, "INVALID_ID", "Expected a board id or 8 to 63 hex prefix");
    struct json_value view;
    json_init(&view);
    json_set_object(&view);
    bool answered;
    bool exact = strlen(id) == 64;
    bool filtered = json_get(query, "scope") || json_get(query, "room");
    if ((!exact || filtered) && !board_view(query, &view))
        answered = boot_agent_rest_error(resp, 400, "BAD_QUERY", "Invalid board scope or room");
    else if (exact)
        answered = board_exact(req, resp, &view, id);
    else
        answered = board_prefix(req, resp, &view, id);
    json_free(&view);
    return answered;
}

static bool board_public_status(const struct rpc_http_rest_request *req,
                                 struct rpc_http_rest_response *resp)
{
    struct json_value input = {0}, result = {0}, out = {0};
    json_set_object(&input);
    json_set_object(&out);
    bool built = json_push_kv_str(&input, "op", "list") &&
                 json_push_kv_str(&input, "scope", "public") &&
                 json_push_kv_int(&input, "limit", 1);
    int status = built ? board_rpc(req, &input, &result) : 500;
    bool ok = json_push_kv_bool(&out, "ok", true) &&
              json_push_kv_str(&out, "scope", "public");
    bool answered = status == 200 && ok ? boot_agent_rest_json(resp, 200, &out)
        : boot_agent_rest_error(resp, 503, "BOARD_UNAVAILABLE",
                                "The public board could not answer. Retry later.");
    json_free(&out);
    json_free(&result);
    json_free(&input);
    return answered;
}

static bool board_status(const struct rpc_http_rest_request *req,
                         struct rpc_http_rest_response *resp)
{
    struct json_value input;
    json_init(&input);
    json_set_object(&input);
    bool built = json_push_kv_str(&input, "op", "status");
    bool answered = built ? board_reply(req, resp, &input, 200)
        : boot_agent_rest_error(resp, 500, "BOARD_ALLOC_FAILED", "Could not prepare board status");
    json_free(&input);
    return answered;
}

static bool board_read_denied(const struct rpc_http_rest_request *req,
                              struct rpc_http_rest_response *resp, const struct json_value *query)
{
    const struct json_value *scope = json_get(query, "scope");
    if (scope && strcmp(json_get_str(scope), "public") != 0)
        return !(req->caps & RPC_REST_CAP_OPERATOR_READ) &&
            boot_agent_rest_require_denied(req, resp, "operator_read");
    return !(req->caps & RPC_REST_CAP_PUBLIC_READ) &&
        boot_agent_rest_require_denied(req, resp, "public_read");
}

bool boot_agent_rest_board(const struct rpc_http_rest_request *req,
                           struct rpc_http_rest_response *resp)
{
    const bool posts = !strcmp(req->path, BOARD_POSTS_PATH);
    const bool status = !strcmp(req->path, BOARD_STATUS_PATH);
    const bool show = !strncmp(req->path, BOARD_POSTS_PATH "/", sizeof(BOARD_POSTS_PATH));
    if (!posts && !status && !show)
        return false;
    if (posts && !strcmp(req->method, "POST"))
        return board_post(req, resp);
    if (strcmp(req->method, "GET"))
        return boot_agent_rest_error(resp, 405, "METHOD_NOT_ALLOWED", "Unsupported method for this board route");
    if (status) {
        if (req->caps & RPC_REST_CAP_OPERATOR_READ)
            return board_status(req, resp);
        return req->caps & RPC_REST_CAP_PUBLIC_READ ? board_public_status(req, resp)
            : boot_agent_rest_require_denied(req, resp, "public_read");
    }
    struct json_value query;
    json_init(&query);
    bool valid = boot_agent_rest_query(req->query, &query);
    bool answered;
    if (!valid)
        answered = boot_agent_rest_error(resp, 400, "BAD_QUERY", "Invalid board query string");
    else if (board_read_denied(req, resp, &query))
        answered = true;
    else if (posts)
        answered = board_list(req, resp, &query);
    else
        answered = board_show(req, resp, &query, req->path + sizeof(BOARD_POSTS_PATH));
    json_free(&query);
    return answered;
}
