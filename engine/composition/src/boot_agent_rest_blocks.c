/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Public read-only block header summaries for Agent REST. */
#include "config/boot_agent_rest.h"

#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static const char rest_blocks_tip[] = "/api/v1/blocks/tip";
static const char rest_blocks_prefix[] = "/api/v1/blocks/";
static const char rest_blocks_detail[] =
    "Chain status unavailable. Retry after node warmup.";

static bool rest_blocks_hidden(const char *key)
{
    return strncmp(key, "addr", 4) == 0 ||
        strstr(key, "balance") != NULL || strstr(key, "seed") != NULL ||
        strstr(key, "phrase") != NULL || strstr(key, "private") != NULL ||
        strstr(key, "secret") != NULL || strstr(key, "wallet") != NULL;
}

static bool rest_blocks_copy_value(struct json_value *dst, const struct json_value *src);

static bool rest_blocks_copy_array(struct json_value *dst, const struct json_value *src)
{
    json_set_array(dst);
    for (size_t i = 0; i < src->num_children; i++) {
        struct json_value child = {0};
        bool ok = rest_blocks_copy_value(&child, &src->children[i]) &&
            json_push_back(dst, &child);
        json_free(&child);
        if (!ok)
            return false;
    }
    return true;
}

static bool rest_blocks_copy_object(struct json_value *dst, const struct json_value *src)
{
    json_set_object(dst);
    if (!src || src->type != JSON_OBJ)
        return false;
    for (size_t i = 0; i < src->num_children; i++) {
        const char *key = src->keys ? src->keys[i] : NULL;
        struct json_value child = {0};
        bool skip = !key || !key[0] || rest_blocks_hidden(key);
        bool ok = skip || (rest_blocks_copy_value(&child, &src->children[i]) &&
                           json_push_kv(dst, key, &child));
        json_free(&child);
        if (!ok)
            return false;
    }
    return true;
}

static bool rest_blocks_copy_value(struct json_value *dst, const struct json_value *src)
{
    if (!src)
        return false;
    if (src->type == JSON_OBJ)
        return rest_blocks_copy_object(dst, src);
    if (src->type == JSON_ARR)
        return rest_blocks_copy_array(dst, src);
    json_copy(dst, src);
    return dst->type == src->type;
}

static bool rest_blocks_envelope(const struct rpc_http_rest_request *req,
                                 struct json_value *out, char *phase, bool ready)
{
    struct json_value chain = {0};
    const char *sock = req->unix_socket_path ? req->unix_socket_path : "";
    bool ok = boot_agent_rest_access(req, out) &&
        boot_agent_rest_snapshot_status(out, phase, ready, false, &chain) &&
        json_push_kv_bool(out, "ok", ready) &&
        json_push_kv_str(out, "api_sock", sock);
    json_free(&chain);
    return ok;
}

static bool rest_blocks_path(const char *path, const char **selector)
{
    size_t prefix = sizeof(rest_blocks_prefix) - 1;
    if (!path)
        return false;
    if (strcmp(path, rest_blocks_tip) == 0) {
        *selector = "tip";
        return true;
    }
    if (strncmp(path, rest_blocks_prefix, prefix) != 0 || strchr(path + prefix, '/'))
        return false;
    *selector = path + prefix;
    return true;
}

static bool rest_blocks_digits(const char *selector)
{
    if (!selector || !selector[0])
        return false;
    if (selector[0] == '0' && selector[1] != '\0')
        return false;
    for (const char *p = selector; *p; p++)
        if (*p < '0' || *p > '9')
            return false;
    return true;
}

static bool rest_blocks_height(const char *selector, int32_t *height)
{
    char *end = NULL;
    long long n;
    if (!rest_blocks_digits(selector))
        return false;
    errno = 0;
    n = strtoll(selector, &end, 10);
    if (!end || *end || errno == ERANGE || n < 0 || n > INT32_MAX)
        return false;
    *height = (int32_t)n;
    return true;
}

static int rest_blocks_hex(char c)
{
    if (c >= '0' && c <= '9')
        return c;
    if (c >= 'a' && c <= 'f')
        return c;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 'a';
    return -1;
}

static bool rest_blocks_normalize(const char *selector, char out[65])
{
    if (!selector || strlen(selector) != 64)
        return false;
    for (size_t i = 0; i < 64; i++) {
        int c = rest_blocks_hex(selector[i]);
        if (c < 0)
            return false;
        out[i] = (char)c;
    }
    out[64] = '\0';
    return true;
}

static bool rest_blocks_call(const struct rpc_http_rest_request *req,
                             const char *method, struct json_value *params,
                             struct json_value *result, enum json_type type)
{
    bool ok = req->rpc_table &&
        rpc_table_execute(req->rpc_table, method, params, result) &&
        result->type == type;
    if (!ok)
        json_set_null(result);
    return ok;
}

static bool rest_blocks_one_int(struct json_value *params, int32_t value)
{
    struct json_value item = {0};
    json_set_array(params);
    json_set_int(&item, value);
    bool ok = json_push_back(params, &item);
    json_free(&item);
    return ok;
}

static bool rest_blocks_header_params(struct json_value *params, const char *hash)
{
    struct json_value text = {0}, verbose = {0};
    json_set_array(params);
    json_set_str(&text, hash);
    json_set_bool(&verbose, true);
    bool ok = text.type == JSON_STR && json_push_back(params, &text) &&
        json_push_back(params, &verbose);
    json_free(&text);
    json_free(&verbose);
    return ok;
}

static bool rest_blocks_take_hash(const struct rpc_http_rest_request *req,
                                  const char *method, struct json_value *params,
                                  char hash[65])
{
    struct json_value result = {0};
    bool ok = rest_blocks_call(req, method, params, &result, JSON_STR) &&
        rest_blocks_normalize(json_get_str(&result), hash);
    json_free(&result);
    return ok;
}

static bool rest_blocks_tip_hash(const struct rpc_http_rest_request *req, char hash[65])
{
    struct json_value params = {0};
    json_set_array(&params);
    bool ok = rest_blocks_take_hash(req, "getbestblockhash", &params, hash);
    json_free(&params);
    return ok;
}

static bool rest_blocks_height_hash(const struct rpc_http_rest_request *req,
                                    int32_t height, char hash[65])
{
    struct json_value params = {0};
    bool ok = rest_blocks_one_int(&params, height) &&
        rest_blocks_take_hash(req, "getblockhash", &params, hash);
    json_free(&params);
    return ok;
}

static bool rest_blocks_header(const struct rpc_http_rest_request *req,
                               const char *hash, struct json_value *header)
{
    struct json_value params = {0};
    bool ok = rest_blocks_header_params(&params, hash) &&
        rest_blocks_call(req, "getblockheader", &params, header, JSON_OBJ);
    json_free(&params);
    return ok;
}

static bool rest_blocks_warming(const struct rpc_http_rest_request *req,
                                struct rpc_http_rest_response *resp, char *phase)
{
    struct json_value out = {0};
    json_set_object(&out);
    bool ok = rest_blocks_envelope(req, &out, phase, false) &&
        json_push_kv_str(&out, "message", rest_blocks_detail);
    bool answered = ok ? boot_agent_rest_json(resp, 503, &out)
        : boot_agent_rest_error(resp, 500, "BLOCKS_FAILED",
                                "Could not build block summary");
    json_free(&out);
    return answered;
}

static bool rest_blocks_answer(const struct rpc_http_rest_request *req,
                               struct rpc_http_rest_response *resp,
                               const struct json_value *header)
{
    struct json_value out = {0}, block = {0};
    json_set_object(&out);
    bool ok = rest_blocks_envelope(req, &out, NULL, true) &&
        rest_blocks_copy_object(&block, header) &&
        json_push_kv(&out, "block", &block);
    bool answered = ok ? boot_agent_rest_json(resp, 200, &out)
        : boot_agent_rest_error(resp, 500, "BLOCKS_FAILED",
                                "Could not build block summary");
    json_free(&block);
    json_free(&out);
    return answered;
}

enum rest_blocks_sel {
    REST_BLOCKS_BAD = 0,
    REST_BLOCKS_TIP,
    REST_BLOCKS_HEIGHT,
    REST_BLOCKS_HASH
};

static enum rest_blocks_sel rest_blocks_classify(const char *selector,
                                                int32_t *height, char hash[65])
{
    if (strcmp(selector, "tip") == 0)
        return REST_BLOCKS_TIP;
    if (rest_blocks_height(selector, height))
        return REST_BLOCKS_HEIGHT;
    if (rest_blocks_normalize(selector, hash))
        return REST_BLOCKS_HASH;
    return REST_BLOCKS_BAD;
}

static bool rest_blocks_resolve(const struct rpc_http_rest_request *req,
                                enum rest_blocks_sel kind, int32_t height,
                                char hash[65])
{
    if (kind == REST_BLOCKS_TIP)
        return rest_blocks_tip_hash(req, hash);
    if (kind == REST_BLOCKS_HEIGHT)
        return rest_blocks_height_hash(req, height, hash);
    return kind == REST_BLOCKS_HASH;
}

static bool rest_blocks_ready(const struct rpc_http_rest_request *req,
                              struct rpc_http_rest_response *resp,
                              const char *selector)
{
    int32_t height = 0;
    char hash[65] = {0};
    enum rest_blocks_sel kind = rest_blocks_classify(selector, &height, hash);
    struct json_value header = {0};
    bool found = kind != REST_BLOCKS_BAD &&
        rest_blocks_resolve(req, kind, height, hash) &&
        rest_blocks_header(req, hash, &header);
    bool answered;
    if (kind == REST_BLOCKS_BAD)
        answered = boot_agent_rest_error(resp, 400, "INVALID_BLOCK_SELECTOR",
            "Use tip, a block height, or a 64-character block hash");
    else if (!found)
        answered = boot_agent_rest_error(resp, 404, "BLOCK_NOT_FOUND",
                                          "Block not found");
    else
        answered = rest_blocks_answer(req, resp, &header);
    json_free(&header);
    return answered;
}

bool boot_agent_rest_blocks(const struct rpc_http_rest_request *req,
                            struct rpc_http_rest_response *resp)
{
    const char *selector = NULL;
    char phase[256];
    if (!rest_blocks_path(req->path, &selector))
        return false;
    if (strcmp(req->method, "GET") != 0)
        return boot_agent_rest_error(resp, 405, "METHOD_NOT_ALLOWED",
                                     "Use GET for this route");
    if (!(req->caps & RPC_REST_CAP_PUBLIC_READ))
        return boot_agent_rest_require_denied(req, resp, "public_read");
    if (rpc_is_in_warmup(phase, sizeof(phase)))
        return rest_blocks_warming(req, resp, phase);
    return rest_blocks_ready(req, resp, selector);
}
