/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * purpose: Public block summary routes for Agent REST. */
#include "test/test_core.h"

#include "config/boot_agent_rest.h"
#include "rpc/server.h"

#include <stdlib.h>
#include <string.h>

static const char blocks_tip_hash[] =
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
static const char blocks_h0[] =
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
static const char blocks_unknown[] =
    "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
static const char blocks_missing_body[] =
    "{\"ok\":false,\"error\":{\"code\":\"NOT_FOUND\","
    "\"message\":\"REST route not found\"}}";

static struct rpc_table blocks_table;
static char blocks_seen_hash[65];
static int blocks_seen_verbose;
static int64_t blocks_seen_height;

static bool blocks_best(const struct json_value *params, bool help,
                        struct json_value *result)
{
    if (help || json_size(params) != 0)
        return false;
    json_set_str(result, blocks_tip_hash);
    return result->type == JSON_STR;
}

static const char *blocks_height_hash(int64_t height)
{
    if (height == 0)
        return blocks_h0;
    if (height == 2)
        return blocks_tip_hash;
    return NULL;
}

static bool blocks_by_height(const struct json_value *params, bool help,
                             struct json_value *result)
{
    const struct json_value *item = json_at(params, 0);
    const char *hex;
    if (help || json_size(params) != 1 || !item || item->type != JSON_INT)
        return false;
    blocks_seen_height = json_get_int(item);
    hex = blocks_height_hash(blocks_seen_height);
    if (!hex) {
        json_set_str(result, "Block height out of range");
        return false;
    }
    json_set_str(result, hex);
    return result->type == JSON_STR;
}

static bool blocks_header_body(struct json_value *result, const char *hash, int height)
{
    struct json_value meta = {0};
    json_set_object(result);
    json_set_object(&meta);
    bool ok = json_push_kv_str(result, "hash", hash) &&
        json_push_kv_int(result, "height", height) &&
        json_push_kv_str(result, "merkleroot", blocks_h0) &&
        json_push_kv_str(result, "wallet", "do-not-leak") &&
        json_push_kv_str(result, "secret", "do-not-leak") &&
        json_push_kv_str(result, "balance", "1.0") &&
        json_push_kv_str(result, "seed", "words") &&
        json_push_kv_str(result, "phrase", "words") &&
        json_push_kv_str(result, "private_key", "key") &&
        json_push_kv_str(result, "addr", "t1secret") &&
        json_push_kv_str(&meta, "bits", "1d00ffff") &&
        json_push_kv_str(&meta, "seed", "nested-seed") &&
        json_push_kv(result, "meta", &meta);
    json_free(&meta);
    return ok;
}

static bool blocks_header(const struct json_value *params, bool help,
                          struct json_value *result)
{
    const struct json_value *hash_value = json_at(params, 0);
    const struct json_value *verbose = json_at(params, 1);
    const char *hash = json_get_str(hash_value);
    const char *known = NULL;
    int height = -1;
    if (help || !hash_value || hash_value->type != JSON_STR || strlen(hash) != 64)
        return false;
    if (!verbose || verbose->type != JSON_BOOL)
        return false;
    memcpy(blocks_seen_hash, hash, 65);
    blocks_seen_verbose = json_get_bool(verbose) ? 1 : 0;
    if (!blocks_seen_verbose)
        return false;
    if (strcmp(hash, blocks_tip_hash) == 0) {
        known = blocks_tip_hash;
        height = 2;
    } else if (strcmp(hash, blocks_h0) == 0) {
        known = blocks_h0;
        height = 0;
    }
    if (!known) {
        json_set_str(result, "Block not found");
        return false;
    }
    return blocks_header_body(result, known, height);
}

static bool blocks_install(void)
{
    static bool ready;
    const struct rpc_command best = {
        "blockchain", "getbestblockhash", blocks_best, true};
    const struct rpc_command hash = {
        "blockchain", "getblockhash", blocks_by_height, true};
    const struct rpc_command header = {
        "blockchain", "getblockheader", blocks_header, true};
    if (ready)
        return true;
    rpc_table_init(&blocks_table);
    ready = rpc_table_append(&blocks_table, &best) &&
        rpc_table_append(&blocks_table, &hash) &&
        rpc_table_append(&blocks_table, &header);
    return ready;
}

static bool blocks_exchange(const char *method, const char *path, uint64_t caps,
                            enum rpc_rest_principal principal,
                            struct json_value *out, int *status)
{
    struct rpc_http_rest_request req = {
        .method = method,
        .path = path,
        .query = "",
        .rpc_table = &blocks_table,
        .principal = principal,
        .caps = caps,
        .unix_socket_path = "api.sock",
    };
    struct rpc_http_rest_response resp = {0};
    bool handled = boot_agent_rest_handle(&req, &resp, NULL);
    const char *body = handled ? resp.body : blocks_missing_body;
    size_t len = handled ? resp.body_len : sizeof(blocks_missing_body) - 1;
    *status = handled ? resp.status_code : 404;
    json_set_null(out);
    bool ok = body && json_read(out, body, len);
    if (resp.body)
        free(resp.body);
    return ok;
}

static bool blocks_code(const struct json_value *out, const char *code)
{
    return strcmp(json_get_str(json_get(json_get(out, "error"), "code")), code) == 0;
}

static bool blocks_public(const char *path, struct json_value *out, int *status)
{
    return blocks_exchange("GET", path, RPC_REST_CAP_PUBLIC_READ,
                           RPC_REST_PRINCIPAL_PUBLIC, out, status);
}

static void blocks_upper_path(char out[96], const char *hash)
{
    memcpy(out, "/api/v1/blocks/", 15);
    for (int i = 0; i < 64; i++) {
        char c = hash[i];
        out[15 + i] = (c >= 'a' && c <= 'f') ? (char)(c - 'a' + 'A') : c;
    }
    out[79] = '\0';
}

static bool blocks_clean(const struct json_value *block)
{
    static const char *const hidden[] = {
        "wallet", "secret", "balance", "seed", "phrase", "private_key", "addr",
    };
    const struct json_value *meta = json_get(block, "meta");
    for (size_t i = 0; i < sizeof(hidden) / sizeof(*hidden); i++)
        if (json_get(block, hidden[i]))
            return false;
    return meta && json_get(meta, "seed") == NULL &&
        strcmp(json_get_str(json_get(meta, "bits")), "1d00ffff") == 0 &&
        strstr(json_get_str(json_get(block, "hash")), "do-not-leak") == NULL;
}

static int blocks_tip(void)
{
    int failures = 0;
    struct json_value out = {0};
    int status = 0;
    TEST_CASE("GET /api/v1/blocks/tip returns the sanitized tip header") {
        ASSERT(blocks_public("/api/v1/blocks/tip", &out, &status));
        ASSERT_EQ(status, 200);
        ASSERT(json_get_bool(json_get(&out, "ok")));
        ASSERT(json_get_bool(json_get(&out, "serving")));
        ASSERT_STR_EQ(json_get_str(json_get(&out, "api_sock")), "api.sock");
        ASSERT_STR_EQ(json_get_str(json_get(&out, "principal")), "public");
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&out, "block"), "hash")),
                      blocks_tip_hash);
        ASSERT_EQ(json_get_int(json_get(json_get(&out, "block"), "height")), 2);
        ASSERT(blocks_clean(json_get(&out, "block")));
        ASSERT_STR_EQ(blocks_seen_hash, blocks_tip_hash);
        ASSERT_EQ(blocks_seen_verbose, 1);
    } TEST_END
    json_free(&out);
    return failures;
}

static int blocks_height(void)
{
    int failures = 0;
    struct json_value out = {0};
    int status = 0;
    TEST_CASE("GET /api/v1/blocks/0 reads the genesis header by height") {
        ASSERT(blocks_public("/api/v1/blocks/0", &out, &status));
        ASSERT_EQ(status, 200);
        ASSERT(json_get_bool(json_get(&out, "ok")));
        ASSERT_EQ(blocks_seen_height, 0);
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&out, "block"), "hash")), blocks_h0);
        ASSERT_EQ(json_get_int(json_get(json_get(&out, "block"), "height")), 0);
        ASSERT(blocks_clean(json_get(&out, "block")));
    } TEST_END
    json_free(&out);
    return failures;
}

static int blocks_hash_case(void)
{
    int failures = 0;
    struct json_value out = {0};
    int status = 0;
    char lower[96], upper[96];
    memcpy(lower, "/api/v1/blocks/", 15);
    memcpy(lower + 15, blocks_h0, 65);
    blocks_upper_path(upper, blocks_h0);
    TEST_CASE("GET /api/v1/blocks/<hash> accepts lowercase and uppercase hex") {
        ASSERT(blocks_public(lower, &out, &status));
        ASSERT_EQ(status, 200);
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&out, "block"), "hash")), blocks_h0);
        ASSERT(blocks_public(upper, &out, &status));
        ASSERT_EQ(status, 200);
        ASSERT_STR_EQ(blocks_seen_hash, blocks_h0);
        ASSERT_EQ(blocks_seen_verbose, 1);
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&out, "block"), "hash")), blocks_h0);
    } TEST_END
    json_free(&out);
    return failures;
}

static int blocks_missing(void)
{
    int failures = 0;
    struct json_value out = {0};
    int status = 0;
    char unknown[96];
    memcpy(unknown, "/api/v1/blocks/", 15);
    memcpy(unknown + 15, blocks_unknown, 65);
    TEST_CASE("unknown height and hash answer 404 BLOCK_NOT_FOUND") {
        ASSERT(blocks_public("/api/v1/blocks/99999999", &out, &status));
        ASSERT_EQ(status, 404);
        ASSERT(blocks_code(&out, "BLOCK_NOT_FOUND"));
        ASSERT(blocks_public(unknown, &out, &status));
        ASSERT_EQ(status, 404);
        ASSERT(blocks_code(&out, "BLOCK_NOT_FOUND"));
        ASSERT_STR_EQ(blocks_seen_hash, blocks_unknown);
    } TEST_END
    json_free(&out);
    return failures;
}

static int blocks_selector(void)
{
    int failures = 0;
    struct json_value out = {0};
    int status = 0;
    const char *paths[] = {
        "/api/v1/blocks/not-a-block", "/api/v1/blocks/-1",
        "/api/v1/blocks/123abc", "/api/v1/blocks/01",
        "/api/v1/blocks/", "/api/v1/blocks/2147483648",
    };
    TEST_CASE("malformed selectors answer 400 INVALID_BLOCK_SELECTOR") {
        for (size_t i = 0; i < sizeof(paths) / sizeof(*paths); i++) {
            ASSERT(blocks_public(paths[i], &out, &status));
            ASSERT_EQ(status, 400);
            ASSERT(blocks_code(&out, "INVALID_BLOCK_SELECTOR"));
        }
    } TEST_END
    json_free(&out);
    return failures;
}

static int blocks_extra(void)
{
    int failures = 0;
    struct json_value out = {0};
    int status = 0;
    TEST_CASE("GET /api/v1/blocks/0/extra is not a block route") {
        ASSERT(blocks_public("/api/v1/blocks/0/extra", &out, &status));
        ASSERT_EQ(status, 404);
        ASSERT(blocks_code(&out, "NOT_FOUND"));
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&out, "error"), "message")),
                      "REST route not found");
    } TEST_END
    json_free(&out);
    return failures;
}

static int blocks_method(void)
{
    int failures = 0;
    struct json_value out = {0};
    int status = 0;
    TEST_CASE("POST /api/v1/blocks/tip answers 405 METHOD_NOT_ALLOWED") {
        ASSERT(blocks_exchange("POST", "/api/v1/blocks/tip", RPC_REST_CAP_PUBLIC_READ,
                               RPC_REST_PRINCIPAL_PUBLIC, &out, &status));
        ASSERT_EQ(status, 405);
        ASSERT(blocks_code(&out, "METHOD_NOT_ALLOWED"));
    } TEST_END
    json_free(&out);
    return failures;
}

static int blocks_cap(void)
{
    int failures = 0;
    struct json_value out = {0};
    int status = 0;
    TEST_CASE("a capability without public_read answers 403") {
        ASSERT(blocks_exchange("GET", "/api/v1/blocks/tip", 0,
                               RPC_REST_PRINCIPAL_ZCAP, &out, &status));
        ASSERT_EQ(status, 403);
        ASSERT(blocks_code(&out, "CAPABILITY_DENIED"));
        ASSERT_STR_EQ(json_get_str(json_get(json_get(&out, "error"), "required_cap")),
                      "public_read");
    } TEST_END
    json_free(&out);
    return failures;
}

static int blocks_warmup(void)
{
    int failures = 0;
    struct json_value out = {0};
    int status = 0;
    set_rpc_warmup_started("Opening database");
    TEST_CASE("GET /api/v1/blocks/tip reports warmup before the node is ready") {
        ASSERT(blocks_public("/api/v1/blocks/tip", &out, &status));
        ASSERT_EQ(status, 503);
        ASSERT(!json_get_bool(json_get(&out, "ok")));
        ASSERT(!json_get_bool(json_get(&out, "serving")));
        ASSERT_STR_EQ(json_get_str(json_get(&out, "phase")), "Opening database");
        ASSERT_STR_EQ(json_get_str(json_get(&out, "api_sock")), "api.sock");
        ASSERT(strstr(json_get_str(json_get(&out, "message")),
                      "Chain status unavailable. Retry after node warmup."));
        ASSERT(json_get(&out, "block") == NULL);
    } TEST_END
    set_rpc_warmup_finished();
    json_free(&out);
    return failures;
}

static bool blocks_has_endpoint(const struct json_value *endpoints, const char *text)
{
    for (size_t i = 0; i < json_size(endpoints); i++)
        if (strcmp(json_get_str(json_at(endpoints, i)), text) == 0)
            return true;
    return false;
}

static int blocks_openapi(void)
{
    int failures = 0;
    struct json_value out = {0};
    int status = 0;
    TEST_CASE("GET /api/v1/openapi.json advertises the block routes") {
        const struct json_value *paths;
        const struct json_value *by_id;
        ASSERT(blocks_public("/api/v1", &out, &status));
        ASSERT_EQ(status, 200);
        ASSERT(blocks_has_endpoint(json_get(&out, "endpoints"), "GET /api/v1/blocks/tip"));
        ASSERT(blocks_has_endpoint(json_get(&out, "endpoints"), "GET /api/v1/blocks/{id}"));
        ASSERT(blocks_public("/api/v1/openapi.json", &out, &status));
        ASSERT_EQ(status, 200);
        paths = json_get(&out, "paths");
        by_id = json_get(paths, "/api/v1/blocks/{id}");
        ASSERT(json_get(paths, "/api/v1/blocks/tip") != NULL);
        ASSERT(json_get(by_id, "get") != NULL);
        ASSERT(json_get(by_id, "parameters") != NULL);
    } TEST_END
    json_free(&out);
    return failures;
}

int test_agent_rest_blocks(void)
{
    int failures = 0;
    set_rpc_warmup_finished();
    if (!blocks_install())
        return 1;
    failures += blocks_tip();
    failures += blocks_height();
    failures += blocks_hash_case();
    failures += blocks_missing();
    failures += blocks_selector();
    failures += blocks_extra();
    failures += blocks_method();
    failures += blocks_cap();
    failures += blocks_warmup();
    failures += blocks_openapi();
    set_rpc_warmup_finished();
    return failures;
}
