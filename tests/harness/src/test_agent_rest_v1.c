/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0.
 * purpose: End-to-end agent REST API tests over the loopback RPC listener. */

#include "test/test_core.h"

#include "base/safe_alloc.h"
#include "command/native_fleet_contrib.h"
#include "config/boot_agent_rest.h"
#include "encoding/utilstrencodings.h"
#include "platform/directory_compat.h"
#include "platform/time_compat.h"
#include <stdatomic.h>
#include "rpc/http_middleware.h"
#include "rpc/httpserver.h"

#include <string.h>
#include <sys/stat.h>
#if defined(_WIN32)
#include <windows.h>
#include <afunix.h>
#else
#include <sys/un.h>
#endif

#define FLEET_ID "eeeeeeee00abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
#define REST "/api/v1"
#define BOARD REST "/board/posts"
#define SNAPSHOT BOOT_AGENT_REST_WALLET_SNAPSHOT
#define STREAM RPC_HTTP_REST_EVENTS
#define HELP REST "/commands/discover.help"
#define UNIQUE_ID "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
#define MATCH_ID1 "aaaaaaaa00abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
#define MATCH_ID2 "aaaaaaaa11abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

static struct sockaddr_in rest_address(uint16_t port)
{
    return (struct sockaddr_in){
        .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
        .sin_port = htons(port),
    };
}

static uint16_t rest_available_port(void)
{
    platform_socket_t fd = platform_socket_open(AF_INET, SOCK_STREAM, 0, true, false);
    if (fd == PLATFORM_SOCKET_INVALID) return 0;
    struct sockaddr_in address = rest_address(0);
    size_t size = sizeof(address);
    bool ok = platform_socket_bind(fd, (struct sockaddr *)&address, size) == 0 &&
              platform_socket_local_address(fd, (struct sockaddr *)&address, &size) == 0;
    platform_socket_close(fd);
    return ok ? ntohs(address.sin_port) : 0;
}

struct rest_client {
    uint16_t port;
    bool ipv6;
    const char *unix_path;
    const char *host;
    const char *extra_headers;
    char auth[1024];
    char *response;
    size_t capacity;
    const char *body;
};

static size_t rest_expected_length(const char *response, const char **body)
{
    const char *separator = strstr(response, "\r\n\r\n");
    const char *header = strstr(response, "\r\nContent-Length: ");
    size_t length;
    if (!separator || !header || header >= separator ||
        sscanf(header + sizeof("\r\nContent-Length: ") - 1, "%zu", &length) != 1)
        return 0;
    *body = separator + 4;
    size_t prefix = (size_t)(*body - response);
    return length <= SIZE_MAX - prefix ? prefix + length : 0;
}

static int rest_receive(struct rest_client *client, platform_socket_t fd)
{
    size_t used = 0, expected = 0;
    while (used < client->capacity - 1) {
        int count = platform_socket_receive(fd, client->response + used,
                                            client->capacity - 1 - used);
        if (count <= 0)
            break;
        used += (size_t)count;
        client->response[used] = '\0';
        if (!expected)
            expected = rest_expected_length(client->response, &client->body);
        if (expected && used >= expected)
            break;
    }
    int status;
    if (!expected || used != expected || sscanf(client->response, "HTTP/1.1 %d", &status) != 1)
        return -1;
    return status;
}

static platform_socket_t rest_connect(const struct rest_client *client)
{
    struct sockaddr_storage address;
    socklen_t size;
#if !defined(_WIN32)
    if (client->unix_path) {
        struct sockaddr_un local = {.sun_family = AF_UNIX};
        int len = snprintf(local.sun_path, sizeof(local.sun_path), "%s", client->unix_path);
        if (len < 0 || (size_t)len >= sizeof(local.sun_path))
            return PLATFORM_SOCKET_INVALID;
        memcpy(&address, &local, sizeof(local));
        size = sizeof(local);
    } else
#endif
    if (!platform_socket_listen_address(client->ipv6 ? "::1" : "127.0.0.1",
                                        client->port, false, &address, &size))
        return PLATFORM_SOCKET_INVALID;
    platform_socket_t fd = platform_socket_open(address.ss_family, SOCK_STREAM, 0, true, false);
    if (fd == PLATFORM_SOCKET_INVALID)
        return fd;
    if (platform_socket_set_send_timeout(fd, 5000) == 0 &&
        platform_socket_set_receive_timeout(fd, 5000) == 0 &&
        platform_socket_connect(fd, (struct sockaddr *)&address, size) == 0)
        return fd;
    platform_socket_close(fd);
    return PLATFORM_SOCKET_INVALID;
}

static int rest_request(struct rest_client *client, const char *method,
                        const char *path, bool authenticated, const char *content_type,
                        const void *body, size_t length)
{
    client->body = "";
    platform_socket_t fd = rest_connect(client);
    if (fd == PLATFORM_SOCKET_INVALID) return -1;

    char literal[32];
    snprintf(literal, sizeof(literal), "%s:%u", client->ipv6 ? "[::1]" : "127.0.0.1",
             client->port);
    const char *host = client->host ? client->host : client->unix_path ? "localhost" : literal;
    char headers[2048];
    int n = snprintf(headers, sizeof(headers),
                     "%s %s HTTP/1.1\r\nHost: %s\r\n%s%sConnection: close\r\n"
                     "Content-Type: %s\r\nContent-Length: %zu\r\n\r\n",
                     method, path, host, authenticated ? client->auth : "",
                     client->extra_headers ? client->extra_headers : "",
                     content_type, length);
    int status = -1;
    if (n <= 0 || (size_t)n >= sizeof(headers) ||
        !platform_socket_send_all(fd, headers, (size_t)n) ||
        (body && !platform_socket_send_all(fd, body, length)))
        goto done;

    status = rest_receive(client, fd);
done:
    platform_socket_close(fd);
    return status;
}

static bool rest_ipv6_available(void)
{
    platform_socket_t fd = platform_socket_open(AF_INET6, SOCK_STREAM, 0, true, false);
    if (fd == PLATFORM_SOCKET_INVALID)
        return false;
    struct sockaddr_in6 address = {.sin6_family = AF_INET6};
    address.sin6_addr.s6_addr[15] = 1;
    bool bound = platform_socket_bind(fd, (struct sockaddr *)&address, sizeof(address)) == 0;
    platform_socket_close(fd);
    return bound;
}

static int rest_json(struct rest_client *client, const char *method, const char *path,
                     const char *body)
{
    return rest_request(client, method, path, true, "application/json",
                        body, body ? strlen(body) : 0);
}

static bool rest_auth(struct rest_client *client, const char *dir)
{
    char path[4096];
    int n = snprintf(path, sizeof(path), "%s/.cookie", dir);
    if (n < 0 || (size_t)n >= sizeof(path)) return false;
    FILE *file = fopen(path, "r");
    if (!file) return false;
    char cookie[256];
    size_t count = fread(cookie, 1, sizeof(cookie), file);
    fclose(file);
    if (count == 0 || count == sizeof(cookie)) return false;
    while (count && (cookie[count - 1] == '\n' || cookie[count - 1] == '\r')) --count;
    char base64[512];
    if (!EncodeBase64((const unsigned char *)cookie, count, base64, sizeof(base64)))
        return false;
    n = snprintf(client->auth, sizeof(client->auth), "Authorization: Basic %s\r\n", base64);
    return n > 0 && (size_t)n < sizeof(client->auth);
}

static int rest_public(struct rest_client *client, const char *method,
                       const char *path, const char *body)
{
    return rest_request(client, method, path, false, "application/json",
                        body, body ? strlen(body) : 0);
}

static bool rest_string(const struct json_value *value, const char *expected)
{
    const char *string = json_get_str(value);
    return string && strcmp(string, expected) == 0;
}

static bool rest_board_row(struct json_value *row, const char *id)
{
    json_set_object(row);
    return json_push_kv_str(row, "id", id) && json_push_kv_str(row, "scope", "public") &&
           json_push_kv_str(row, "room", "contrib");
}

static bool rest_board_list(const struct json_value *args, struct json_value *result)
{
    if (!rest_string(json_get(args, "scope"), "public")) return false;
    if (rest_string(json_get(args, "room"), "work"))
        return json_read(result, "{\"posts\":[]}", sizeof("{\"posts\":[]}") - 1);
    const char *room = json_get_str(json_get(args, "room"));
    if (*room && strcmp(room, "contrib") != 0) return false;
    const char *ids[] = {UNIQUE_ID, MATCH_ID1, MATCH_ID2};
    struct json_value rows = {0}, row = {0};
    json_set_array(&rows);
    bool ok = true;
    for (size_t i = 0; ok && i < sizeof(ids) / sizeof(ids[0]); ++i)
        ok = rest_board_row(&row, ids[i]) && json_push_back(&rows, &row);
    ok = ok && json_push_kv(result, "posts", &rows);
    json_free(&row);
    json_free(&rows);
    return ok;
}

static atomic_uint board_post_calls;
static bool rest_board_post(const struct json_value *args, struct json_value *result)
{
    if (!rest_string(json_get(args, "scope"), "public") ||
        !rest_string(json_get(args, "room"), "contrib")) return false;
    const struct json_value *kind = json_get(args, "kind");
    bool expected = rest_string(kind, "bundle") ?
        rest_string(json_get(args, "ref"), UNIQUE_ID) &&
        *json_get_str(json_get(args, "text")) :
        rest_string(json_get(args, "text"), "fixture post");
    return expected && json_push_kv_str(result, "id", UNIQUE_ID);
}

static bool rest_board(const struct json_value *params, bool help, struct json_value *result)
{
    if (help) return false;
    const struct json_value *args = json_at(params, 0);
    const struct json_value *op = json_get(args, "op");
    json_set_object(result);
    if (!json_push_kv_bool(result, "ok", true)) return false;
    if (rest_string(op, "list")) return rest_board_list(args, result);
    if (rest_string(op, "wiki_list"))
        return rest_string(json_get(args, "scope"), "public") &&
            json_read(result, "{\"posts\":[],\"more\":false}",
                      sizeof("{\"posts\":[],\"more\":false}") - 1);
    if (rest_string(op, "status")) return json_push_kv_int(result, "posts", 3);
    if (rest_string(op, "post")) {
        atomic_fetch_add(&board_post_calls, 1);
        return rest_board_post(args, result);
    }
    if (rest_string(op, "show") && rest_string(json_get(args, "id"), FLEET_ID))
        return json_read(result, "{\"ok\":true,\"scope\":\"fleet\",\"text\":\"private fixture\"}",
            sizeof("{\"ok\":true,\"scope\":\"fleet\",\"text\":\"private fixture\"}") - 1);
    if (!rest_string(op, "show") || !rest_string(json_get(args, "id"), UNIQUE_ID))
        return false;

    return rest_board_row(result, UNIQUE_ID) && json_push_kv_bool(result, "ok", true);
}

static atomic_bool rest_stream_delta;
static atomic_int rest_phrase_mode;
enum { REST_PHRASE_READY, REST_PHRASE_ERROR, REST_PHRASE_INVALID };
#define REST_PHRASE_FP "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
#define REST_PHRASE_FIELDS "\"phrase_avail\":true,\"phrase_fp\":\"" REST_PHRASE_FP "\""

static bool rest_chain(const struct json_value *params, bool help, struct json_value *result)
{
    (void)params;
    static const char chain[] = "{\"chain\":\"main\",\"blocks\":23,\"headers\":24,"
        "\"tiptime\":1796606000,\"initialblockdownload\":false,\"difficulty\":1.25}";
    static const char changed[] = "{\"chain\":\"main\",\"blocks\":25,\"headers\":26,"
        "\"tiptime\":1796606001,\"initialblockdownload\":false,\"difficulty\":1.25}";
    return !help && (atomic_load(&rest_stream_delta) ?
        json_read(result, changed, sizeof(changed) - 1) :
        json_read(result, chain, sizeof(chain) - 1));
}

static bool rest_wallet_info(const struct json_value *params, bool help, struct json_value *result)
{
    (void)params;
    static const char info[] = "{\"txcount\":6,\"unconfirmed_balance\":\"0.00000003\","
        "\"lock\":{\"locked\":true},\"scan\":{\"scanned_through\":22},"
        "\"seed\":\"fixture recovery words\",\"private_key\":\"fixture key\"}";
    return !help && json_read(result, info, sizeof(info) - 1);
}

static bool rest_wallet_balance(const struct json_value *params, bool help, struct json_value *result)
{
    (void)params;
    static const char balance[] = "{\"private\":\"12345678.12345679\","
        "\"transparent\":\"0.00000001\"}";
    static const char changed[] = "{\"private\":\"12345678.12345679\","
        "\"transparent\":\"0.00000009\"}";
    return !help && (atomic_load(&rest_stream_delta) ?
        json_read(result, changed, sizeof(changed) - 1) :
        json_read(result, balance, sizeof(balance) - 1));
}

static bool rest_wallet_phrase(const struct json_value *params, bool help,
                               struct json_value *result)
{
    (void)params;
    if (help || atomic_load(&rest_phrase_mode) == REST_PHRASE_ERROR)
        return false;
    json_set_object(result);
    struct json_value not_covered = {0};
    json_set_array(&not_covered);
    bool ok = json_push_kv_bool(result, "available", true) &&
        json_push_kv_str(result, "fingerprint",
            atomic_load(&rest_phrase_mode) == REST_PHRASE_INVALID ?
            "g123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" :
            REST_PHRASE_FP) &&
        json_push_kv(result, "not_covered", &not_covered) &&
        json_push_kv_str(result, "words", "secret-do-not-leak");
    json_free(&not_covered);
    return ok;
}

static bool rest_transactions(const struct json_value *params, bool help,
                              struct json_value *result)
{
    (void)params;
    static const char changed[] = "[{\"txid\":\"" UNIQUE_ID "\",\"height\":25,"
        "\"delta_zat\":8,\"confs\":2,\"shielded\":true},"
        "{\"txid\":\"" MATCH_ID1 "\",\"height\":24,\"amount\":0.00000007,"
        "\"confirmations\":3}]";
    if (help) return false;
    return atomic_load(&rest_stream_delta) ?
        json_read(result, changed, sizeof(changed) - 1) : json_read(result, "[]", 2);
}

static bool rest_mempool_info(const struct json_value *params, bool help,
                              struct json_value *result)
{
    (void)params;
    static const char info[] =
        "{\"size\":4,\"bytes\":900,\"added_total\":7,\"removed_direct_total\":1,"
        "\"removed_for_block_total\":2,\"removed_for_branch_total\":0,\"cleared_total\":0}";
    return !help && json_read(result, info, sizeof(info) - 1);
}

static bool rest_peer_info(const struct json_value *params, bool help,
                           struct json_value *result)
{
    (void)params;
    static const char info[] =
        "[{\"id\":3,\"addr\":\"203.0.113.9:18054\",\"version\":170015,"
        "\"inbound\":false,\"subver\":\"/Z23:0.1/\",\"bytessent\":10,\"bytesrecv\":20},"
        "{\"id\":4,\"addrlocal\":\"127.0.0.1:18054\",\"addrbind\":\"0.0.0.0:18054\","
        "\"inbound\":true,\"version\":170015}]";
    return !help && json_read(result, info, sizeof(info) - 1);
}

static bool rest_peer_count(const struct json_value *params, bool help, struct json_value *result)
{
    (void)params;
    if (help)
        return false;
    json_set_int(result, 12);
    return true;
}

static bool rest_snapshot_rpc_setup(struct rpc_table *table)
{
    const struct rpc_command wallet = {"wallet", "getwalletinfo", rest_wallet_info, true};
    const struct rpc_command balance = {"wallet", "z_gettotalbalance", rest_wallet_balance, true};
    const struct rpc_command phrase = {"wallet", "z_getphraseinfo", rest_wallet_phrase, true};
    const struct rpc_command peers = {"network", "getconnectioncount", rest_peer_count, true};
    const struct rpc_command txs = {"wallet", "listtransactions", rest_transactions, true};
    const struct rpc_command mempool = {"blockchain", "getmempoolinfo", rest_mempool_info, true};
    const struct rpc_command peerinfo = {"network", "getpeerinfo", rest_peer_info, true};
    return rpc_table_append(table, &wallet) && rpc_table_append(table, &balance) &&
        rpc_table_append(table, &phrase) &&
        rpc_table_append(table, &peers) && rpc_table_append(table, &txs) &&
        rpc_table_append(table, &mempool) && rpc_table_append(table, &peerinfo);
}

static bool rest_legacy(const struct json_value *params, bool help, struct json_value *result)
{
    (void)params;
    if (help) return false;
    json_set_str(result, "legacy result");
    return result->type == JSON_STR;
}

static int rest_loopback(void)
{
    int failures = 0;
    TEST_CASE("agent REST recognizes only known loopback peer addresses") {
        struct rpc_http_peer_key key = {0};
        ASSERT(!rpc_http_peer_key_is_loopback(key));
        struct sockaddr_in address = rest_address(0);
        ASSERT(!rpc_http_middleware_peer_key((struct sockaddr *)&address, 1, &key));
        ASSERT(!rpc_http_peer_key_is_loopback(key));
        ASSERT(rpc_http_middleware_peer_key((struct sockaddr *)&address, sizeof(address), &key));
        ASSERT(rpc_http_peer_key_is_loopback(key));
        address.sin_addr.s_addr = htonl(0xc0000201);
        ASSERT(rpc_http_middleware_peer_key((struct sockaddr *)&address, sizeof(address), &key));
        ASSERT(!rpc_http_peer_key_is_loopback(key));
        struct sockaddr_in6 address6 = {.sin6_family = AF_INET6};
        address6.sin6_addr.s6_addr[15] = 1;
        ASSERT(rpc_http_middleware_peer_key((struct sockaddr *)&address6, sizeof(address6), &key));
        ASSERT(rpc_http_peer_key_is_loopback(key));
        address6.sin6_addr.s6_addr[0] = 0x20;
        ASSERT(rpc_http_middleware_peer_key((struct sockaddr *)&address6, sizeof(address6), &key));
        ASSERT(!rpc_http_peer_key_is_loopback(key));
    } TEST_END
    return failures;
}

static bool rest_parse(const struct rest_client *client, struct json_value *answer)
{
    json_set_null(answer);
    return json_read(answer, client->body, strlen(client->body));
}

static int rest_command_routes(struct rest_client *client)
{
    int failures = 0;
    struct json_value answer = {0};
    TEST_CASE("agent REST index, OpenAPI and command results over authenticated HTTP") {
        ASSERT_EQ(rest_json(client, "GET", REST, NULL), 200);
        ASSERT(rest_parse(client, &answer));
        ASSERT(json_get_bool(json_get(&answer, "ok")));
        ASSERT(rest_string(json_get(&answer, "api"), "z23.agent_rest.v1"));
        ASSERT(rest_string(json_get(&answer, "openapi"), REST "/openapi.json"));
        ASSERT(json_get_int(json_get(&answer, "commands_count")) > 0);
        ASSERT(json_size(json_get(&answer, "endpoints")) == 31);
        ASSERT(strstr(client->body, "\"GET " REST "/contrib/badge.svg\""));
        ASSERT(strstr(client->body, "\"GET " REST "/contrib/missions\""));
        ASSERT(strstr(client->body, "\"GET " REST "/health\""));
        ASSERT(strstr(client->body, "\"GET " REST "/mempool\""));
        ASSERT(strstr(client->body, "\"GET " REST "/peers\""));
        ASSERT(strstr(client->body, "\"GET " SNAPSHOT "\""));
        ASSERT(strstr(client->body, "\"GET " STREAM "\""));
        ASSERT(rest_string(json_get(&answer, "principal"), "legacy_cookie"));

        ASSERT_EQ(rest_json(client, "GET", REST "/openapi.json", NULL), 200);
        ASSERT(rest_parse(client, &answer));
        ASSERT(rest_string(json_get(&answer, "openapi"), "3.1.0"));
        ASSERT(strlen(client->body) < 256u * 1024u);
        const struct json_value *paths = json_get(&answer, "paths");
        ASSERT(json_get(paths, REST "/commands"));
        ASSERT(json_get(json_get(paths, REST "/auth/mint"), "post"));
        ASSERT(json_get(json_get(paths, REST "/auth/attenuate"), "post"));
        ASSERT(json_get(json_get(paths, SNAPSHOT), "get"));
        ASSERT(json_get(json_get(paths, STREAM), "get"));
        ASSERT(strstr(client->body, "\"text/event-stream\""));
        const struct json_value *post = json_get(json_get(paths, BOARD), "post");
        ASSERT(json_size(json_get(post, "parameters")) == 1);
        const struct json_value *schemes = json_get(json_get(&answer, "components"), "securitySchemes");
        ASSERT(rest_string(json_get(json_get(schemes, "zcap"), "scheme"), "bearer"));

        ASSERT_EQ(rest_json(client, "GET", REST "/commands", NULL), 200);
        ASSERT(rest_parse(client, &answer));
        ASSERT(json_get_bool(json_get(&answer, "ok")));
        ASSERT(strstr(client->body, "\"discover.help\""));

        ASSERT_EQ(rest_json(client, "GET", HELP, NULL), 200);
        ASSERT(rest_parse(client, &answer));
        ASSERT(rest_string(json_get(json_get(&answer, "command"), "path"), "discover.help"));

        ASSERT_EQ(rest_json(client, "POST", HELP, "{}"), 200);
        ASSERT_EQ(rest_json(client, "POST", HELP, "{\"path\":\"discover.help\"}"), 200);
        ASSERT(rest_parse(client, &answer));
        ASSERT(json_get_bool(json_get(&answer, "ok")));
        ASSERT(rest_string(json_get(&answer, "schema"), "zcl.result.v1"));
        ASSERT(rest_string(json_get(&answer, "command"), "discover.help"));
        const struct json_value *data = json_get(&answer, "data");
        ASSERT(rest_string(json_get(data, "schema"), "zcl.command_spec.v1"));
        ASSERT(rest_string(json_get(data, "path"), "discover.help"));

        ASSERT_EQ(rest_json(client, "POST", REST "/commands/does.not.exist", "{}"), 404);
        ASSERT_EQ(rest_json(client, "POST", REST "/commands/core.epoch.anchor", "{}"), 403);
        ASSERT_EQ(rest_json(client, "DELETE", REST, NULL), 405);
        ASSERT_EQ(rest_json(client, "POST", "/",
                            "{\"method\":\"agent_rest_legacy\",\"params\":[],\"id\":17}"), 200);
        ASSERT(rest_parse(client, &answer));
        ASSERT_EQ(json_get_int(json_get(&answer, "id")), 17);
        ASSERT(rest_string(json_get(&answer, "result"), "legacy result"));
        const struct json_value *error = json_get(&answer, "error");
        ASSERT(error && error->type == JSON_NULL);
    } TEST_END
    json_free(&answer);
    return failures;
}

static int rest_board_routes(struct rest_client *client)
{
    int failures = 0;
    struct json_value answer = {0};
    TEST_CASE("agent REST board projects public posts and resolves unique ID prefixes") {
        ASSERT_EQ(rest_json(client, "POST", BOARD,
                            "{\"room\":\"contrib\",\"text\":\"fixture post\"}"), 201);
        ASSERT(rest_parse(client, &answer));
        ASSERT(rest_string(json_get(&answer, "id"), UNIQUE_ID));

        ASSERT_EQ(rest_json(client, "GET", BOARD "?scope=public&room=contrib", NULL), 200);
        ASSERT(rest_parse(client, &answer));
        const struct json_value *row = json_at(json_get(&answer, "posts"), 0);
        ASSERT(rest_string(json_get(row, "id"), UNIQUE_ID));
        ASSERT(rest_string(json_get(row, "room"), "contrib"));
        ASSERT(rest_string(json_get(row, "scope"), "public"));

        ASSERT_EQ(rest_json(client, "GET", BOARD "/01234567?room=contrib", NULL), 200);
        ASSERT(rest_parse(client, &answer));
        ASSERT(rest_string(json_get(&answer, "id"), UNIQUE_ID));
        ASSERT_EQ(rest_json(client, "GET", BOARD "/not-hex?room=contrib", NULL), 400);
        ASSERT(rest_parse(client, &answer));
        ASSERT(rest_string(json_get(json_get(&answer, "error"), "code"), "INVALID_ID"));
        ASSERT_EQ(rest_json(client, "GET", BOARD "/aaaaaaaa?room=contrib", NULL), 409);
        ASSERT(rest_parse(client, &answer));
        ASSERT(rest_string(json_get(json_get(&answer, "error"), "code"), "AMBIGUOUS_PREFIX"));
        ASSERT_EQ(rest_json(client, "GET", BOARD "/deadbeef?room=contrib", NULL), 404);

        ASSERT_EQ(rest_json(client, "GET", REST "/board/status", NULL), 200);
        ASSERT(rest_parse(client, &answer));
        ASSERT_EQ(json_get_int(json_get(&answer, "posts")), 3);
    } TEST_END
    json_free(&answer);
    return failures;
}

static bool rest_empty_staging(const char *dir)
{
    char path[4096];
    int n = snprintf(path, sizeof(path), "%s/tmp", dir);
    if (n <= 0 || (size_t)n >= sizeof(path)) return false;
    struct platform_directory_list contents = {0};
    bool empty = platform_directory_list_real_sorted(path, &contents) && contents.count == 0;
    platform_directory_list_free(&contents);
    return empty;
}

static int rest_contrib_routes(struct rest_client *client, const char *dir)
{
    int failures = 0;
    struct json_value answer = {0};
    TEST_CASE("agent REST contributor status and raw dry run clean up the bundle") {
        ASSERT_EQ(rest_json(client, "GET", REST "/contrib/status", NULL), 200);
        ASSERT(rest_parse(client, &answer));
        ASSERT(json_get_bool(json_get(json_get(&answer, "data"), "agreed")));

        static const unsigned char bundle[] = {'b', 'u', 'n', 'd', 'l', 'e', 0, 255};
        ASSERT_EQ(rest_request(client, "POST", REST "/contrib/submit?dry_run=1",
                               true, "application/octet-stream", bundle, sizeof(bundle)), 200);
        ASSERT(rest_parse(client, &answer));
        const struct json_value *data = json_get(&answer, "data");
        ASSERT(json_get_bool(json_get(data, "dry_run")));
        ASSERT_EQ(json_get_int(json_get(data, "bundle_bytes")), (int64_t)sizeof(bundle));
        ASSERT(rest_string(json_get(data, "bundle_sha256"),
                           "32a8d1b27bbb9a960ea8280ae69c6e46fae37bc57322bf25d72b83acb93ecf38"));
        ASSERT(rest_empty_staging(dir));
        ASSERT_EQ(rest_request(client, "POST", REST "/contrib/submit?dry_run=typo",
                               true, "application/octet-stream", bundle, sizeof(bundle)), 400);

        /* Inline submission reaches the same stub RPC table from the native
         * command. The fixture has no board DB or remote RPC listener. */
        ASSERT_EQ(rest_request(client, "POST", REST "/contrib/submit?ref=" UNIQUE_ID,
                               true, "application/octet-stream", bundle, sizeof(bundle)), 200);
        ASSERT(rest_parse(client, &answer));
        data = json_get(&answer, "data");
        ASSERT(rest_string(json_get(data, "transport"), "inline_board_post"));
        ASSERT(rest_string(json_get(data, "post_id"), UNIQUE_ID));
        ASSERT(rest_empty_staging(dir));
        ASSERT_EQ(rest_request(client, "POST", REST "/contrib/submit?dry_run=1",
                               true, "application/octet-stream", NULL, 11u * 1024u * 1024u), 413);
        ASSERT(rest_empty_staging(dir));
    } TEST_END
    json_free(&answer);
    return failures;
}

static int rest_cookie_free(struct rest_client *client)
{
    int failures = 0;
    struct json_value answer = {0};
    TEST_CASE("public TCP discovery, board, work and wiki need no cookie") {
        ASSERT_EQ(rest_public(client, "GET", REST, NULL), 200);
        ASSERT(rest_parse(client, &answer));
        ASSERT(rest_string(json_get(&answer, "principal"), "public"));
        ASSERT_EQ(json_size(json_get(&answer, "caps")), 1);
        ASSERT(rest_string(json_at(json_get(&answer, "caps"), 0), "public_read"));
        ASSERT_EQ(rest_public(client, "GET", REST "/status", NULL), 200);
        ASSERT(rest_parse(client, &answer));
        ASSERT_EQ(json_get_int(json_get(&answer, "blocks")), 23);
        ASSERT_EQ(rest_public(client, "GET", REST "/commands", NULL), 200);
        ASSERT_EQ(rest_public(client, "GET", BOARD "?scope=public", NULL), 200);
        ASSERT_EQ(rest_public(client, "GET", REST "/board/status", NULL), 200);
        ASSERT(rest_parse(client, &answer));
        ASSERT(rest_string(json_get(&answer, "scope"), "public"));
        ASSERT(!json_get(&answer, "posts"));
        ASSERT_EQ(rest_public(client, "GET", REST "/work?level=haiku&limit=2", NULL), 200);
        ASSERT_EQ(rest_public(client, "GET", REST "/wiki", NULL), 200);
        ASSERT_EQ(rest_public(client, "GET", REST "/wiki?scope=fleet&q=secret", NULL), 401);
        ASSERT_EQ(rest_public(client, "GET", BOARD "?scope=%66leet", NULL), 401);
        ASSERT(strstr(client->body, "AUTH_REQUIRED"));
        ASSERT_EQ(rest_public(client, "GET", BOARD "/" FLEET_ID, NULL), 401);
        ASSERT(!strstr(client->body, "private fixture"));
        ASSERT_EQ(rest_public(client, "GET", REST "/contrib/status", NULL), 401);
        ASSERT_EQ(rest_public(client, "POST", BOARD, "{}"), 401);
        ASSERT(strstr(client->body, "AUTH_REQUIRED") && strstr(client->body, "api.sock"));
    } TEST_END
    json_free(&answer);
    return failures;
}

static int rest_browser_guards(struct rest_client *client)
{
    int failures = 0;
    TEST_CASE("loopback TCP REST rejects rebinding, browser headers and invalid authorization") {
        client->host = "evil.com:8023";
        ASSERT_EQ(rest_public(client, "GET", REST, NULL), 421);
        ASSERT(strstr(client->body, "DNS_REBINDING_BLOCKED"));
        client->host = NULL;
        client->extra_headers = "Origin: https://evil.com\r\n";
        ASSERT_EQ(rest_json(client, "GET", REST, NULL), 403);
        ASSERT(strstr(client->body, "CROSS_SITE_BLOCKED"));
        client->extra_headers = "Sec-Fetch-Site: cross-site\r\n";
        ASSERT_EQ(rest_public(client, "GET", REST, NULL), 403);
        ASSERT(strstr(client->body, "CROSS_SITE_BLOCKED"));
        client->extra_headers = "Sec-Fetch-Site: NoNe\r\n";
        ASSERT_EQ(rest_public(client, "GET", REST, NULL), 200);
        client->extra_headers = "Host: 127.0.0.1\r\n";
        ASSERT_EQ(rest_public(client, "GET", REST, NULL), 413);
        client->extra_headers = "Origin: a\r\nOrigin: b\r\n";
        ASSERT_EQ(rest_public(client, "GET", REST, NULL), 413);
        client->extra_headers = "Sec-Fetch-Site: none\r\nSec-Fetch-Site: none\r\n";
        ASSERT_EQ(rest_public(client, "GET", REST, NULL), 413);
        client->extra_headers = "Authorization: Basic invalid\r\n";
        ASSERT_EQ(rest_public(client, "GET", REST, NULL), 401);
        ASSERT(strstr(client->body, "UNAUTHORIZED"));
    } TEST_END
    client->host = NULL;
    client->extra_headers = NULL;
    return failures;
}

#if !defined(_WIN32)
static bool rest_stale_socket(const char *dir)
{
    struct sockaddr_un address = {.sun_family = AF_UNIX};
    int len = snprintf(address.sun_path, sizeof(address.sun_path), "%s/api.sock", dir);
    if (len < 0 || (size_t)len >= sizeof(address.sun_path))
        return false;
    platform_socket_t fd = platform_socket_open(AF_UNIX, SOCK_STREAM, 0, true, false);
    if (fd == PLATFORM_SOCKET_INVALID)
        return false;
    bool bound = platform_socket_bind(fd, (struct sockaddr *)&address, sizeof(address)) == 0;
    platform_socket_close(fd);
    return bound;
}

static int rest_unix_routes(struct rest_client *client)
{
    int failures = 0;
    char path[108];
    struct json_value answer = {0};
    TEST_CASE("local AF_UNIX peer needs no cookie and has no custody grant") {
        ASSERT(rpc_http_unix_socket_path(path, sizeof(path)));
        struct stat info;
        ASSERT_EQ(stat(path, &info), 0);
        ASSERT_EQ(info.st_mode & 0777, 0600);
        client->unix_path = path;
        ASSERT_EQ(rest_public(client, "GET", REST, NULL), 200);
        ASSERT(rest_parse(client, &answer));
        ASSERT(rest_string(json_get(&answer, "principal"), "peercred"));
        ASSERT(rest_string(json_get(&answer, "unix_socket"), path));
        ASSERT_EQ(json_size(json_get(&answer, "caps")), 4);
        ASSERT_EQ(rest_public(client, "POST", BOARD,
                            "{\"room\":\"contrib\",\"text\":\"fixture post\"}"), 201);
        ASSERT_EQ(rest_public(client, "POST", HELP, "{}"), 200);
        ASSERT_EQ(rest_public(client, "POST", REST "/commands/core.epoch.anchor", "{}"), 403);
        ASSERT(strstr(client->body, "CUSTODY_DENIED"));
    } TEST_END
    client->unix_path = NULL;
    json_free(&answer);
    return failures;
}
#endif

#define AUTH_MINT REST "/auth/mint"
#define AUTH_ATTENUATE REST "/auth/attenuate"
#define POST_BODY "{\"room\":\"contrib\",\"text\":\"fixture post\"}"

static void rest_set_bearer(struct rest_client *client, const char *token)
{
    snprintf(client->auth, sizeof(client->auth), "Authorization: Bearer %s\r\n", token);
}

static bool rest_snapshot_shape(struct rest_client *client, const char *expected)
{
    return strstr(client->response, "\r\nContent-Type: application/json\r\n") &&
        strcmp(client->body, expected) == 0;
}

static const char snapshot_ready[] =
    "{\"status\":{\"serving\":true,\"phase\":\"ready\",\"progress_pct\":100},"
    "\"chain\":{\"chain\":\"main\",\"blocks\":23,\"headers\":24,\"best_time\":1796606000,"
    "\"ibd\":false,\"peers\":12,\"solps\":0,\"difficulty\":1.25},"
    "\"wallet\":{\"private_zat\":1234567812345679,\"transparent_zat\":1,\"pending_zat\":3,"
    "\"tx_count\":6,\"locked\":true,\"scanned_height\":22," REST_PHRASE_FIELDS "}}";

/* SSE has no Content-Length. Read through a bounded marker, retaining every
 * received byte so split headers and split event frames exercise the listener. */
static bool rest_stream_read(struct rest_client *client, platform_socket_t fd,
                             size_t *used, const char *marker)
{
    while (*used < client->capacity - 1) {
        const char *found = strstr(client->response, marker);
        if (found && (!strstr(marker, "event:") || strstr(found, "\n\n")))
            return true;
        int count = platform_socket_receive(fd, client->response + *used,
                                            client->capacity - 1 - *used);
        if (count <= 0) return false;
        *used += (size_t)count;
        client->response[*used] = '\0';
    }
    return false;
}

static platform_socket_t rest_stream_open(struct rest_client *client,
                                          const char *query, const char *headers)
{
    platform_socket_t fd = rest_connect(client);
    if (fd == PLATFORM_SOCKET_INVALID) return fd;
    char request[1024];
    int n = snprintf(request, sizeof(request),
        "GET " STREAM "%s HTTP/1.1\r\nHost: %s\r\n%s\r\n",
        query, client->unix_path ? "localhost" : client->ipv6 ? "[::1]" : "127.0.0.1",
        headers ? headers : "");
    client->response[0] = '\0';
    if (n > 0 && (size_t)n < sizeof(request) &&
        platform_socket_send_all(fd, request, (size_t)n)) return fd;
    platform_socket_close(fd);
    return PLATFORM_SOCKET_INVALID;
}

static int rest_stream_tcp(struct rest_client *client)
{
    int failures = 0;
    platform_socket_t fd = PLATFORM_SOCKET_INVALID;
    size_t used = 0;
    TEST_CASE("Public TCP SSE contains only status and chain and rejects writes and origins") {
        ASSERT_EQ(rest_public(client, "POST", STREAM, "{}"), 405);
        client->host = "evil.invalid";
        ASSERT_EQ(rest_public(client, "GET", STREAM "?max_events=2", NULL), 421);
        client->host = NULL;
        client->extra_headers = "Origin: https://example.invalid\r\n";
        ASSERT_EQ(rest_public(client, "GET", STREAM "?max_events=2", NULL), 403);
        client->extra_headers = "Sec-Fetch-Site: cross-site\r\n";
        ASSERT_EQ(rest_public(client, "GET", STREAM "?max_events=2", NULL), 403);
        client->extra_headers = NULL;
        fd = rest_stream_open(client, "?max_events=2", NULL);
        ASSERT(fd != PLATFORM_SOCKET_INVALID);
        ASSERT(rest_stream_read(client, fd, &used, "event: chain\n"));
        /* Bounded streams close after their final complete frame. */
        bool closed = false;
        while (used < client->capacity - 1) {
            int n = platform_socket_receive(fd, client->response + used,
                                            client->capacity - 1 - used);
            if (n <= 0) {
                closed = n == 0;
                break;
            }
            used += (size_t)n;
            client->response[used] = '\0';
        }
        ASSERT(strstr(client->response, "HTTP/1.1 200"));
        ASSERT(strstr(client->response, "Content-Type: text/event-stream"));
        ASSERT(strstr(client->response, "event: status\n"));
        ASSERT(strstr(client->response, "event: chain\n"));
        ASSERT(closed);
        const char *event = strstr(client->response, "event: ");
        ASSERT(event);
        event = strstr(event + 7, "event: ");
        ASSERT(event && !strstr(event + 7, "event: "));
        ASSERT(!strstr(client->response, "event: wallet\n"));
        ASSERT(!strstr(client->response, "event: tx\n"));
        ASSERT(!strstr(client->response, "private_zat"));
        ASSERT(!strstr(client->response, "fixture recovery"));
    } TEST_END
    client->extra_headers = NULL;
    client->host = NULL;
    if (fd != PLATFORM_SOCKET_INVALID) platform_socket_close(fd);
    return failures;
}

#if !defined(_WIN32)
static int rest_stream_warmup(struct rest_client *client)
{
    int failures = 0;
    size_t used = 0;
    char path[108];
    platform_socket_t fd = PLATFORM_SOCKET_INVALID;
    TEST_CASE("One Unix SSE connection streams warmup through readiness") {
        ASSERT(rpc_http_unix_socket_path(path, sizeof(path)));
        client->unix_path = path;
        set_rpc_warmup_started("Opening database");
        fd = rest_stream_open(client, "", NULL);
        ASSERT(fd != PLATFORM_SOCKET_INVALID);
        ASSERT(rest_stream_read(client, fd, &used, "event: status\ndata: "
            "{\"serving\":false,\"phase\":\"Opening database\",\"progress_pct\":5}\n\n"));
        set_rpc_warmup_status("Loading block index");
        ASSERT(rest_stream_read(client, fd, &used, "event: status\ndata: "
            "{\"serving\":false,\"phase\":\"Loading block index\",\"progress_pct\":65}\n\n"));
        set_rpc_warmup_finished();
        ASSERT(rest_stream_read(client, fd, &used, "event: status\ndata: "
            "{\"serving\":true,\"phase\":\"ready\",\"progress_pct\":100}\n\n"));
    } TEST_END
    if (fd != PLATFORM_SOCKET_INVALID) platform_socket_close(fd);
    client->unix_path = NULL;
    set_rpc_warmup_finished();
    return failures;
}

static int rest_stream_unix(struct rest_client *client)
{
    int failures = 0;
    platform_socket_t fd = PLATFORM_SOCKET_INVALID;
    size_t used = 0;
    char path[108];
    TEST_CASE("Cookie-free Unix SSE resumes IDs and emits live chain wallet and transaction deltas") {
        ASSERT(rpc_http_unix_socket_path(path, sizeof(path)));
        client->unix_path = path;
        fd = rest_stream_open(client, "", "Last-Event-ID: 41\r\n");
        ASSERT(fd != PLATFORM_SOCKET_INVALID);
        ASSERT(rest_stream_read(client, fd, &used, "id: 44\nevent: wallet\n"));
        ASSERT(strstr(client->response, "id: 42\nevent: status\n"));
        ASSERT(strstr(client->response, "id: 43\nevent: chain\n"));
        ASSERT(strstr(client->response, "\"private_zat\":1234567812345679"));
        ASSERT(strstr(client->response, REST_PHRASE_FIELDS "}\n\n"));
        atomic_store(&rest_stream_delta, true);
        ASSERT(rest_stream_read(client, fd, &used, "event: tx\n"));
        ASSERT(rest_stream_read(client, fd, &used, "\"delta_zat\":7"));
        ASSERT(strstr(client->response, "\"blocks\":25"));
        ASSERT(strstr(client->response, "\"transparent_zat\":9"));
        ASSERT(strstr(client->response, "\"delta_zat\":8"));
        ASSERT(strstr(client->response, "\"confs\":2"));
        ASSERT(strstr(client->response, "\"shielded\":true"));
        ASSERT(!strstr(client->response, "fixture recovery"));
        ASSERT(!strstr(client->response, "fixture key"));
        ASSERT(!strstr(client->response, "secret-do-not-leak"));
    } TEST_END
    if (fd != PLATFORM_SOCKET_INVALID) platform_socket_close(fd);
    client->unix_path = NULL;
    atomic_store(&rest_stream_delta, false);
    return failures;
}
#endif

static int rest_stream_capacity(struct rest_client *client)
{
    int failures = 0;
    platform_socket_t streams[3] = {PLATFORM_SOCKET_INVALID, PLATFORM_SOCKET_INVALID,
                                    PLATFORM_SOCKET_INVALID};
    platform_socket_t replacement = PLATFORM_SOCKET_INVALID;
    TEST_CASE("Three SSE streams preserve a general worker and disconnect releases admission") {
        for (size_t i = 0; i < 3; ++i) {
            size_t used = 0;
            streams[i] = rest_stream_open(client, "", NULL);
            ASSERT(streams[i] != PLATFORM_SOCKET_INVALID);
            ASSERT(rest_stream_read(client, streams[i], &used, "event: chain\n"));
        }
        ASSERT_EQ(rest_public(client, "GET", STREAM "?max_events=2", NULL), 503);
        ASSERT(strcmp(client->body,
            "{\"error\":\"SSE stream limit reached\",\"code\":\"SSE_LIMIT\"}") == 0);
        ASSERT_EQ(rest_public(client, "GET", REST, NULL), 200);
        platform_socket_close(streams[0]);
        streams[0] = PLATFORM_SOCKET_INVALID;
        int status = 503;
        for (unsigned attempt = 0; attempt < 40 && status == 503; ++attempt) {
            platform_sleep_ms(50); /* real-clock: Wait for actual socket EOF to release the worker slot. */
            size_t used = 0;
            replacement = rest_stream_open(client, "?max_events=2", NULL);
            ASSERT(replacement != PLATFORM_SOCKET_INVALID);
            ASSERT(rest_stream_read(client, replacement, &used, "\r\n\r\n"));
            ASSERT_EQ(sscanf(client->response, "HTTP/1.1 %d", &status), 1);
            platform_socket_close(replacement);
            replacement = PLATFORM_SOCKET_INVALID;
        }
        ASSERT_EQ(status, 200);
    } TEST_END
    if (replacement != PLATFORM_SOCKET_INVALID) platform_socket_close(replacement);
    for (size_t i = 0; i < 3; ++i)
        if (streams[i] != PLATFORM_SOCKET_INVALID) platform_socket_close(streams[i]);
    return failures;
}

static int rest_stream_stop(struct rest_client *client)
{
    int failures = 0;
    platform_socket_t stream = PLATFORM_SOCKET_INVALID;
    bool active = false;
    for (unsigned attempt = 0; attempt < 40 && !active; ++attempt) {
        size_t used = 0;
        stream = rest_stream_open(client, "", NULL);
        if (stream == PLATFORM_SOCKET_INVALID) break;
        if (rest_stream_read(client, stream, &used, "\r\n\r\n") &&
            strstr(client->response, "HTTP/1.1 200")) {
            active = rest_stream_read(client, stream, &used, "event: chain\n");
            break;
        }
        platform_socket_close(stream);
        stream = PLATFORM_SOCKET_INVALID;
        platform_sleep_ms(50); /* real-clock: Wait for actual socket teardown before opening the shutdown fixture. */
    }
    int64_t before = platform_time_monotonic_ms();
    rpc_http_stop();
    int64_t elapsed = platform_time_monotonic_ms() - before;
    int count = -1;
    if (stream != PLATFORM_SOCKET_INVALID) {
        char remaining[4096];
        do {
            count = platform_socket_receive(stream, remaining, sizeof(remaining));
        } while (count > 0);
    }
    TEST_CASE("Stopping the listener promptly interrupts an active SSE stream") {
        ASSERT(active);
        ASSERT(elapsed >= 0 && elapsed < 1000); /* real-clock: Bound the real server thread joins. */
        ASSERT_EQ(count, 0);
    } TEST_END
    if (stream != PLATFORM_SOCKET_INVALID) platform_socket_close(stream);
    return failures;
}

static int rest_snapshot_tcp(struct rest_client *client)
{
    int failures = 0;
    TEST_CASE("Wallet snapshot is private and read-only on loopback TCP") {
        ASSERT_EQ(rest_public(client, "GET", SNAPSHOT, NULL), 401);
        ASSERT(strstr(client->body, "<datadir>/api.sock"));
        ASSERT(!strstr(client->body, "private_zat"));
        ASSERT_EQ(rest_json(client, "GET", SNAPSHOT, NULL), 200);
        ASSERT(rest_snapshot_shape(client, snapshot_ready));
        ASSERT(!strstr(client->body, "secret-do-not-leak"));
        ASSERT_EQ(rest_json(client, "POST", SNAPSHOT, "{}"), 405);
    } TEST_END
    return failures;
}

static int rest_snapshot_phrase_fallback(struct rest_client *client)
{
    int failures = 0;
    TEST_CASE("Wallet snapshot tolerates phrase RPC failure and rejects a non-hex fingerprint") {
        atomic_store(&rest_phrase_mode, REST_PHRASE_ERROR);
        ASSERT_EQ(rest_json(client, "GET", SNAPSHOT, NULL), 200);
        ASSERT(strstr(client->body, "\"phrase_avail\":false,\"phrase_fp\":\"\""));
        atomic_store(&rest_phrase_mode, REST_PHRASE_INVALID);
        ASSERT_EQ(rest_json(client, "GET", SNAPSHOT, NULL), 200);
        ASSERT(strstr(client->body, "\"phrase_avail\":true,\"phrase_fp\":\"\""));
        ASSERT(!strstr(client->body, "secret-do-not-leak"));
    } TEST_END
    atomic_store(&rest_phrase_mode, REST_PHRASE_READY);
    return failures;
}

static int rest_snapshot_warmup(struct rest_client *client)
{
    static const char expected[] =
        "{\"status\":{\"serving\":false,\"phase\":\"Loading block index\",\"progress_pct\":65},"
        "\"chain\":{\"chain\":\"\",\"blocks\":0,\"headers\":0,\"best_time\":0,"
        "\"ibd\":true,\"peers\":0,\"solps\":0,\"difficulty\":0},"
        "\"wallet\":{\"private_zat\":0,\"transparent_zat\":0,\"pending_zat\":0,\"tx_count\":0,"
        "\"locked\":false,\"scanned_height\":0,\"phrase_avail\":false,\"phrase_fp\":\"\"}}";
    int failures = 0;
    set_rpc_warmup_started("Loading block index");
    TEST_CASE("Wallet snapshot has a complete zeroed response during warmup") {
#if !defined(_WIN32)
        char path[108];
        ASSERT(rpc_http_unix_socket_path(path, sizeof(path)));
        client->unix_path = path;
        ASSERT_EQ(rest_public(client, "GET", SNAPSHOT, NULL), 200);
#else
        ASSERT_EQ(rest_json(client, "GET", SNAPSHOT, NULL), 200);
#endif
        ASSERT(rest_snapshot_shape(client, expected));
        ASSERT_EQ(rest_public(client, "GET", REST "/status", NULL), 503);
        ASSERT(strstr(client->body, "\"serving\":false,\"phase\":\"Loading block index\",\"progress_pct\":65"));
        client->unix_path = NULL;
        ASSERT_EQ(rest_json(client, "POST", "/",
            "{\"method\":\"agent_rest_legacy\",\"params\":[],\"id\":1}"), 200);
        ASSERT(strstr(client->body, "\"code\":-28"));
        set_rpc_warmup_started("\t\n");
        ASSERT_EQ(rest_public(client, "GET", REST "/status", NULL), 503);
        ASSERT(strstr(client->body, "\"serving\":false,\"phase\":\"starting\",\"progress_pct\":10"));
    } TEST_END
    client->unix_path = NULL;
    set_rpc_warmup_finished();
    return failures;
}

#if !defined(_WIN32)
static int rest_snapshot_unix(struct rest_client *client)
{
    static const char request[] = "GET " SNAPSHOT " HTTP/1.0\r\n\r\n";
    int failures = 0;
    platform_socket_t fd = PLATFORM_SOCKET_INVALID;
    char path[108];
    TEST_CASE("Wallet snapshot works over api.sock with zero headers and no cookie") {
        ASSERT(rpc_http_unix_socket_path(path, sizeof(path)));
        client->unix_path = path;
        fd = rest_connect(client);
        ASSERT(fd != PLATFORM_SOCKET_INVALID);
        ASSERT(platform_socket_send_all(fd, request, sizeof(request) - 1));
        ASSERT_EQ(rest_receive(client, fd), 200);
        ASSERT(rest_snapshot_shape(client, snapshot_ready));
    } TEST_END
    if (fd != PLATFORM_SOCKET_INVALID)
        platform_socket_close(fd);
    client->unix_path = NULL;
    return failures;
}

static int rest_snapshot_scope(struct rest_client *client, const char *scope,
                               const char *cap, int expected)
{
    int failures = 0;
    struct json_value answer = {0};
    char path[108], body[160], saved[sizeof(client->auth)];
    memcpy(saved, client->auth, sizeof(saved));
    TEST_CASE("Wallet snapshot enforces Bearer path and read authority") {
        ASSERT(rpc_http_unix_socket_path(path, sizeof(path)));
        client->unix_path = path;
        snprintf(body, sizeof(body), "{\"caps\":[\"%s\"],\"path_prefix\":\"%s\"}", cap, scope);
        ASSERT_EQ(rest_public(client, "POST", AUTH_MINT, body), 201);
        ASSERT(rest_parse(client, &answer));
        const char *token = json_get_str(json_get(&answer, "token"));
        ASSERT(strncmp(token, "zcap1_", 6) == 0);
        rest_set_bearer(client, token);
        client->unix_path = NULL;
        ASSERT_EQ(rest_json(client, "GET", SNAPSHOT, NULL), expected);
        if (expected == 200) {
            ASSERT(rest_snapshot_shape(client, snapshot_ready));
            ASSERT_EQ(rest_json(client, "POST", SNAPSHOT, "{}"), 405);
        } else {
            ASSERT(strstr(client->body, "CAPABILITY_DENIED"));
            ASSERT(!strstr(client->body, "private_zat"));
        }
    } TEST_END
    client->unix_path = NULL;
    memcpy(client->auth, saved, sizeof(saved));
    memory_cleanse(saved, sizeof(saved));
    json_cleanse_strings(&answer);
    json_free(&answer);
    return failures;
}
#endif

static int rest_retry_routes(struct rest_client *client)
{
    int failures = 0;
    unsigned count = atomic_load(&board_post_calls);
    char first[512];
    TEST_CASE("idempotency replays the original board reply and rejects conflicting input") {
        client->extra_headers = "Idempotency-Key: fixture-post\r\n";
        ASSERT_EQ(rest_json(client, "POST", BOARD, POST_BODY), 201);
        ASSERT_EQ(atomic_load(&board_post_calls), count + 1);
        ASSERT(strlen(client->body) < sizeof(first));
        memcpy(first, client->body, strlen(client->body) + 1);
        ASSERT_EQ(rest_json(client, "POST", BOARD, POST_BODY), 201);
        ASSERT(strcmp(first, client->body) == 0);
        ASSERT_EQ(atomic_load(&board_post_calls), count + 1);
        ASSERT_EQ(rest_json(client, "POST", BOARD, "{}"), 409);
        ASSERT(strstr(client->body, "IDEMPOTENCY_CONFLICT"));
        client->extra_headers = "Idempotency-Key: bad key\r\n";
        ASSERT_EQ(rest_json(client, "POST", BOARD, POST_BODY), 400);
        ASSERT(strstr(client->body, "INVALID_IDEMPOTENCY_KEY"));
        client->extra_headers = "Idempotency-Key: one\r\nidempotency-key: two\r\n";
        ASSERT_EQ(rest_json(client, "POST", BOARD, POST_BODY), 413);
        ASSERT(strstr(client->body, "INVALID_FRAMING"));
        ASSERT_EQ(atomic_load(&board_post_calls), count + 1);
    } TEST_END
    client->extra_headers = NULL;
    return failures;
}

#if !defined(_WIN32)
static int rest_cap_routes(struct rest_client *client)
{
    int failures = 0;
    struct json_value answer = {0};
    char path[108], token[RPC_HTTP_CAP_TOKEN_SIZE];
    char saved[sizeof(client->auth)], narrowed[RPC_HTTP_CAP_TOKEN_SIZE];
    memcpy(saved, client->auth, sizeof(saved));
    TEST_CASE("Unix-only mint and TCP Bearer authentication with offline attenuation") {
        ASSERT_EQ(rest_json(client, "POST", AUTH_MINT, "{}"), 403);
        ASSERT(strstr(client->body, "PEERCRED_REQUIRED"));
        ASSERT(rpc_http_unix_socket_path(path, sizeof(path)));
        client->unix_path = path;
        ASSERT_EQ(rest_public(client, "POST", AUTH_MINT, "{\"caps\":[\"tx_intent\"]}"), 400);
        ASSERT(strstr(client->body, "INVALID_CAP"));
        ASSERT_EQ(rest_public(client, "POST", AUTH_MINT,
            "{\"caps\":[\"public_read\",\"commons_write\"],\"ttl_s\":3600,"
            "\"agent\":\"subagent-1\",\"path_prefix\":\"/api/v1/board\"}"), 201);
        ASSERT(rest_parse(client, &answer));
        const char *minted = json_get_str(json_get(&answer, "token"));
        ASSERT(strncmp(minted, "zcap1_", 6) == 0 && strlen(minted) < sizeof(token));
        memcpy(token, minted, strlen(minted) + 1);
        rest_set_bearer(client, token);
        ASSERT_EQ(rest_json(client, "POST", AUTH_MINT, "{}"), 403);
        ASSERT(strstr(client->body, "PEERCRED_REQUIRED"));
        client->unix_path = NULL;
        ASSERT_EQ(rest_json(client, "POST", BOARD, POST_BODY), 201);
        ASSERT(strstr(client->body, "\"principal\":\"zcap\""));
        failures += rest_retry_routes(client);
        ASSERT_EQ(rest_json(client, "GET", REST "/contrib/status", NULL), 403);
        ASSERT(strstr(client->body, "CAPABILITY_DENIED"));
        ASSERT_EQ(rest_json(client, "GET", REST "/boardroom", NULL), 403);
        ASSERT_EQ(rest_json(client, "POST", AUTH_ATTENUATE, "{\"caps\":[\"public_read\"]}"), 200);
        const struct rpc_http_cap limits = {.caps = RPC_REST_CAP_PUBLIC_READ};
        ASSERT(rpc_http_cap_attenuate(token, &limits, RPC_HTTP_CAP_MASK, narrowed));
        rest_set_bearer(client, narrowed);
        ASSERT_EQ(rest_json(client, "GET", BOARD, NULL), 200);
        ASSERT_EQ(rest_json(client, "POST", BOARD, POST_BODY), 403);
        ASSERT(strstr(client->body, "\"required_cap\":\"commons_write\""));
        client->unix_path = path;
        ASSERT_EQ(rest_json(client, "POST", BOARD, POST_BODY), 403);
        client->unix_path = NULL;
        size_t last = strlen(narrowed) - 1;
        narrowed[last] = narrowed[last] == 'a' ? 'b' : 'a';
        rest_set_bearer(client, narrowed);
        ASSERT_EQ(rest_json(client, "GET", BOARD, NULL), 401);
        ASSERT(strstr(client->body, "UNAUTHORIZED"));
    } TEST_END
    memcpy(client->auth, saved, sizeof(saved));
    client->unix_path = NULL;
    json_cleanse_strings(&answer);
    json_free(&answer);
    memory_cleanse(token, sizeof(token));
    memory_cleanse(narrowed, sizeof(narrowed));
    memory_cleanse(saved, sizeof(saved));
    return failures;
}
#endif

static int rest_cap_attenuation(struct rest_client *client)
{
    int failures = 0;
    char token[RPC_HTTP_CAP_TOKEN_SIZE], body[768], saved[sizeof(client->auth)];
    memcpy(saved, client->auth, sizeof(saved));
    const struct rpc_http_cap expired = {.caps = RPC_REST_CAP_PUBLIC_READ, .expires_at = 1};
    const struct rpc_http_cap cap = {
        .caps = RPC_REST_CAP_PUBLIC_READ, .expires_at = platform_time_wall_unix() + 120,
    };
    TEST_CASE("HTTP attenuation verifies authentic tokens and expired Bearers fail closed") {
        ASSERT(rpc_http_cap_mint(&expired, token));
        rest_set_bearer(client, token);
        ASSERT_EQ(rest_json(client, "GET", BOARD, NULL), 401);
        ASSERT(strstr(client->body, "UNAUTHORIZED"));
        ASSERT(rpc_http_cap_mint(&cap, token));
        snprintf(body, sizeof(body), "{\"token\":\"%s\",\"path_prefix\":\"/api/v1/board\"}", token);
        client->extra_headers = "Idempotency-Key: no-auth-cache\r\n";
        ASSERT_EQ(rest_public(client, "POST", AUTH_ATTENUATE, body), 200);
        rest_set_bearer(client, token);
        ASSERT_EQ(rest_json(client, "POST", AUTH_ATTENUATE, "{\"agent\":\"helper\"}"), 200);
        ASSERT_EQ(rest_json(client, "POST", AUTH_ATTENUATE, "{\"caps\":[\"commons_write\"]}"), 400);
        ASSERT(strstr(client->body, "INVALID_CAVEAT"));
        ASSERT_EQ(rest_json(client, "GET", REST "/contrib/status", NULL), 403);
        ASSERT(strstr(client->body, "\"required_cap\":\"operator_read\""));
    } TEST_END
    memcpy(client->auth, saved, sizeof(saved));
    client->extra_headers = NULL;
    memory_cleanse(saved, sizeof(saved));
    memory_cleanse(token, sizeof(token));
    memory_cleanse(body, sizeof(body));
    return failures;
}

#if !defined(_WIN32)
static int rest_no_cookie_cap(struct rest_client *client)
{
    int failures = 0;
    char path[108];
    struct json_value answer = {0};
    TEST_CASE("nocookie keeps Unix peer credentials and delegated TCP writes") {
        ASSERT(rpc_http_unix_socket_path(path, sizeof(path)));
        client->unix_path = path;
        ASSERT_EQ(rest_public(client, "GET", REST, NULL), 200);
        ASSERT(rest_parse(client, &answer));
        ASSERT(rest_string(json_get(&answer, "principal"), "peercred"));
        ASSERT_EQ(rest_public(client, "POST", AUTH_MINT,
            "{\"caps\":[\"commons_write\"],\"path_prefix\":\"/api/v1/board\"}"), 201);
        ASSERT(rest_parse(client, &answer));
        const char *token = json_get_str(json_get(&answer, "token"));
        ASSERT(token && strncmp(token, "zcap1_", 6) == 0);
        rest_set_bearer(client, token);
        client->unix_path = NULL;
        ASSERT_EQ(rest_json(client, "POST", BOARD, POST_BODY), 201);
        ASSERT(strstr(client->body, "\"principal\":\"zcap\""));
    } TEST_END
    client->unix_path = NULL;
    memory_cleanse(client->auth, sizeof(client->auth));
    json_cleanse_strings(&answer);
    json_free(&answer);
    return failures;
}
#endif

static int rest_no_cookie(struct rest_client *client, const struct rpc_table *table,
                          const char *dir)
{
    int failures = 0;
    char path[4096 + sizeof("/.cookie")];
    snprintf(path, sizeof(path), "%s/.cookie", dir);
    bool started = false;
    struct stat info;
    struct json_value answer = {0};
    const char *legacy = "{\"method\":\"agent_rest_legacy\",\"params\":[],\"id\":1}";
    rpc_http_forbid_cookie(true);
    TEST_CASE("nocookie disables TCP Basic auth and keeps public discovery") {
        set_rpc_warmup_started("Opening database");
        started = rpc_http_start_local(table, client->port, NULL, NULL, dir);
        ASSERT(started);
#if !defined(_WIN32)
        failures += rest_stream_warmup(client);
#endif
        rpc_http_start_deferred(client->port);
        set_rpc_warmup_finished();
        ASSERT(stat(path, &info) == -1 && errno == ENOENT);
        ASSERT_EQ(rest_public(client, "POST", "/", legacy), 401);
        client->extra_headers = "Authorization: Basic Og==\r\n";
        ASSERT_EQ(rest_public(client, "POST", "/", legacy), 401);
        ASSERT_EQ(rest_public(client, "GET", REST, NULL), 401);
        client->extra_headers = NULL;
        ASSERT_EQ(rest_public(client, "GET", REST, NULL), 200);
        ASSERT(rest_parse(client, &answer));
        ASSERT(rest_string(json_get(&answer, "principal"), "public"));
        failures += rest_browser_guards(client);
        failures += rest_stream_tcp(client);
#if !defined(_WIN32)
        failures += rest_stream_unix(client);
        failures += rest_no_cookie_cap(client);
        failures += rest_snapshot_unix(client);
        failures += rest_snapshot_scope(client, SNAPSHOT, "operator_read", 200);
        failures += rest_snapshot_scope(client, REST "/", "operator_read", 200);
        failures += rest_snapshot_scope(client, REST "/status", "operator_read", 403);
        failures += rest_snapshot_scope(client, SNAPSHOT, "public_read", 403);
#endif
        rpc_http_cookie_rotate();
        ASSERT(stat(path, &info) == -1 && errno == ENOENT);
    } TEST_END
    client->extra_headers = NULL;
    if (started) rpc_http_stop();
    set_rpc_warmup_finished();
    rpc_http_forbid_cookie(false);
    json_free(&answer);
    return failures;
}

static bool rest_health_clean(const char *body)
{
    return !strstr(body, "\"wallet\"") && !strstr(body, "\"seed\"") &&
        !strstr(body, "\"balance\"") && !strstr(body, "\"phrase\"") &&
        !strstr(body, "private_");
}

static int rest_health_ready(struct rest_client *client)
{
    int failures = 0;
    static const char body[] =
        "{\"ok\":true,\"ready\":true,\"phase\":\"ready\",\"height\":23,"
        "\"headers\":24,\"peers\":12,\"network\":\"main\"}";
    TEST_CASE("GET /api/v1/health is ready over api.sock and loopback TCP") {
#if !defined(_WIN32)
        char path[108];
        ASSERT(rpc_http_unix_socket_path(path, sizeof(path)));
        client->unix_path = path;
        ASSERT_EQ(rest_public(client, "GET", REST "/health", NULL), 200);
        ASSERT(strcmp(client->body, body) == 0);
        ASSERT(rest_health_clean(client->body));
        client->unix_path = NULL;
#endif
        ASSERT_EQ(rest_public(client, "GET", REST "/health", NULL), 200);
        ASSERT(strcmp(client->body, body) == 0);
        ASSERT(rest_health_clean(client->body));
    } TEST_END
    client->unix_path = NULL;
    return failures;
}

static int rest_health_warmup(struct rest_client *client)
{
    int failures = 0;
    static const char body[] =
        "{\"ok\":false,\"ready\":false,\"phase\":\"Opening database\","
        "\"detail\":\"Chain status unavailable. Retry after node warmup.\"}";
    set_rpc_warmup_started("Opening database");
    TEST_CASE("GET /api/v1/health reports warmup before the node is ready") {
        ASSERT_EQ(rest_public(client, "GET", REST "/health", NULL), 503);
        ASSERT(strcmp(client->body, body) == 0);
        ASSERT(strstr(client->body, "\"ready\":false"));
        ASSERT(strstr(client->body, "\"phase\":\"Opening database\""));
    } TEST_END
    set_rpc_warmup_finished();
    return failures;
}

static int rest_health_closed(struct rest_client *client)
{
    int failures = 0;
    TEST_CASE("GET /api/v1/health rejects a foreign Host and a non-GET method") {
        client->host = "evil.example";
        ASSERT_EQ(rest_public(client, "GET", REST "/health", NULL), 421);
        ASSERT(strstr(client->body, "DNS_REBINDING_BLOCKED"));
        client->host = NULL;
        ASSERT_EQ(rest_public(client, "POST", REST "/health", "{}"), 405);
        ASSERT_EQ(rest_public(client, "GET", REST "/openapi.json", NULL), 200);
        ASSERT(strstr(client->body, "\"/api/v1/health\""));
    } TEST_END
    client->host = NULL;
    return failures;
}

static int rest_health_probe(struct rest_client *client)
{
    return rest_health_ready(client) + rest_health_warmup(client) +
        rest_health_closed(client);
}

static bool rest_observe_clean(const char *body)
{
    return !strstr(body, "\"wallet\"") && !strstr(body, "\"seed\"") &&
        !strstr(body, "\"balance\"") && !strstr(body, "\"phrase\"") &&
        !strstr(body, "private_") && !strstr(body, "\"addr\"") &&
        !strstr(body, "203.0.113.9") && !strstr(body, "127.0.0.1") &&
        !strstr(body, "0.0.0.0");
}

static bool rest_observe_ready_body(const struct rest_client *client, const char *fragment)
{
    return strstr(client->response, "\r\nContent-Type: application/json") &&
        strstr(client->body, "\"ok\":true") &&
        strstr(client->body, "\"serving\":true") &&
        strstr(client->body, "\"phase\":\"ready\"") &&
        strstr(client->body, "\"progress_pct\":100") &&
        strstr(client->body, fragment) && rest_observe_clean(client->body);
}

static int rest_observe_ready(struct rest_client *client, const char *title,
                             const char *path, const char *fragment)
{
    int failures = 0;
    TEST_CASE(title) {
#if !defined(_WIN32)
        char sock[108];
        ASSERT(rpc_http_unix_socket_path(sock, sizeof(sock)));
        client->unix_path = sock;
        ASSERT_EQ(rest_public(client, "GET", path, NULL), 200);
        ASSERT(rest_observe_ready_body(client, fragment));
        client->unix_path = NULL;
#endif
        ASSERT_EQ(rest_public(client, "GET", path, NULL), 200);
        ASSERT(rest_observe_ready_body(client, fragment));
    } TEST_END
    client->unix_path = NULL;
    return failures;
}

static int rest_mempool_ready(struct rest_client *client)
{
    static const char fragment[] = "\"size\":4,\"bytes\":900,\"added_total\":7";
    return rest_observe_ready(client,
        "GET /api/v1/mempool is ready over api.sock and loopback TCP",
        REST "/mempool", fragment);
}

static int rest_peers_ready(struct rest_client *client)
{
    static const char fragment[] =
        "\"peers\":[{\"id\":3,\"version\":170015,\"inbound\":false,"
        "\"subver\":\"/Z23:0.1/\",\"bytessent\":10,\"bytesrecv\":20},"
        "{\"id\":4,\"inbound\":true,\"version\":170015}]";
    return rest_observe_ready(client,
        "GET /api/v1/peers is ready over api.sock and loopback TCP",
        REST "/peers", fragment);
}

static int rest_observe_warmup(struct rest_client *client, const char *path, const char *name)
{
    int failures = 0;
    set_rpc_warmup_started("Opening database");
    TEST_CASE(name) {
        ASSERT_EQ(rest_public(client, "GET", path, NULL), 503);
        ASSERT(strstr(client->body, "\"ok\":false"));
        ASSERT(strstr(client->body, "\"serving\":false"));
        ASSERT(strstr(client->body, "\"phase\":\"Opening database\""));
        ASSERT(strstr(client->body, "\"progress_pct\":5"));
        ASSERT(strstr(client->body, "Chain status unavailable. Retry after node warmup."));
        ASSERT(!strstr(client->body, "\"size\""));
        ASSERT(!strstr(client->body, "203.0.113.9"));
        ASSERT(rest_observe_clean(client->body));
    } TEST_END
    set_rpc_warmup_finished();
    return failures;
}

static int rest_observe_closed(struct rest_client *client, const char *path, const char *name)
{
    int failures = 0;
    TEST_CASE(name) {
        client->host = "evil.example";
        ASSERT_EQ(rest_public(client, "GET", path, NULL), 421);
        ASSERT(strstr(client->body, "DNS_REBINDING_BLOCKED"));
        client->host = NULL;
        ASSERT_EQ(rest_public(client, "POST", path, "{}"), 405);
        ASSERT(strstr(client->body, "METHOD_NOT_ALLOWED"));
    } TEST_END
    client->host = NULL;
    return failures;
}

static int rest_observe_probe(struct rest_client *client)
{
    int failures = rest_mempool_ready(client) + rest_peers_ready(client);
    failures += rest_observe_warmup(client, REST "/mempool",
        "GET /api/v1/mempool reports warmup before the node is ready");
    failures += rest_observe_warmup(client, REST "/peers",
        "GET /api/v1/peers reports warmup before the node is ready");
    failures += rest_observe_closed(client, REST "/mempool",
        "GET /api/v1/mempool rejects a foreign Host and a non-GET method");
    failures += rest_observe_closed(client, REST "/peers",
        "GET /api/v1/peers rejects a foreign Host and a non-GET method");
    TEST_CASE("GET /api/v1/openapi.json lists mempool and peers") {
        ASSERT_EQ(rest_public(client, "GET", REST "/openapi.json", NULL), 200);
        ASSERT(strstr(client->body, "\"/api/v1/mempool\""));
        ASSERT(strstr(client->body, "\"/api/v1/peers\""));
    } TEST_END
    return failures;
}

/* Defined in httpserver_unix.c. The public header only publishes the path. */
platform_socket_t rpc_http_unix_open(const char *datadir);
void rpc_http_unix_close(void);

#if defined(_WIN32)
/* The Windows failure mode: bind succeeds, then the owner ACL is rejected
 * and the socket file is deleted. A listenable AF_UNIX reparse point is the
 * proof the protected owner DACL was applied and the file was kept. */
static int rest_unix_owner_can_connect(const char *path)
{
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    size_t n = strlen(path);
    if (n == 0 || n >= sizeof(addr.sun_path))
        return 1;
    memcpy(addr.sun_path, path, n + 1);
    platform_socket_t client =
        platform_socket_open(AF_UNIX, SOCK_STREAM, 0, true, false);
    if (client == PLATFORM_SOCKET_INVALID)
        return 1;
    int rc = platform_socket_connect(client, (const struct sockaddr *)&addr,
                                     sizeof(addr));
    platform_socket_close(client);
    if (rc != 0)
        return 1;
    WIN32_FIND_DATAA data;
    HANDLE find = FindFirstFileA(path, &data);
    if (find == INVALID_HANDLE_VALUE)
        return 1;
    bool sock = (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 &&
                data.dwReserved0 == IO_REPARSE_TAG_AF_UNIX;
    FindClose(find);
    return sock ? 0 : 1;
}
#endif

static int rest_unix_datadir_separator(const char *dir)
{
    int failures = 0;
    char rooted[4608];
    char path[108];
    char expect[4608];
    platform_socket_t fd = PLATFORM_SOCKET_INVALID;
    TEST_CASE("rpc_http_unix_open keeps one separator on a trailing-slash datadir") {
        int n = snprintf(rooted, sizeof(rooted), "%s/", dir);
        ASSERT(n > 0 && (size_t)n < sizeof(rooted));
        fd = rpc_http_unix_open(rooted);
        ASSERT(fd != PLATFORM_SOCKET_INVALID);
        ASSERT(rpc_http_unix_socket_path(path, sizeof(path)));
        n = snprintf(expect, sizeof(expect), "%sapi.sock", rooted);
        ASSERT(n > 0 && (size_t)n < sizeof(expect));
        ASSERT(strcmp(path, expect) == 0);
#if defined(_WIN32)
        ASSERT_EQ(rest_unix_owner_can_connect(expect), 0);
#else
        struct stat info;
        ASSERT_EQ(stat(path, &info), 0);
        ASSERT(S_ISSOCK(info.st_mode));
        ASSERT_EQ(info.st_mode & 0777, 0600);
#endif
        platform_socket_close(fd);
        fd = PLATFORM_SOCKET_INVALID;
        rpc_http_unix_close();
        ASSERT(!rpc_http_unix_socket_path(path, sizeof(path)));
#if !defined(_WIN32)
        ASSERT(lstat(expect, &info) < 0 && errno == ENOENT);
#endif
    } TEST_END
    if (fd != PLATFORM_SOCKET_INVALID) {
        platform_socket_close(fd);
        rpc_http_unix_close();
    }
    return failures;
}

int test_agent_rest_v1(void)
{
    int failures = rest_loopback();
    char dir[4096];
#if defined(_WIN32)
    if (!test_mkdtemp(dir, sizeof(dir), "agent_rest_v1")) return failures + 1;
#else
    if (!test_mksockdir(dir, sizeof(dir), "agent_rest_v1", sizeof("api.sock") - 1))
        return failures + 1;
#endif
#ifdef _WIN32
    const char *state_key = "ZCL_STATE_ROOT";
#else
    const char *state_key = "XDG_STATE_HOME";
#endif
    struct json_value saved_state = {0};
    const char *prior_state = getenv(state_key);
    if (prior_state) json_set_str(&saved_state, prior_state);
    bool isolated = false, started = false;
    struct rest_client client = {.capacity = 8u * 1024u * 1024u};
    struct rpc_table table;
    rpc_table_init(&table);

    TEST_CASE("agent REST loopback server and isolated contributor grant setup") {
        ASSERT(!prior_state || saved_state.type == JSON_STR);
        ASSERT_EQ(setenv(state_key, dir, 1), 0);
        isolated = true;
        ASSERT(zcl_contrib_grant_ensure_auto(true, "Agent REST Fixture", "", NULL, NULL) == NULL);
        client.response = zcl_calloc(client.capacity, 1, "agent REST test response");
        ASSERT(client.response);
        client.port = rest_available_port();
        ASSERT(client.port);
        const struct rpc_command board = {"control", "fleet_board", rest_board, true};
        const struct rpc_command legacy = {"control", "agent_rest_legacy", rest_legacy, true};
        ASSERT(rpc_table_append(&table, &board));
        ASSERT(rpc_table_append(&table, &legacy));
        const struct rpc_command chain = {"blockchain", "getblockchaininfo", rest_chain, true};
        ASSERT(rpc_table_append(&table, &chain));
        ASSERT(rest_snapshot_rpc_setup(&table));
        set_rpc_warmup_finished();
        rpc_http_set_rest_handler(boot_agent_rest_handle, NULL);
        failures += rest_no_cookie(&client, &table, dir);
        failures += rest_unix_datadir_separator(dir);
#if !defined(_WIN32)
        ASSERT(rest_stale_socket(dir));
#endif
        started = rpc_http_start(&table, client.port, NULL, NULL, dir);
        ASSERT(started);
        ASSERT(rest_auth(&client, dir));
        failures += rest_snapshot_tcp(&client);
        failures += rest_snapshot_phrase_fallback(&client);
        failures += rest_snapshot_warmup(&client);
        failures += rest_health_probe(&client);
        failures += rest_observe_probe(&client);
        if (rest_ipv6_available()) {
            client.ipv6 = true;
            ASSERT_EQ(rest_public(&client, "GET", REST, NULL), 200);
            client.ipv6 = false;
        }
        failures += rest_cookie_free(&client);
        failures += rest_browser_guards(&client);
#if !defined(_WIN32)
        failures += rest_unix_routes(&client);
        failures += rest_cap_routes(&client);
#endif
        failures += rest_command_routes(&client);
        failures += rest_retry_routes(&client);
        failures += rest_cap_attenuation(&client);
        failures += rest_board_routes(&client);
        failures += rest_contrib_routes(&client, dir);
    } TEST_END
    if (started) {
        failures += rest_stream_capacity(&client);
        failures += rest_stream_stop(&client);
    }
#if !defined(_WIN32)
    char path[sizeof(dir) + sizeof("/api.sock")];
    snprintf(path, sizeof(path), "%s/api.sock", dir);
    struct stat stopped;
    if (started && (lstat(path, &stopped) == 0 || errno != ENOENT))
        failures++;
#endif
    rpc_http_set_rest_handler(NULL, NULL);
    free(client.response);
    if (isolated) {
        const char *prior = saved_state.type == JSON_STR ? json_get_str(&saved_state) : NULL;
        failures += (prior ? setenv(state_key, prior, 1) : unsetenv(state_key)) != 0;
    }
    json_free(&saved_state);
    test_rm_rf(dir);
    return failures;
}
