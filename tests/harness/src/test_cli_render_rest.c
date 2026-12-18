/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * test_cli_render_rest - the `z23 api` (ops.api) human terminal card
 * (tools/command/cli_render_rest.c) and its dispatch wiring in
 * cli_render.c. Pipes stay canonical JSON: only the renderer's contract
 * is proven here, so a TTY card never changes what a machine reads.
 *
 * make t-fast ONLY=cli_render_rest
 */

#include "test/test_core.h"

#include "command/cli_render.h"
#include "json/json.h"

#include <string.h>

static const char *const API_OBJ_DOC =
    "{\"schema\":\"zcl.result.v1\",\"command\":\"ops.api\",\"ok\":true,"
    "\"data\":{\"schema\":\"zcl.ops_api.v1\",\"transport\":\"unix_socket\","
    "\"http_status\":200,\"method\":\"GET\",\"path\":\"/api/v1/status\","
    "\"body\":{\"version\":\"1.2.3\",\"blocks\":123456,\"peers\":"
    "{\"inbound\":3,\"outbound\":5},\"verbose\":false,\"uptime\":99.5,"
    "\"height\":null}}}";

static const char *const API_STR_DOC =
    "{\"schema\":\"zcl.result.v1\",\"command\":\"api\",\"ok\":true,"
    "\"data\":{\"schema\":\"zcl.ops_api.v1\",\"transport\":\"loopback_tcp\","
    "\"http_status\":201,\"method\":\"POST\",\"path\":\"/api/v1/echo\","
    "\"body\":\"hello\\nworld\"}}";

static const char *const API_ARR_DOC =
    "{\"schema\":\"zcl.result.v1\",\"command\":\"api\",\"ok\":true,"
    "\"data\":{\"schema\":\"zcl.ops_api.v1\",\"transport\":\"loopback_tcp\","
    "\"http_status\":200,\"method\":\"GET\",\"path\":\"/api/v1/items\","
    "\"body\":[\"alpha\",\"beta\",\"gamma\",\"delta\",\"epsilon\"]}}";

static const char *const API_NUM_DOC =
    "{\"schema\":\"zcl.result.v1\",\"command\":\"ops.api\",\"ok\":true,"
    "\"data\":{\"schema\":\"zcl.ops_api.v1\",\"transport\":\"unix_socket\","
    "\"http_status\":200,\"method\":\"GET\",\"path\":\"/api/v1/count\","
    "\"body\":42}}";

static const char *const API_DEEP_DOC =
    "{\"schema\":\"zcl.result.v1\",\"command\":\"ops.api\",\"ok\":true,"
    "\"data\":{\"schema\":\"zcl.ops_api.v1\",\"transport\":\"unix_socket\","
    "\"http_status\":200,\"method\":\"GET\",\"path\":\"/api/v1/deep\","
    "\"body\":{\"a\":{\"b\":{\"c\":{\"d\":{\"e\":1}}}}}}}";

/* Escape-sequence payload in every untrusted field: method, path,
 * transport, keys and body values. */
static const char *const API_INJECT_DOC =
    "{\"schema\":\"zcl.result.v1\",\"command\":\"ops.api\",\"ok\":true,"
    "\"data\":{\"schema\":\"zcl.ops_api.v1\",\"transport\":"
    "\"unix\\u001b[31m\",\"http_status\":200,\"method\":\"G\\u001b[31mET\","
    "\"path\":\"/x\\u001b[31my\",\"body\":{\"k\\u001b[33m\":\"v\\u001b[31m\","
    "\"note\":\"caf\\u00e9\"}}}";

static const char *const API_INJECT_STR_DOC =
    "{\"schema\":\"zcl.result.v1\",\"command\":\"ops.api\",\"ok\":true,"
    "\"data\":{\"schema\":\"zcl.ops_api.v1\",\"transport\":\"unix_socket\","
    "\"http_status\":200,\"method\":\"GET\",\"path\":\"/api/v1/text\","
    "\"body\":\"a\\u001b[31mb\\nc\"}}";

static const char *const API_NOT_FOUND_DOC =
    "{\"schema\":\"zcl.result.v1\",\"command\":\"api\",\"ok\":true,"
    "\"data\":{\"schema\":\"zcl.ops_api.v1\",\"transport\":\"loopback_tcp\","
    "\"http_status\":404,\"method\":\"GET\",\"path\":\"/api/v1/missing\","
    "\"body\":{\"error\":\"not found\"}}}";

/* A STREAM reply: body is the parsed Server-Sent Events array, with an
 * id-carrying JSON event, an id-less event and a raw-text data payload. */
static const char *const API_STREAM_DOC =
    "{\"schema\":\"zcl.result.v1\",\"command\":\"ops.api\",\"ok\":true,"
    "\"data\":{\"schema\":\"zcl.ops_api.v1\",\"transport\":\"unix_socket\","
    "\"http_status\":200,\"method\":\"STREAM\",\"path\":\"/api/v1/events\","
    "\"body\":[{\"id\":\"41\",\"event\":\"status\",\"data\":{\"height\":12345}},"
    "{\"event\":\"chain\",\"data\":\"syncing\"}]}}";

static const char *const API_ERR_DOC =
    "{\"schema\":\"zcl.result.v1\",\"command\":\"ops.api\",\"ok\":false,"
    "\"error\":{\"code\":\"NODE_UNAVAILABLE\",\"message\":\"no node\"}}";

static const char *const API_WRONG_SCHEMA_DOC =
    "{\"schema\":\"zcl.result.v1\",\"command\":\"ops.api\",\"ok\":true,"
    "\"data\":{\"schema\":\"zcl.other.v1\",\"transport\":\"unix_socket\","
    "\"http_status\":200,\"method\":\"GET\",\"path\":\"/api/v1/status\","
    "\"body\":{\"version\":\"1.2.3\"}}}";

/* Parse doc and render one card with a fixed 80-column human env. */
static size_t api_card(const char *doc, const char *path, bool ansi,
                       size_t max_rows, char *out, size_t cap)
{
    struct json_value root;
    size_t n = 0;

    if (json_read(&root, doc, strlen(doc))) {
        struct zcl_cli_render_env e = {
            .human = true, .ansi = ansi, .width = 80, .max_rows = max_rows,
        };
        n = zcl_cli_render_api(&root, path, &e, out, cap);
        json_free(&root);
    }
    return n;
}

/* Strip ANSI CSI sequences (ESC '[' ... final byte 0x40..0x7e) in place. */
static void api_strip_ansi(char *s)
{
    char *r = s, *w = s;

    while (*r) {
        if (*r == '\033' && r[1] == '[') {
            r += 2;
            while (*r && !(*r >= 0x40 && *r <= 0x7e))
                r++;
            if (*r)
                r++;
            continue;
        }
        *w++ = *r++;
    }
    *w = '\0';
}

/* Test 1: the object-body card, plain and colored, plus dispatch. */
static int test_api_object_card(void)
{
    int failures = 0;
    static const char want[] =
        "GET /api/v1/status  [HTTP 200 via unix_socket]\n"
        "  version  1.2.3\n"
        "  blocks   123456\n"
        "  peers:\n"
        "    inbound   3\n"
        "    outbound  5\n"
        "  verbose  false\n"
        "  uptime   99.5\n"
        "  height   null\n";
    char out[4096];

    TEST("ops.api object body renders the exact plain and colored card") {
        size_t n = api_card(API_OBJ_DOC, "ops.api", false, 24, out,
                            sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, want);
        ASSERT(strchr(out, '{') == NULL && strchr(out, '"') == NULL);

        n = api_card(API_OBJ_DOC, "ops.api", true, 24, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "\033[1mGET\033[0m") != NULL);
        ASSERT(strstr(out, "\033[32m200\033[0m") != NULL);
        ASSERT(strstr(out, "\033[2mversion\033[0m") != NULL);
        ASSERT(strstr(out, "\033[2mpeers\033[0m:") != NULL);
        api_strip_ansi(out);
        ASSERT_STR_EQ(out, want);

        static const char deep[] =
            "GET /api/v1/deep  [HTTP 200 via unix_socket]\n"
            "  a:\n    b:\n      c:\n        d  {...}\n";
        n = api_card(API_DEEP_DOC, "ops.api", false, 24, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT_STR_EQ(out, deep);

        struct zcl_cli_render_env e = {
            .human = true, .ansi = false, .width = 80, .max_rows = 24,
        };
        n = zcl_cli_render_doc(API_OBJ_DOC, strlen(API_OBJ_DOC), "ops.api",
                               &e, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT(strncmp(out, want, strlen(want)) == 0);
        PASS();
    } _test_next:;
    return failures;
}

/* Test 2: the bare api alias, string/array bodies and row caps. */
static int test_api_alias_bodies(void)
{
    int failures = 0;
    char out[4096];

    TEST("api alias renders string, array, capped and scalar bodies") {
        static const char str_want[] =
            "POST /api/v1/echo  [HTTP 201 via loopback_tcp]\n"
            "  hello\n"
            "  world\n";
        size_t n = api_card(API_STR_DOC, "api", false, 24, out,
                            sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, str_want);
        n = api_card(API_STR_DOC, "api", true, 24, out, sizeof(out));
        ASSERT(n > 0);
        /* 201 is a 2xx: the status token is green when color is on. */
        ASSERT(strstr(out, "\033[32m201\033[0m") != NULL);
        /* 404 is not a 2xx: no green token even when color is on. */
        n = api_card(API_NOT_FOUND_DOC, "api", false, 24, out, sizeof(out));
        ASSERT(n > 0 && strstr(out, "[HTTP 404 via loopback_tcp]\n") != NULL);
        n = api_card(API_NOT_FOUND_DOC, "api", true, 24, out, sizeof(out));
        ASSERT(n > 0 && strstr(out, "\033[32m") == NULL);

        static const char arr_want[] =
            "GET /api/v1/items  [HTTP 200 via loopback_tcp]\n"
            "  [0]  alpha\n"
            "  [1]  beta\n"
            "  [2]  gamma\n"
            "  ... (2 more, --json for full)\n";
        n = api_card(API_ARR_DOC, "api", false, 3, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, arr_want);

        static const char trunc_want[] =
            "GET /api/v1/status  [HTTP 200 via unix_socket]\n"
            "  version  1.2.3\n"
            "  blocks   123456\n"
            "  peers:\n"
            "  ... (5 more, --json for full)\n";
        n = api_card(API_OBJ_DOC, "ops.api", false, 3, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, trunc_want);

        static const char num_want[] =
            "GET /api/v1/count  [HTTP 200 via unix_socket]\n"
            "  42\n";
        n = api_card(API_NUM_DOC, "ops.api", false, 24, out, sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, num_want);
        PASS();
    } _test_next:;
    return failures;
}

/* Test 3: terminal escape-sequence injection defense. */
static int test_api_injection_defense(void)
{
    int failures = 0;
    char out[4096];

    TEST("ESC and non-ASCII bytes in any field never reach the terminal") {
        size_t n = api_card(API_INJECT_DOC, "ops.api", false, 24, out,
                            sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT(strchr(out, '\033') == NULL);
        ASSERT(strstr(out, "G?[31mET /x?[31my") != NULL);
        ASSERT(strstr(out, "[HTTP 200 via unix?[31m]") != NULL);
        ASSERT(strstr(out, "k?[33m") != NULL);
        ASSERT(strstr(out, "v?[31m") != NULL);
        /* A two-byte UTF-8 sequence becomes two '?', never raw bytes. */
        ASSERT(strstr(out, "??") != NULL && strstr(out, "caf") != NULL);
        ASSERT(strstr(out, "\xc3\xa9") == NULL);

        n = api_card(API_INJECT_STR_DOC, "ops.api", false, 24, out,
                     sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT(strchr(out, '\033') == NULL);
        ASSERT(strstr(out, "  a?[31mb\n") != NULL);
        ASSERT(strstr(out, "  c\n") != NULL);

        /* Colored: the card's own ANSI tokens are the only ESC bytes. */
        n = api_card(API_INJECT_DOC, "ops.api", true, 24, out, sizeof(out));
        ASSERT(n > 0);
        api_strip_ansi(out);
        ASSERT(strchr(out, '\033') == NULL);
        ASSERT(strstr(out, "G?[31mET /x?[31my") != NULL);
        ASSERT(strstr(out, "k?[33m") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

/* Test 4: prime directive and fail-closed fallbacks. */
static int test_api_refusals(void)
{
    int failures = 0;
    char out[4096];

    TEST("machines, errors, wrong shapes, wrong paths and tiny buffers") {
        struct json_value root;
        struct zcl_cli_render_env human = {
            .human = true, .ansi = false, .width = 80, .max_rows = 24,
        };
        struct zcl_cli_render_env machine = human;
        char big[64];
        size_t i;

        machine.human = false;
        ASSERT(api_card(API_OBJ_DOC, "ops.api", false, 24, out, 8) == 0);
        ASSERT(api_card(API_OBJ_DOC, "ops.api", false, 24, out, 0) == 0);
        ASSERT(api_card(API_ERR_DOC, "ops.api", false, 24, out,
                        sizeof(out)) == 0);
        ASSERT(api_card(API_WRONG_SCHEMA_DOC, "ops.api", false, 24, out,
                        sizeof(out)) == 0);
        ASSERT(api_card(API_OBJ_DOC, "ops.state", false, 24, out,
                        sizeof(out)) == 0);
        ASSERT(api_card(API_OBJ_DOC, "ops.api", false, 24, out,
                        sizeof(out)) > 0);

        ASSERT(json_read(&root, API_OBJ_DOC, strlen(API_OBJ_DOC)));
        ASSERT(zcl_cli_render_api(&root, "ops.api", &machine, out,
                                  sizeof(out)) == 0);
        ASSERT(zcl_cli_render_api(NULL, "ops.api", &human, out,
                                  sizeof(out)) == 0);
        ASSERT(zcl_cli_render_api(&root, NULL, &human, out,
                                  sizeof(out)) == 0);
        ASSERT(zcl_cli_render_api(&root, "ops.api", NULL, out,
                                  sizeof(out)) == 0);
        ASSERT(zcl_cli_render_api(&root, "ops.api", &human, NULL,
                                  sizeof(out)) == 0);
        json_free(&root);

        /* cap=16: refuse and never write one byte past the cap. */
        ASSERT(json_read(&root, API_OBJ_DOC, strlen(API_OBJ_DOC)));
        memset(big, 'X', sizeof(big) - 1);
        big[sizeof(big) - 1] = '\0';
        ASSERT(zcl_cli_render_api(&root, "ops.api", &human, big, 16) == 0);
        json_free(&root);
        for (i = 16; i < sizeof(big) - 1; i++)
            ASSERT_EQ(big[i], 'X');
        PASS();
    } _test_next:;
    return failures;
}

/* Test 5: the STREAM card: the SSE event array as indexed sections. */
static int test_api_stream_card(void)
{
    int failures = 0;
    static const char want[] =
        "STREAM /api/v1/events  [HTTP 200 via unix_socket]\n"
        "  [0]:\n"
        "    id     41\n"
        "    event  status\n"
        "    data:\n"
        "      height  12345\n"
        "  [1]:\n"
        "    event  chain\n"
        "    data   syncing\n";
    char out[4096];

    TEST("STREAM reply renders the event array as indexed sections") {
        size_t n = api_card(API_STREAM_DOC, "ops.api", false, 24, out,
                            sizeof(out));
        ASSERT(n > 0 && n == strlen(out));
        ASSERT_STR_EQ(out, want);

        n = api_card(API_STREAM_DOC, "ops.api", true, 24, out, sizeof(out));
        ASSERT(n > 0);
        ASSERT(strstr(out, "\033[1mSTREAM\033[0m") != NULL);
        ASSERT(strstr(out, "\033[32m200\033[0m") != NULL);
        api_strip_ansi(out);
        ASSERT_STR_EQ(out, want);
        PASS();
    } _test_next:;
    return failures;
}

int test_cli_render_rest(void)
{
    int failures = 0;

    failures += test_api_object_card();
    failures += test_api_alias_bodies();
    failures += test_api_injection_defense();
    failures += test_api_refusals();
    failures += test_api_stream_card();
    printf("=== cli_render_rest: %d failures ===\n", failures);
    return failures;
}
