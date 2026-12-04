/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
#include "test/test_core.h"
#include "json/json.h"
#include "util/json_pointer.h"
#include <string.h>

static int jp_vectors(void)
{
    int failures = 0;
    TEST_CASE("json_pointer: RFC 6901 section 5 and single-pass decoding") {
        char *keys[] = {"foo", "", "a/b", "c%d", "e^f", "g|h", "i\\j",
                        "k\"l", " ", "m~n", "~1", "/"};
        struct json_value items[] = {{.type = JSON_STR, .val.s = "bar"},
                                     {.type = JSON_STR, .val.s = "baz"}};
        struct json_value members[12] = {{.type = JSON_ARR, .children = items,
                                         .num_children = 2}};
        struct json_value root = {.type = JSON_OBJ, .keys = keys,
                                 .children = members, .num_children = 12};
        const char *paths[] = {"/foo", "/", "/a~1b", "/c%d", "/e^f", "/g|h",
                               "/i\\j", "/k\"l", "/ ", "/m~0n", "/~01", "/~1"};
        const struct json_value *out = NULL;
        ASSERT(json_pointer_resolve(&root, "", &out) == JSON_PTR_OK);
        ASSERT(out == &root);
        for (size_t i = 0; i < 12; i++) {
            ASSERT(json_pointer_resolve(&root, paths[i], &out) == JSON_PTR_OK);
            ASSERT(out == &members[i]);
        }
        ASSERT(json_pointer_resolve(&root, "/foo/0", &out) == JSON_PTR_OK);
        ASSERT(out == &items[0]);
        ASSERT(json_pointer_resolve(&root, "/missing", &out) == JSON_PTR_ERR_NOT_FOUND);
        ASSERT(json_pointer_resolve(&root, "/foo/0/x", &out) == JSON_PTR_ERR_TYPE_MISMATCH);
        ASSERT(json_pointer_resolve(&root, "//x", &out) == JSON_PTR_ERR_TYPE_MISMATCH);
    } TEST_END
    return failures;
}

static int jp_indices(void)
{
    int failures = 0;
    TEST_CASE("json_pointer: strict array indices and overflow") {
        struct json_value items[2] = {{.type = JSON_NULL}, {.type = JSON_BOOL}};
        struct json_value root = {.type = JSON_ARR, .children = items, .num_children = 2};
        const struct json_value *out = NULL;
        const char *bad[] = {"/01", "/00", "/-1", "/+1", "/x", "/", "/1x"};
        ASSERT(json_pointer_resolve(&root, "/0", &out) == JSON_PTR_OK);
        ASSERT(out == items);
        ASSERT(json_pointer_resolve(&root, "/1", &out) == JSON_PTR_OK);
        ASSERT(out == items + 1);
        for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
            ASSERT(json_pointer_resolve(&root, bad[i], &out) == JSON_PTR_ERR_TYPE_MISMATCH);
            ASSERT(out == items + 1);
        }
        ASSERT(json_pointer_resolve(&root, "/-", &out) == JSON_PTR_ERR_NOT_FOUND);
        ASSERT(json_pointer_resolve(&root, "/2", &out) == JSON_PTR_ERR_NOT_FOUND);
        ASSERT(json_pointer_resolve(&root, "/999999999999999999999999999999", &out) == JSON_PTR_ERR_NOT_FOUND);
        ASSERT(json_pointer_resolve(&root, "/0/", &out) == JSON_PTR_ERR_TYPE_MISMATCH);
    } TEST_END
    return failures;
}

static int jp_syntax(void)
{
    int failures = 0;
    TEST_CASE("json_pointer: syntax, arguments and decoded token limits") {
        struct json_value root = {.type = JSON_NULL};
        const struct json_value *out = &root;
        const char *bad[] = {"foo", "/a~2b", "/a~", "/~", "/~9"};
        char long_path[JSON_POINTER_MAX_TOKEN_LEN + 3];
        memset(long_path, 'a', sizeof long_path);
        long_path[0] = '/';
        long_path[sizeof long_path - 1] = '\0';
        for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
            ASSERT(json_pointer_resolve(&root, bad[i], &out) == JSON_PTR_ERR_SYNTAX);
            ASSERT(!json_pointer_is_valid(bad[i]));
            ASSERT(out == &root);
        }
        ASSERT(json_pointer_resolve(&root, long_path, &out) == JSON_PTR_ERR_TOKEN_TOO_LONG);
        ASSERT(!json_pointer_is_valid(long_path));
        long_path[JSON_POINTER_MAX_TOKEN_LEN + 1] = '\0';
        ASSERT(json_pointer_is_valid(long_path));
        ASSERT(json_pointer_is_valid(""));
        ASSERT(json_pointer_is_valid("//~01/~1/~0"));
        ASSERT(!json_pointer_is_valid(NULL));
        ASSERT(json_pointer_resolve(NULL, "", &out) == JSON_PTR_ERR_INVALID_ARG);
        ASSERT(json_pointer_resolve(&root, NULL, &out) == JSON_PTR_ERR_INVALID_ARG);
        ASSERT(json_pointer_resolve(&root, "", NULL) == JSON_PTR_ERR_INVALID_ARG);
    } TEST_END
    return failures;
}

static int jp_typed(void)
{
    int failures = 0;
    TEST_CASE("json_pointer: typed accessors preserve outputs on failure") {
        char *keys[] = {"s", "i", "b"};
        struct json_value values[] = {{.type = JSON_STR, .val.s = "text"},
            {.type = JSON_INT, .val.i = INT64_MIN}, {.type = JSON_BOOL, .val.b = true}};
        struct json_value root = {.type = JSON_OBJ, .keys = keys, .children = values, .num_children = 3};
        const char *s = "sentinel";
        int64_t n = 42;
        bool b = false;
        ASSERT(json_pointer_get_string(&root, "/i", &s) == JSON_PTR_ERR_TYPE_MISMATCH);
        ASSERT(strcmp(s, "sentinel") == 0);
        ASSERT(json_pointer_get_int64(&root, "/b", &n) == JSON_PTR_ERR_TYPE_MISMATCH);
        ASSERT(n == 42);
        ASSERT(json_pointer_get_bool(&root, "/s", &b) == JSON_PTR_ERR_TYPE_MISMATCH);
        ASSERT(!b);
        ASSERT(json_pointer_get_string(&root, "/s", &s) == JSON_PTR_OK);
        ASSERT(strcmp(s, "text") == 0);
        ASSERT(json_pointer_get_int64(&root, "/i", &n) == JSON_PTR_OK);
        ASSERT(n == INT64_MIN);
        ASSERT(json_pointer_get_bool(&root, "/b", &b) == JSON_PTR_OK);
        ASSERT(b);
        ASSERT(json_pointer_get_string(&root, "/absent", &s) == JSON_PTR_ERR_NOT_FOUND);
        ASSERT(strcmp(s, "text") == 0);
        ASSERT(json_pointer_get_int64(&root, "bad", &n) == JSON_PTR_ERR_SYNTAX);
        ASSERT(n == INT64_MIN);
        ASSERT(json_pointer_get_bool(&root, "/b", NULL) == JSON_PTR_ERR_INVALID_ARG);
        ASSERT(json_pointer_get_int64(&root, "/i", NULL) == JSON_PTR_ERR_INVALID_ARG);
        ASSERT(json_pointer_get_string(&root, "/s", NULL) == JSON_PTR_ERR_INVALID_ARG);
    } TEST_END
    return failures;
}

static int jp_tokens(void)
{
    int failures = 0;
    TEST_CASE("json_pointer: token roundtrip, capacity and invalid escapes") {
        char escaped[32], plain[32];
        size_t len = 99;
        ASSERT(json_pointer_escape_token("a~/b", escaped, sizeof escaped, &len) == JSON_PTR_OK);
        ASSERT(strcmp(escaped, "a~0~1b") == 0);
        ASSERT(len == 6);
        ASSERT(json_pointer_unescape_token(escaped, len, plain, sizeof plain, &len) == JSON_PTR_OK);
        ASSERT(strcmp(plain, "a~/b") == 0);
        ASSERT(len == 4);
        ASSERT(json_pointer_unescape_token("~01", 3, plain, sizeof plain, &len) == JSON_PTR_OK);
        ASSERT(strcmp(plain, "~1") == 0);
        ASSERT(json_pointer_escape_token("", escaped, 1, &len) == JSON_PTR_OK);
        ASSERT(len == 0 && escaped[0] == '\0');
        ASSERT(json_pointer_unescape_token("", 0, plain, 1, &len) == JSON_PTR_OK);
        ASSERT(len == 0 && plain[0] == '\0');
        ASSERT(json_pointer_escape_token("~", escaped, 2, &len) == JSON_PTR_ERR_BUF_TOO_SMALL);
        ASSERT(json_pointer_unescape_token("~0", 2, plain, 1, &len) == JSON_PTR_ERR_BUF_TOO_SMALL);
        ASSERT(json_pointer_unescape_token("~2", 2, plain, sizeof plain, &len) == JSON_PTR_ERR_SYNTAX);
        ASSERT(json_pointer_unescape_token("~", 1, plain, sizeof plain, &len) == JSON_PTR_ERR_SYNTAX);
        ASSERT(json_pointer_unescape_token("~1suffix", 2, plain, 2, &len) == JSON_PTR_OK);
        ASSERT(len == 1 && strcmp(plain, "/") == 0);
        ASSERT(json_pointer_escape_token(NULL, escaped, sizeof escaped, &len) == JSON_PTR_ERR_INVALID_ARG);
        ASSERT(json_pointer_unescape_token(NULL, 0, plain, sizeof plain, &len) == JSON_PTR_ERR_INVALID_ARG);
    } TEST_END
    return failures;
}

static int jp_output_bounds(void)
{
    int failures = 0;
    TEST_CASE("json_pointer: empty zero-capacity and maximum expansion") {
        char token[JSON_POINTER_MAX_TOKEN_LEN + 1];
        char out[2 * JSON_POINTER_MAX_TOKEN_LEN + 1];
        char saved[sizeof(out)];
        memset(token, '~', sizeof(token) - 1);
        token[sizeof(token) - 1] = '\0';
        memset(out, 'X', sizeof(out));
        memcpy(saved, out, sizeof(out));
        size_t len = 999;
        ASSERT(json_pointer_escape_token("", out, 0, &len) == JSON_PTR_ERR_BUF_TOO_SMALL);
        ASSERT(json_pointer_unescape_token("", 0, out, 0, &len) == JSON_PTR_ERR_BUF_TOO_SMALL);
        ASSERT(json_pointer_escape_token(token, out, sizeof(out) - 1, &len) == JSON_PTR_ERR_BUF_TOO_SMALL);
        ASSERT(json_pointer_escape_token(token, NULL, sizeof(out), &len) == JSON_PTR_ERR_INVALID_ARG);
        ASSERT(json_pointer_unescape_token("~0", 2, out, sizeof(out), NULL) == JSON_PTR_ERR_INVALID_ARG);
        ASSERT(len == 999 && memcmp(out, saved, sizeof(out)) == 0);
        ASSERT(json_pointer_escape_token(token, out, sizeof(out), &len) == JSON_PTR_OK);
        ASSERT(len == sizeof(out) - 1 && out[len] == '\0');
        ASSERT(json_pointer_unescape_token(out, len, token, sizeof(token), &len) == JSON_PTR_OK);
        ASSERT(len == JSON_POINTER_MAX_TOKEN_LEN && token[len] == '\0');
        for (size_t i = 0; i < len; ++i) ASSERT(token[i] == '~');
    } TEST_END
    return failures;
}

int test_json_pointer(void)
{
    return jp_vectors() + jp_indices() + jp_syntax() + jp_typed() + jp_tokens() + jp_output_bounds();
}
