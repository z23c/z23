/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: isolated lexical normalization and sandbox boundary adversaries. */
#include "test/test_core.h"
#include "util/path_norm.h"
#include <string.h>

typedef bool (*pn_fn)(const char *, size_t, char *, size_t, size_t *);
typedef struct { const char *in, *want; } pn_case;

static int pn_cases(pn_fn fn, const pn_case *cases, size_t count)
{
    int failures = 0;
    TEST_CASE("path_norm: table normalization and atomic refusal") {
        for (size_t i = 0; i < count; ++i) {
            char out[512] = "unchanged";
            size_t len = 999;
            bool ok = fn(cases[i].in, strlen(cases[i].in), out, sizeof out, &len);
            ASSERT(ok == (cases[i].want != NULL));
            if (ok) {
                ASSERT(strcmp(out, cases[i].want) == 0);
                ASSERT(len == strlen(out));
            } else {
                ASSERT(strcmp(out, "unchanged") == 0);
                ASSERT(len == 999);
            }
        }
    } TEST_END
    return failures;
}

static int pn_relative(void)
{
    const pn_case cases[] = {
        {"a/b/../c", "a/c"}, {"./a//b/.", "a/b"}, {"a/", "a"},
        {"", NULL}, {".", NULL}, {"a/..", NULL}, {"/abs", NULL},
        {"../x", NULL}, {"a/../../b", NULL}, {"a\\b", NULL},
        {"C:foo", NULL}, {"./C:foo", NULL}, {"a/../C:x", NULL}, {"z:/x", NULL}, {"a/\001", NULL}, {"a/\177", NULL}
    };
    return pn_cases(zcl_path_norm_rel, cases, sizeof cases / sizeof cases[0]);
}

static int pn_absolute(void)
{
    const pn_case cases[] = {
        {"/", "/"}, {"/a/b/../c/", "/a/c"}, {"///a//./b", "/a/b"},
        {"/a/..", "/"}, {"", NULL}, {"rel", NULL}, {"/../etc/passwd", NULL},
        {"/a/../../b", NULL}, {"/a\\b", NULL}, {"/a/\001", NULL}, {"/\177", NULL}
    };
    return pn_cases(zcl_path_norm_abs, cases, sizeof cases / sizeof cases[0]);
}

static int pn_url(void)
{
    const pn_case cases[] = {
        {"/api//v1/./blocks/../status", "/api/v1/status"}, {"/", "/"},
        {"/a?x", NULL}, {"/a#f", NULL}, {"/a\\b", NULL},
        {"/../secret", NULL}, {"api", NULL}, {"/%2e%2e/%2f", "/%2e%2e/%2f"}
    };
    return pn_cases(zcl_path_norm_url_target, cases, sizeof cases / sizeof cases[0]);
}

static int pn_buffers(pn_fn fn, const char *s)
{
    int failures = 0;
    TEST_CASE("path_norm: NULL, explicit NUL, capacity and controls") {
        char out[32] = "untouched";
        size_t len = 999;
        ASSERT(!fn(NULL, 0, out, sizeof out, &len));
        ASSERT(!fn(s, strlen(s), NULL, sizeof out, &len));
        ASSERT(!fn(s, strlen(s), out, 0, &len));
        ASSERT(!fn(s, strlen(s), out, strlen(s), &len));
        ASSERT(!fn(s, strlen(s) + 1, out, sizeof out, &len));
        ASSERT(strcmp(out, "untouched") == 0);
        ASSERT(len == 999);
        ASSERT(fn(s, strlen(s), out, strlen(s) + 1, NULL));
        for (unsigned c = 0; c < 32; ++c) {
            char bad[] = {'a', '/', 'a', (char)c, 'b'};
            if (s[0] == '/') bad[0] = '/';
            ASSERT(!fn(bad, sizeof bad, out, sizeof out, &len));
        }
    } TEST_END
    return failures;
}

static int pn_depth(void)
{
    int failures = 0;
    TEST_CASE("path_norm: 128 components accepted, 129 refused") {
        char path[260] = "/", out[260];
        for (size_t i = 0; i < 129; ++i) {
            path[1 + i * 2] = 'a';
            path[2 + i * 2] = '/';
        }
        ASSERT(zcl_path_norm_abs(path, 257, out, sizeof out, NULL));
        ASSERT(zcl_path_norm_rel(path + 1, 256, out, sizeof out, NULL));
        ASSERT(zcl_path_norm_url_target(path, 257, out, sizeof out, NULL));
        ASSERT(!zcl_path_norm_abs(path, 259, out, sizeof out, NULL));
        ASSERT(!zcl_path_norm_rel(path + 1, 258, out, sizeof out, NULL));
        ASSERT(!zcl_path_norm_url_target(path, 259, out, sizeof out, NULL));
    } TEST_END
    return failures;
}

static int pn_join(void)
{
    int failures = 0;
    TEST_CASE("path_norm: confined join and refusal") {
        char out[128];
        size_t len = 0;
        ASSERT(zcl_path_join_confined("/var/z23", 8, "pkg/a/../b", 10, out, sizeof out, &len));
        ASSERT(strcmp(out, "/var/z23/pkg/b") == 0);
        ASSERT(len == strlen(out));
        ASSERT(zcl_path_join_confined("/", 1, "etc/hosts", 9, out, sizeof out, NULL));
        ASSERT(strcmp(out, "/etc/hosts") == 0);
        const char *bad[] = {"/etc/passwd", "../z23-evil/x", "a/../../etc/passwd", "C:x", "a\\b", "", "."};
        for (size_t i = 0; i < sizeof bad / sizeof bad[0]; ++i)
            ASSERT(!zcl_path_join_confined("/var/z23", 8, bad[i], strlen(bad[i]), out, sizeof out, &len));
        ASSERT(!zcl_path_join_confined("/var/z23", 8, "a", 1, out, 2, &len));
        ASSERT(strcmp(out, "/etc/hosts") == 0);
        ASSERT(!zcl_path_join_confined(NULL, 0, "a", 1, out, sizeof out, &len));
        ASSERT(!zcl_path_join_confined("/", 1, NULL, 0, out, sizeof out, &len));
        ASSERT(!zcl_path_join_confined("/", 1, "a", 1, NULL, 0, &len));
    } TEST_END
    return failures;
}

static int pn_confined(void)
{
    int failures = 0;
    TEST_CASE("path_norm: component boundary containment") {
        ASSERT(!zcl_path_is_confined("/var/z23", 8, "/var/z23-evil/x", 15, false));
        ASSERT(!zcl_path_is_confined("/var/z23", 8, "/var/z23", 8, false));
        ASSERT(zcl_path_is_confined("/var/z23", 8, "/var/z23", 8, true));
        ASSERT(zcl_path_is_confined("/", 1, "/a", 2, false));
        ASSERT(!zcl_path_is_confined("/", 1, "/", 1, false));
        ASSERT(zcl_path_is_confined("/", 1, "/", 1, true));
        const char *escape = "/var/z23/sub/../../etc/passwd";
        ASSERT(!zcl_path_is_confined("/var/z23", 8, escape, strlen(escape), false));
        ASSERT(zcl_path_is_confined("//var/./z23/", 12, "/var/z23/a", 10, false));
        ASSERT(!zcl_path_is_confined(NULL, 0, "/", 1, true));
        ASSERT(!zcl_path_is_confined("/", 1, NULL, 0, true));
        ASSERT(!zcl_path_is_confined("/", 1, "/../x", 5, true));
        ASSERT(!zcl_path_is_confined("/", 1, "/a\\b", 4, true));
    } TEST_END
    return failures;
}

int test_path_norm(void)
{
    return pn_relative() + pn_absolute() + pn_url() + pn_depth() + pn_join()
        + pn_confined() + pn_buffers(zcl_path_norm_rel, "abc")
        + pn_buffers(zcl_path_norm_abs, "/abc")
        + pn_buffers(zcl_path_norm_url_target, "/abc");
}
