/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * test_jsonq — regressions for the jsonq stdin JSON path-query CLI
 * (tools/jsonq.c, built as build/bin/jsonq by `make jsonq`).
 *
 * Python is banned in this repository; nested command envelopes are
 * extracted with jsonq. These cases pin the exact stdout and exit codes of
 * the operators an agent shell actually relies on, including the container
 * shapes: count/keys must measure only the direct members of the selected
 * object or array — a nested container is one member, never a source of
 * extra counted keys. */

#include "test/test_core.h"
#include "util/spawn.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#if !defined(_WIN32)
#include <unistd.h>
#endif

#include "test/jsonq_fixture_adapter.h"

static int test_jsonq_count_and_keys(void)
{
    int failures = 0;
    char buf[512] = {0};
    TEST("jsonq: count/keys measure direct members only") {
        ASSERT(jsonq_fixture_run("{\"a\":1,\"b\":{\"x\":1,\"y\":2},\"c\":[1,2]}",
                         (const char *const[]){JSONQ_FIXTURE_BIN, "count", "", NULL}, buf, sizeof(buf)) == 0);
        ASSERT(strcmp(buf, "3" JSONQ_FIXTURE_EOL "") == 0);

        ASSERT(jsonq_fixture_run("{\"a\":1,\"b\":{\"x\":1}}", (const char *const[]){JSONQ_FIXTURE_BIN, "keys", "", NULL},
                         buf, sizeof(buf)) == 0);
        ASSERT(strcmp(buf, "a" JSONQ_FIXTURE_EOL "b" JSONQ_FIXTURE_EOL "") == 0);

        /* A nested container under the queried path is one member; its own
         * keys must not leak into the parent count or key list. */
        ASSERT(jsonq_fixture_run("{\"b\":{\"x\":{\"deep\":1}}}", (const char *const[]){JSONQ_FIXTURE_BIN, "count", "b", NULL},
                         buf, sizeof(buf)) == 0);
        ASSERT(strcmp(buf, "1" JSONQ_FIXTURE_EOL "") == 0);
        ASSERT(jsonq_fixture_run("{\"b\":{\"x\":{\"deep\":1}}}", (const char *const[]){JSONQ_FIXTURE_BIN, "keys", "b", NULL},
                         buf, sizeof(buf)) == 0);
        ASSERT(strcmp(buf, "x" JSONQ_FIXTURE_EOL "") == 0);

        /* Arrays were already correct: nested containers count as one
         * element each. Pin it so both container kinds stay honest. */
        ASSERT(jsonq_fixture_run("[1,[2,3],{\"x\":1}]", (const char *const[]){JSONQ_FIXTURE_BIN, "count", "", NULL},
                         buf, sizeof(buf)) == 0);
        ASSERT(strcmp(buf, "3" JSONQ_FIXTURE_EOL "") == 0);

        /* An object member whose value is an array: still one member. */
        ASSERT(jsonq_fixture_run("{\"a\":[1,2,3],\"b\":{\"c\":{\"d\":1}}}",
                         (const char *const[]){JSONQ_FIXTURE_BIN, "count", "", NULL}, buf, sizeof(buf)) == 0);
        ASSERT(strcmp(buf, "2" JSONQ_FIXTURE_EOL "") == 0);

        /* Empty and mixed nested values stay direct members. */
        ASSERT(jsonq_fixture_run("{}", (const char *const[]){JSONQ_FIXTURE_BIN, "count", "", NULL}, buf, sizeof(buf)) == 0);
        ASSERT(strcmp(buf, "0" JSONQ_FIXTURE_EOL "") == 0);
        ASSERT(jsonq_fixture_run("{}", (const char *const[]){JSONQ_FIXTURE_BIN, "keys", "", NULL}, buf, sizeof(buf)) == 0);
        ASSERT(strcmp(buf, "") == 0);
        ASSERT(jsonq_fixture_run("[]", (const char *const[]){JSONQ_FIXTURE_BIN, "count", "", NULL}, buf, sizeof(buf)) == 0);
        ASSERT(strcmp(buf, "0" JSONQ_FIXTURE_EOL "") == 0);
        ASSERT(jsonq_fixture_run("{\"a\":[{\"hidden\":1}],\"b\":null,\"c\":[]}",
                         (const char *const[]){JSONQ_FIXTURE_BIN, "keys", "", NULL}, buf, sizeof(buf)) == 0);
        ASSERT(strcmp(buf, "a" JSONQ_FIXTURE_EOL "b" JSONQ_FIXTURE_EOL "c" JSONQ_FIXTURE_EOL "") == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_jsonq_key_count(void)
{
    static const struct {
        const char *document, *path, *key, *output;
        int status;
    } cases[] = {
        {"{\"usage\":1,\"\\u0075sage\":2}", "", "usage", "2" JSONQ_FIXTURE_EOL, 0},
        {"{\"usage\":1,\"metadata\\nusage\":2}", "", "usage", "1" JSONQ_FIXTURE_EOL, 0},
        {"{\"usage\":{\"input_tokens\":1,\"\\u0069nput_tokens\":2,"
         "\"nested\":{\"input_tokens\":3},\"items\":[{\"input_tokens\":4}]}}",
         "usage", "input_tokens", "2" JSONQ_FIXTURE_EOL, 0},
        {"{\"usage\":{\"input_tokens\":1,\"note\\ninput_tokens\":2}}",
         "usage", "input_tokens", "1" JSONQ_FIXTURE_EOL, 0},
        {"{\"input\":1,\"input\\u0000\":2}", "", "input", "1" JSONQ_FIXTURE_EOL, 0},
        {"{\"a\\nb\":1,\"a\\u000ab\":2}", "", "a\nb", "2" JSONQ_FIXTURE_EOL, 0},
        {"{\"\":1,\"other\":2}", "", "", "1" JSONQ_FIXTURE_EOL, 0},
        {"{\"rows\":[{\"usage\":1},{\"usage\":2,\"usage\":3}]}",
         "rows[1]", "usage", "2" JSONQ_FIXTURE_EOL, 0},
        {"{}", "", "usage", "0" JSONQ_FIXTURE_EOL, 0},
        {"{\"nested\":{\"usage\":1}}", "", "usage", "0" JSONQ_FIXTURE_EOL, 0},
        {"{}", "missing", "usage", "", 1},
        {"[]", "", "usage", "", 1},
        {"{\"usage\":1}", "usage", "input_tokens", "", 1},
        {"{\"usage\":1} junk", "", "usage", "", 2},
        {"{\"usage\":1,", "", "usage", "", 2},
    };
    int failures = 0;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char buf[512] = {0};
        TEST("jsonq: key-count preserves decoded identity and direct-member scope") {
            ASSERT_EQ(jsonq_fixture_run(cases[i].document,
                (const char *const[]){JSONQ_FIXTURE_BIN, "key-count",
                    cases[i].path, cases[i].key, NULL}, buf, sizeof(buf)), cases[i].status);
            ASSERT_STR_EQ(buf, cases[i].output);
            PASS();
        } _test_next:;
    }
    return failures;
}

static int test_jsonq_string_equality(void)
{
    static const struct { const char *json, *want; int status; } cases[] = {
        {"\"turn.\\u0063ompleted\"", "turn.completed", 0},
        {"\"turn.completed\\u0000suffix\"", "turn.completed", 1},
        {"\"turn.completed\\u0000\"", "turn.completed", 1},
        {"\"\\u0000turn.completed\"", "", 1},
        {"\"\\u0000\"", "", 1},
        {"\"\"", "", 0},
        {"\"turn.completed\\n\"", "turn.completed", 1},
        {"\"turn.completed\"", "turn.completed", 0},
    };
    int failures = 0;
    TEST("jsonq: eq compares the entire decoded string") {
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            char output[64];
            ASSERT_EQ(jsonq_fixture_run(cases[i].json,
                (const char *const[]){JSONQ_FIXTURE_BIN, "eq", "", cases[i].want, NULL},
                output, sizeof(output)), cases[i].status);
            ASSERT_STR_EQ(output, "");
        }
        PASS();
    } _test_next:;
    return failures;
}

static int test_jsonq_scalar_paths(void)
{
    int failures = 0;
    char buf[512] = {0};
    TEST("jsonq: get/has/eq/type address scalars inside nested shapes") {
        const char *doc = "{\"result\":{\"items\":[{\"id\":\"a\"},"
                          "{\"id\":\"b\"}],\"ok\":true},\"n\":7}";
        ASSERT(jsonq_fixture_run(doc, (const char *const[]){JSONQ_FIXTURE_BIN, "get", "result.items[1].id", NULL}, buf, sizeof(buf)) == 0);
        ASSERT(strcmp(buf, "b" JSONQ_FIXTURE_EOL "") == 0);
        ASSERT(jsonq_fixture_run(doc, (const char *const[]){JSONQ_FIXTURE_BIN, "has", "result.ok", NULL}, buf, sizeof(buf)) == 0);
        ASSERT(jsonq_fixture_run(doc, (const char *const[]){JSONQ_FIXTURE_BIN, "type", "result.items", NULL}, buf, sizeof(buf)) == 0);
        ASSERT(strcmp(buf, "array" JSONQ_FIXTURE_EOL "") == 0);
        ASSERT(jsonq_fixture_run(doc, (const char *const[]){JSONQ_FIXTURE_BIN, "eq", "result.ok", "true", NULL}, buf, sizeof(buf)) == 0);
        ASSERT(jsonq_fixture_run(doc, (const char *const[]){JSONQ_FIXTURE_BIN, "get", "n", NULL}, buf, sizeof(buf)) == 0);
        ASSERT(strcmp(buf, "7" JSONQ_FIXTURE_EOL "") == 0);
        /* Missing path exits 1; malformed document exits 2. */
        ASSERT(jsonq_fixture_run(doc, (const char *const[]){JSONQ_FIXTURE_BIN, "get", "result.absent", NULL}, buf, sizeof(buf)) == 1);
        ASSERT(jsonq_fixture_run("{not json}", (const char *const[]){JSONQ_FIXTURE_BIN, "get", "a", NULL}, buf, sizeof(buf)) == 2);
        /* CRT text stdin must not hide malformed suffix bytes on Windows. */
        ASSERT(jsonq_fixture_run("{}\x1a" "junk", (const char *const[]){JSONQ_FIXTURE_BIN, "count", "", NULL}, buf, sizeof(buf)) == 2);
        ASSERT(strcmp(buf, "") == 0);
        ASSERT(jsonq_fixture_run("{\r\n\"a\":1,\r\n\"b\":[]}\r\n", (const char *const[]){JSONQ_FIXTURE_BIN, "count", "", NULL}, buf, sizeof(buf)) == 0);
        ASSERT(strcmp(buf, "2" JSONQ_FIXTURE_EOL) == 0);
        PASS();
    } _test_next:;
    return failures;
}

static int test_jsonq_array_index_bounds(void)
{
    char limit[64], overflow[64];
    snprintf(limit, sizeof limit, "[%d]", INT_MAX);
    snprintf(overflow, sizeof overflow, "[%u]", (unsigned)INT_MAX + 1u);
    const struct { const char *path, *output; int status; } cases[] = {
        { "[0]", "first" JSONQ_FIXTURE_EOL, 0 },
        { "[1]", "second" JSONQ_FIXTURE_EOL, 0 },
        { "[0000]", "first" JSONQ_FIXTURE_EOL, 0 },
        { "[0001]", "second" JSONQ_FIXTURE_EOL, 0 },
        { "[00000000000000000000000000000000000001]", "second" JSONQ_FIXTURE_EOL, 0 },
        { limit, "", 1 },
        { overflow, "", 2 },
        { "[4294967296]", "", 2 },
        { "[999999999999999999999999999999999999999999999999999999999999]", "", 2 },
    };
    int failures = 0;
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        char out[128] = {0};
        TEST("jsonq: array indexes refuse overflow without changing leading zeros") {
            ASSERT_EQ(jsonq_fixture_run("[\"first\",\"second\"]",
                (const char *const[]){JSONQ_FIXTURE_BIN, "get", cases[i].path, NULL},
                out, sizeof out), cases[i].status);
            ASSERT_STR_EQ(out, cases[i].output);
            PASS();
        } _test_next:;
    }
    return failures;
}

static int test_jsonq_lines(void)
{
    int failures = 0;
    char out[512];
    TEST("jsonq: lines emits decoded strings in argument order") {
        const char *doc = "{\"a\":{\"s\":\"\\u00e9\\tX\"},\"empty\":\"\",\"v\":[\"end\"]}";
        int rc = jsonq_fixture_run(doc, (const char *const[]){JSONQ_FIXTURE_BIN, "lines",
            "a.s", "empty", "v[0]", "a.s", NULL}, out, sizeof(out));
        ASSERT_EQ(rc, 0);
        ASSERT_STR_EQ(out, "\xc3\xa9\tX" JSONQ_FIXTURE_EOL JSONQ_FIXTURE_EOL
            "end" JSONQ_FIXTURE_EOL "\xc3\xa9\tX" JSONQ_FIXTURE_EOL);
        PASS();
    } _test_next:;
    return failures;
}

static int test_jsonq_lines_refusals(void)
{
    int failures = 0;
    char out[512];
    static const struct { const char *doc, *path; int status; } bad[] = {
        {"{\"a\":\"first\"}", "missing", 1},
        {"{\"a\":\"first\",\"b\":17}", "b", 1},
        {"{\"a\":\"first\",\"b\":null}", "b", 1},
        {"{\"a\":\"first\",\"b\":[]}", "b", 1},
        {"{\"a\":\"first\",\"b\":{}}", "b", 1},
        {"{\"a\":\"first\",\"b\":\"bad\\u0000tail\"}", "b", 2},
        {"{\"a\":\"first\",\"b\":\"bad\\rline\"}", "b", 2},
        {"{\"a\":\"first\",\"b\":\"bad\\nline\"}", "b", 2},
        {"{\"a\":\"first\",\"b\":\"ok\"} junk", "b", 2},
        {"{\"a\":\"first\",\"b\":", "b", 2},
        {"{\"a\":\"first\"}", "a[", 2},
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
        TEST("jsonq: lines refuses late invalid selections without partial output") {
            int rc = jsonq_fixture_run(bad[i].doc,
                (const char *const[]){JSONQ_FIXTURE_BIN, "lines", "a", bad[i].path, NULL}, out, sizeof(out));
            ASSERT_EQ(rc, bad[i].status);
            ASSERT_STR_EQ(out, "");
            PASS();
        } _test_next:;
    }
    return failures;
}

static int test_jsonq_lines_limits(void)
{
    int failures = 0;
    char out[512];
    TEST("jsonq: lines enforces argument count without partial output") {
        const char *args[36] = {JSONQ_FIXTURE_BIN, "lines"};
        for (size_t i = 0; i < 32; ++i) args[i + 2] = "a";
        args[34] = NULL;
        ASSERT_EQ(jsonq_fixture_run("{\"a\":\"x\"}", args, out, sizeof(out)), 0);
        char expected[128] = {0};
        for (size_t i = 0; i < 32; ++i) strcat(expected, "x" JSONQ_FIXTURE_EOL);
        ASSERT_STR_EQ(out, expected);
        args[34] = "a";
        args[35] = NULL;
        ASSERT_EQ(jsonq_fixture_run("{\"a\":\"x\"}", args, out, sizeof(out)), 2);
        ASSERT_STR_EQ(out, "");
        ASSERT_EQ(jsonq_fixture_run("{}", (const char *const[]){JSONQ_FIXTURE_BIN, "lines", NULL}, out, sizeof(out)), 2);
        ASSERT_STR_EQ(out, "");
        PASS();
    } _test_next:;
    return failures;
}

static int test_jsonq_unwrap(void)
{
    int failures = 0;
    char buf[512] = {0};
    TEST("jsonq: unwrap prints a result envelope and refuses an error one") {
        ASSERT(jsonq_fixture_run("{\"result\":{\"ok\":true},\"error\":null}",
                         (const char *const[]){JSONQ_FIXTURE_BIN, "unwrap", NULL}, buf, sizeof(buf)) == 0);
        ASSERT(strcmp(buf, "{\"ok\":true}" JSONQ_FIXTURE_EOL "") == 0);
        ASSERT(jsonq_fixture_run("{\"result\":1,\"error\":{\"code\":-1}}",
                         (const char *const[]){JSONQ_FIXTURE_BIN, "unwrap", NULL}, buf, sizeof(buf)) == 2);
        ASSERT(jsonq_fixture_run("{\"result\":[1,2]}", (const char *const[]){JSONQ_FIXTURE_BIN, "unwrap", NULL}, buf, sizeof(buf)) == 0);
        ASSERT(strcmp(buf, "[1,2]" JSONQ_FIXTURE_EOL "") == 0);
        const char *invalid[] = {
            "{\"error\":null,\"result\":1,\"\\u0065rror\":{\"code\":-1}}",
            "{\"result\":1,\"\\u0072esult\":2}",
            "{\"result\":1,\"error\":\"null\"}"
        };
        for (size_t index = 0; index < sizeof invalid / sizeof invalid[0]; index++) {
            ASSERT(jsonq_fixture_run(invalid[index],
                   (const char *const[]){JSONQ_FIXTURE_BIN, "unwrap", NULL}, buf, sizeof(buf)) == 2);
            ASSERT(buf[0] == '\0');
        }
        ASSERT(jsonq_fixture_run("{\"result\":{\"result\":2,\"error\":1},\"error\":null}",
               (const char *const[]){JSONQ_FIXTURE_BIN, "unwrap", NULL}, buf, sizeof(buf)) == 0);
        ASSERT_STR_EQ(buf, "{\"result\":2,\"error\":1}" JSONQ_FIXTURE_EOL);
        PASS();
    } _test_next:;
    return failures;
}

/* Separators are strict: '.' joins two segments and ']' ends the path or
 * precedes '.' or '['. A tolerated trailing or missing '.' would query a
 * different value than the operator spelled. */
static int test_jsonq_strict_paths(void)
{
    static const struct {
        const char *path, *document, *output;
        int status;
    } cases[] = {
        {"a.", "{\"a\":1}", "", 2},
        {".a.", "{\"a\":1}", "", 2},
        {"a..b", "{\"a\":1}", "", 2},
        {"..a", "{\"a\":1}", "", 2},
        {"[0].", "[[1]]", "", 2},
        {"[0]x", "[[1]]", "", 2},
        {"a[0]b", "{\"a\":[1,2]}", "", 2},
        {"[0]]", "[[1]]", "", 2},
        {"[]", "[1]", "", 2},
        {"[x]", "[1]", "", 2},
        {"[-1]", "[1]", "", 2},
        {"[+1]", "[1]", "", 2},
        {"[ 1]", "[1]", "", 2},
        {"[1x]", "[1]", "", 2},
        {".a", "{\"a\":1}", "1" JSONQ_FIXTURE_EOL, 0},
        {"a.[0]", "{\"a\":[1,2]}", "1" JSONQ_FIXTURE_EOL, 0},
        {"[0][0]", "[[1]]", "1" JSONQ_FIXTURE_EOL, 0},
    };
    char path[80], document[200], overlong[258], buf[128];
    /* 32 nested objects with a 33-segment path into them; dropping the
     * final ".a" leaves the deepest path MAX_SEGS admits. */
    size_t n = 0;
    for (size_t i = 0; i < 32; i++) {
        memcpy(path + n, "a.", 2);
        n += 2;
        memcpy(document + 5 * i, "{\"a\":", 5);
    }
    memcpy(path + n - 1, ".a", 3);
    memcpy(document + 160, "1", 1);
    for (size_t i = 0; i < 32; i++) document[161 + i] = '}';
    document[193] = '\0';
    memset(overlong, 'k', sizeof overlong - 1);
    overlong[sizeof overlong - 1] = '\0';
    int failures = 0;
    TEST("jsonq: malformed paths refuse instead of naming another value") {
        for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
            ASSERT_EQ(jsonq_fixture_run(cases[i].document,
                (const char *const[]){JSONQ_FIXTURE_BIN, "get", cases[i].path, NULL},
                buf, sizeof buf), cases[i].status);
            ASSERT_STR_EQ(buf, cases[i].output);
        }
        /* 33 segments is past MAX_SEGS; 32 still reaches the innermost value. */
        ASSERT_EQ(jsonq_fixture_run(document,
            (const char *const[]){JSONQ_FIXTURE_BIN, "get", path, NULL},
            buf, sizeof buf), 2);
        ASSERT_STR_EQ(buf, "");
        path[n - 1] = '\0';
        ASSERT(jsonq_fixture_run(document,
            (const char *const[]){JSONQ_FIXTURE_BIN, "get", path, NULL},
            buf, sizeof buf) == 0);
        ASSERT_STR_EQ(buf, "1" JSONQ_FIXTURE_EOL);
        ASSERT_EQ(jsonq_fixture_run("{\"a\":1}",
            (const char *const[]){JSONQ_FIXTURE_BIN, "get", overlong, NULL},
            buf, sizeof buf), 2);
        ASSERT_STR_EQ(buf, "");
        PASS();
    } _test_next:;
    return failures;
}

/* A 300-byte key is valid JSON that no path segment can spell (keys are
 * capped at 255). It must never abort the queries around it. */
static int test_jsonq_long_members(void)
{
    char key[301], doc[1024], expected[1024], buf[1024];
    memset(key, 'k', sizeof key - 1);
    key[sizeof key - 1] = '\0';
    int failures = 0;
    TEST("jsonq: a key too long for a path segment never aborts its neighbours") {
        snprintf(doc, sizeof doc, "{\"%s\":1,\"a\":2}", key);
        ASSERT(jsonq_fixture_run(doc, (const char *const[]){JSONQ_FIXTURE_BIN, "get", "a", NULL}, buf, sizeof buf) == 0);
        ASSERT_STR_EQ(buf, "2" JSONQ_FIXTURE_EOL);
        ASSERT(jsonq_fixture_run(doc, (const char *const[]){JSONQ_FIXTURE_BIN, "has", "a", NULL}, buf, sizeof buf) == 0);
        ASSERT(jsonq_fixture_run(doc, (const char *const[]){JSONQ_FIXTURE_BIN, "count", "", NULL}, buf, sizeof buf) == 0);
        ASSERT_STR_EQ(buf, "2" JSONQ_FIXTURE_EOL);
        ASSERT(jsonq_fixture_run(doc, (const char *const[]){JSONQ_FIXTURE_BIN, "keys", "", NULL}, buf, sizeof buf) == 0);
        snprintf(expected, sizeof expected, "%s" JSONQ_FIXTURE_EOL "a" JSONQ_FIXTURE_EOL, key);
        ASSERT_STR_EQ(buf, expected);
        ASSERT(jsonq_fixture_run(doc, (const char *const[]){JSONQ_FIXTURE_BIN, "key-count", "", key, NULL}, buf, sizeof buf) == 0);
        ASSERT_STR_EQ(buf, "1" JSONQ_FIXTURE_EOL);
        ASSERT(jsonq_fixture_run(doc, (const char *const[]){JSONQ_FIXTURE_BIN, "key-count", "", "a", NULL}, buf, sizeof buf) == 0);
        ASSERT_STR_EQ(buf, "1" JSONQ_FIXTURE_EOL);
        /* The key itself stays unreachable: a usage error, never a match. */
        ASSERT(jsonq_fixture_run(doc, (const char *const[]){JSONQ_FIXTURE_BIN, "get", key, NULL}, buf, sizeof buf) == 2);
        ASSERT_STR_EQ(buf, "");
        snprintf(doc, sizeof doc, "{\"a\":\"x\",\"%s\":1}", key);
        ASSERT(jsonq_fixture_run(doc, (const char *const[]){JSONQ_FIXTURE_BIN, "lines", "a", NULL}, buf, sizeof buf) == 0);
        ASSERT_STR_EQ(buf, "x" JSONQ_FIXTURE_EOL);
        snprintf(doc, sizeof doc, "{\"a\":{\"%s\":1,\"b\":3}}", key);
        ASSERT(jsonq_fixture_run(doc, (const char *const[]){JSONQ_FIXTURE_BIN, "get", "a.b", NULL}, buf, sizeof buf) == 0);
        ASSERT_STR_EQ(buf, "3" JSONQ_FIXTURE_EOL);
        ASSERT(jsonq_fixture_run(doc, (const char *const[]){JSONQ_FIXTURE_BIN, "keys", "a", NULL}, buf, sizeof buf) == 0);
        snprintf(expected, sizeof expected, "%s" JSONQ_FIXTURE_EOL "b" JSONQ_FIXTURE_EOL, key);
        ASSERT_STR_EQ(buf, expected);
        ASSERT(jsonq_fixture_run(doc, (const char *const[]){JSONQ_FIXTURE_BIN, "count", "a", NULL}, buf, sizeof buf) == 0);
        ASSERT_STR_EQ(buf, "2" JSONQ_FIXTURE_EOL);
        /* 255 bytes is the longest key a path can select. */
        key[255] = '\0';
        snprintf(doc, sizeof doc, "{\"%s\":1}", key);
        ASSERT(jsonq_fixture_run(doc, (const char *const[]){JSONQ_FIXTURE_BIN, "get", key, NULL}, buf, sizeof buf) == 0);
        ASSERT_STR_EQ(buf, "1" JSONQ_FIXTURE_EOL);
        ASSERT(jsonq_fixture_run(doc, (const char *const[]){JSONQ_FIXTURE_BIN, "eq", key, "1", NULL}, buf, sizeof buf) == 0);
        ASSERT(jsonq_fixture_run(doc, (const char *const[]){JSONQ_FIXTURE_BIN, "key-count", "", key, NULL}, buf, sizeof buf) == 0);
        ASSERT_STR_EQ(buf, "1" JSONQ_FIXTURE_EOL);
        PASS();
    } _test_next:;
    return failures;
}

#if !defined(_WIN32)
/* One walker, three spellings: a link named jsonq in a temp dir (argv0
 * dispatch in z23), the build/bin/jsonq link, and `z23 jsonq` (argv+1).
 * All three must print the same direct-member count. */
static int test_jsonq_multicall_names(void)
{
    int failures = 0;
    char dir[4096], cwd[PATH_MAX], target[PATH_MAX + 32], alias[4608];
    char buf[512] = {0};
    const char *doc = "{\"a\":1,\"b\":{\"x\":1,\"y\":2},\"c\":[1,2]}";
    test_make_tmpdir(dir, sizeof(dir), "jsonq", "alias");
    TEST("jsonq: argv0 link and z23 jsonq run the same walker") {
        ASSERT(getcwd(cwd, sizeof(cwd)) != NULL);
        ASSERT(snprintf(target, sizeof(target), "%s/build/bin/z23", cwd) > 0);
        ASSERT(snprintf(alias, sizeof(alias), "%s/jsonq", dir) > 0);
        ASSERT(symlink(target, alias) == 0);
        ASSERT(jsonq_fixture_run_as(alias, doc,
                   (const char *const[]){alias, "count", "", NULL},
                   buf, sizeof(buf)) == 0);
        ASSERT(strcmp(buf, "3" JSONQ_FIXTURE_EOL) == 0);
        ASSERT(jsonq_fixture_run_as(JSONQ_FIXTURE_BIN, doc,
                   (const char *const[]){JSONQ_FIXTURE_BIN, "count", "", NULL},
                   buf, sizeof(buf)) == 0);
        ASSERT(strcmp(buf, "3" JSONQ_FIXTURE_EOL) == 0);
        ASSERT(jsonq_fixture_run_as("build/bin/z23", doc,
                   (const char *const[]){"build/bin/z23", "jsonq", "count", "", NULL},
                   buf, sizeof(buf)) == 0);
        ASSERT(strcmp(buf, "3" JSONQ_FIXTURE_EOL) == 0);
        /* A malformed document keeps exit 2 through the subcommand. */
        ASSERT(jsonq_fixture_run_as("build/bin/z23", "{not json}",
                   (const char *const[]){"build/bin/z23", "jsonq", "get", "a", NULL},
                   buf, sizeof(buf)) == 2);
        PASS();
    } _test_next:;
    (void)test_rm_rf_recursive(dir);
    return failures;
}

static int test_jsonq_output_errors(void)
{
    static const struct {
        const char *document;
        const char *args[5];
        int status;
    } cases[] = {
        {"{\"x\":\"proof\"}", {JSONQ_FIXTURE_BIN, "get", "x", NULL}, 2},
        {"{\"x\":\"proof\"}", {JSONQ_FIXTURE_BIN, "raw", "x", NULL}, 2},
        {"{\"x\":\"proof\"}", {JSONQ_FIXTURE_BIN, "lines", "x", NULL}, 2},
        {"{\"x\":\"proof\"}", {JSONQ_FIXTURE_BIN, "type", "x", NULL}, 2},
        {"{\"x\":\"proof\"}", {JSONQ_FIXTURE_BIN, "count", "", NULL}, 2},
        {"{\"x\":\"proof\"}", {JSONQ_FIXTURE_BIN, "keys", "", NULL}, 2},
        {"{\"x\":\"proof\"}", {JSONQ_FIXTURE_BIN, "key-count", "", "x", NULL}, 2},
        {"{\"result\":\"proof\",\"error\":null}", {JSONQ_FIXTURE_BIN, "unwrap", NULL}, 2},
        {"{\"x\":\"proof\"}", {JSONQ_FIXTURE_BIN, "unwrap", NULL}, 2},
        {"{\"x\":\"proof\"}", {JSONQ_FIXTURE_BIN, "has", "x", NULL}, 0},
        {"{\"x\":\"proof\"}", {JSONQ_FIXTURE_BIN, "has", "missing", NULL}, 1},
        {"{\"x\":\"proof\"}", {JSONQ_FIXTURE_BIN, "eq", "x", "proof", NULL}, 0},
        {"{\"x\":\"proof\"}", {JSONQ_FIXTURE_BIN, "eq", "x", "other", NULL}, 1},
        {"{\"x\":\"proof\"}", {JSONQ_FIXTURE_BIN, "eq", "missing", "proof", NULL}, 1},
        {"{\"x\":\"proof\"}", {JSONQ_FIXTURE_BIN, "get", "missing", NULL}, 1},
        {"{}", {JSONQ_FIXTURE_BIN, "keys", "", NULL}, 0},
    };
    int failures = 0;
    TEST("jsonq: output errors reject; silent predicates retain their status") {
        for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
            char diagnostic[512];
            int rc = jsonq_fixture_readonly_stdout(cases[i].document, cases[i].args,
                                                    diagnostic, sizeof diagnostic);
            ASSERT(rc == cases[i].status);
            if (cases[i].status == 2)
                ASSERT(strstr(diagnostic, "jsonq: stdout write failed") != NULL);
            else
                ASSERT(diagnostic[0] == '\0');
        }
        PASS();
    } _test_next:;
    return failures;
}
/* stdout is a read-only descriptor here, so the merged capture holds the
 * stderr of a query that wrote nothing before refusing the path. */
static int test_jsonq_path_diagnostics(void)
{
    static const struct { const char *path, *message; } bad[] = {
        {"a.", "jsonq: path ends with '.'"},
        {"[0].", "jsonq: path ends with '.'"},
        {"[0]x", "jsonq: expected '.' or '[' after ']'"},
        {"a[0]b", "jsonq: expected '.' or '[' after ']'"},
        {"a..b", "jsonq: empty or oversized path segment"},
        {"[x]", "jsonq: expected array index"},
        {"[1x", "jsonq: missing ]"},
        {"[99999999999999999999]", "jsonq: array index exceeds maximum"},
    };
    char diagnostic[512], too_deep[70];
    size_t n = 0;
    for (size_t i = 0; i < 33; i++) {
        memcpy(too_deep + n, "a.", 2);
        n += 2;
    }
    too_deep[n - 1] = '\0';
    int failures = 0;
    TEST("jsonq: every path refusal names the rule it broke") {
        for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
            int rc = jsonq_fixture_readonly_stdout("{\"a\":[[1]]}",
                (const char *const[]){JSONQ_FIXTURE_BIN, "get", bad[i].path, NULL},
                diagnostic, sizeof diagnostic);
            ASSERT_EQ(rc, 2);
            ASSERT(strstr(diagnostic, bad[i].message) != NULL);
        }
        int rc = jsonq_fixture_readonly_stdout("{\"a\":1}",
            (const char *const[]){JSONQ_FIXTURE_BIN, "get", too_deep, NULL},
            diagnostic, sizeof diagnostic);
        ASSERT_EQ(rc, 2);
        ASSERT(strstr(diagnostic, "jsonq: path too deep") != NULL);
        PASS();
    } _test_next:;
    return failures;
}

#define JSONQ_LARGE_CAP 300000

/* One large document, its expected output and the captured output. */
static char g_large_document[JSONQ_LARGE_CAP], g_large_expected[JSONQ_LARGE_CAP];
static char g_large_out[JSONQ_LARGE_CAP];

/* Appends unit count times at at. Returns the new length, or 0 when the
 * repetition would not fit in a JSONQ_LARGE_CAP buffer. */
static size_t jsonq_large_repeat(char *out, size_t at, const char *unit,
                                 size_t count)
{
    size_t n = strlen(unit);
    if (count > (JSONQ_LARGE_CAP - 1 - at) / n) return 0;
    for (size_t i = 0; i < count; i++) memcpy(out + at + i * n, unit, n);
    return at + count * n;
}

/* Documents and outputs past the fixture adapter's 64 KiB limit: a file
 * feeds stdin through the adapter's sh wrapper, without its size bounds. */
static int jsonq_run_large(const char *document, const char *const argv[],
                           char *out, size_t out_size)
{
    const char *shell_argv[41] = {
        "sh", "-c", "input=$1; shift; exec \"$@\" < \"$input\"",
        "jsonq-fixture", NULL, NULL};
    char dir[4096], input[4608];
    if (!test_mkdtemp(dir, sizeof(dir), "jsonq_large")) return -1;
    int result = -1;
    int n = snprintf(input, sizeof input, "%s/input.json", dir);
    if (n <= 0 || (size_t)n >= sizeof input) goto cleanup;
    shell_argv[4] = input;
    FILE *file = fopen(input, "wb");
    if (!file) goto cleanup;
    size_t length = strlen(document);
    bool written = fwrite(document, 1, length, file) == length;
    if (fclose(file) != 0 || !written) goto cleanup;
    size_t count = 0;
    while (argv[count]) {
        shell_argv[5 + count] = argv[count];
        count++;
    }
    result = zcl_spawn_capture(shell_argv, out, out_size, 10000);
    if (result >= 0 && strlen(out) == out_size - 1) result = -1;
cleanup:
    if (test_rm_rf_recursive(dir) != 0) result = -1;
    return result;
}

/* Every value here decodes past the 64 KiB fixed buffer jsonq once used,
 * which turned a valid document into a silent exit 2 or 255. */
static int test_jsonq_oversized_payloads(void)
{
    const char *get[] = {JSONQ_FIXTURE_BIN, "get", "s", NULL};
    const char *raw[] = {JSONQ_FIXTURE_BIN, "raw", "s", NULL};
    const char *lines[] = {JSONQ_FIXTURE_BIN, "lines", "s", NULL};
    const char *unwrap[] = {JSONQ_FIXTURE_BIN, "unwrap", NULL};
    const char *keys[] = {JSONQ_FIXTURE_BIN, "keys", "", NULL};
    int failures = 0;
    TEST("jsonq: strings, keys and numbers of any size decode exactly") {
        /* 40000 six-byte escapes: 240000 raw bytes become 80000. */
        size_t n = (size_t)snprintf(g_large_document, JSONQ_LARGE_CAP, "{\"s\":\"");
        n = jsonq_large_repeat(g_large_document, n, "\\u00e9", 40000);
        snprintf(g_large_document + n, JSONQ_LARGE_CAP - n, "\"}");
        size_t want = jsonq_large_repeat(g_large_expected, 0, "\xc3\xa9", 40000);
        ASSERT(n > 0 && want > 0);
        snprintf(g_large_expected + want, JSONQ_LARGE_CAP - want, "\n");
        ASSERT(jsonq_run_large(g_large_document, get, g_large_out, sizeof g_large_out) == 0);
        ASSERT(strcmp(g_large_out, g_large_expected) == 0);
        ASSERT(jsonq_run_large(g_large_document, lines, g_large_out, sizeof g_large_out) == 0);
        ASSERT(strcmp(g_large_out, g_large_expected) == 0);
        /* eq consumes the whole decoded value: one byte more or less is unequal. */
        g_large_expected[want] = '\0';
        const char *equal[] = {JSONQ_FIXTURE_BIN, "eq", "s", g_large_expected, NULL};
        ASSERT(jsonq_run_large(g_large_document, equal, g_large_out, sizeof g_large_out) == 0);
        snprintf(g_large_expected + want, 2, "x");
        ASSERT(jsonq_run_large(g_large_document, equal, g_large_out, sizeof g_large_out) == 1);
        g_large_expected[want - 1] = '\0';
        ASSERT(jsonq_run_large(g_large_document, equal, g_large_out, sizeof g_large_out) == 1);
        /* raw prints the slice as written, escapes intact. */
        n = (size_t)snprintf(g_large_expected, JSONQ_LARGE_CAP, "\"");
        n = jsonq_large_repeat(g_large_expected, n, "\\u00e9", 40000);
        snprintf(g_large_expected + n, JSONQ_LARGE_CAP - n, "\"\n");
        ASSERT(jsonq_run_large(g_large_document, raw, g_large_out, sizeof g_large_out) == 0);
        ASSERT(strcmp(g_large_out, g_large_expected) == 0);
        /* The same bytes written as raw UTF-8: the cut lands mid-character. */
        n = (size_t)snprintf(g_large_document, JSONQ_LARGE_CAP, "{\"s\":\"");
        n = jsonq_large_repeat(g_large_document, n, "\xc3\xa9", 40000);
        snprintf(g_large_document + n, JSONQ_LARGE_CAP - n, "\"}");
        want = jsonq_large_repeat(g_large_expected, 0, "\xc3\xa9", 40000);
        snprintf(g_large_expected + want, JSONQ_LARGE_CAP - want, "\n");
        ASSERT(jsonq_run_large(g_large_document, get, g_large_out, sizeof g_large_out) == 0);
        ASSERT(strcmp(g_large_out, g_large_expected) == 0);
        /* 20000 surrogate pairs: 240000 raw bytes become 80000, and unwrap
         * streams a long result the same way. */
        n = (size_t)snprintf(g_large_document, JSONQ_LARGE_CAP, "{\"result\":\"");
        n = jsonq_large_repeat(g_large_document, n, "\\ud83d\\ude00", 20000);
        snprintf(g_large_document + n, JSONQ_LARGE_CAP - n, "\",\"error\":null}");
        want = jsonq_large_repeat(g_large_expected, 0, "\xf0\x9f\x98\x80", 20000);
        snprintf(g_large_expected + want, JSONQ_LARGE_CAP - want, "\n");
        ASSERT(jsonq_run_large(g_large_document, unwrap, g_large_out, sizeof g_large_out) == 0);
        ASSERT(strcmp(g_large_out, g_large_expected) == 0);
        /* Every escape form straddling the first 64 KiB piece boundary. */
        for (size_t pad = 65530; pad < 65543; pad++) {
            n = (size_t)snprintf(g_large_document, JSONQ_LARGE_CAP, "{\"s\":\"");
            n = jsonq_large_repeat(g_large_document, n, "a", pad);
            snprintf(g_large_document + n, JSONQ_LARGE_CAP - n,
                     "\\ud83d\\ude00\\n\\t\\\"" "\xc3\xa9" "\\\"\\\\A\"}");
            want = jsonq_large_repeat(g_large_expected, 0, "a", pad);
            snprintf(g_large_expected + want, JSONQ_LARGE_CAP - want,
                     "\xf0\x9f\x98\x80\n\t\"\xc3\xa9\"\\A\n");
            ASSERT(jsonq_run_large(g_large_document, get, g_large_out, sizeof g_large_out) == 0);
            ASSERT(strcmp(g_large_out, g_large_expected) == 0);
        }
        /* A refusal after the boundary still emits nothing. */
        n = (size_t)snprintf(g_large_document, JSONQ_LARGE_CAP, "{\"s\":\"");
        n = jsonq_large_repeat(g_large_document, n, "a", 70000);
        snprintf(g_large_document + n, JSONQ_LARGE_CAP - n, "\\n\"}");
        ASSERT(jsonq_run_large(g_large_document, lines, g_large_out, sizeof g_large_out) == 2);
        ASSERT_STR_EQ(g_large_out, "");
        /* An 80000-byte key is listed and counted, and its neighbours stay reachable. */
        n = (size_t)snprintf(g_large_document, JSONQ_LARGE_CAP, "{\"");
        n = jsonq_large_repeat(g_large_document, n, "\\u00e9", 40000);
        snprintf(g_large_document + n, JSONQ_LARGE_CAP - n, "\":1,\"a\":2}");
        want = jsonq_large_repeat(g_large_expected, 0, "\xc3\xa9", 40000);
        snprintf(g_large_expected + want, JSONQ_LARGE_CAP - want, "\na\n");
        ASSERT(jsonq_run_large(g_large_document, keys, g_large_out, sizeof g_large_out) == 0);
        ASSERT(strcmp(g_large_out, g_large_expected) == 0);
        g_large_expected[want] = '\0';
        const char *count[] = {JSONQ_FIXTURE_BIN, "key-count", "", g_large_expected, NULL};
        ASSERT(jsonq_run_large(g_large_document, count, g_large_out, sizeof g_large_out) == 0);
        ASSERT_STR_EQ(g_large_out, "1\n");
        n = (size_t)snprintf(g_large_document, JSONQ_LARGE_CAP, "{\"");
        n = jsonq_large_repeat(g_large_document, n, "\\u00e9", 40000);
        snprintf(g_large_document + n, JSONQ_LARGE_CAP - n, "\":1,\"a\":\"x\"}");
        const char *neighbour[] = {JSONQ_FIXTURE_BIN, "lines", "a", NULL};
        ASSERT(jsonq_run_large(g_large_document, neighbour, g_large_out, sizeof g_large_out) == 0);
        ASSERT_STR_EQ(g_large_out, "x\n");
        /* A 70001-digit number compares like any other scalar. */
        n = (size_t)snprintf(g_large_document, JSONQ_LARGE_CAP, "{\"n\":1");
        n = jsonq_large_repeat(g_large_document, n, "7", 70000);
        snprintf(g_large_document + n, JSONQ_LARGE_CAP - n, "}");
        ASSERT(n > 0);
        const char *different[] = {JSONQ_FIXTURE_BIN, "eq", "n", "x", NULL};
        ASSERT(jsonq_run_large(g_large_document, different, g_large_out, sizeof g_large_out) == 1);
        g_large_expected[0] = '1';
        want = jsonq_large_repeat(g_large_expected, 1, "7", 70000);
        g_large_expected[want] = '\0';
        const char *number[] = {JSONQ_FIXTURE_BIN, "eq", "n", g_large_expected, NULL};
        ASSERT(jsonq_run_large(g_large_document, number, g_large_out, sizeof g_large_out) == 0);
        PASS();
    } _test_next:;
    return failures;
}
#endif

int test_jsonq(void)
{
    int failures = 0;
    struct stat st;
    bool available = stat(JSONQ_FIXTURE_BIN, &st) == 0;
#if defined(_WIN32)
    available = available && (st.st_mode & S_IFREG) != 0;
#else
    available = available && (st.st_mode & S_IXUSR) != 0;
#endif
    if (!available) {
        printf("jsonq: required build/bin/jsonq missing (run: make jsonq)" JSONQ_FIXTURE_EOL "");
        return 1;
    }
    failures += test_jsonq_count_and_keys();
    failures += test_jsonq_key_count();
    failures += test_jsonq_string_equality();
    failures += test_jsonq_scalar_paths();
    failures += test_jsonq_array_index_bounds();
    failures += test_jsonq_lines();
    failures += test_jsonq_lines_refusals();
    failures += test_jsonq_lines_limits();
    failures += test_jsonq_unwrap();
    failures += test_jsonq_strict_paths();
    failures += test_jsonq_long_members();
#if !defined(_WIN32)
    failures += test_jsonq_multicall_names();
    failures += test_jsonq_output_errors();
    failures += test_jsonq_path_diagnostics();
    failures += test_jsonq_oversized_payloads();
#else
    printf("jsonq: failed-output sink controls UNOBSERVED on Windows "
           "(capture adapter has no stdout override)\n");
#endif
    return failures;
}
