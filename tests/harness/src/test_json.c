/* Copyright 2026 Rhett Creighton - Apache License 2.0 */
#include "test/test_core.h"
#include "base/safe_alloc.h"
#include "json/json.h"

#include <math.h>
#include <string.h>
int cgo_decoder_tests(void);
int cgo_passive_tests(void);
int cga_goal_tests(void);

static bool json_append_read(int fd, char text[256])
{
    if (lseek(fd, 0, SEEK_SET) < 0) return false;
    ssize_t n = read(fd, text, 255);
    if (n < 0 || n == 255) return false;
    text[n] = '\0';
    return true;
}

static bool json_append_capture(struct json_value *target,
                                const struct json_value *child, bool keyed,
                                bool *pushed, char text[256])
{
    char path[PATH_MAX];
    int fd = test_mkstemp(path, sizeof(path), "json_append");
    if (fd < 0) return false;
    bool ok = fflush(stderr) == 0;
    int saved = dup(STDERR_FILENO);
    if (saved < 0) ok = false;
    if (ok && dup2(fd, STDERR_FILENO) >= 0) {
        *pushed = keyed ? json_push_kv(target, "k", child)
                       : json_push_back(target, child);
        ok = fflush(stderr) == 0;
        if (dup2(saved, STDERR_FILENO) < 0) abort();
        if (!json_append_read(fd, text)) ok = false;
    } else ok = false;
    if (saved >= 0 && close(saved) != 0) ok = false;
    if (close(fd) != 0) ok = false;
    if (unlink(path) != 0) ok = false;
    return ok;
}

static bool json_append_scalar_unchanged(const struct json_value *target)
{
    return target->type == JSON_INT && target->val.i == 7 &&
        target->children == NULL && target->keys == NULL &&
        target->num_children == 0 && target->children_cap == 0;
}

static bool json_append_target_case(bool keyed)
{
    struct json_value target, child;
    json_init(&target); json_set_int(&target, 7);
    json_init(&child); json_set_int(&child, 9);
    char text[256] = {0}, type[32];
    snprintf(type, sizeof(type), "target type=%d", (int)JSON_INT);
    bool pushed = true;
    bool captured = json_append_capture(&target, &child, keyed, &pushed, text);
    bool unchanged = json_append_scalar_unchanged(&target);
    bool message = strstr(text, keyed ? "json_push_kv:" : "json_push_back:") &&
        strstr(text, type) &&
        strstr(text, keyed ? "json_set_object" : "json_set_array");
    bool refused = captured && !pushed && unchanged && message;
    if (keyed) json_set_object(&target); else json_set_array(&target);
    text[0] = '\0'; pushed = false;
    captured = json_append_capture(&target, &child, keyed, &pushed, text);
    const struct json_value *stored = keyed ? json_get(&target, "k")
                                          : json_at(&target, 0);
    bool accepted = captured && pushed && text[0] == '\0' &&
        json_size(&target) == 1 && json_get_int(stored) == 9;
    json_free(&target); json_free(&child);
    return refused && accepted;
}

static int json_append_target_cases(void)
{
    int failures = 0;
    printf("json array append identifies scalar target and recovery, succeeds quietly... ");
    if (json_append_target_case(false)) printf("OK\n");
    else { printf("FAIL\n"); failures++; }
    printf("json object append identifies scalar target and recovery, succeeds quietly... ");
    if (json_append_target_case(true)) printf("OK\n");
    else { printf("FAIL\n"); failures++; }
    return failures;
}

static bool json_checked_copy_equal(const struct json_value *source,
    const struct json_value *target, unsigned mode)
{
    const struct json_value *copy = mode == 0 ? target :
        mode == 1 ? json_at(target, 0) : json_get(target, "revision");
    char a[512], b[512];
    size_t na = json_write(source, a, sizeof(a));
    size_t nb = json_write(copy, b, sizeof(b));
    return na == nb && na < sizeof(a) && !memcmp(a, b, na);
}

static bool json_checked_copy_fault(const struct json_value *source,
    const char *label, unsigned nth, unsigned mode, bool *hit)
{
    struct json_value target;
    json_init(&target);
    if (mode == 1) json_set_array(&target);
    if (mode >= 2) json_set_object(&target);
    size_t before = json_test_live_blocks();
    zcl_alloc_fault_fail_nth(label, nth);
    bool ok;
    if (mode == 0) ok = json_copy_checked(&target, source);
    else if (mode == 1) ok = json_push_back(&target, source);
    else if (mode == 2) ok = json_push_kv(&target, "revision", source);
    else ok = json_push_kv_str(&target, "revision", "signed bytes");
    *hit = zcl_alloc_fault_armed_label() == NULL;
    zcl_alloc_fault_clear();
    bool invariant = *hit ? !ok && json_size(&target) == 0 : ok;
    if (*hit && mode == 0) invariant = invariant && target.type == JSON_NULL;
    if (!*hit && mode < 3) invariant = invariant && json_checked_copy_equal(source, &target, mode);
    json_free(&target);
    return invariant && json_test_live_blocks() == before;
}

static int json_checked_copy_cases(void)
{
    int failures = 0;
    struct json_value source;
    json_init(&source);
    TEST("json checked copy: every nested allocation refuses without partial success or leaks") {
        const char *wire = "{\"id\":\"exact\",\"metadata\":{\"room\":\"\",\"scope\":1},\"chunk\":[\"a\",\"b\"]}";
        ASSERT(json_read(&source, wire, strlen(wire)));
        const char *labels[] = {"json_copy_str", "json_copy_children", "json_copy_keys",
            "json_copy_key", "json_push_kv_key", "json_set_str"};
        const unsigned applicable[] = {0x0f, 0x0f, 0x1f, 0x31};
        for (unsigned mode = 0; mode < 4; mode++) {
            for (size_t site = 0; site < sizeof(labels) / sizeof(labels[0]); site++) {
                bool hit = true;
                unsigned hits = 0;
                for (unsigned nth = 1; hit && nth < 16; nth++) {
                    ASSERT(json_checked_copy_fault(&source, labels[site], nth, mode, &hit));
                    hits += hit;
                }
                ASSERT(!hit);
                ASSERT_EQ(hits > 0, (applicable[mode] & (1u << site)) != 0);
            }
        }
        PASS();
    } _test_next:;
    zcl_alloc_fault_clear();
    json_free(&source);
    return failures;
}

static int json_heap_accounting_cases(void)
{
    int failures = 0;
    struct json_value value, copy;
    size_t before = json_test_live_blocks();
    TEST("json heap accounting: owned strings, copied trees and existing resize blocks balance") {
        const char *object = "{\"k\":\"v\"}";
        ASSERT(json_read(&value, object, strlen(object)));
        ASSERT_EQ(json_test_live_blocks(), before + 4);
        json_copy(&copy, &value);
        ASSERT_EQ(json_test_live_blocks(), before + 8);
        json_free(&copy); json_free(&value);
        ASSERT_EQ(json_test_live_blocks(), before);
        const char *array = "[0,1,2,3,4,5,6,7,8]";
        ASSERT(json_read(&value, array, strlen(array)));
        ASSERT_EQ(json_test_live_blocks(), before + 2);
        json_free(&value);
        ASSERT_EQ(json_test_live_blocks(), before);
        json_init(&value); json_free(&value);
        ASSERT_EQ(json_test_live_blocks(), before);
        PASS();
    }
_test_next:;
    return failures;
}

static bool json_growth_refusal_case(size_t cap, size_t count)
{
    struct json_value arr, child;
    json_init(&arr); json_set_array(&arr);
    json_init(&child); json_set_int(&child, 7);
    arr.children_cap = cap;
    arr.num_children = count;
    zcl_alloc_fault_fail_next("json_children");
    bool refused = !json_push_back(&arr, &child);
    const char *armed = zcl_alloc_fault_armed_label();
    bool unchanged = arr.type == JSON_ARR && arr.children == NULL &&
        arr.keys == NULL && arr.children_cap == cap && arr.num_children == count;
    bool retained = armed != NULL && strcmp(armed, "json_children") == 0;
    zcl_alloc_fault_clear();
    /* Forged metadata has no backing storage; restore before lifecycle cleanup. */
    arr.num_children = 0; arr.children_cap = 0;
    json_free(&arr); json_free(&child);
    return refused && unchanged && retained;
}

static bool json_growth_normal_case(void)
{
    struct json_value arr, obj, child;
    json_init(&arr); json_set_array(&arr);
    json_init(&obj); json_set_object(&obj);
    json_init(&child);
    bool ok = json_size(&arr) == 0;
    for (int i = 0; i < 10; i++) {
        json_set_int(&child, i);
        bool pushed = json_push_back(&arr, &child);
        ok = pushed && ok;
        ok = json_get_int(json_at(&arr, (size_t)i)) == i && ok;
    }
    bool keyed = json_push_kv(&obj, "last", &child);
    ok = keyed && ok && json_size(&arr) == 10 && json_size(&obj) == 1 &&
        json_get_int(json_get(&obj, "last")) == 9;
    json_free(&arr); json_free(&obj); json_free(&child);
    return ok;
}

static int json_growth_cases(void)
{
    int failures = 0;
    printf("json growth refuses doubling overflow before allocation... ");
    if (json_growth_refusal_case(SIZE_MAX / 2 + 2, SIZE_MAX / 2 + 2))
        printf("OK\n");
    else { printf("FAIL\n"); failures++; }
    printf("json growth refuses children byte overflow before allocation... ");
    size_t cap = (SIZE_MAX / sizeof(struct json_value)) / 2 + 1;
    if (json_growth_refusal_case(cap, cap)) printf("OK\n");
    else { printf("FAIL\n"); failures++; }
    printf("json growth refuses keys byte overflow before allocation... ");
    /* Step past the first overflowing key capacity so the restored growth
     * also requests positive child bytes and consumes its injected refusal. */
    cap = (SIZE_MAX / sizeof(char *)) / 2 + 2;
    if (json_growth_refusal_case(cap, cap)) printf("OK\n");
    else { printf("FAIL\n"); failures++; }
    printf("json growth refuses metadata with no next append slot... ");
    if (json_growth_refusal_case(8, 16)) printf("OK\n");
    else { printf("FAIL\n"); failures++; }
    printf("json growth preserves empty, ten-element and keyed appends... ");
    if (json_growth_normal_case()) printf("OK\n");
    else { printf("FAIL\n"); failures++; }
    return failures;
}

static bool json_valid_matches_read(void)
{
    /* A caller tells malformed input from exhausted memory by asking
     * json_valid first, so the two must never disagree about a byte
     * string, including malformed numbers, malformed Unicode escapes,
     * the 64-byte number it refuses, and the depth
     * limit on both sides of the line. */
    static const char *const corpus[] = {
        "42", "-", "-7", "1.", "1e", "1.5e+3", "\"\\uZZZZ\"",
        "\"a\\qb\"", "\"open", "{\"a\":1,}", "{\"a\" 1}", "[1,2]", "[1 2]",
        "{}", " { \"k\" : [ true , false , null ] } ", "nul", "tru",
        "\"\\\"\"", "{\"a\":\"b\"} x", "[", "]", "",
        "1234567890123456789012345678901234567890123456789012345678901234",
        "123456789012345678901234567890123456789012345678901234567890123",
    };
    char deep[600];
    bool ok = true;
    size_t i, d;
    for (i = 0; i < sizeof(corpus) / sizeof(corpus[0]); i++) {
        struct json_value v;
        bool r = json_read(&v, corpus[i], strlen(corpus[i]));
        json_free(&v);
        if (r != json_valid(corpus[i], strlen(corpus[i]))) {
            printf("[disagree on '%s'] ", corpus[i]);
            ok = false;
        }
    }
    for (d = 255; d <= 258; d++) {
        struct json_value v;
        bool r;
        memset(deep, '[', d);
        memset(deep + d, ']', d);
        r = json_read(&v, deep, 2 * d);
        json_free(&v);
        ok = ok && r == (d <= 256) && json_valid(deep, 2 * d) == r;
    }
    ok = ok && !json_valid(NULL, 0);
    /* No allocation at all: armed failures are still armed after a walk
     * over strings, keys and containers. */
    zcl_alloc_fault_fail_next("json_string");
    ok = ok && json_valid("{\"a\":[\"x\",{\"b\":\"y\"}]}", 21);
    ok = ok && zcl_alloc_fault_armed_label() != NULL &&
         strcmp(zcl_alloc_fault_armed_label(), "json_string") == 0;
    zcl_alloc_fault_fail_next("json_children");
    ok = ok && json_valid("[[1],[2]]", 9);
    ok = ok && zcl_alloc_fault_armed_label() != NULL &&
         strcmp(zcl_alloc_fault_armed_label(), "json_children") == 0;
    zcl_alloc_fault_clear();
    return ok;
}

/* The json_valid case, printed like its neighbours: 0 when it holds. */
static int json_valid_case(void)
{
    if (json_valid_matches_read()) { printf("OK\n"); return 0; }
    printf("FAIL\n");
    return 1;
}

static bool json_unicode_keys_case(void)
{
    const char *wire = "{\"publication_hold\":true,\"\\u0070ublication_hold\":false}";
    struct json_value v;
    json_init(&v);
    bool ok = json_read(&v, wire, strlen(wire));
    ok = ok && v.type == JSON_OBJ && v.num_children == 2;
    if (ok) {
        ok = strcmp(v.keys[0], "publication_hold") == 0;
        ok = ok && strcmp(v.keys[1], v.keys[0]) == 0;
        ok = ok && json_get_bool(&v.children[0]);
        ok = ok && !json_get_bool(&v.children[1]);
    }
    json_free(&v);
    return ok;
}

static bool json_unicode_strings_case(void)
{
    const char *wire[] = {"\"abc\\u0041def\"", "\"\\u00e9\"",
        "\"\\uD83D\\uDE00\"", "\"\\uDBFF\\uDFFF\"", "\"\\uFFFF\""};
    const char *expected[] = {"abcAdef", "\xc3\xa9", "\xf0\x9f\x98\x80",
        "\xf4\x8f\xbf\xbf", "\xef\xbf\xbf"};
    bool ok = true;
    for (size_t i = 0; i < sizeof(wire) / sizeof(wire[0]); i++) {
        struct json_value v;
        json_init(&v);
        bool parsed = json_read(&v, wire[i], strlen(wire[i]));
        ok = parsed && ok;
        if (parsed) ok = strcmp(json_get_str(&v), expected[i]) == 0 && ok;
        ok = json_valid(wire[i], strlen(wire[i])) && ok;
        json_free(&v);
    }
    return ok;
}

static bool json_unicode_invalid_case(void)
{
    /* This C-string API cannot represent embedded NUL without losing identity. */
    const char *bad[] = {"\"\\u\"", "\"\\u0\"", "\"\\u00\"", "\"\\u000\"",
        "\"\\uZZZZ\"", "\"\\uD800\"", "\"\\uDC00\"", "\"\\uD800x\"",
        "\"\\uD800\\u0041\"", "\"\\uD800\\uD800\"", "\"\\uD800\\uDC0\"",
        "\"a\\u0000b\"", "{\"publication_hold\\u0000alias\":true}"};
    bool ok = true;
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        struct json_value v;
        json_init(&v);
        bool parsed = json_read(&v, bad[i], strlen(bad[i]));
        ok = !parsed && ok;
        ok = (v.type == JSON_NULL) && ok;
        ok = !json_valid(bad[i], strlen(bad[i])) && ok;
        json_free(&v);
    }
    return ok;
}

static int json_unicode_cases(void)
{
    int failures = 0;

    printf("json escaped key equals literal key without collapsing duplicates... ");
    if (json_unicode_keys_case()) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    printf("json Unicode scalar and surrogate-pair UTF8 decoding... ");
    if (json_unicode_strings_case()) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    printf("json malformed truncated surrogate and NUL escapes refuse and clear... ");
    if (json_unicode_invalid_case()) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    return failures;
}

static bool json_number_valid_case(void)
{
    static const struct {
        const char *wire;
        enum json_type type;
        int64_t integer;
        double real;
    } cases[] = {
        {"0", JSON_INT, 0, 0}, {"-0", JSON_INT, 0, 0},
        {"-7", JSON_INT, -7, 0},
        {"9223372036854775807", JSON_INT, INT64_MAX, 0},
        {"-9223372036854775808", JSON_INT, INT64_MIN, 0},
        {"0.5", JSON_REAL, 0, 0.5}, {"-1.25", JSON_REAL, 0, -1.25},
        {"1e+3", JSON_REAL, 0, 1000}, {"1E-2", JSON_REAL, 0, 0.01},
    };
    bool ok = true;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        struct json_value v;
        bool parsed = json_read(&v, cases[i].wire, strlen(cases[i].wire));
        bool match = parsed && v.type == cases[i].type;
        if (match) match = v.type == JSON_INT ? v.val.i == cases[i].integer :
                                               v.val.d == cases[i].real;
        ok = match && json_valid(cases[i].wire, strlen(cases[i].wire)) && ok;
        json_free(&v);
    }
    return ok;
}

static bool json_number_invalid_case(void)
{
    static const char *const bad[] = {
        "-", "01", "-01", "1.", "1e", "1e+", "1e-", "1.e2",
        "9223372036854775808", "-9223372036854775809",
        "1e999", "1e-999", "1x", "0 1", "+1", ".5",
        "[1,01]", "{\"owned\":\"allocated\",\"number\":1e+}",
    };
    bool ok = true;
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        struct json_value v;
        bool parsed = json_read(&v, bad[i], strlen(bad[i]));
        bool valid = json_valid(bad[i], strlen(bad[i]));
        bool cleared = v.type == JSON_NULL && v.children == NULL && v.keys == NULL;
        if (parsed || valid || !cleared) printf("[accepted/retained '%s'] ", bad[i]);
        ok = !parsed && !valid && cleared && ok;
        json_free(&v);
    }
    return ok;
}

static bool json_number_nested_cleanup_case(void)
{
    /* These refuse after an unattached container owns a string and its
     * child/key arrays. A NULL public root does not establish cleanup;
     * run this registered test under LeakSanitizer to observe ownership. */
    static const char *const cases[] = {
        "[[\"allocated\",1e999]]",
        "{\"x\":[\"allocated\",1e+]}",
        "[{\"owned\":\"allocated\",\"bad\":1e+}]",
        "{\"x\":{\"owned\":\"allocated\",\"bad\":1e999}}",
        "[[\"allocated\",9223372036854775808]]",
        "{\"x\":[\"allocated\",-9223372036854775809]}",
    };
    bool ok = true;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        struct json_value v = {0};
        bool parsed = json_read(&v, cases[i], strlen(cases[i]));
        bool valid = json_valid(cases[i], strlen(cases[i]));
        ok = !parsed && !valid && v.type == JSON_NULL && ok;
        json_free(&v);
    }
    return ok;
}

static int json_number_cases(void)
{
    int failures = 0;
    printf("json bounded numbers preserve exact values... ");
    if (json_number_valid_case()) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    printf("json malformed and out-of-range numbers refuse and clear ownership... ");
    if (json_number_invalid_case()) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    printf("json rejected nested number containers release all allocations... ");
    if (json_number_nested_cleanup_case()) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    return failures;
}

static int json_parse_atom_cases(void)
{
    int failures = 0;

    printf("json parse integer... ");
    {
        struct json_value v;
        bool ok = json_read(&v, "42", 2);
        ok = ok && (v.type == JSON_INT) && (json_get_int(&v) == 42);
        json_free(&v);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }

    printf("json parse string... ");
    {
        struct json_value v;
        bool ok = json_read(&v, "\"hello\"", 7);
        ok = ok && (v.type == JSON_STR) && (strcmp(json_get_str(&v), "hello") == 0);
        json_free(&v);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }

    printf("json parse bool... ");
    {
        struct json_value v;
        bool ok = json_read(&v, "true", 4) && json_get_bool(&v);
        json_free(&v);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }

    printf("json parse null... ");
    {
        struct json_value v;
        bool ok = json_read(&v, "null", 4) && (v.type == JSON_NULL);
        json_free(&v);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }

    return failures;
}

static int json_parse_collection_cases(void)
{
    int failures = 0;

    printf("json parse array... ");
    {
        struct json_value v;
        bool ok = json_read(&v, "[1,2,3]", 7);
        ok = ok && (v.type == JSON_ARR) && (json_size(&v) == 3);
        json_free(&v);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }

    printf("json parse object... ");
    {
        struct json_value v;
        const char *s = "{\"name\":\"ZCL\",\"height\":3045000}";
        bool ok = json_read(&v, s, strlen(s));
        ok = ok && (v.type == JSON_OBJ);
        const struct json_value *h = json_get(&v, "height");
        ok = ok && h && (json_get_int(h) == 3045000);
        json_free(&v);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }

    return failures;
}

static int json_build_and_nested_object_cases(void)
{
    int failures = 0;

    printf("json build object + write... ");
    {
        struct json_value v;
        json_init(&v);
        json_set_object(&v);
        json_push_kv_str(&v, "ticker", "ZTEST");
        json_push_kv_int(&v, "supply", 1000);
        char buf[256];
        json_write(&v, buf, sizeof(buf));
        bool ok = (strstr(buf, "ZTEST") != NULL) && (strstr(buf, "1000") != NULL);
        json_free(&v);
        if (ok) printf("OK\n"); else { printf("FAIL (%s)\n", buf); failures++; }
    }

    printf("json parse nested object... ");
    {
        const char *s = "{\"a\":{\"b\":42}}";
        struct json_value v;
        bool ok = json_read(&v, s, strlen(s));
        const struct json_value *a = json_get(&v, "a");
        ok = ok && a && (a->type == JSON_OBJ);
        const struct json_value *b = json_get(a, "b");
        ok = ok && b && (json_get_int(b) == 42);
        json_free(&v);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }

    return failures;
}

static int json_parse_empty_value_cases(void)
{
    int failures = 0;

    /* ── Edge cases ────────────────────────────────────────── */

    printf("json parse empty string... ");
    {
        struct json_value v;
        bool ok = json_read(&v, "\"\"", 2);
        ok = ok && (v.type == JSON_STR) && (strcmp(json_get_str(&v), "") == 0);
        json_free(&v);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }

    printf("json parse empty object... ");
    {
        struct json_value v;
        bool ok = json_read(&v, "{}", 2);
        ok = ok && (v.type == JSON_OBJ) && (json_size(&v) == 0);
        json_free(&v);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }

    printf("json parse empty array... ");
    {
        struct json_value v;
        bool ok = json_read(&v, "[]", 2);
        ok = ok && (v.type == JSON_ARR) && (json_size(&v) == 0);
        json_free(&v);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }

    return failures;
}

static int json_parse_number_form_cases(void)
{
    int failures = 0;

    printf("json parse negative integer... ");
    {
        struct json_value v;
        bool ok = json_read(&v, "-99", 3);
        ok = ok && (v.type == JSON_INT) && (json_get_int(&v) == -99);
        json_free(&v);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }

    printf("json parse float... ");
    {
        struct json_value v;
        bool ok = json_read(&v, "3.14", 4);
        ok = ok && (v.type == JSON_REAL);
        double d = json_get_real(&v);
        ok = ok && (d > 3.13 && d < 3.15);
        json_free(&v);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }

    printf("json parse scientific notation... ");
    {
        struct json_value v;
        bool ok = json_read(&v, "1e5", 3);
        ok = ok && (v.type == JSON_REAL);
        double d = json_get_real(&v);
        ok = ok && (d > 99999 && d < 100001);
        json_free(&v);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }

    return failures;
}

static int json_parse_escape_cases(void)
{
    int failures = 0;

    printf("json parse string with escapes... ");
    {
        const char *s = "\"hello\\nworld\\t!\"";
        struct json_value v;
        bool ok = json_read(&v, s, strlen(s));
        ok = ok && (v.type == JSON_STR);
        const char *r = json_get_str(&v);
        ok = ok && r && (strcmp(r, "hello\nworld\t!") == 0);
        json_free(&v);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }

    printf("json parse string with unicode escape... ");
    {
        const char *s = "\"abc\\u0041def\"";
        struct json_value v;
        bool ok = json_read(&v, s, strlen(s));
        ok = ok && (v.type == JSON_STR);
        /* The escaped scalar must retain its actual decoded identity. */
        const char *r = json_get_str(&v);
        ok = ok && r && (strcmp(r, "abcAdef") == 0);
        json_free(&v);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }

    return failures;
}

static int json_parse_boundary_cases(void)
{
    int failures = 0;

    printf("json reject truncated input... ");
    {
        struct json_value v;
        bool ok = !json_read(&v, "{\"a\":", 5);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); json_free(&v); failures++; }
    }

    printf("json reject invalid input... ");
    {
        struct json_value v;
        bool ok = !json_read(&v, "xyz", 3);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); json_free(&v); failures++; }
    }

    printf("json reject valid prefix plus trailing junk... ");
    {
        const char *s = "{\"ok\":true}TRAILING";
        struct json_value v;
        bool ok = !json_read(&v, s, strlen(s));
        if (ok) printf("OK\n"); else { printf("FAIL\n"); json_free(&v); failures++; }
    }

    printf("json accept trailing whitespace... ");
    {
        const char *s = "{\"ok\":true} \n\t";
        struct json_value v;
        bool ok = json_read(&v, s, strlen(s));
        json_free(&v);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }

    printf("json parse zero-length... ");
    {
        struct json_value v;
        bool ok = !json_read(&v, "", 0);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); json_free(&v); failures++; }
    }

    return failures;
}

static int json_parse_deeply_nested_array_case(void)
{
    int failures = 0;

    printf("json parse deeply nested array... ");
    {
        /* [[[[42]]]] — 4 levels deep */
        const char *s = "[[[[42]]]]";
        struct json_value v;
        bool ok = json_read(&v, s, strlen(s));
        ok = ok && (v.type == JSON_ARR);
        const struct json_value *c = json_at(&v, 0);
        ok = ok && c && (c->type == JSON_ARR);
        c = json_at(c, 0);
        ok = ok && c && (c->type == JSON_ARR);
        c = json_at(c, 0);
        ok = ok && c && (c->type == JSON_ARR);
        c = json_at(c, 0);
        ok = ok && c && (json_get_int(c) == 42);
        json_free(&v);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }

    return failures;
}

static int json_parse_large_array_case(void)
{
    int failures = 0;

    printf("json parse large array (100 elements)... ");
    {
        char buf[512];
        int off = 0;
        off += snprintf(buf + off, sizeof(buf) - (size_t)off, "[");
        for (int i = 0; i < 100; i++)
            off += snprintf(buf + off, sizeof(buf) - (size_t)off, "%s%d", i ? "," : "", i);
        off += snprintf(buf + off, sizeof(buf) - (size_t)off, "]");
        (void)off;
        struct json_value v;
        bool ok = json_read(&v, buf, strlen(buf));
        ok = ok && (v.type == JSON_ARR) && (json_size(&v) == 100);
        const struct json_value *last = json_at(&v, 99);
        ok = ok && last && (json_get_int(last) == 99);
        json_free(&v);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }

    return failures;
}

static int json_write_read_roundtrip_case(void)
{
    int failures = 0;

    printf("json write + read roundtrip... ");
    {
        struct json_value v;
        json_init(&v);
        json_set_object(&v);
        json_push_kv_str(&v, "name", "ZClassic");
        json_push_kv_int(&v, "height", 3045000);
        json_push_kv_bool(&v, "synced", true);

        char buf[512];
        json_write(&v, buf, sizeof(buf));
        json_free(&v);

        struct json_value v2;
        bool ok = json_read(&v2, buf, strlen(buf));
        ok = ok && (v2.type == JSON_OBJ);
        const struct json_value *n = json_get(&v2, "name");
        ok = ok && n && (strcmp(json_get_str(n), "ZClassic") == 0);
        const struct json_value *h = json_get(&v2, "height");
        ok = ok && h && (json_get_int(h) == 3045000);
        const struct json_value *s = json_get(&v2, "synced");
        ok = ok && s && json_get_bool(s);
        json_free(&v2);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }

    return failures;
}

static int json_nesting_limit_and_copy_cases(void)
{
    int failures = 0;

    printf("json reject nesting beyond depth limit... ");
    {
        /* Build a string with 300 nested arrays — exceeds JSON_MAX_DEPTH (256) */
        char deep[700];
        memset(deep, '[', 300);
        memcpy(deep + 300, "42", 2);
        memset(deep + 302, ']', 300);
        deep[602] = '\0';
        struct json_value v;
        bool ok = !json_read(&v, deep, 602);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); json_free(&v); failures++; }
    }

    printf("json accept nesting at depth limit... ");
    {
        /* 256 levels deep — exactly at the limit, should succeed */
        char at_limit[600];
        memset(at_limit, '[', 256);
        memcpy(at_limit + 256, "1", 1);
        memset(at_limit + 257, ']', 256);
        at_limit[513] = '\0';
        struct json_value v;
        bool ok = json_read(&v, at_limit, 513);
        ok = ok && (v.type == JSON_ARR);
        json_free(&v);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }

    printf("json copy deep equality... ");
    {
        const char *s = "{\"a\":[1,2,{\"b\":true}],\"c\":\"hello\"}";
        struct json_value v;
        bool ok = json_read(&v, s, strlen(s));

        struct json_value v2;
        json_copy(&v2, &v);

        char buf1[256], buf2[256];
        json_write(&v, buf1, sizeof(buf1));
        json_write(&v2, buf2, sizeof(buf2));
        ok = ok && (strcmp(buf1, buf2) == 0);
        json_free(&v);
        json_free(&v2);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }

    return failures;
}

static bool json_accessors_null_zero_values(void)
{
    bool ok = true;
    ok = ok && (json_at(NULL, 0) == NULL);
    ok = ok && (json_get_str(NULL)[0] == '\0');
    ok = ok && (json_get_int(NULL) == 0);
    ok = ok && (json_get_real(NULL) == 0.0);
    ok = ok && (json_get_bool(NULL) == false);
    ok = ok && (json_is_null(NULL) == true);
    ok = ok && (json_size(NULL) == 0);
    ok = ok && (json_empty(NULL) == true);
    return ok;
}

static int json_accessors_null_safe_case(void)
{
    int failures = 0;

    printf("json accessors NULL-safe (missing RPC param must not crash)... ");
    {
        /* json_get_str(json_at(params, N)) on an ABSENT param N gets NULL from
         * json_at(). Every read accessor
         * must treat NULL as the type's zero value, never dereference it. */
        bool ok = json_accessors_null_zero_values();
        /* The exact crash idiom on an empty params array. */
        struct json_value arr;
        json_init(&arr);
        json_set_array(&arr);
        ok = ok && (json_at(&arr, 0) == NULL);
        ok = ok && (json_get_str(json_at(&arr, 0))[0] == '\0');
        ok = ok && (json_get_int(json_at(&arr, 0)) == 0);
        json_free(&arr);
        if (ok) printf("OK\n"); else { printf("FAIL\n"); failures++; }
    }

    return failures;
}

static bool json_scalar_capacity(const char *raw)
{
    struct json_value v;
    size_t n = strlen(raw);
    char buf[128];
    if (strcmp(raw, "-0") == 0) { json_init(&v); json_set_real(&v, -0.0); }
    else if (!json_read(&v, raw, n)) return false;
    memset(buf, 'Z', sizeof(buf));
    bool ok = json_write(&v, buf, n - 1) == n &&
        buf[n - 2] == '\0' && buf[n - 1] == 'Z';
    for (size_t i = 0; i + 2 < n; i++) ok = ok && buf[i] == 'Z';
    memset(buf, 'Z', sizeof(buf));
    ok = ok && json_write(&v, buf, n) == n &&
        memcmp(buf, raw, n - 1) == 0 && buf[n - 1] == '\0' && buf[n] == 'Z';
    memset(buf, 'Z', sizeof(buf));
    ok = ok && json_write(&v, buf, n + 1) == n &&
        strcmp(buf, raw) == 0 && buf[n + 1] == 'Z';
    json_free(&v);
    return ok;
}

static int json_scalar_boundary_case(void)
{
    const char *values[] = {"null", "true", "false", "-9223372036854775808",
                            "9223372036854775807", "1.5", "-0"};
    bool ok = true;
    for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); i++)
        ok = json_scalar_capacity(values[i]) && ok;
    printf("json scalar write boundaries... %s\n", ok ? "OK" : "FAIL");
    return ok ? 0 : 1;
}

static int json_write_boundary_case(void)
{
    static const char raw[] = "{\"s\":\"a\\n\\\"\\\\\",\"v\":[null,true,false,-9223372036854775808,1.5]}";
    struct json_value v;
    if (!json_read(&v, raw, sizeof(raw) - 1)) return 1;
    char buf[256];
    size_t n = json_write(&v, buf, sizeof(buf));
    bool ok = n == sizeof(raw) - 1 && strcmp(buf, raw) == 0;
    const size_t caps[] = {0, 1, sizeof(raw) - 1, sizeof(raw)};
    for (size_t i = 0; i < sizeof(caps) / sizeof(caps[0]); i++) {
        memset(buf, 0x5a, sizeof(buf));
        size_t got = json_write(&v, buf, caps[i]);
        ok = ok && got == n && buf[caps[i]] == 'Z';
        if (caps[i]) ok = ok && buf[caps[i] - 1] == '\0';
    }
    json_free(&v);
    printf("json exact write and capacity boundaries... %s\n", ok ? "OK" : "FAIL");
    return ok ? 0 : 1;
}

/* json_write(v, NULL, 0) is the sizing probe. Nested containers must not form
 * a pointer offset from the NULL buffer (UBSan: "applying non-zero offset to
 * null pointer"); the measured length must still equal the canonical text. */
static bool json_write_null_probe_case(void)
{
    static const char raw[] = "{\"a\":[1,{\"b\":\"c\"}],\"d\":2}";
    struct json_value v;
    if (!json_read(&v, raw, sizeof(raw) - 1)) return false;
    size_t n = json_write(&v, NULL, 0);
    json_free(&v);
    return n == sizeof(raw) - 1;
}

/* Pins json_escape_str's writer output through json_write: it escapes only
 * the quote, backslash and C-named controls, uses lowercase \u00XX for the
 * other controls below 0x20, and copies every other byte (0x7f, multi-byte
 * UTF-8 and invalid UTF-8 alike) unchanged without validating UTF-8. */
static bool json_escape_row(const char *in, const char *expect)
{
    struct json_value v;
    json_init(&v);
    json_set_str(&v, in);
    char buf[512];
    memset(buf, 'Z', sizeof(buf));
    size_t n = json_write(&v, buf, sizeof(buf));
    bool ok = v.type == JSON_STR && n == strlen(expect) &&
        strcmp(buf, expect) == 0;
    json_free(&v);
    return ok;
}

static bool json_escape_key_case(void)
{
    struct json_value v;
    json_init(&v);
    json_set_object(&v);
    bool pushed = json_push_kv_str(&v, "k\"\n", "v");
    const char *expect = "{\"k\\\"\\n\":\"v\"}";
    char buf[64];
    size_t n = json_write(&v, buf, sizeof(buf));
    bool ok = pushed && n == strlen(expect) && strcmp(buf, expect) == 0;
    json_free(&v);
    return ok;
}

static bool json_escape_capacity_case(void)
{
    /* Output for a"\n is 7 bytes; the NUL needs an 8th. */
    struct json_value v;
    json_init(&v);
    json_set_str(&v, "a\"\n");
    char buf[16];
    memset(buf, 'Z', sizeof(buf));
    size_t n = json_write(&v, buf, 8);
    bool ok = n == 7 && strcmp(buf, "\"a\\\"\\n\"") == 0;
    memset(buf, 'Z', sizeof(buf));
    n = json_write(&v, buf, 7);
    /* One byte too small: the final NUL lands on the closing quote. */
    ok = ok && n == 7 && strcmp(buf, "\"a\\\"\\n") == 0 && buf[7] == 'Z';
    memset(buf, 'Z', sizeof(buf));
    n = json_write(&v, buf, 6);
    ok = ok && n == 7 && strcmp(buf, "\"a\\\"\\") == 0 && buf[6] == 'Z';
    memset(buf, 'Z', sizeof(buf));
    n = json_write(&v, buf, 0);
    ok = ok && n == 7 && buf[0] == 'Z';
    json_free(&v);
    return ok;
}

static bool json_escape_null_string_case(void)
{
    /* A JSON_STR with a NULL payload (only reachable by field write) is
     * written as the empty string. */
    struct json_value v;
    json_init(&v);
    v.type = JSON_STR;
    v.val.s = NULL;
    char buf[8];
    memset(buf, 'Z', sizeof(buf));
    size_t n = json_write(&v, buf, sizeof(buf));
    bool ok = n == 2 && strcmp(buf, "\"\"") == 0;
    v.type = JSON_NULL;
    json_free(&v);
    return ok;
}

static int json_escape_output_cases(void)
{
    static const struct { const char *in; const char *out; } rows[] = {
        {"", "\"\""},
        {"abc XYZ 019 ~!/", "\"abc XYZ 019 ~!/\""},
        {"\"", "\"\\\"\""},
        {"\\", "\"\\\\\""},
        {"\b", "\"\\b\""},
        {"\f", "\"\\f\""},
        {"\n", "\"\\n\""},
        {"\r", "\"\\r\""},
        {"\t", "\"\\t\""},
        {"\x01", "\"\\u0001\""},
        {"\x0b", "\"\\u000b\""},
        {"\x1b", "\"\\u001b\""},
        {"\x1f", "\"\\u001f\""},
        {"\x01\x02\x03\x04\x05\x06\x07\x0b\x0e\x0f\x10\x11\x12\x13\x14\x15"
         "\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f",
         "\"\\u0001\\u0002\\u0003\\u0004\\u0005\\u0006\\u0007\\u000b"
         "\\u000e\\u000f\\u0010\\u0011\\u0012\\u0013\\u0014\\u0015"
         "\\u0016\\u0017\\u0018\\u0019\\u001a\\u001b\\u001c\\u001d"
         "\\u001e\\u001f\""},
        {"\x7f", "\"\x7f\""},
        {"\xc3\xa9", "\"\xc3\xa9\""},
        {"\xe2\x82\xac", "\"\xe2\x82\xac\""},
        {"\xf0\x9f\x98\x80", "\"\xf0\x9f\x98\x80\""},
        {"\x80", "\"\x80\""},
        {"\xe2\x82", "\"\xe2\x82\""},
        {"\xc0\xaf", "\"\xc0\xaf\""},
        {"\xed\xa0\x80", "\"\xed\xa0\x80\""},
        {"\xff", "\"\xff\""},
    };
    bool ok = true;
    for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++)
        ok = json_escape_row(rows[i].in, rows[i].out) && ok;
    ok = ok && json_escape_key_case() && json_escape_capacity_case() &&
        json_escape_null_string_case();
    printf("json string writer pins escapes, UTF-8 passthrough and capacity... %s\n",
           ok ? "OK" : "FAIL");
    return ok ? 0 : 1;
}

static bool json_fixed8_case(int64_t scaled, const char *expected)
{
    struct json_value object = {0}, parsed = {0};
    json_set_object(&object);
    char text[80], number[32];
    bool ok = json_push_kv_fixed8(&object, "valueBalance", scaled);
    const struct json_value *value = json_get(&object, "valueBalance");
    ok = ok && value && value->type == JSON_REAL &&
         json_write(value, number, sizeof(number)) == strlen(expected) && !strcmp(number, expected);
    size_t n = json_write(&object, text, sizeof(text));
    ok = ok && n < sizeof(text) && json_read_fixed8(&parsed, text, n);
    const struct json_value *copy = json_get(&parsed, "valueBalance");
    ok = ok && copy && copy->has_fixed8 && copy->fixed8 == scaled &&
         json_write(copy, number, sizeof(number)) == strlen(expected) && !strcmp(number, expected);
    json_free(&object);
    json_free(&parsed);
    return ok;
}

static int json_fixed8_cases(void)
{
    static const struct { int64_t scaled; const char *text; } cases[] = {
        {0, "0.00000000"}, {-1, "-0.00000001"}, {100000001, "1.00000001"},
        {3298289568449, "32982.89568449"}, {INT64_MAX, "92233720368.54775807"},
        {INT64_MIN, "-92233720368.54775808"}
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
        if (!json_fixed8_case(cases[i].scaled, cases[i].text)) return 1;
    return 0;
}

/* json_get_int must not cast an unrepresentable double; json_write must not
 * print nan/inf, which are not JSON. */
#define DNAN ((double)NAN)
#define DINF ((double)INFINITY)
static int json_nonfinite_real_cases(void)
{
    printf("json real->int is bounded and non-finite reals write null... ");
    static const struct { double d; int64_t want; } ints[] = {
        {DNAN, 0}, {DINF, 0}, {-DINF, 0}, {1e30, 0}, {-1e30, 0},
        {9223372036854775808.0, 0}, {-9223372036854777856.0, 0},
        {-9223372036854775808.0, INT64_MIN}, {9223372036854774784.0, INT64_C(9223372036854774784)},
        {-2.9, -2}, {2.9, 2}
    };
    bool ok = true;
    for (size_t i = 0; i < sizeof(ints) / sizeof(ints[0]); i++) {
        struct json_value v;
        json_init(&v);
        json_set_real(&v, ints[i].d);
        ok = json_get_int(&v) == ints[i].want && ok;
    }
    static const double bad[] = {DNAN, DINF, -DINF};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        struct json_value v;
        char out[16];
        json_init(&v);
        json_set_real(&v, bad[i]);
        ok = json_write(&v, out, sizeof(out)) == 4 && strcmp(out, "null") == 0 &&
             json_write(&v, NULL, 0) == 4 && ok;
    }
    printf("%s\n", ok ? "OK" : "FAIL");
    return ok ? 0 : 1;
}

int test_json(void)
{
    int failures = json_unicode_cases() + json_number_cases() + json_heap_accounting_cases() + json_checked_copy_cases() + json_growth_cases() + json_append_target_cases() + cgo_decoder_tests() + cgo_passive_tests() + cga_goal_tests();

    printf("json parse failures retire copied strings and partial trees... ");
    extern int json_failure_retirement_case(void);
    failures += json_failure_retirement_case();

    failures += json_parse_atom_cases();
    failures += json_parse_collection_cases();
    failures += json_build_and_nested_object_cases();
    failures += json_parse_empty_value_cases();
    failures += json_parse_number_form_cases();
    failures += json_parse_escape_cases();
    failures += json_parse_boundary_cases();
    failures += json_parse_deeply_nested_array_case();
    failures += json_parse_large_array_case();
    failures += json_write_read_roundtrip_case();
    failures += json_write_boundary_case();
    failures += json_write_null_probe_case() ? 0 : 1;
    failures += json_escape_output_cases();
    failures += json_fixed8_cases();
    failures += json_scalar_boundary_case();
    failures += json_nesting_limit_and_copy_cases();
    failures += json_accessors_null_safe_case();
    failures += json_nonfinite_real_cases();

    printf("json_valid is json_read's grammar with no allocation... ");
    failures += json_valid_case();
    return failures;
}
