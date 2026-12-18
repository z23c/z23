/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zlocalize/zlocalize.h"

#include <stdio.h>
#include <string.h>

static int failures;

#define CHECK(c)                                                      \
    do {                                                              \
        if (!(c)) {                                                   \
            fprintf(stderr, "FAIL %s:%d %s\n", __FILE__, __LINE__, #c); \
            failures++;                                               \
        }                                                             \
    } while (0)

static zloc_status valid(const char *s)
{
    return zloc_utf8_validate(s, strlen(s));
}

static void test_utf8(void)
{
    CHECK(valid("plain ascii") == ZLOC_OK);
    CHECK(valid("\xC3\xA9 \xD0\x9F \xE6\xBC\xA2 \xF0\x9F\x8E\xAE") == ZLOC_OK);
    CHECK(valid("\xF4\x8F\xBF\xBF") == ZLOC_OK);
    CHECK(valid("\xEE\x80\x80") == ZLOC_OK);
    static const char *const bad[] = {
        "\xC0\xAF", "\xC1\xBF", "\xE0\x80\xAF", "\xF0\x80\x80\xAF",
        "\xED\xA0\x80", "\xED\xBF\xBF", "\xF4\x90\x80\x80",
        "\xF5\x80\x80\x80", "\x80", "\xC3", "\xE6\xBC", "\xF0\x9F\x8E",
        "\xC3\x28", "\xE2\x82\x28", "\xFF"
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++)
        CHECK(valid(bad[i]) == ZLOC_E_UTF8);
    /* Truncated by length even though the bytes continue. */
    CHECK(zloc_utf8_validate("\xE6\xBC\xA2", 2) == ZLOC_E_UTF8);
    size_t pos = 0;
    uint32_t cp = 7;
    CHECK(zloc_utf8_next("\xF0\x9F\x8E\xAE", 4, &pos, &cp) == ZLOC_OK);
    CHECK(cp == 0x1F3AE && pos == 4);
    pos = 0;
    cp = 7;
    CHECK(zloc_utf8_next("\xED\xA0\x80", 3, &pos, &cp) == ZLOC_E_UTF8);
    CHECK(cp == 7 && pos == 0);
    pos = 4;
    CHECK(zloc_utf8_next("abcd", 4, &pos, &cp) == ZLOC_E_ARG);
}

static void expect_measure(const char *s, size_t cps, size_t graphemes,
                           size_t columns)
{
    zloc_measure m = {0};
    CHECK(zloc_utf8_measure(s, strlen(s), &m) == ZLOC_OK);
    CHECK(m.codepoints == cps);
    CHECK(m.graphemes == graphemes);
    CHECK(m.columns == columns);
}

static void test_measure(void)
{
    expect_measure("", 0, 0, 0);
    expect_measure("abc", 3, 3, 3);
    expect_measure("e\xCC\x81", 2, 1, 1);
    expect_measure("\xE6\xBC\xA2\xE5\xAD\x97", 2, 2, 4);
    /* man ZWJ woman */
    expect_measure("\xF0\x9F\x91\xA8\xE2\x80\x8D\xF0\x9F\x91\xA9", 3, 1, 2);
    /* thumbs up with skin tone */
    expect_measure("\xF0\x9F\x91\x8D\xF0\x9F\x8F\xBD", 2, 1, 2);
    /* two flags: four regional indicators, two clusters */
    expect_measure("\xF0\x9F\x87\xBA\xF0\x9F\x87\xB8"
                   "\xF0\x9F\x87\xAB\xF0\x9F\x87\xB7", 4, 2, 4);
    expect_measure("a\r\nb", 4, 3, 2);
    expect_measure("\xF0\x9F\x9A\x80", 1, 1, 2); /* rocket */
    zloc_measure m;
    CHECK(zloc_utf8_measure("\x80", 1, &m) == ZLOC_E_UTF8);
}

static void test_locale_tags(void)
{
    char tag[ZLOC_TAG_CAP];
    CHECK(zloc_locale_canonical("ZH-hant-tw", tag) == ZLOC_OK);
    CHECK(strcmp(tag, "zh-Hant-TW") == 0);
    CHECK(zloc_locale_canonical("es-419", tag) == ZLOC_OK);
    CHECK(strcmp(tag, "es-419") == 0);
    CHECK(zloc_locale_canonical("en-x-a", tag) == ZLOC_OK);
    CHECK(zloc_locale_canonical("en-u-ca-gregory-x-a-b", tag) == ZLOC_OK);
    static const char *const bad[] = {
        "", "e", "english", "en_US", "en-", "-en", "en--US", "12",
        "en-abcdefghi", "en-aaaaaaaa-bbbbbbbb-cccccccc-dddddddd",
        "en-u", "en-US-u", "en-a-b", "en-u-x-test", "en-u-ca-t", "en-x"
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++)
        CHECK(zloc_locale_canonical(bad[i], tag) == ZLOC_E_LOCALE);
}

static zloc_entry entries[64];
static char arena[2048];

static void add(zloc_catalog *c, const char *loc, const char *key,
                zloc_plural form, const char *text)
{
    CHECK(zloc_catalog_add(c, loc, key, form, text) == ZLOC_OK);
}

static void expect_text(const zloc_catalog *c, const char *loc,
                        const char *key, const char *text, const char *from)
{
    zloc_result r = {0};
    CHECK(zloc_catalog_lookup(c, loc, "en-US", key, ZLOC_OTHER, &r) == ZLOC_OK);
    CHECK(r.text && strcmp(r.text, text) == 0 && r.len == strlen(text));
    CHECK(strcmp(r.locale, from) == 0);
}

static void test_fallback(void)
{
    zloc_catalog c;
    CHECK(zloc_catalog_init(&c, entries, 64, arena, sizeof arena) == ZLOC_OK);
    add(&c, "en", "hi", ZLOC_OTHER, "Hello");
    add(&c, "en", "bye", ZLOC_OTHER, "Bye");
    add(&c, "en-US", "color", ZLOC_OTHER, "Color");
    add(&c, "fr", "hi", ZLOC_OTHER, "Salut");
    add(&c, "es", "bye", ZLOC_OTHER, "Adios");
    add(&c, "es-MX", "hi", ZLOC_OTHER, "Que onda");
    expect_text(&c, "fr-CA", "hi", "Salut", "fr");
    expect_text(&c, "fr-CA", "bye", "Bye", "en");
    expect_text(&c, "es-mx", "hi", "Que onda", "es-MX");
    expect_text(&c, "es-MX", "bye", "Adios", "es");
    expect_text(&c, "es-MX", "color", "Color", "en-US");
    expect_text(&c, "en-US-x-test", "hi", "Hello", "en");
    zloc_result r = { .len = 99 };
    CHECK(zloc_catalog_lookup(&c, "es-MX", "en-US", "nope", ZLOC_OTHER, &r) ==
          ZLOC_E_MISSING_KEY);
    CHECK(r.len == 99);
    CHECK(zloc_catalog_lookup(&c, "fr", NULL, "bye", ZLOC_OTHER, &r) ==
          ZLOC_E_MISSING_KEY);
    CHECK(zloc_catalog_lookup(&c, "f", "en", "hi", ZLOC_OTHER, &r) ==
          ZLOC_E_LOCALE);
    CHECK(zloc_catalog_lookup(&c, "en", "en", "", ZLOC_OTHER, &r) ==
          ZLOC_E_ARG);
}

static void test_catalog_limits(void)
{
    zloc_entry two[2];
    char small[16];
    zloc_catalog c;
    CHECK(zloc_catalog_init(&c, two, 0, small, 16) == ZLOC_E_ARG);
    CHECK(zloc_catalog_init(&c, two, 2, small, 16) == ZLOC_OK);
    add(&c, "en", "k", ZLOC_OTHER, "v");
    CHECK(zloc_catalog_add(&c, "EN", "k", ZLOC_OTHER, "w") ==
          ZLOC_E_DUPLICATE);
    CHECK(zloc_catalog_add(&c, "en", "j", ZLOC_OTHER, "0123456789a") ==
          ZLOC_E_FULL);
    CHECK(zloc_catalog_add(&c, "en", "j", ZLOC_OTHER, "\xC0\xAF") ==
          ZLOC_E_UTF8);
    CHECK(zloc_catalog_add(&c, "en", "j", ZLOC_FORM_COUNT, "v") == ZLOC_E_ARG);
    CHECK(c.count == 1 && c.arena_used == 4);
    add(&c, "en", "j", ZLOC_OTHER, "123456789"); /* fills the arena exactly */
    CHECK(c.arena_used == 16);
    CHECK(zloc_catalog_add(&c, "en", "z", ZLOC_OTHER, "") == ZLOC_E_FULL);
}

static void test_digest(void)
{
    zloc_entry e1[4], e2[4];
    char a1[128], a2[128];
    zloc_catalog x, y;
    uint64_t hx = 0, hy = 0;
    CHECK(zloc_catalog_init(&x, e1, 4, a1, sizeof a1) == ZLOC_OK);
    CHECK(zloc_catalog_init(&y, e2, 4, a2, sizeof a2) == ZLOC_OK);
    CHECK(zloc_digest(&x, &hx) == ZLOC_OK && hx == 0xcbf29ce484222325u);
    add(&x, "en", "a", ZLOC_ONE, "one");
    add(&x, "en", "a", ZLOC_OTHER, "many");
    add(&x, "fr", "b", ZLOC_OTHER, "deux");
    add(&y, "fr", "b", ZLOC_OTHER, "deux");
    add(&y, "en", "a", ZLOC_OTHER, "many");
    add(&y, "en", "a", ZLOC_ONE, "one");
    CHECK(zloc_digest(&x, &hx) == ZLOC_OK && zloc_digest(&y, &hy) == ZLOC_OK);
    CHECK(hx == hy);
    /* Known answer: FNV-1a 64 of the sorted records, spelled out here. */
    static const char stream[] = "en\0a\0\1one\0"
                                 "en\0a\0\5many\0"
                                 "fr\0b\0\5deux";
    uint64_t want = 0xcbf29ce484222325u;
    for (size_t i = 0; i < sizeof stream; i++)
        want = (want ^ (unsigned char)stream[i]) * 0x100000001b3u;
    CHECK(hx == want);
    add(&y, "en", "c", ZLOC_OTHER, "");
    CHECK(zloc_digest(&y, &hy) == ZLOC_OK && hx != hy);
}

typedef struct {
    const char *locale;
    int64_t n;
    zloc_plural form;
} plural_case;

static void test_plurals(void)
{
    static const plural_case cases[] = {
        {"en", 0, ZLOC_OTHER},  {"en", 1, ZLOC_ONE},
        {"en-GB", 2, ZLOC_OTHER}, {"de", -1, ZLOC_ONE},
        {"fr", 0, ZLOC_ONE},    {"fr", 1, ZLOC_ONE},
        {"fr", 2, ZLOC_OTHER},  {"fr", 1000000, ZLOC_MANY},
        {"es", 0, ZLOC_OTHER},  {"es", 2000000, ZLOC_MANY},
        {"ru", 0, ZLOC_MANY},   {"ru", 1, ZLOC_ONE},
        {"ru", 2, ZLOC_FEW},    {"ru", 4, ZLOC_FEW},
        {"ru", 5, ZLOC_MANY},   {"ru", 11, ZLOC_MANY},
        {"ru", 12, ZLOC_MANY},  {"ru", 14, ZLOC_MANY},
        {"ru", 20, ZLOC_MANY},  {"ru", 21, ZLOC_ONE},
        {"ru", 22, ZLOC_FEW},   {"ru", 24, ZLOC_FEW},
        {"ru", 25, ZLOC_MANY},  {"ru", 111, ZLOC_MANY},
        {"pl", 0, ZLOC_MANY},   {"pl", 1, ZLOC_ONE},
        {"pl", 2, ZLOC_FEW},    {"pl", 5, ZLOC_MANY},
        {"pl", 12, ZLOC_MANY},  {"pl", 21, ZLOC_MANY},
        {"pl", 22, ZLOC_FEW},   {"pl", 101, ZLOC_MANY},
        {"ar", 0, ZLOC_ZERO},   {"ar", 1, ZLOC_ONE},
        {"ar", 2, ZLOC_TWO},    {"ar", 3, ZLOC_FEW},
        {"ar", 10, ZLOC_FEW},   {"ar", 11, ZLOC_MANY},
        {"ar", 99, ZLOC_MANY},  {"ar", 100, ZLOC_OTHER},
        {"ar", 102, ZLOC_OTHER}, {"ar", 103, ZLOC_FEW},
        {"ar", 111, ZLOC_MANY},
        {"ja", 0, ZLOC_OTHER},  {"ja", 1, ZLOC_OTHER},
        {"en", INT64_MIN, ZLOC_OTHER}, {"ar", INT64_MIN, ZLOC_FEW}
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        zloc_plural got = ZLOC_FORM_COUNT;
        zloc_status st = zloc_plural_select(cases[i].locale, cases[i].n, &got);
        CHECK(st == ZLOC_OK);
        if (got != cases[i].form) {
            fprintf(stderr, "FAIL plural %s %lld got %d\n", cases[i].locale,
                    (long long)cases[i].n, (int)got);
            failures++;
        }
    }
    zloc_plural f = ZLOC_TWO;
    CHECK(zloc_plural_select("qaa", 1, &f) == ZLOC_E_LOCALE);
    CHECK(zloc_plural_select("xx", 1, &f) == ZLOC_E_LOCALE);
    CHECK(f == ZLOC_TWO);
}

static void expect_count(const zloc_catalog *c, const char *loc, int64_t n,
                         const char *text)
{
    zloc_result r = {0};
    CHECK(zloc_catalog_lookup_count(c, loc, "en", "coins", n, &r) == ZLOC_OK);
    CHECK(r.text && strcmp(r.text, text) == 0);
}

static void test_count_lookup(void)
{
    zloc_catalog c;
    CHECK(zloc_catalog_init(&c, entries, 64, arena, sizeof arena) == ZLOC_OK);
    add(&c, "en", "coins", ZLOC_ONE, "coin");
    add(&c, "en", "coins", ZLOC_OTHER, "coins");
    add(&c, "ru", "coins", ZLOC_ONE, "r1");
    add(&c, "ru", "coins", ZLOC_FEW, "r2");
    add(&c, "ru", "coins", ZLOC_MANY, "r5");
    expect_count(&c, "ru-RU", 21, "r1");
    expect_count(&c, "ru-RU", 22, "r2");
    expect_count(&c, "ru-RU", 25, "r5");
    /* Fallback text takes the fallback language's rule: ja has no entry,
     * and en text at 1 is singular even though ja has only OTHER. */
    expect_count(&c, "ja", 1, "coin");
    expect_count(&c, "qaa", 2, "coins");
    zloc_result r;
    add(&c, "xx", "coins", ZLOC_OTHER, "x");
    CHECK(zloc_catalog_lookup_count(&c, "xx", "en", "coins", 1, &r) ==
          ZLOC_E_LOCALE);
}

static zloc_status fmt(const char *t, const zloc_param *p, size_t n,
                       unsigned flags, char *out, size_t cap, size_t *len)
{
    return zloc_format(t, p, n, flags, out, cap, len);
}

static void test_format(void)
{
    const zloc_param p[] = {{"player", "Player1"}, {"pts", "{pts}"}};
    char out[64];
    size_t len = 0;
    CHECK(fmt("{player} scored {pts} pts {{x}}", p, 2, ZLOC_FMT_STRICT, out,
              sizeof out, &len) == ZLOC_OK);
    static const char want[] = "Player1 scored {pts} pts {x}";
    CHECK(strcmp(out, want) == 0 && len == strlen(want));
    CHECK(fmt("{who}!", p, 2, 0, out, sizeof out, &len) == ZLOC_OK);
    CHECK(strcmp(out, "{who}!") == 0);
    CHECK(fmt("{who}!", p, 2, ZLOC_FMT_STRICT, out, sizeof out, &len) ==
          ZLOC_E_UNKNOWN_PARAM);
    CHECK(out[0] == '\0' && len == 0);
    static const char *const bad[] = {"{", "}", "a{b", "{}", "{1}", "{a b}",
                                      "x}y", "{{}"};
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++)
        CHECK(fmt(bad[i], p, 2, 0, out, sizeof out, &len) == ZLOC_E_TEMPLATE);
    CHECK(fmt("\xC0\xAF", p, 2, 0, out, sizeof out, &len) == ZLOC_E_UTF8);
    const zloc_param badv[] = {{"a", "\xED\xA0\x80"}};
    CHECK(fmt("{a}", badv, 1, 0, out, sizeof out, &len) == ZLOC_E_UTF8);
    CHECK(fmt("x", p, 2, 8u, out, sizeof out, &len) == ZLOC_E_ARG);
}

static void test_format_bounds(void)
{
    const zloc_param p[] = {{"a", "12345"}};
    char out[12];
    size_t len = 0;
    memset(out, '#', sizeof out);
    CHECK(fmt("{a}", p, 1, 0, out, 5, &len) == ZLOC_E_SPACE);
    CHECK(len == 5 && out[0] == '\0' && out[1] == '#' && out[5] == '#');
    CHECK(fmt("{a}", p, 1, 0, out, 6, &len) == ZLOC_OK);
    CHECK(strcmp(out, "12345") == 0 && out[6] == '#');
    CHECK(fmt("{a}", p, 1, 0, NULL, 0, &len) == ZLOC_E_SPACE && len == 5);
    CHECK(fmt("", NULL, 0, 0, out, 1, &len) == ZLOC_OK && out[0] == '\0');
}

/* *out_len = 0 must not rewrite an input before it is read. */
static void test_format_len_alias(void)
{
    size_t cell[4];
    char *text = (char *)cell;
    const zloc_param p[] = {{"a", "vv"}};
    char out[8];
    memset(out, '#', sizeof out);
    memcpy(text, "{a}", 4);
    CHECK(fmt(text, p, 1, 0, out, sizeof out, &cell[0]) == ZLOC_E_ALIAS);
    CHECK(strcmp(text, "{a}") == 0 && out[0] == '#');
    memcpy(text, "12345", 6);
    const zloc_param in_value[] = {{"a", text}};
    CHECK(fmt("{a}", in_value, 1, 0, out, 2, &cell[0]) == ZLOC_E_ALIAS);
    CHECK(strcmp(text, "12345") == 0 && out[0] == '#' && out[1] == '#');
    CHECK(fmt("{a}", in_value, 1, 0, NULL, 0, &cell[0]) == ZLOC_E_ALIAS);
    memcpy(text, "a", 2);
    const zloc_param in_name[] = {{text, "1"}};
    CHECK(fmt("{a}", in_name, 1, 0, out, 2, &cell[0]) == ZLOC_E_ALIAS);
    CHECK(strcmp(text, "a") == 0 && out[0] == '#');
    union {
        zloc_param p[1];
        size_t len;
    } in_array = {.p = {{"a", "1"}}};
    CHECK(fmt("{a}", in_array.p, 1, 0, out, 2, &in_array.len) ==
          ZLOC_E_ALIAS);
    CHECK(strcmp(in_array.p[0].name, "a") == 0 && out[0] == '#');
}

static void test_format_alias(void)
{
    char buf[32] = "{a}";
    char value[32] = "vv";
    char name[8] = "a";
    zloc_param p[] = {{name, value}};
    char out[16];
    size_t len = 7;
    CHECK(fmt(buf, p, 1, 0, buf, sizeof buf, &len) == ZLOC_E_ALIAS);
    CHECK(fmt(buf, p, 1, 0, buf + 2, 8, &len) == ZLOC_E_ALIAS);
    CHECK(fmt(buf, p, 1, 0, value, sizeof value, &len) == ZLOC_E_ALIAS);
    CHECK(fmt(buf, p, 1, 0, name, sizeof name, &len) == ZLOC_E_ALIAS);
    CHECK(fmt(buf, p, 1, 0, (char *)p, sizeof p, &len) == ZLOC_E_ALIAS);
    CHECK(len == 7 && strcmp(buf, "{a}") == 0 && strcmp(value, "vv") == 0);
    const zloc_param dup[] = {{"a", "1"}, {"a", "2"}};
    CHECK(fmt("x", dup, 2, 0, out, sizeof out, &len) == ZLOC_E_DUPLICATE);
    const zloc_param hole[] = {{"a", "1"}, {"a", "2"}, {"b", NULL}};
    CHECK(fmt("x", hole, 3, 0, out, sizeof out, &len) == ZLOC_E_ARG);
}

int main(void)
{
    test_utf8();
    test_measure();
    test_locale_tags();
    test_fallback();
    test_catalog_limits();
    test_digest();
    test_plurals();
    test_count_lookup();
    test_format();
    test_format_bounds();
    test_format_alias();
    test_format_len_alias();
    CHECK(strcmp(zloc_status_name(ZLOC_E_UNKNOWN_PARAM), "unknown-param") == 0);
    if (failures) {
        fprintf(stderr, "test_zlocalize: %d failure(s)\n", failures);
        return 1;
    }
    puts("test_zlocalize: ok");
    return 0;
}
