/* Copyright 2026 Rhett Creighton - Apache License 2.0
 *
 * semver — strict SemVer 2.0.0 parsing, precedence, formatting and range tests.
 * All fixtures are bounded local values; no allocation or node state is used.
 */

#include "util/semver.h"
#include <stdio.h>
#include <string.h>

static int sv_check(bool ok, const char *label)
{
    if (ok) return 0;
    printf("semver: FAIL %s\n", label);
    return 1;
}

static int sv_parse_cases(void)
{
    static const char *const valid[] = {
        "0.0.0", "1.2.3", "1.0.0-alpha.1+build.001",
        "4294967295.4294967295.4294967295", "1.0.0-0.0-a.-+001.00-a.-"
    };
    static const char *const invalid[] = {
        "01.0.0", "1.01.0", "1.0.01", "1.0.0-01", "1.0.0-a.01",
        "1.0.0-", "1.0.0+", "1.0.0-a..b", "1.0.0+a..b", "v1.0.0",
        "1.2", "4294967296.0.0", "0.4294967296.0", "0.0.4294967296",
        "1.0.0 ", " 1.0.0", "+1.0.0", "-1.0.0", "1.0.0-a_b", "1.0.0+a_b",
        "1.0.0-a.", "1.0.0+a.", "1.0.0+a+b", "", "1.0.0-\200"
    };
    int failures = 0;
    struct zcl_semver v;
    const struct zcl_semver zero = {0};
    for (size_t i = 0; i < sizeof(valid) / sizeof(valid[0]); ++i)
        failures += sv_check(zcl_semver_parse(valid[i], &v), valid[i]);
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
        memset(&v, 0xa5, sizeof(v));
        failures += sv_check(!zcl_semver_parse(invalid[i], &v), invalid[i]);
        failures += sv_check(memcmp(&v, &zero, sizeof(v)) == 0, "parse failure zeroes output");
    }
    failures += sv_check(!zcl_semver_parse(NULL, &v), "null input");
    failures += sv_check(!zcl_semver_parse("1.0.0", NULL), "null parse output");
    return failures;
}

static int sv_bounds(void)
{
    int failures = 0;
    struct zcl_semver v;
    char text[80] = "1.0.0-";
    memset(text + 6, 'a', 63);
    text[69] = '\0';
    failures += sv_check(zcl_semver_parse(text, &v), "63 byte prerelease");
    text[69] = 'a'; text[70] = '\0';
    failures += sv_check(!zcl_semver_parse(text, &v), "64 byte prerelease rejected");
    text[5] = '+'; text[69] = '\0';
    failures += sv_check(zcl_semver_parse(text, &v), "63 byte build");
    text[69] = 'a';
    failures += sv_check(!zcl_semver_parse(text, &v), "64 byte build rejected");
    return failures;
}

static int sv_order_pair(const char *left, const char *right, int sign)
{
    struct zcl_semver a, b;
    if (!zcl_semver_parse(left, &a) || !zcl_semver_parse(right, &b))
        return sv_check(false, "ordering fixture");
    int cmp = zcl_semver_compare(&a, &b);
    int rev = zcl_semver_compare(&b, &a);
    if (sign == 0) return sv_check(cmp == 0 && rev == 0, left);
    return sv_check(cmp < 0 && rev > 0, left);
}

static int sv_ordering(void)
{
    static const char *const chain[] = {
        "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta",
        "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0"
    };
    int failures = 0;
    for (size_t i = 1; i < sizeof(chain) / sizeof(chain[0]); ++i)
        failures += sv_order_pair(chain[i - 1], chain[i], -1);
    failures += sv_order_pair("1.0.0-999999999999999999999999999999", "1.0.0-1000000000000000000000000000000", -1);
    failures += sv_order_pair("1.0.0+001", "1.0.0+20130313", 0);
    failures += sv_order_pair("1.0.0-1", "1.0.0-alpha", -1);
    failures += sv_order_pair("1.0.0-A", "1.0.0-a", -1);
    failures += sv_order_pair("1.9.9", "2.0.0", -1);
    failures += sv_order_pair("1.1.9", "1.2.0", -1);
    failures += sv_order_pair("1.1.1", "1.1.2", -1);
    return failures;
}

static int sv_formatting(void)
{
    struct zcl_semver v, roundtrip;
    const char *text = "4294967295.2.3-alpha.1+build.001";
    char out[180];
    size_t len = 0;
    int failures = sv_check(zcl_semver_parse(text, &v), "format fixture");
    failures += sv_check(zcl_semver_format(&v, out, sizeof(out), &len), "format success");
    failures += sv_check(strcmp(out, text) == 0 && len == strlen(text), "canonical bytes and length");
    failures += sv_check(zcl_semver_parse(out, &roundtrip), "roundtrip parse");
    failures += sv_check(memcmp(&v, &roundtrip, sizeof(v)) == 0, "roundtrip value");
    failures += sv_check(!zcl_semver_format(&v, out, strlen(text), &len), "missing terminator space");
    failures += sv_check(zcl_semver_format(&v, out, strlen(text) + 1, NULL), "exact capacity optional length");
    failures += sv_check(!zcl_semver_format(NULL, out, sizeof(out), &len), "null value");
    failures += sv_check(!zcl_semver_format(&v, NULL, sizeof(out), &len), "null buffer");
    failures += sv_check(!zcl_semver_format(&v, out, 0, &len), "zero capacity");
    return failures;
}

struct sv_range_case { const char *version; const char *expr; bool syntax; bool match; };

static int sv_invalid_values(void)
{
    struct zcl_semver v = {0};
    char out[180];
    bool match = true;
    int failures = 0;
    memset(v.prerelease, 'a', sizeof(v.prerelease));
    failures += sv_check(!zcl_semver_format(&v, out, sizeof(out), NULL), "unterminated prerelease");
    failures += sv_check(!zcl_semver_satisfies(&v, "0.0.0", &match) && !match, "invalid range value");
    memset(v.prerelease, 0, sizeof(v.prerelease));
    memset(v.build, 'a', sizeof(v.build));
    failures += sv_check(!zcl_semver_format(&v, out, sizeof(out), NULL), "unterminated build");
    memset(v.build, 0, sizeof(v.build));
    memcpy(v.prerelease, "01", 3);
    failures += sv_check(!zcl_semver_format(&v, out, sizeof(out), NULL), "invalid numeric prerelease");
    failures += sv_check(!zcl_semver_satisfies(NULL, "0.0.0", &match) && !match, "null range value");
    failures += sv_check(!zcl_semver_satisfies(&v, NULL, &match) && !match, "null expression");
    failures += sv_check(!zcl_semver_satisfies(&v, "0.0.0", NULL), "null match output");
    return failures;
}

static int sv_range_one(const struct sv_range_case *c)
{
    struct zcl_semver v;
    bool match = true;
    if (!zcl_semver_parse(c->version, &v)) return sv_check(false, "range fixture");
    bool syntax = zcl_semver_satisfies(&v, c->expr, &match);
    return sv_check(syntax == c->syntax && match == c->match, c->expr);
}

static int sv_ranges(void)
{
    static const struct sv_range_case cases[] = {
        {"1.2.3", "^1.2.3", true, true}, {"1.9.0", "^1.2.3", true, true},
        {"2.0.0", "^1.2.3", true, false}, {"1.2.2", "^1.2.3", true, false},
        {"0.2.9", "^0.2.3", true, true}, {"0.3.0", "^0.2.3", true, false},
        {"0.0.3", "^0.0.3", true, true}, {"0.0.4", "^0.0.3", true, false},
        {"1.2.9", "~1.2.3", true, true}, {"1.3.0", "~1.2.3", true, false},
        {"1.5.0", ">=1.0.0, <2.0.0", true, true}, {"2.0.0", ">=1.0.0, <2.0.0", true, false},
        {"1.2.3+meta", "=1.2.3", true, true}, {"1.2.3", "==1.2.3", true, true},
        {"1.2.3", "1.2.3", true, true}, {"1.2.3", " \t>=1.0.0\t, <2.0.0\t ", true, true},
        {"1.2.3", ">1.2.3", true, false}, {"1.2.3", "<=1.2.3", true, true},
        {"1.2.3-alpha", ">=1.0.0", true, false}, {"1.2.3-beta", ">=1.2.3-alpha", true, true},
        {"1.2.4-beta", ">=1.2.3-alpha", true, false}, {"1.2.3-alpha", "=1.2.3-alpha+meta", true, true},
        {"1.2.3-beta", "^1.2.3-alpha", true, true}, {"1.2.3-beta", "~1.2.3-alpha", true, true},
        {"1.2.3-beta", ">=1.2.3-alpha, <2.0.0", true, false},
        {"1.2.3", "", false, false}, {"1.2.3", " 	", false, false},
        {"1.2.3", ">=1.0.0,", false, false}, {"1.2.3", ",1.2.3", false, false},
        {"1.2.3", "^^1.0.0", false, false}, {"1.2.3", ">2.0.0,garbage", false, false},
        {"1.2.3", "= 1.2.3", false, false}, {"1.2.3", "1.2.3\n", false, false},
        {"1.2.3", "^4294967295.0.0", false, false},
        {"1.2.3", "^0.4294967295.0", false, false},
        {"1.2.3", "^0.0.4294967295", false, false},
        {"1.2.3", "~1.4294967295.0", false, false},
        {"4294967295.0.0", "=4294967295.0.0", true, true},
        {"4294967295.1.1", "~4294967295.1.0", true, true},
        {"1.2.3", ">2.0.0,^4294967295.0.0", false, false}
    };
    int failures = 0;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i)
        failures += sv_range_one(&cases[i]);
    return failures;
}

static int sv_maximum_format(void)
{
    struct zcl_semver v = {.major = UINT32_MAX, .minor = UINT32_MAX, .patch = UINT32_MAX};
    memset(v.prerelease, 'a', sizeof(v.prerelease) - 1);
    memset(v.build, 'b', sizeof(v.build) - 1);
    char out[164];
    size_t len = 999;
    int failures = sv_check(zcl_semver_format(&v, out, 161, &len), "maximum exact capacity");
    failures += sv_check(len == 160 && strlen(out) == 160, "maximum length");
    struct zcl_semver parsed;
    failures += sv_check(zcl_semver_parse(out, &parsed), "maximum format parses");
    failures += sv_check(zcl_semver_compare(&v, &parsed) == 0 && strcmp(v.build, parsed.build) == 0, "maximum roundtrip");
    for (size_t cap = 0; cap <= 160; ++cap) {
        memset(out, 'X', sizeof(out));
        len = 999;
        failures += sv_check(!zcl_semver_format(&v, out, cap, &len), "maximum truncation rejected");
        failures += sv_check(len == 0 && out[0] == (cap ? '\0' : 'X') && out[cap] == 'X', "failure terminator and boundary");
    }
    return failures;
}

int test_semver(void)
{
    int failures = sv_parse_cases() + sv_bounds() + sv_ordering() + sv_formatting() + sv_ranges() + sv_invalid_values() + sv_maximum_format();
    printf("semver: %s (%d failures)\n", failures == 0 ? "OK" : "FAIL", failures);
    return failures;
}
