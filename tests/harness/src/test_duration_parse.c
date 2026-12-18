/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "test/test_core.h"
#include "util/duration_parse.h"
#include <stdio.h>
#include <string.h>

static int duration_check(bool ok, const char *label)
{
    if (ok) return 0;
    printf("duration_parse: FAIL %s\n", label);
    return 1;
}

static int duration_valid(void)
{
    static const struct { const char *str; int64_t us; } cases[] = {
        {"0", 0}, {"0s", 0}, {"1us", 1}, {"500us", 500},
        {"250ms", 250000}, {"30s", 30000000}, {"5m", 300000000},
        {"2h", INT64_C(7200000000)}, {"7d", INT64_C(604800000000)},
        {"1h30m15s", INT64_C(5415000000)},
        {"1d2h3m4s5ms6us", INT64_C(93784005006)},
        {"9223372036854775807us", INT64_MAX},
        {"1h500ms", INT64_C(3600500000)}, {"0001s0ms", 1000000}
    };
    int failures = 0;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        int64_t us = -1;
        bool ok = zcl_duration_parse_us(cases[i].str, &us);
        failures += duration_check(ok && us == cases[i].us, cases[i].str);
    }
    return failures;
}

static int duration_invalid(void)
{
    static const char *const cases[] = {
        NULL, "", "100", "00", "-5s", "+5s", " 5s", "5s ", "5 s",
        "1s2s", "30s1m", "5ns", "5w", "5x", "s", "106751992d",
        "9223372036854775808us", "9223372036854775ms808us",
        "1us1us", "1ms1s", "1.5s", "1s2", "0s0s", "1MS", "1\ts",
        "999999999999999999999999999999999999999999999999us"
    };
    int failures = 0;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        int64_t us = 123;
        bool ok = zcl_duration_parse_us(cases[i], &us);
        failures += duration_check(!ok && us == 123, "reject preserves us");
        ok = zcl_duration_parse_ms(cases[i], &us);
        failures += duration_check(!ok && us == 123, "reject preserves ms");
    }
    failures += duration_check(!zcl_duration_parse_us("1s", NULL), "NULL us");
    failures += duration_check(!zcl_duration_parse_ms("1s", NULL), "NULL ms");
    return failures;
}

static int duration_milliseconds(void)
{
    static const struct { const char *str; int64_t ms; } cases[] = {
        {"250ms", 250}, {"1s500ms", 1500}, {"1000us", 1}, {"0", 0},
        {"500us", -1}, {"1ms1us", -1}
    };
    int failures = 0;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        int64_t ms = -1;
        bool ok = zcl_duration_parse_ms(cases[i].str, &ms);
        failures += duration_check(ok == (cases[i].ms >= 0), "ms exactness");
        failures += duration_check(ms == cases[i].ms, "ms value/preservation");
    }
    return failures;
}

static int duration_formats(void)
{
    static const struct { int64_t us; const char *str; } cases[] = {
        {0, "0s"}, {500, "500us"}, {1500, "1ms500us"},
        {90000000, "1m30s"}, {INT64_C(86400000000), "1d"},
        {INT64_C(93784005006), "1d2h3m4s5ms6us"},
        {INT64_MAX, "106751991d4h54s775ms807us"}
    };
    int failures = 0;
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        char buffer[128];
        size_t len = 999;
        int64_t parsed = -1;
        bool ok = zcl_duration_format_us(cases[i].us, buffer, sizeof(buffer), &len);
        failures += duration_check(ok, "format succeeds");
        if (!ok) continue;
        failures += duration_check(strcmp(buffer, cases[i].str) == 0, "canonical");
        failures += duration_check(len == strlen(cases[i].str), "length");
        ok = zcl_duration_parse_us(buffer, &parsed);
        failures += duration_check(ok && parsed == cases[i].us, "round trip");
    }
    return failures;
}

static int duration_format_errors(void)
{
    char buffer[32];
    char saved[32];
    memset(buffer, 'X', sizeof(buffer));
    memcpy(saved, buffer, sizeof(buffer));
    size_t len = 777;
    int failures = 0;
    failures += duration_check(!zcl_duration_format_us(-1, buffer, sizeof(buffer), &len), "negative");
    failures += duration_check(!zcl_duration_format_us(0, buffer, 2, &len), "short buffer");
    failures += duration_check(!zcl_duration_format_us(0, buffer, 0, &len), "zero capacity");
    failures += duration_check(!zcl_duration_format_us(0, NULL, 32, &len), "NULL buffer");
    failures += duration_check(len == 777, "failed length untouched");
    failures += duration_check(memcmp(buffer, saved, sizeof(buffer)) == 0, "failed buffer untouched");
    failures += duration_check(zcl_duration_format_us(0, buffer, 3, NULL), "exact capacity, optional length");
    failures += duration_check(strcmp(buffer, "0s") == 0, "zero text");
    return failures;
}

static int duration_extreme_capacities(void)
{
    char text[128], out[128];
    size_t len = 0;
    int failures = duration_check(zcl_duration_format_us(INT64_MAX, text, sizeof(text), &len), "maximum fixture");
    for (size_t cap = 0; cap <= len; ++cap) {
        memset(out, 'X', sizeof(out));
        size_t written = 777;
        failures += duration_check(!zcl_duration_format_us(INT64_MAX, out, cap, &written), "maximum refuses truncation");
        failures += duration_check(written == 777 && out[0] == 'X' && out[sizeof(out) - 1] == 'X', "refusal preserves outputs");
    }
    failures += duration_check(zcl_duration_format_us(INT64_MAX, out, len + 1, NULL), "maximum exact capacity");
    failures += duration_check(strcmp(out, text) == 0, "maximum exact bytes");
    return failures;
}

int test_duration_parse(void)
{
    return duration_valid() + duration_invalid() + duration_milliseconds()
         + duration_formats() + duration_format_errors() + duration_extreme_capacities();
}
