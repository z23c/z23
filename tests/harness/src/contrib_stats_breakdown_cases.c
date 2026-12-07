/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Prove optional driver ingestion on contributor verdict JSONL. */
#include "test/test_core.h"
#include "test/contrib_stats_fix.h"
#include "command/native_contrib_stats.h"

#include <stdlib.h>
#include <string.h>

/* Splice a raw "driver" member into a serialized verdict line: the closing
 * brace is replaced with the raw fragment plus a new closing brace. Escapes
 * in raw_driver reach the JSON parser verbatim. */
static bool bd_raw_driver(char *dst, size_t cap, const struct t_ev *e,
                          const char *raw_driver)
{
    char line[1400];
    size_t n;
    line[0] = '\0';
    if (!t_json(line, sizeof line, e)) return false;
    n = strlen(line);
    if (n < 3 || line[n - 2] != '}') return false;
    line[n - 2] = '\0';
    if (!t_add(line, sizeof line, raw_driver)) return false;
    if (!t_add(line, sizeof line, "}\n")) return false;
    return t_add(dst, cap, line);
}

/* Events keep ingestion order until finalize() sorts them, so driver fields
 * are asserted before the fold. */
static int bd_optional_driver(void)
{
    int failures = 0;
    struct zcl_contrib_stats_ledger *ledger = t_ledger();
    struct t_ev legacy = t_ev('a', "ada", "crypto-tests", 30, 1700000000LL, 1, 10);
    struct t_ev named = t_ev('a', "ada", "cli-ux", 31, 1700000000LL, 1, 10);
    TEST_CASE("legacy verdicts without a driver ingest with an empty driver") {
        ASSERT(ledger);
        legacy.assertions = 4;
        named.assertions = 1;
        named.driver = "codex";
        csf_text[0] = '\0';
        ASSERT(t_json(csf_text, sizeof csf_text, &legacy));
        ASSERT(t_json(csf_text, sizeof csf_text, &named));
        ASSERT(zcl_contrib_stats_ingest_jsonl(ledger, csf_text, strlen(csf_text)));
        ASSERT_EQ(ledger->skipped_invalid, 0);
        ASSERT_EQ(ledger->event_count, 2);
        ASSERT_STR_EQ(ledger->events[0].driver, "");
        ASSERT_STR_EQ(ledger->events[1].driver, "codex");
        ASSERT(zcl_contrib_stats_finalize(ledger));
        ASSERT_EQ(ledger->row_count, 1);
        ASSERT_EQ(ledger->rows[0].landed_slices, 2);
        ASSERT_EQ(ledger->rows[0].distinct_areas, 2);
    } TEST_END
    free(ledger);
    return failures;
}

static int bd_sanitize(void)
{
    int failures = 0;
    struct zcl_contrib_stats_ledger *ledger = t_ledger();
    struct t_ev unicode_ctl = t_ev('a', "ada", "crypto-tests", 32, 1700000000LL, 1, 10);
    struct t_ev tab_ctl = t_ev('a', "ada", "crypto-tests", 33, 1700000000LL, 1, 10);
    struct t_ev trunc = t_ev('b', "bob", "rest-api", 34, 1700000000LL, 1, 10);
    struct t_ev typed = t_ev('c', "cy", "cli-ux", 35, 1700000000LL, 1, 10);
    struct t_ev nullish = t_ev('c', "cy", "cli-ux", 36, 1700000000LL, 1, 10);
    TEST_CASE("control chars, wrong types, null, and oversize sanitize safely") {
        ASSERT(ledger);
        trunc.driver = "abcdefghijklmnopqrstuvwxyz";
        csf_text[0] = '\0';
        /* Escaped control characters parse to real bytes, then sanitize. */
        ASSERT(bd_raw_driver(csf_text, sizeof csf_text, &unicode_ctl,
                             ",\"driver\":\"ba\\u0001d\""));
        ASSERT(bd_raw_driver(csf_text, sizeof csf_text, &tab_ctl,
                             ",\"driver\":\"x\\ty\""));
        ASSERT(t_json(csf_text, sizeof csf_text, &trunc));
        ASSERT(bd_raw_driver(csf_text, sizeof csf_text, &typed, ",\"driver\":7"));
        ASSERT(bd_raw_driver(csf_text, sizeof csf_text, &nullish,
                             ",\"driver\":null"));
        ASSERT(zcl_contrib_stats_ingest_jsonl(ledger, csf_text, strlen(csf_text)));
        ASSERT(zcl_contrib_stats_finalize(ledger));
        ASSERT_EQ(ledger->skipped_invalid, 0);
        ASSERT_EQ(ledger->event_count, 5);
        ASSERT_EQ(ledger->row_count, 3);
        ASSERT_STR_EQ(ledger->events[0].driver, "");
        ASSERT_STR_EQ(ledger->events[1].driver, "");
        ASSERT_STR_EQ(ledger->events[2].driver, "abcdefghijklmno");
        ASSERT_STR_EQ(ledger->events[3].driver, "");
        ASSERT_STR_EQ(ledger->events[4].driver, "");
    } TEST_END
    free(ledger);
    return failures;
}

static int bd_many_drivers(void)
{
    int failures = 0;
    struct zcl_contrib_stats_ledger *ledger = t_ledger();
    struct t_ev e1 = t_ev('a', "ada", "crypto-tests", 40, 1700000000LL, 2, 10);
    struct t_ev e2 = t_ev('a', "ada", "crypto-tests", 41, 1700000000LL, 1, 10);
    struct t_ev e3 = t_ev('a', "ada", "cli-ux", 42, 1700000000LL, 1, 10);
    struct t_ev e4 = t_ev('a', "ada", "cli-ux", 43, 1700000000LL, 1, 10);
    struct t_ev e5 = t_ev('b', "bob", "rest-api", 44, 1700000000LL, 1, 10);
    TEST_CASE("multi-area multi-driver events keep every attribution") {
        ASSERT(ledger);
        e1.driver = "claude";
        e2.driver = "claude";
        e3.driver = "grok";
        e4.driver = "codex";
        e5.driver = "claude";
        csf_text[0] = '\0';
        ASSERT(t_json(csf_text, sizeof csf_text, &e1));
        ASSERT(t_json(csf_text, sizeof csf_text, &e2));
        ASSERT(t_json(csf_text, sizeof csf_text, &e3));
        ASSERT(t_json(csf_text, sizeof csf_text, &e4));
        ASSERT(t_json(csf_text, sizeof csf_text, &e5));
        ASSERT(zcl_contrib_stats_ingest_jsonl(ledger, csf_text, strlen(csf_text)));
        ASSERT_EQ(ledger->event_count, 5);
        ASSERT_STR_EQ(ledger->events[0].driver, "claude");
        ASSERT_STR_EQ(ledger->events[1].driver, "claude");
        ASSERT_STR_EQ(ledger->events[2].driver, "grok");
        ASSERT_STR_EQ(ledger->events[3].driver, "codex");
        ASSERT_STR_EQ(ledger->events[4].driver, "claude");
        ASSERT(zcl_contrib_stats_finalize(ledger));
        ASSERT_EQ(ledger->row_count, 2);
        ASSERT_EQ(ledger->rows[0].landed_slices, 4);
        ASSERT_EQ(ledger->rows[0].distinct_areas, 2);
    } TEST_END
    free(ledger);
    return failures;
}

int contrib_stats_breakdown_cases(void)
{
    int failures = 0;
    failures += bd_optional_driver();
    failures += bd_sanitize();
    failures += bd_many_drivers();
    return failures;
}
