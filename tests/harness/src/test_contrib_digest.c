/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * purpose: Prove the weekly volunteer digest window, ranking, and text. */
#include "test/test_core.h"
#include "command/native_dev_contrib_digest.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define T_NOW 1700000000LL
#define T_CUT 1699395200LL

static void t_ev(struct zcl_contrib_stats_ledger *lg, const char *key,
                 const char *handle, const char *name, int64_t at,
                 int64_t assertions, int64_t defects, int64_t repros)
{
    struct zcl_contrib_stat_event *ev;
    struct zcl_contrib_stats_row *row;
    int i;
    if (!lg || lg->event_count < 0 || lg->event_count >= ZCL_CS_MAX_EVENTS)
        return;
    ev = &lg->events[lg->event_count++];
    memset(ev, 0, sizeof *ev);
    snprintf(ev->contributor_key, sizeof ev->contributor_key, "%s", key);
    snprintf(ev->handle, sizeof ev->handle, "%s", handle);
    ev->landed_at = at;
    ev->assertions_added = assertions;
    ev->defects_resolved = defects;
    ev->commons_repros = repros;
    for (i = 0; i < lg->row_count; i++) {
        if (strcmp(lg->rows[i].contributor_key, key) == 0) return;
    }
    if (lg->row_count < 0 || lg->row_count >= ZCL_CS_MAX_ROWS) return;
    row = &lg->rows[lg->row_count++];
    memset(row, 0, sizeof *row);
    snprintf(row->contributor_key, sizeof row->contributor_key, "%s", key);
    snprintf(row->display_name, sizeof row->display_name, "%s", name);
}

static void t_area(struct zcl_contrib_open_area *area, const char *name, int n)
{
    memset(area, 0, sizeof *area);
    if (name)
        snprintf(area->area, sizeof area->area, "%s", name);
    area->open_count = n;
}

static int t_empty(void)
{
    int failures = 0;
    struct zcl_contrib_stats_ledger *lg = calloc(1, sizeof *lg);
    struct zcl_contrib_digest_summary sum;
    char out[512];
    const char *want =
        "Z23 Volunteer Weekly Digest (7d)\n"
        "Landed: 0 slices | +0 assertions | 0 defects | 0 repros | "
        "0 contributors (0 new)\n"
        "Live board: https://z23.sh/explorer/contrib\n";
    TEST_CASE("empty ledger renders zero counts and the live board") {
        ASSERT(lg);
        ASSERT(zcl_dev_contrib_digest_compute(lg, NULL, 0, T_NOW, 0, &sum));
        ASSERT_EQ(sum.window_days, 7);
        ASSERT_EQ(sum.landed_window, 0);
        ASSERT_EQ(sum.assertions_window, 0);
        ASSERT_EQ(sum.defects_window, 0);
        ASSERT_EQ(sum.repros_window, 0);
        ASSERT_EQ(sum.active_contributors, 0);
        ASSERT_EQ(sum.first_timers, 0);
        ASSERT(sum.top_who_count == 0);
        ASSERT(sum.needed_count == 0);
        ASSERT_EQ(zcl_dev_contrib_digest_format(&sum, out, sizeof out),
                  strlen(want));
        ASSERT_STR_EQ(out, want);
        ASSERT(strstr(out, "https://z23.sh/explorer/contrib") != NULL);
    } TEST_END
    free(lg);
    return failures;
}

static int t_window(void)
{
    int failures = 0;
    struct zcl_contrib_stats_ledger *lg = calloc(1, sizeof *lg);
    struct zcl_contrib_digest_summary sum;
    char out[1024];
    const char *want =
        "Z23 Volunteer Weekly Digest (7d)\n"
        "Landed: 5 slices | +9 assertions | 3 defects | 5 repros | "
        "4 contributors (3 new)\n"
        "Top contributors:\n"
        "  Cy [NEW]  landed 2 (total 2)\n"
        "  Ada  landed 1 (total 2)\n"
        "  Amy [NEW]  landed 1 (total 1)\n"
        "  Bev [NEW]  landed 1 (total 1)\n"
        "Live board: https://z23.sh/explorer/contrib\n";
    TEST_CASE("window keeps recent lands and ranks first-timers") {
        ASSERT(lg);
        t_ev(lg, "dee", "dee", "Dee", T_CUT - 1, 50, 0, 0);
        t_ev(lg, "bev", "bev", "Bev\x80", T_NOW - 10, 0, 2, 4);
        t_ev(lg, "ada", "ada", "A\nda", T_CUT - 1, 100, 9, 9);
        t_ev(lg, "amy", "amy", "Amy", T_NOW, 3, 0, 0);
        t_ev(lg, "cy", "cy", "Cy", T_NOW, 1, 0, 0);
        t_ev(lg, "ada", "ada", "A\nda", T_CUT, 4, 1, 1);
        t_ev(lg, "cy", "cy", "Cy", T_NOW - 1, 1, 0, 0);
        t_ev(lg, "late", "late", "Late", T_NOW + 1, 7, 7, 7);
        ASSERT(zcl_dev_contrib_digest_compute(lg, NULL, 0, T_NOW, 7, &sum));
        ASSERT_EQ(sum.landed_window, 5);
        ASSERT_EQ(sum.assertions_window, 9);
        ASSERT_EQ(sum.defects_window, 3);
        ASSERT_EQ(sum.repros_window, 5);
        ASSERT_EQ(sum.active_contributors, 4);
        ASSERT_EQ(sum.first_timers, 3);
        ASSERT(sum.top_who_count == 4);
        ASSERT_STR_EQ(sum.top_who[0].display_name, "Cy");
        ASSERT(sum.top_who[0].first_timer);
        ASSERT(!sum.top_who[1].first_timer);
        ASSERT_STR_EQ(sum.top_who[1].display_name, "Ada");
        ASSERT_EQ(sum.top_who[1].total_landed, 2);
        ASSERT_STR_EQ(sum.top_who[2].display_name, "Amy");
        ASSERT_STR_EQ(sum.top_who[3].display_name, "Bev");
        ASSERT(sum.top_who[2].first_timer);
        ASSERT(sum.top_who[3].first_timer);
        ASSERT_EQ(zcl_dev_contrib_digest_format(&sum, out, sizeof out),
                  strlen(want));
        ASSERT_STR_EQ(out, want);
        ASSERT(strstr(out, "Dee") == NULL);
        ASSERT(strstr(out, "Late") == NULL);
        ASSERT(strstr(out, "Ada [NEW]") == NULL);
    } TEST_END
    free(lg);
    return failures;
}

static int t_areas(void)
{
    int failures = 0;
    struct zcl_contrib_stats_ledger *lg = calloc(1, sizeof *lg);
    struct zcl_contrib_open_area areas[9];
    struct zcl_contrib_digest_summary sum;
    char out[1024];
    const char *want =
        "Z23 Volunteer Weekly Digest (7d)\n"
        "Landed: 0 slices | +0 assertions | 0 defects | 0 repros | "
        "0 contributors (0 new)\n"
        "Most Needed Next:\n"
        "  eef (8 open): z23 contrib init --areas=eef\n"
        "  aaa (4 open): z23 contrib init --areas=aaa\n"
        "  mmm (4 open): z23 contrib init --areas=mmm\n"
        "Live board: https://z23.sh/explorer/contrib\n";
    TEST_CASE("open areas sort, cap at three, and recruit") {
        ASSERT(lg);
        t_area(&areas[0], "\n\t", 9);
        t_area(&areas[1], "ee\x7f" "f", 8);
        t_area(&areas[2], "mmm", 4);
        t_area(&areas[3], "aaa", 4);
        t_area(&areas[4], "bbb", 3);
        t_area(&areas[5], "ccc", 2);
        t_area(&areas[6], "", 7);
        t_area(&areas[7], "zzz", 0);
        t_area(&areas[8], "neg", -2);
        ASSERT(zcl_dev_contrib_digest_compute(lg, areas, 9, T_NOW, 7, &sum));
        ASSERT(sum.needed_count == 3);
        ASSERT_STR_EQ(sum.needed[0].area, "eef");
        ASSERT_EQ(sum.needed[0].open_count, 8);
        ASSERT_STR_EQ(sum.needed[1].area, "aaa");
        ASSERT_STR_EQ(sum.needed[2].area, "mmm");
        ASSERT_EQ(zcl_dev_contrib_digest_format(&sum, out, sizeof out),
                  strlen(want));
        ASSERT_STR_EQ(out, want);
        ASSERT(strstr(out, "z23 contrib init --areas=eef") != NULL);
        ASSERT(strstr(out, "z23 contrib init --areas=aaa") != NULL);
        ASSERT(strstr(out, "z23 contrib init --areas=mmm") != NULL);
        ASSERT(strstr(out, "bbb") == NULL);
        ASSERT(strstr(out, "ccc") == NULL);
    } TEST_END
    free(lg);
    return failures;
}

static int t_trunc(void)
{
    int failures = 0;
    struct zcl_contrib_stats_ledger *lg = calloc(1, sizeof *lg);
    struct zcl_contrib_digest_summary sum;
    char big[512];
    char small[512];
    size_t n;
    TEST_CASE("a short buffer fails closed") {
        ASSERT(lg);
        ASSERT(zcl_dev_contrib_digest_compute(lg, NULL, 0, T_NOW, 7, &sum));
        n = zcl_dev_contrib_digest_format(&sum, big, sizeof big);
        ASSERT(n > 8);
        memset(small, 'Q', sizeof small);
        ASSERT_EQ(zcl_dev_contrib_digest_format(&sum, small, 8), 0);
        ASSERT_EQ(small[0], '\0');
        memset(small, 'Q', sizeof small);
        ASSERT_EQ(zcl_dev_contrib_digest_format(&sum, small, n), 0);
        ASSERT_EQ(small[0], '\0');
        small[0] = 'Z';
        ASSERT_EQ(zcl_dev_contrib_digest_format(&sum, small, 0), 0);
        ASSERT_EQ(small[0], 'Z');
        big[0] = 'Q';
        ASSERT_EQ(zcl_dev_contrib_digest_format(NULL, big, sizeof big), 0);
        ASSERT_EQ(big[0], '\0');
    } TEST_END
    free(lg);
    return failures;
}

static int t_bad(void)
{
    int failures = 0;
    struct zcl_contrib_stats_ledger *lg = calloc(1, sizeof *lg);
    struct zcl_contrib_digest_summary sum;
    TEST_CASE("bad window or clock fails closed") {
        ASSERT(lg);
        sum.landed_window = 9;
        ASSERT(!zcl_dev_contrib_digest_compute(lg, NULL, 0, T_NOW, -1, &sum));
        ASSERT_EQ(sum.landed_window, 0);
        ASSERT(!zcl_dev_contrib_digest_compute(lg, NULL, 0, T_NOW, 91, &sum));
        ASSERT(!zcl_dev_contrib_digest_compute(lg, NULL, 0, 0, 7, &sum));
        ASSERT(!zcl_dev_contrib_digest_compute(lg, NULL, 0, -1, 7, &sum));
        ASSERT(!zcl_dev_contrib_digest_compute(NULL, NULL, 0, T_NOW, 7, &sum));
        ASSERT(!zcl_dev_contrib_digest_compute(lg, NULL, 1, T_NOW, 7, &sum));
        ASSERT(!zcl_dev_contrib_digest_compute(lg, NULL, 0, T_NOW, 7, NULL));
        ASSERT(zcl_dev_contrib_digest_compute(lg, NULL, 0, T_NOW, 1, &sum));
        ASSERT_EQ(sum.window_days, 1);
        ASSERT(zcl_dev_contrib_digest_compute(lg, NULL, 0, T_NOW, 90, &sum));
        ASSERT_EQ(sum.window_days, 90);
    } TEST_END
    free(lg);
    return failures;
}

extern int contrib_digest_cmd_cases(void);

int test_contrib_digest(void)
{
    return t_empty() + t_window() + t_areas() + t_trunc() + t_bad() +
           contrib_digest_cmd_cases();
}
