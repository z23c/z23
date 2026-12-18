/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: keyframe assertions and JSON reports. */

#include "zplaytest/zplaytest.h"

#include <stdio.h>
#include <string.h>

static void input_at(const struct zplaytest_scenario *scenario, uint32_t tick,
                     struct zplaytest_input *in)
{
    memset(in, 0, sizeof(*in));
    for (uint32_t i = 0; i < scenario->key_count; i++) {
        const struct zplaytest_keyframe *k = &scenario->keys[i];
        if (k->end_tick < k->start_tick)
            continue;
        if (tick >= k->start_tick && tick <= k->end_tick) {
            in->buttons_mask = k->buttons_mask;
            memcpy(in->axes, k->axes, sizeof in->axes);
        }
    }
}

struct zplaytest_seen {
    char name[48];
    int64_t value;
    bool used;
};

static struct zplaytest_seen *seen_slot(struct zplaytest_seen *seen,
                                        const char *name, bool *found)
{
    struct zplaytest_seen *free_slot = NULL;
    *found = false;
    for (int i = 0; i < 8; i++) {
        if (!seen[i].used) {
            if (!free_slot)
                free_slot = &seen[i];
            continue;
        }
        if (strcmp(seen[i].name, name) == 0) {
            *found = true;
            return &seen[i];
        }
    }
    return free_slot;
}

static bool metric_name_ok(const char *name)
{
    if (!name || !name[0])
        return false;
    size_t n = 0;
    for (; name[n]; n++) {
        char c = name[n];
        bool alnum = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                     (c >= '0' && c <= '9') || c == '_';
        if (!alnum || n + 1 >= 48)
            return false;
    }
    return true;
}

static bool compare_op(const struct zplaytest_check *check, int64_t value,
                       bool have_prev, int64_t prev)
{
    switch (check->op) {
    case ZPLAYTEST_ASSERT_EQ:
        return value == check->a;
    case ZPLAYTEST_ASSERT_GE:
        return value >= check->a;
    case ZPLAYTEST_ASSERT_LE:
        return value <= check->a;
    case ZPLAYTEST_ASSERT_RANGE:
        return value >= check->a && value <= check->b;
    case ZPLAYTEST_ASSERT_CHANGED:
        return have_prev && value != prev;
    default:
        return false;
    }
}

static void note_failure(struct zplaytest_report *report, bool *has_first_fail,
                         uint32_t tick, const char *metric)
{
    report->checks_failed++;
    report->passed = false;
    if (*has_first_fail)
        return;
    *has_first_fail = true;
    report->fail_tick = tick;
    if (!metric)
        metric = "";
    size_t i = 0;
    for (; metric[i] && i + 1 < sizeof report->fail_metric; i++)
        report->fail_metric[i] = metric[i];
    report->fail_metric[i] = '\0';
}

static void eval_check(const struct zplaytest_check *check, const void *world,
                       zplaytest_metric_fn metric, struct zplaytest_seen *seen,
                       struct zplaytest_report *report, bool *has_first_fail)
{
    report->checks_run++;
    if (!metric_name_ok(check->metric)) {
        note_failure(report, has_first_fail, check->tick, "invalid");
        return;
    }
    int64_t value = 0;
    if (!metric || !metric(world, check->metric, &value)) {
        note_failure(report, has_first_fail, check->tick, check->metric);
        return;
    }
    bool found = false;
    struct zplaytest_seen *slot = seen_slot(seen, check->metric, &found);
    int64_t prev = found ? slot->value : 0;
    if (!compare_op(check, value, found, prev))
        note_failure(report, has_first_fail, check->tick, check->metric);
    if (!slot)
        return;
    if (!slot->used) {
        size_t i = 0;
        for (; check->metric[i] && i + 1 < sizeof slot->name; i++)
            slot->name[i] = check->metric[i];
        slot->name[i] = '\0';
        slot->used = true;
    }
    slot->value = value;
}

static void run_tick(const struct zplaytest_scenario *scenario, void *world,
                     zplaytest_step_fn step, zplaytest_metric_fn metric,
                     struct zplaytest_seen *seen, uint32_t tick,
                     struct zplaytest_report *report, bool *has_first_fail)
{
    struct zplaytest_input in;
    input_at(scenario, tick, &in);
    if (step)
        step(world, tick, &in);
    for (uint32_t c = 0; c < scenario->check_count; c++) {
        if (scenario->checks[c].tick == tick)
            eval_check(&scenario->checks[c], world, metric, seen, report,
                       has_first_fail);
    }
}

bool zplaytest_scenario_run(const struct zplaytest_scenario *scenario,
                            void *world, zplaytest_step_fn step,
                            zplaytest_metric_fn metric, uint32_t tick_count,
                            struct zplaytest_report *report)
{
    if (!scenario || !report)
        return false;
    if ((scenario->key_count && !scenario->keys) ||
        (scenario->check_count && !scenario->checks))
        return false;
    memset(report, 0, sizeof(*report));
    report->passed = true;
    bool has_first_fail = false;
    struct zplaytest_seen seen[8];
    memset(seen, 0, sizeof seen);
    for (uint32_t tick = 0; tick < tick_count; tick++)
        run_tick(scenario, world, step, metric, seen, tick, report,
                 &has_first_fail);
    /* A check scheduled at or past the last tick never runs. Count it
     * failed with its own tick and metric so the scenario cannot pass. */
    for (uint32_t c = 0; c < scenario->check_count; c++) {
        const struct zplaytest_check *check = &scenario->checks[c];
        if (check->tick < tick_count)
            continue;
        report->checks_run++;
        note_failure(report, &has_first_fail, check->tick, check->metric);
    }
    return true;
}

static bool json_append(char *buf, size_t cap, size_t *used, const char *s,
                        size_t n)
{
    if (*used + n >= cap)
        return false;
    memcpy(buf + *used, s, n);
    *used += n;
    buf[*used] = '\0';
    return true;
}

static bool json_escape_metric(char *buf, size_t cap, size_t *used,
                               const char *s)
{
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; s[i]; i++) {
        unsigned char c = (unsigned char)s[i];
        char tmp[6];
        size_t n;
        if (c == '"' || c == '\\') {
            tmp[0] = '\\';
            tmp[1] = (char)c;
            n = 2;
        } else if (c < 0x20u) {
            tmp[0] = '\\';
            tmp[1] = 'u';
            tmp[2] = '0';
            tmp[3] = '0';
            tmp[4] = hex[c >> 4];
            tmp[5] = hex[c & 0x0fu];
            n = 6;
        } else {
            tmp[0] = (char)c;
            n = 1;
        }
        if (!json_append(buf, cap, used, tmp, n))
            return false;
    }
    return true;
}

size_t zplaytest_report_json(const struct zplaytest_report *report,
                             char *buf, size_t cap)
{
    if (!buf || cap == 0)
        return 0;
    buf[0] = '\0';
    if (!report)
        return 0;
    /* Pieces stay shorter than a mid-size caller buffer so a truncation
     * after the first field still clears buf[0]. */
    size_t used = 0;
    char piece[64];
    int n = snprintf(piece, sizeof piece, "{\"passed\":%s,",
                     report->passed ? "true" : "false");
    if (n < 0 || (size_t)n >= sizeof piece ||
        !json_append(buf, cap, &used, piece, (size_t)n)) {
        buf[0] = '\0';
        return 0;
    }
    n = snprintf(piece, sizeof piece, "\"fail_tick\":%u,\"fail_metric\":\"",
                 report->fail_tick);
    if (n < 0 || (size_t)n >= sizeof piece ||
        !json_append(buf, cap, &used, piece, (size_t)n) ||
        !json_escape_metric(buf, cap, &used, report->fail_metric)) {
        buf[0] = '\0';
        return 0;
    }
    char tail[80];
    int tn = snprintf(tail, sizeof tail,
                      "\",\"checks_run\":%u,\"checks_failed\":%u}",
                      report->checks_run, report->checks_failed);
    if (tn < 0 || (size_t)tn >= sizeof tail ||
        !json_append(buf, cap, &used, tail, (size_t)tn)) {
        buf[0] = '\0';
        return 0;
    }
    return used;
}
