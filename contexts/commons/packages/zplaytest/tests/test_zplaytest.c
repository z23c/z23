/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * Purpose: tape round-trip, scenario verdicts, integer percentiles. */

#include "zplaytest/zplaytest.h"

#include <stdio.h>
#include <string.h>

static int failures;

static void check(int cond, const char *what, int line)
{
    if (!cond) {
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, line, what);
        failures++;
    }
}

#define CHECK(cond) check((cond), #cond, __LINE__)

struct mini_world {
    int32_t x;
    int32_t v;
    int32_t score;
    int32_t hp;
};

static void mini_step(void *world, uint32_t tick, const struct zplaytest_input *in)
{
    struct mini_world *w = world;
    (void)tick;
    w->v += (int32_t)in->axes[0];
    if (w->v > 40)
        w->v = 40;
    if (w->v < -40)
        w->v = -40;
    w->x += w->v;
    if (in->buttons_mask & 1u)
        w->score += 1;
    if (w->x > 200)
        w->hp -= 1;
}

static bool mini_metric(const void *world, const char *name, int64_t *out)
{
    const struct mini_world *w = world;
    if (strcmp(name, "x") == 0)
        *out = w->x;
    else if (strcmp(name, "v") == 0)
        *out = w->v;
    else if (strcmp(name, "score") == 0)
        *out = w->score;
    else if (strcmp(name, "hp") == 0)
        *out = w->hp;
    else
        return false;
    return true;
}

struct chain_state {
    uint32_t x;
    uint32_t score;
};

static uint64_t chain_of(const struct zplaytest_frame *frames, uint32_t n)
{
    struct chain_state state = {0, 0};
    uint64_t digest = 0;
    for (uint32_t i = 0; i < n; i++) {
        state.x += frames[i].buttons_mask + (uint32_t)(uint16_t)frames[i].axes[0];
        state.score += frames[i].tick;
        digest = zplaytest_digest_step(digest, frames[i].tick, &state, sizeof state);
    }
    return digest;
}

static void fill_demo(struct zplaytest_tape *tape)
{
    static const struct zplaytest_frame frames[] = {
        {0, 1u, {3, 0, -1, 2}},
        {1, 1u, {3, 1, 0, 0}},
        {2, 0u, {0, 0, 0, 0}},
        {3, 2u, {-4, 5, 6, -7}},
        {4, 1u, {8, 0, 0, 1}},
    };
    for (uint32_t i = 0; i < 5; i++)
        CHECK(zplaytest_tape_append(tape, &frames[i]));
}

static void test_tape_roundtrip(void)
{
    struct zplaytest_frame store_a[8];
    struct zplaytest_frame store_b[8];
    struct zplaytest_tape a, b;
    CHECK(zplaytest_tape_init(&a, store_a, 8));
    CHECK(zplaytest_tape_init(&b, store_b, 8));
    CHECK(!zplaytest_tape_init(NULL, store_a, 8));
    CHECK(!zplaytest_tape_init(&a, store_a, 0));
    CHECK(zplaytest_tape_init(&a, store_a, 8));
    fill_demo(&a);
    CHECK(a.count == 5);
    CHECK(!zplaytest_digest_step(1, 0, NULL, 4));

    uint64_t first = chain_of(store_a, a.count);
    uint64_t second = chain_of(store_a, a.count);
    CHECK(first == second);
    CHECK(first != 0);

    unsigned char wire[256];
    size_t n = zplaytest_tape_serialize(&a, wire, sizeof wire);
    CHECK(n == zplaytest_tape_wire_size(5));
    CHECK(zplaytest_tape_deserialize(&b, wire, n));
    CHECK(b.count == 5);
    CHECK(memcmp(store_a, store_b, sizeof(struct zplaytest_frame) * 5) == 0);

    uint64_t replay = 0;
    struct chain_state state = {0, 0};
    zplaytest_tape_rewind(&b);
    struct zplaytest_frame frame;
    uint32_t seen = 0;
    while (zplaytest_tape_next(&b, &frame)) {
        state.x += frame.buttons_mask + (uint32_t)(uint16_t)frame.axes[0];
        state.score += frame.tick;
        replay = zplaytest_digest_step(replay, frame.tick, &state, sizeof state);
        seen++;
    }
    CHECK(seen == 5);
    CHECK(replay == first);
    CHECK(!zplaytest_tape_next(&b, &frame));

    unsigned char bad[256];
    memcpy(bad, wire, n);
    bad[0] ^= 0xFFu;
    CHECK(!zplaytest_tape_deserialize(&b, bad, n));
    CHECK(!zplaytest_tape_deserialize(&b, wire, n - 1));
    CHECK(!zplaytest_tape_deserialize(&b, wire, n + 1));
    bad[0] = wire[0];
    memcpy(bad, wire, n);
    bad[4] = 99;
    CHECK(!zplaytest_tape_deserialize(&b, bad, n));
    memcpy(bad, wire, n);
    bad[8] = 200;
    bad[9] = 0;
    bad[10] = 0;
    bad[11] = 0;
    CHECK(!zplaytest_tape_deserialize(&b, bad, 12));
    CHECK(zplaytest_tape_serialize(&a, wire, 8) == 0);

    struct zplaytest_tape corrupt;
    CHECK(zplaytest_tape_init(&corrupt, store_a, 2));
    corrupt.count = 3;
    unsigned char poison[64];
    memset(poison, 0xA5, sizeof poison);
    CHECK(zplaytest_tape_serialize(&corrupt, poison, sizeof poison) == 0);
    corrupt.count = 1;
    corrupt.frames = NULL;
    CHECK(zplaytest_tape_serialize(&corrupt, poison, sizeof poison) == 0);

    struct zplaytest_frame one[1];
    struct zplaytest_tape tiny;
    CHECK(zplaytest_tape_init(&tiny, one, 1));
    CHECK(zplaytest_tape_append(&tiny, &store_a[0]));
    CHECK(!zplaytest_tape_append(&tiny, &store_a[1]));
}

static void test_scenario_pass(void)
{
    struct zplaytest_keyframe keys[] = {
        {0, 59, 1u, {2, 0, 0, 0}},
    };
    struct zplaytest_check checks[] = {
        {0, ZPLAYTEST_ASSERT_EQ, "score", 1, 0},
        {10, ZPLAYTEST_ASSERT_GE, "score", 11, 0},
        {10, ZPLAYTEST_ASSERT_LE, "v", 40, 0},
        {20, ZPLAYTEST_ASSERT_RANGE, "x", 1, 10000},
        {0, ZPLAYTEST_ASSERT_EQ, "hp", 0, 0},
        {30, ZPLAYTEST_ASSERT_CHANGED, "score", 0, 0},
    };
    struct zplaytest_scenario scenario = {keys, 1, checks, 6};
    struct mini_world world = {0, 0, 0, 0};
    struct zplaytest_report report;
    CHECK(zplaytest_scenario_run(&scenario, &world, mini_step, mini_metric, 60,
                                 &report));
    CHECK(report.passed);
    CHECK(report.checks_failed == 0);
    CHECK(report.checks_run == 6);
    CHECK(world.score == 60);
    char json[256];
    size_t n = zplaytest_report_json(&report, json, sizeof json);
    CHECK(n > 0);
    CHECK(strstr(json, "\"passed\":true") != NULL);
    CHECK(strstr(json, "\"checks_run\":6") != NULL);
}

static void test_scenario_fail(void)
{
    struct zplaytest_keyframe keys[] = {
        {0, 9, 0u, {0, 0, 0, 0}},
    };
    struct zplaytest_check checks[] = {
        {3, ZPLAYTEST_ASSERT_EQ, "score", 0, 0},
        {5, ZPLAYTEST_ASSERT_EQ, "score", 999, 0},
        {7, ZPLAYTEST_ASSERT_GE, "hp", 1, 0},
    };
    struct zplaytest_scenario scenario = {keys, 1, checks, 3};
    struct mini_world world = {0, 0, 0, 0};
    struct zplaytest_report report;
    CHECK(zplaytest_scenario_run(&scenario, &world, mini_step, mini_metric, 10,
                                 &report));
    CHECK(!report.passed);
    CHECK(report.fail_tick == 5);
    CHECK(strcmp(report.fail_metric, "score") == 0);
    CHECK(report.checks_failed == 2);
    char json[256];
    CHECK(zplaytest_report_json(&report, json, sizeof json) > 0);
    CHECK(strstr(json, "\"passed\":false") != NULL);
    CHECK(strstr(json, "\"fail_tick\":5") != NULL);
    CHECK(strstr(json, "\"fail_metric\":\"score\"") != NULL);
    memset(json, 'X', sizeof json);
    CHECK(zplaytest_report_json(&report, json, 8) == 0);
    CHECK(json[0] == '\0');
    CHECK(!zplaytest_scenario_run(NULL, &world, mini_step, mini_metric, 1, &report));

    struct zplaytest_check late[] = {
        {10, ZPLAYTEST_ASSERT_EQ, "score", 1, 0},
    };
    struct zplaytest_scenario late_scenario = {keys, 1, late, 1};
    CHECK(zplaytest_scenario_run(&late_scenario, &world, mini_step, mini_metric,
                                 10, &report));
    CHECK(!report.passed);
    CHECK(report.fail_tick == 10);
    CHECK(strcmp(report.fail_metric, "score") == 0);
    CHECK(report.checks_run == 1);
    CHECK(report.checks_failed == 1);

    /* Empty/NULL metric on failure #1 must stick. A later failure must
     * not overwrite fail_tick just because fail_metric is still empty. */
    struct zplaytest_check empty_first[] = {
        {2, ZPLAYTEST_ASSERT_EQ, NULL, 0, 0},
        {6, ZPLAYTEST_ASSERT_EQ, "score", 1, 0},
    };
    struct zplaytest_scenario empty_scenario = {keys, 1, empty_first, 2};
    CHECK(zplaytest_scenario_run(&empty_scenario, &world, mini_step, mini_metric,
                                 1, &report));
    CHECK(!report.passed);
    CHECK(report.fail_tick == 2);
    CHECK(report.fail_metric[0] == '\0');
    CHECK(report.checks_failed == 2);

    struct zplaytest_check blank_first[] = {
        {4, ZPLAYTEST_ASSERT_EQ, "", 0, 0},
        {8, ZPLAYTEST_ASSERT_EQ, "hp", 1, 0},
    };
    struct zplaytest_scenario blank_scenario = {keys, 1, blank_first, 2};
    CHECK(zplaytest_scenario_run(&blank_scenario, &world, mini_step, mini_metric,
                                 1, &report));
    CHECK(report.fail_tick == 4);
    CHECK(report.fail_metric[0] == '\0');
    CHECK(report.checks_failed == 2);
}

static void test_report_json_escape(void)
{
    struct zplaytest_report report;
    memset(&report, 0, sizeof report);
    report.passed = false;
    report.fail_tick = 3;
    report.checks_run = 1;
    report.checks_failed = 1;
    memcpy(report.fail_metric, "a\"b\\c", 6);
    char json[256];
    memset(json, 'Q', sizeof json);
    size_t n = zplaytest_report_json(&report, json, sizeof json);
    CHECK(n > 0);
    CHECK(json[n] == '\0');
    CHECK(strstr(json, "\"fail_metric\":\"a\\\"b\\\\c\"") != NULL);

    report.fail_metric[0] = 0x01;
    report.fail_metric[1] = 'Z';
    report.fail_metric[2] = '\0';
    n = zplaytest_report_json(&report, json, sizeof json);
    CHECK(n > 0);
    CHECK(strstr(json, "\"fail_metric\":\"\\u0001Z\"") != NULL);

    char tiny[8];
    memset(tiny, 'Y', sizeof tiny);
    CHECK(zplaytest_report_json(&report, tiny, sizeof tiny) == 0);
    CHECK(tiny[0] == '\0');

    /* 24 bytes holds "{\"passed\":false," and then runs out while the
     * fail_tick field is still being written. */
    char mid[24];
    memset(mid, 'Z', sizeof mid);
    CHECK(zplaytest_report_json(&report, mid, sizeof mid) == 0);
    CHECK(mid[0] == '\0');
}

#include "profile_cases.h"
#include "qualification_cases.h"
int main(void)
{
    test_tape_roundtrip();
    test_scenario_pass();
    test_scenario_fail();
    test_report_json_escape();
    test_profile();
    test_qualification();
    if (failures) {
        fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    puts("zplaytest: all tests passed");
    return 0;
}
