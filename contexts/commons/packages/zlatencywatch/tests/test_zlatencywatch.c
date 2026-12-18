/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zlatencywatch/zlatencywatch.h"

#include <assert.h>
#include <string.h>

static struct zlw_watch watch;

static void stage_sample(enum zlw_stage stage, uint64_t us)
{
    struct zlw_sample s = {.present = 1u << stage};
    s.stage_us[stage] = us;
    assert(zlw_ingest_sample(&watch, &s));
}

static void link_samples(unsigned n, uint64_t us)
{
    for (unsigned i = 0; i < n; ++i)
        stage_sample(ZLW_STAGE_LINK, us);
}

static struct zlw_stage_report link_report(void)
{
    struct zlw_report r;
    assert(zlw_analyze(&watch, &r));
    return r.stage[ZLW_STAGE_LINK];
}

static bool line(const char *json)
{
    return zlw_ingest_jsonl_line(&watch, json, strlen(json));
}

static void test_percentiles(void)
{
    assert(zlw_init(&watch, (struct zlw_config){100, 4, 4, 10}));
    const uint64_t budgets[] = {
        50000, 50000, 40000000, 150000, 50000, 75000, 100000, 200, 60000000,
    };
    for (enum zlw_stage i = 0; i < ZLW_STAGE_COUNT; ++i)
        assert(zlw_stage_budget_us(i) == budgets[i]);
    assert(!zlw_stage_budget_us(ZLW_STAGE_COUNT));

    for (uint64_t i = 100; i; --i)
        stage_sample(ZLW_STAGE_LINK, i);
    struct zlw_stats s = link_report().current;
    assert(s.count == 100 && s.p50_us == 50 && s.p95_us == 95);
    assert(s.p99_us == 99 && s.max_us == 100 && s.mean_us == 50);

    stage_sample(ZLW_STAGE_LINK, 1);
    s = link_report().current;
    assert(s.count == 100 && s.p50_us == 49 && s.p95_us == 94);
    assert(s.p99_us == 98 && s.max_us == 99 && s.mean_us == 49);
}

static void test_large_values(void)
{
    assert(zlw_init(&watch, (struct zlw_config){ZLW_WINDOW_MAX, 1, 1, 1}));
    link_samples(ZLW_WINDOW_MAX, UINT64_MAX);
    struct zlw_stats s = link_report().current;
    assert(s.count == ZLW_WINDOW_MAX && s.mean_us == UINT64_MAX);
    assert(s.p95_us == UINT64_MAX && s.max_us == UINT64_MAX);
    stage_sample(ZLW_STAGE_LINK, 0);
    s = link_report().current;
    assert(s.mean_us == UINT64_MAX - UINT64_MAX / ZLW_WINDOW_MAX - 1u);
}

static void test_receipt(void)
{
    assert(zlw_init(&watch, (struct zlw_config)ZLW_DEFAULT_CONFIG));
    assert(line(" {\"schema\":\"zcl.game_module_build.v1\",\"request_ack_us\":1,"
                "\"preview_us\":2,\"codegen_us\":3,\"comp\\u0069le_us\":4,"
                "\"link_us\":5,\"delivery_us\":6,\"shadow_verify_us\":7,"
                "\"swap_us\":8,\"proof_us\":9,\"total_us\":10,\"activation_us\":11,"
                "\"frame_p99_us\":12,\"rollback_count\":0,\"other\":-1.25e+2,"
                "\"ready\":true,\"comment\":\"\\uD83D\\uDE80 \xc3\xa9\"}\r\n"));
    struct zlw_report r;
    assert(zlw_analyze(&watch, &r));
    for (size_t i = 0; i < ZLW_STAGE_COUNT; ++i) {
        assert(r.stage[i].current.count == 1);
        assert(r.stage[i].current.p95_us == i + 1);
    }
    assert(r.total.p50_us == 10 && r.activation.p50_us == 11);
    assert(r.frame_p99.p50_us == 12 && r.rollback_known && !r.rollback_count);
    assert(line("{\"compile_us\":0,\"frame_swap_us\":8,\"r1_proof_us\":9}"));
    assert(zlw_analyze(&watch, &r));
    assert(r.stage[ZLW_STAGE_COMPILE].current.p50_us == 0);
    assert(r.stage[ZLW_STAGE_SHADOW_VERIFY].current.count == 1);
}

static void test_native_build_receipt(void)
{
    assert(zlw_init(&watch, (struct zlw_config)ZLW_DEFAULT_CONFIG));
    assert(line("{\"schema\":\"zcl.hotswap_build_receipt.v1\","
                "\"compile_us\":18750,\"link_us\":1540,\"plan_load_us\":8,"
                "\"build_total_us\":22000,\"activation_us\":9150}"));
    struct zlw_report r;
    assert(zlw_analyze(&watch, &r));
    assert(r.stage[ZLW_STAGE_COMPILE].current.p95_us == 18750);
    assert(r.stage[ZLW_STAGE_LINK].current.p95_us == 1540);
    assert(r.build_total.p95_us == 22000 && r.activation.p95_us == 9150);
    assert(!r.total.count);
}

static void test_bad_input(void)
{
    assert(zlw_init(&watch, (struct zlw_config)ZLW_DEFAULT_CONFIG));
    const char *bad[] = {
        "", "{}", "[]", "{\"other\":1}", "{\"compile_us\":01}", "{\"compile_us\":-1}",
        "{\"compile_us\":1.0}", "{\"compile_us\":0e1}", "{\"compile_us\":\"4\"}",
        "{\"compile_us\":null}", "{\"compile_us\":18446744073709551616}",
        "{\"link_us\":3,\"link\\u005fus\":5}", "{\"swap_us\":8,\"frame_swap_us\":8}",
        "{\"link_us\":1,}", "{\"link_us\":1} {}", "{\"link_us\":1}\n\n",
        "{\"link_us\":1,\"unknown\":{\"proof_us\":1}}", "{\"link_us\":1,\"x\":1e}",
        "{\"link_us\":1,\"x\":\"\\q\"}", "{\"link_us\":1,\"x\":\"\\uD800\"}",
        "{\"link_us\":1,\"x\":\"\\uDC00\"}", "{\"link_us\":1,\"x\":\"\xc0\x80\"}",
        "{\"link_us\":1,\"x\":\"\xed\xa0\x80\"}", "{\"link_us\":1,\n\"compile_us\":3}",
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; ++i)
        assert(!line(bad[i]));
    assert(!zlw_ingest_jsonl_line(&watch, NULL, 1));
    assert(!zlw_ingest_jsonl_line(&watch, "x", ZLW_JSONL_MAX + 1));
    assert(!zlw_ingest_jsonl_line(&watch, "{\"link_us\":1}\0", 14));
    assert(!zlw_ingest_sample(&watch, &(struct zlw_sample){.present = UINT32_MAX}));
    assert(!link_report().current.count);
    assert(line("{\"link_us\":18446744073709551615}"));
    assert(link_report().current.p95_us == UINT64_MAX);
}

static void test_drift_and_recovery(void)
{
    struct zlw_work_card c;
    assert(zlw_init(&watch, (struct zlw_config){4, 3, 3, 7}));
    link_samples(4, 10000);
    link_samples(6, 12000);
    assert(!zlw_emit_work_cards(&watch, &c, 1));
    assert(zlw_init(&watch, (struct zlw_config){4, 3, 3, 7}));
    link_samples(4, 10000);
    link_samples(2, 12001);
    for (unsigned i = 0; i < 10; ++i) {
        assert(link_report().baseline.p95_us == 10000);
        assert(!zlw_emit_work_cards(&watch, &c, 1));
    }
    stage_sample(ZLW_STAGE_LINK, 12001);
    assert(zlw_emit_work_cards(&watch, &c, 1) == 1);
    assert(c.severity == ZLW_P2_DRIFT_20PCT && c.baseline_p95_us == 10000);
    assert(c.observed_p95_us == 12001 && !strcmp(c.dedup_key, "link:drift_20pct"));
    link_samples(40, 12001);
    assert(!zlw_emit_work_cards(&watch, &c, 1));
    link_samples(5, 10000);
    assert(link_report().active_causes == (1u << ZLW_CAUSE_DRIFT));
    stage_sample(ZLW_STAGE_LINK, 10000);
    assert(!link_report().active_causes);
    link_samples(3, 13500);
    assert(zlw_emit_work_cards(&watch, &c, 1) == 1);
    assert(c.observed_p95_us == 13500 && c.baseline_p95_us == 10000);
}

static void test_pending_and_severity(void)
{
    struct zlw_work_card card[8];
    assert(zlw_init(&watch, (struct zlw_config){4, 2, 2, 6}));
    assert(line("{\"link_us\":50000,\"frame_p99_us\":25000,\"swap_us\":200}"));
    assert(!zlw_emit_work_cards(&watch, card, 8));
    assert(line("{\"link_us\":51000,\"frame_p99_us\":25001,\"swap_us\":310,"
                "\"rollback_count\":1}"));
    assert(line("{\"frame_p99_us\":25000,\"swap_us\":200,\"rollback_count\":0}"));
    assert(zlw_emit_work_cards(&watch, card, 1) == 1);
    assert(card[0].cause == ZLW_CAUSE_SWAP_LIMIT && card[0].trigger_value == 310);
    assert(zlw_emit_work_cards(&watch, card, 8) == 3);
    assert(card[0].severity == ZLW_P0_FRAME_DROP && card[0].cause == ZLW_CAUSE_FRAME_P99);
    assert(card[1].severity == ZLW_P0_FRAME_DROP && card[1].cause == ZLW_CAUSE_ROLLBACK);
    assert(card[2].severity == ZLW_P1_BUDGET_BREACH && card[2].cause == ZLW_CAUSE_BUDGET);
    assert(!zlw_emit_work_cards(&watch, card, 8));
}

static void test_cooldown(void)
{
    struct zlw_work_card c;
    assert(zlw_init(&watch, (struct zlw_config){2, 2, 2, 6}));
    assert(line("{\"rollback_count\":1}"));
    assert(zlw_emit_work_cards(&watch, &c, 1) == 1);
    assert(line("{\"rollback_count\":0}"));
    link_samples(30, 1);
    struct zlw_report r;
    assert(zlw_analyze(&watch, &r));
    assert(r.stage[ZLW_STAGE_FRAME_SWAP].active_causes == (1u << ZLW_CAUSE_ROLLBACK));
    assert(line("{\"rollback_count\":0}"));
    assert(line("{\"rollback_count\":1}"));
    assert(line("{\"rollback_count\":1}"));
    assert(line("{\"rollback_count\":1}"));
    assert(!zlw_emit_work_cards(&watch, &c, 1));
    assert(line("{\"rollback_count\":1}"));
    assert(zlw_emit_work_cards(&watch, &c, 1) == 1);
    assert(!zlw_emit_work_cards(&watch, &c, 1));
}

static void test_formatter_and_arguments(void)
{
    struct zlw_work_card c = {.stage = ZLW_STAGE_LINK, .cause = ZLW_CAUSE_DRIFT,
        .baseline_p95_us = UINT64_MAX - 1u, .observed_p95_us = UINT64_MAX};
    char json[ZLW_CARD_JSON_MAX];
    size_t length = zlw_format_work_card(&c, json, sizeof json);
    assert(length && length == strlen(json));
    assert(strstr(json, "\"regression_ratio\":1.000000"));
    c.baseline_p95_us = 3;
    c.observed_p95_us = 5;
    assert(zlw_format_work_card(&c, json, sizeof json));
    assert(strstr(json, "\"regression_ratio\":1.666666"));
    c.baseline_p95_us = 0;
    assert(zlw_format_work_card(&c, json, sizeof json));
    assert(strstr(json, "\"regression_ratio\":null"));
    assert(!zlw_format_work_card(&c, json, 1) && !json[0]);
    assert(!zlw_format_work_card(NULL, json, sizeof json));
    assert(!zlw_init(NULL, (struct zlw_config)ZLW_DEFAULT_CONFIG));
    assert(!zlw_init(&watch, (struct zlw_config){257, 2, 2, 0}));
    assert(!zlw_analyze(&watch, NULL));
    assert(!zlw_ingest_sample(&watch, NULL));
    assert(!zlw_ingest_jsonl_line(NULL, "{}", 2));
    assert(!zlw_emit_work_cards(&watch, NULL, 1));
}

int main(void)
{
    test_percentiles();
    test_large_values();
    test_receipt();
    test_native_build_receipt();
    test_bad_input();
    test_drift_and_recovery();
    test_pending_and_severity();
    test_cooldown();
    test_formatter_and_arguments();
    return 0;
}
