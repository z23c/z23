/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0
 * Purpose: deterministic policy, hysteresis, trim and saturation coverage. */
#include "test/test_core.h"
#include "health/memory_pressure.h"
#include "json/json.h"

static int mp_expect(bool ok, const char *what)
{
    if (!ok) printf("memory_pressure: FAIL %s\n", what);
    return !ok;
}
#define MP_CHECK(expr) failures += mp_expect((expr), #expr)
static const struct zcl_mem_pressure_policy mp_policy = {100, 200, 300, 10, 50};
struct mp_probe { unsigned calls; enum zcl_mem_pressure_level level; uint64_t bytes; };
static uint64_t mp_trim(enum zcl_mem_pressure_level level, void *ctx)
{
    struct mp_probe *p = ctx;
    p->calls++;
    p->level = level;
    return p->bytes;
}

static int mp_test_policy(void)
{
    int failures = 0;
    struct zcl_mem_pressure mp;
    const struct zcl_mem_pressure_policy invalid[] = {
        {0,200,300,0,0}, {100,100,300,0,0}, {100,300,200,0,0},
        {100,200,200,0,0}, {100,200,300,100,0},
        {100,150,300,50,0}, {100,200,250,50,0}, {100,0,300,0,0}
    };
    for (size_t i = 0; i < sizeof(invalid)/sizeof(invalid[0]); i++)
        MP_CHECK(!zcl_mem_pressure_init(&mp, &invalid[i]));
    MP_CHECK(zcl_mem_pressure_init(&mp, &mp_policy));
    mp.sample_count = 9;
    MP_CHECK(zcl_mem_pressure_init(&mp, &mp.policy));
    MP_CHECK(mp.sample_count == 0);
    struct zcl_mem_pressure_policy zero = {1,2,3,0,0};
    MP_CHECK(zcl_mem_pressure_init(&mp, &zero));
    return failures;
}

static int mp_test_levels(void)
{
    int failures = 0;
    struct zcl_mem_pressure mp;
    struct mp_probe p = {.bytes = 7};
    MP_CHECK(zcl_mem_pressure_init(&mp, &mp_policy));
    MP_CHECK(zcl_mem_pressure_register_hook(&mp, "all", ZCL_MEM_PRESSURE_OK, mp_trim, &p) == 0);
    const uint64_t rss[] = {99,100,200,300,290,289,190,189,90,89,UINT64_MAX,0};
    const enum zcl_mem_pressure_level expected[] = {0,1,2,3,3,2,2,1,1,0,3,0};
    for (size_t i = 0; i < sizeof(rss)/sizeof(rss[0]); i++)
        MP_CHECK(zcl_mem_pressure_sample(&mp, rss[i], 1, NULL, NULL) == expected[i]);
    MP_CHECK(p.calls == 4);
    MP_CHECK(p.level == ZCL_MEM_PRESSURE_CRITICAL);
    MP_CHECK(mp.level_transitions == 8);
    MP_CHECK(mp.sample_count == 12);
    MP_CHECK(mp.peak_rss_bytes == UINT64_MAX);
    MP_CHECK(mp.last_rss_bytes == 0);
    MP_CHECK(mp.total_reclaimed_bytes == 28);
    return failures;
}

static int mp_test_clock(void)
{
    int failures = 0;
    struct zcl_mem_pressure mp;
    struct mp_probe p = {0};
    MP_CHECK(zcl_mem_pressure_init(&mp, &mp_policy));
    MP_CHECK(zcl_mem_pressure_register_hook(&mp, "clock", ZCL_MEM_PRESSURE_HIGH, mp_trim, &p) == 0);
    zcl_mem_pressure_sample(&mp, 200, 100, NULL, NULL);
    zcl_mem_pressure_sample(&mp, 200, 149, NULL, NULL);
    MP_CHECK(p.calls == 1);
    zcl_mem_pressure_sample(&mp, 200, 150, NULL, NULL);
    MP_CHECK(p.calls == 2);
    zcl_mem_pressure_sample(&mp, 200, 149, NULL, NULL);
    MP_CHECK(p.calls == 2);
    zcl_mem_pressure_sample(&mp, 300, 1, NULL, NULL);
    MP_CHECK(p.calls == 3);
    MP_CHECK(mp.last_trim_ms == 1);
    zcl_mem_pressure_sample(&mp, 300, UINT64_MAX, NULL, NULL);
    zcl_mem_pressure_sample(&mp, 300, 0, NULL, NULL);
    MP_CHECK(p.calls == 4);
    zcl_mem_pressure_sample(&mp, 300, UINT64_MAX, NULL, NULL);
    MP_CHECK(p.calls == 4);
    return failures;
}

static int mp_test_registry(void)
{
    int failures = 0;
    struct zcl_mem_pressure mp;
    struct mp_probe p = {.bytes = 2};
    char name[80];
    memset(name, 'x', sizeof(name)); name[sizeof(name)-1] = 0;
    MP_CHECK(zcl_mem_pressure_init(&mp, &mp_policy));
    for (int i = 0; i < ZCL_MEM_PRESSURE_MAX_HOOKS; i++)
        MP_CHECK(zcl_mem_pressure_register_hook(&mp, name, ZCL_MEM_PRESSURE_CRITICAL, mp_trim, &p) == i);
    MP_CHECK(strlen(mp.hooks[0].name) == ZCL_MEM_PRESSURE_NAME_MAX-1);
    name[0] = 'y';
    MP_CHECK(mp.hooks[0].name[0] == 'x');
    MP_CHECK(zcl_mem_pressure_register_hook(&mp, "full", ZCL_MEM_PRESSURE_OK, mp_trim, &p) == -1);
    size_t fired = 99; uint64_t reclaimed = 99;
    zcl_mem_pressure_sample(&mp, 100, 1, &fired, &reclaimed);
    MP_CHECK(fired == 0); MP_CHECK(reclaimed == 0);
    MP_CHECK(zcl_mem_pressure_unregister_hook(&mp, 3));
    MP_CHECK(!zcl_mem_pressure_unregister_hook(&mp, 3));
    MP_CHECK(mp.hooks[3].name[0] == 0);
    MP_CHECK(zcl_mem_pressure_register_hook(&mp, "reuse", ZCL_MEM_PRESSURE_HIGH, mp_trim, &p) == 3);
    zcl_mem_pressure_sample(&mp, 200, 1, &fired, &reclaimed);
    MP_CHECK(fired == 1); MP_CHECK(reclaimed == 2);
    zcl_mem_pressure_sample(&mp, 300, 1, &fired, &reclaimed);
    MP_CHECK(fired == 16); MP_CHECK(reclaimed == 32);
    return failures;
}

static int mp_test_saturation(void)
{
    int failures = 0;
    struct zcl_mem_pressure mp;
    struct mp_probe p = {.bytes = UINT64_MAX};
    MP_CHECK(zcl_mem_pressure_init(&mp, &mp_policy));
    MP_CHECK(zcl_mem_pressure_register_hook(&mp, "max", ZCL_MEM_PRESSURE_OK, mp_trim, &p) == 0);
    MP_CHECK(zcl_mem_pressure_register_hook(&mp, "overflow", ZCL_MEM_PRESSURE_OK, mp_trim, &p) == 1);
    mp.sample_count = UINT64_MAX; mp.level_transitions = UINT64_MAX;
    mp.trim_runs = UINT64_MAX; mp.total_reclaimed_bytes = UINT64_MAX-1;
    uint64_t reclaimed = 0; size_t fired = 0;
    zcl_mem_pressure_sample(&mp, UINT64_MAX, 1, &fired, &reclaimed);
    MP_CHECK(reclaimed == UINT64_MAX); MP_CHECK(fired == 2);
    MP_CHECK(mp.sample_count == UINT64_MAX);
    MP_CHECK(mp.level_transitions == UINT64_MAX);
    MP_CHECK(mp.trim_runs == UINT64_MAX);
    MP_CHECK(mp.total_reclaimed_bytes == UINT64_MAX);
    return failures;
}

static int mp_test_invalid_hooks(void)
{
    int failures = 0;
    struct zcl_mem_pressure mp;
    struct mp_probe p = {0};
    MP_CHECK(zcl_mem_pressure_init(&mp, &mp_policy));
    MP_CHECK(zcl_mem_pressure_register_hook(&mp, NULL, 0, mp_trim, &p) == -1);
    MP_CHECK(zcl_mem_pressure_register_hook(&mp, "", 0, mp_trim, &p) == -1);
    MP_CHECK(zcl_mem_pressure_register_hook(&mp, "bad", -1, mp_trim, &p) == -1);
    MP_CHECK(zcl_mem_pressure_register_hook(&mp, "bad", 4, mp_trim, &p) == -1);
    MP_CHECK(zcl_mem_pressure_register_hook(&mp, "bad", 0, NULL, &p) == -1);
    MP_CHECK(!zcl_mem_pressure_unregister_hook(&mp, -1));
    MP_CHECK(!zcl_mem_pressure_unregister_hook(&mp, ZCL_MEM_PRESSURE_MAX_HOOKS));
    MP_CHECK(!zcl_mem_pressure_unregister_hook(&mp, 0));
    return failures;
}

static int mp_test_null(void)
{
    int failures = 0;
    struct zcl_mem_pressure mp = {0};
    struct mp_probe p = {0};
    size_t fired = 9; uint64_t reclaimed = 9;
    MP_CHECK(!zcl_mem_pressure_init(NULL, &mp_policy));
    MP_CHECK(!zcl_mem_pressure_init(&mp, NULL));
    MP_CHECK(zcl_mem_pressure_sample(NULL, 500, 1, &fired, &reclaimed) == ZCL_MEM_PRESSURE_OK);
    MP_CHECK(fired == 0); MP_CHECK(reclaimed == 0);
    MP_CHECK(zcl_mem_pressure_sample(&mp, 500, 1, NULL, NULL) == ZCL_MEM_PRESSURE_OK);
    MP_CHECK(mp.sample_count == 0);
    MP_CHECK(zcl_mem_pressure_register_hook(NULL, "null", 0, mp_trim, &p) == -1);
    MP_CHECK(zcl_mem_pressure_register_hook(&mp, "uninit", 0, mp_trim, &p) == -1);
    MP_CHECK(!zcl_mem_pressure_unregister_hook(NULL, 0));
    MP_CHECK(!zcl_mem_pressure_unregister_hook(&mp, 0));
    return failures;
}

static int mp_test_hook_count(void)
{
    int failures = 0;
    struct zcl_mem_pressure mp;
    struct mp_probe p = {0};
    struct zcl_mem_pressure uninit = {0};
    uninit.peak_rss_bytes = 55;
    MP_CHECK(zcl_mem_pressure_hook_count(NULL) == 0);
    MP_CHECK(zcl_mem_pressure_hook_count(&uninit) == 0);
    MP_CHECK(uninit.peak_rss_bytes == 55);
    MP_CHECK(zcl_mem_pressure_init(&mp, &mp_policy));
    MP_CHECK(zcl_mem_pressure_hook_count(&mp) == 0);
    MP_CHECK(zcl_mem_pressure_register_hook(&mp, "a", ZCL_MEM_PRESSURE_OK, mp_trim, &p) == 0);
    MP_CHECK(zcl_mem_pressure_hook_count(&mp) == 1);
    MP_CHECK(zcl_mem_pressure_register_hook(&mp, "b", ZCL_MEM_PRESSURE_HIGH, mp_trim, &p) == 1);
    MP_CHECK(zcl_mem_pressure_hook_count(&mp) == 2);
    MP_CHECK(zcl_mem_pressure_register_hook(&mp, "c", ZCL_MEM_PRESSURE_CRITICAL, mp_trim, &p) == 2);
    MP_CHECK(zcl_mem_pressure_hook_count(&mp) == 3);
    MP_CHECK(zcl_mem_pressure_unregister_hook(&mp, 1));
    MP_CHECK(zcl_mem_pressure_hook_count(&mp) == 2);
    MP_CHECK(zcl_mem_pressure_register_hook(&mp, "d", ZCL_MEM_PRESSURE_OK, mp_trim, &p) == 1);
    MP_CHECK(zcl_mem_pressure_hook_count(&mp) == 3);
    MP_CHECK(zcl_mem_pressure_unregister_hook(&mp, 0));
    MP_CHECK(zcl_mem_pressure_hook_count(&mp) == 2);
    MP_CHECK(zcl_mem_pressure_unregister_hook(&mp, 1));
    MP_CHECK(zcl_mem_pressure_hook_count(&mp) == 1);
    MP_CHECK(zcl_mem_pressure_unregister_hook(&mp, 2));
    MP_CHECK(zcl_mem_pressure_hook_count(&mp) == 0);
    return failures;
}

static int mp_test_reset_peak(void)
{
    int failures = 0;
    struct zcl_mem_pressure mp;
    struct zcl_mem_pressure uninit = {0};
    uninit.peak_rss_bytes = 55; uninit.last_rss_bytes = 7;
    uninit.sample_count = 9; uninit.level_transitions = 3;
    uninit.trim_runs = 4; uninit.total_reclaimed_bytes = 11;
    uninit.last_trim_ms = 12; uninit.has_trimmed = true;
    MP_CHECK(!zcl_mem_pressure_reset_peak(NULL));
    MP_CHECK(!zcl_mem_pressure_reset_peak(&uninit));
    MP_CHECK(uninit.peak_rss_bytes == 55);
    MP_CHECK(uninit.last_rss_bytes == 7);
    MP_CHECK(uninit.sample_count == 9);
    MP_CHECK(uninit.level_transitions == 3);
    MP_CHECK(uninit.trim_runs == 4);
    MP_CHECK(uninit.total_reclaimed_bytes == 11);
    MP_CHECK(uninit.last_trim_ms == 12);
    MP_CHECK(uninit.has_trimmed);
    MP_CHECK(zcl_mem_pressure_init(&mp, &mp_policy));
    MP_CHECK(zcl_mem_pressure_sample(&mp, 300, 1, NULL, NULL) == ZCL_MEM_PRESSURE_CRITICAL);
    MP_CHECK(zcl_mem_pressure_sample(&mp, 100, 2, NULL, NULL) == ZCL_MEM_PRESSURE_ELEVATED);
    MP_CHECK(mp.peak_rss_bytes == 300);
    MP_CHECK(mp.last_rss_bytes == 100);
    MP_CHECK(mp.sample_count == 2);
    MP_CHECK(mp.level_transitions == 2);
    mp.has_trimmed = true;
    mp.last_trim_ms = 1234;
    mp.trim_runs = 5;
    mp.total_reclaimed_bytes = 77;
    MP_CHECK(zcl_mem_pressure_reset_peak(&mp));
    MP_CHECK(mp.peak_rss_bytes == mp.last_rss_bytes);
    MP_CHECK(mp.peak_rss_bytes == 100);
    MP_CHECK(mp.level == ZCL_MEM_PRESSURE_ELEVATED);
    MP_CHECK(mp.has_trimmed);
    MP_CHECK(mp.last_trim_ms == 1234);
    MP_CHECK(mp.sample_count == 2);
    MP_CHECK(mp.level_transitions == 2);
    MP_CHECK(mp.trim_runs == 5);
    MP_CHECK(mp.total_reclaimed_bytes == 77);
    MP_CHECK(zcl_mem_pressure_sample(&mp, 250, 3, NULL, NULL) == ZCL_MEM_PRESSURE_HIGH);
    MP_CHECK(mp.peak_rss_bytes == 250);
    MP_CHECK(mp.sample_count == 3);
    return failures;
}

static int mp_test_names(void)
{
    int failures = 0;
    const char *names[] = {"ok", "elevated", "high", "critical"};
    for (int i = 0; i < 4; i++)
        MP_CHECK(strcmp(zcl_mem_pressure_level_name(i), names[i]) == 0);
    MP_CHECK(strcmp(zcl_mem_pressure_level_name(-1), "unknown") == 0);
    MP_CHECK(strcmp(zcl_mem_pressure_level_name(4), "unknown") == 0);
    return failures;
}

static bool mp_json_template(struct json_value *out)
{
    static const char *keys[] = {"level", "elevated_bytes", "high_bytes",
        "critical_bytes", "hysteresis_bytes", "trim_cooldown_ms", "last_trim_ms",
        "sample_count", "peak_rss_bytes", "last_rss_bytes", "level_transitions",
        "trim_runs", "total_reclaimed_bytes"};
    json_set_object(out);
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++)
        if (!json_push_kv_str(out, keys[i], "00000000000000000000")) return false;
    return json_push_kv_bool(out, "has_trimmed", false);
}

static int mp_test_json(void)
{
    int failures = 0;
    struct zcl_mem_pressure mp;
    struct json_value out = {0};
    MP_CHECK(zcl_mem_pressure_init(&mp, &mp_policy));
    MP_CHECK(!zcl_mem_pressure_dump_json(&mp, &out));
    MP_CHECK(!zcl_mem_pressure_dump_json(&mp, NULL));
    MP_CHECK(!zcl_mem_pressure_dump_json(NULL, &out));
    MP_CHECK(mp_json_template(&out));
    zcl_mem_pressure_sample(&mp, UINT64_MAX, UINT64_MAX, NULL, NULL);
    size_t blocks = json_test_live_blocks();
    MP_CHECK(zcl_mem_pressure_dump_json(&mp, &out));
    MP_CHECK(blocks == json_test_live_blocks());
    MP_CHECK(out.type == JSON_OBJ);
    MP_CHECK(json_size(&out) == 14);
    MP_CHECK(strcmp(json_get_str(json_get(&out, "level")), "00000000000000000003") == 0);
    MP_CHECK(strcmp(json_get_str(json_get(&out, "peak_rss_bytes")), "18446744073709551615") == 0);
    MP_CHECK(strcmp(json_get_str(json_get(&out, "sample_count")), "00000000000000000001") == 0);
    MP_CHECK(strcmp(json_get_str(json_get(&out, "high_bytes")), "00000000000000000200") == 0);
    MP_CHECK(json_get_bool(json_get(&out, "has_trimmed")));
    zcl_mem_pressure_sample(&mp, 0, 0, NULL, NULL);
    MP_CHECK(zcl_mem_pressure_dump_json(&mp, &out));
    MP_CHECK(strcmp(json_get_str(json_get(&out, "last_rss_bytes")), "00000000000000000000") == 0);
    json_free(&out);
    return failures;
}

static int mp_test_json_refusal(void)
{
    int failures = 0;
    struct zcl_mem_pressure mp;
    struct json_value out = {0};
    MP_CHECK(zcl_mem_pressure_init(&mp, &mp_policy));
    MP_CHECK(mp_json_template(&out));
    struct json_value *peak = json_get_mut(&out, "peak_rss_bytes");
    json_set_int(peak, 99);
    zcl_mem_pressure_sample(&mp, UINT64_MAX, 1, NULL, NULL);
    MP_CHECK(!zcl_mem_pressure_dump_json(&mp, &out));
    MP_CHECK(json_get_int(peak) == 99);
    MP_CHECK(strcmp(json_get_str(json_get(&out, "level")), "00000000000000000000") == 0);
    json_set_str(peak, "short");
    MP_CHECK(!zcl_mem_pressure_dump_json(&mp, &out));
    MP_CHECK(strcmp(json_get_str(peak), "short") == 0);
    json_set_str(peak, "00000000000000000000");
    json_set_int(json_get_mut(&out, "level"), -1);
    MP_CHECK(zcl_mem_pressure_dump_json(&mp, &out));
    MP_CHECK(json_get_int(json_get(&out, "level")) == 3);
    json_set_int(json_get_mut(&out, "has_trimmed"), 0);
    MP_CHECK(!zcl_mem_pressure_dump_json(&mp, &out));
    json_free(&out);
    return failures;
}

static int mp_run_case(const char *name, int (*run)(void))
{
    TEST(name) {
        int failures = run();
        if (failures) return failures;
        PASS();
    }
    return 0;
}

int test_memory_pressure(void)
{
    return mp_run_case("memory pressure policy", mp_test_policy) +
        mp_run_case("memory pressure levels", mp_test_levels) +
        mp_run_case("memory pressure clock", mp_test_clock) +
        mp_run_case("memory pressure registry", mp_test_registry) +
        mp_run_case("memory pressure saturation", mp_test_saturation) +
        mp_run_case("memory pressure invalid hooks", mp_test_invalid_hooks) +
        mp_run_case("memory pressure null inputs", mp_test_null) +
        mp_run_case("memory pressure hook count", mp_test_hook_count) +
        mp_run_case("memory pressure reset peak", mp_test_reset_peak) +
        mp_run_case("memory pressure level names", mp_test_names) +
        mp_run_case("memory pressure JSON", mp_test_json) +
        mp_run_case("memory pressure JSON refusal", mp_test_json_refusal);
}
