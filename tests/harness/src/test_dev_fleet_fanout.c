/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Focused tests for tools/dev/fleet_fanout_plan.{h,c} and
 *          dev.fleet.fanout (LPT balancing, public-node protection,
 *          fail-closed filtering, local fallback, TSV parsing, live handler). */

#include "test/test_core.h"

#include "command/native_command.h"
#include "command/native_dev_fleet_job.h"
#include "config/command_catalog.h"
#include "dev/fleet_fanout_plan.h"
#include "json/json.h"
#include "kernel/command_registry.h"

#include <stdio.h>
#include <string.h>

struct ff_test_call {
    struct json_value input;
    struct zcl_command_request request;
    struct zcl_command_reply reply;
};

static bool ff_test_begin(struct ff_test_call *c, const char *input_json)
{
    json_init(&c->input);
    memset(&c->request, 0, sizeof(c->request));
    zcl_command_reply_init(&c->reply, "zcl.fleet_fanout.v1");
    if (!json_read(&c->input, input_json, strlen(input_json)))
        return false;
    c->request.input = &c->input;
    c->request.spec = zcl_command_registry_find(zcl_command_catalog(),
                                                "dev.fleet.fanout", NULL);
    c->request.invoked_name = "dev.fleet.fanout";
    return true;
}

static void ff_test_end(struct ff_test_call *c)
{
    zcl_command_reply_free(&c->reply);
    json_free(&c->input);
}

static struct fleet_fanout_machine ff_make_machine(
    const char *id, const char *arch, uint32_t cores, uint32_t spare_pct,
    uint64_t ram_mb, bool c23, bool ai, bool is_local)
{
    struct fleet_fanout_machine m;
    memset(&m, 0, sizeof(m));
    (void)snprintf(m.id, sizeof(m.id), "%s", id);
    (void)snprintf(m.arch, sizeof(m.arch), "%s", arch);
    m.cpu_cores = cores;
    m.spare_pct = spare_pct;
    m.ram_free_mb = ram_mb;
    m.has_c23 = c23;
    m.has_ai = ai;
    m.paused = false;
    m.healthy = true;
    m.is_local = is_local;
    m.max_concurrent_jobs = 4;
    return m;
}

static struct fleet_fanout_task ff_make_task(const char *name, uint64_t ms,
                                             const char *arch, uint64_t ram,
                                             bool c23, bool ai)
{
    struct fleet_fanout_task t;
    memset(&t, 0, sizeof(t));
    (void)snprintf(t.name, sizeof(t.name), "%s", name);
    t.weight_ms = ms;
    (void)snprintf(t.required_arch, sizeof(t.required_arch), "%s", arch);
    t.min_ram_mb = ram;
    t.requires_c23 = c23;
    t.requires_ai = ai;
    return t;
}

static const char *ff_find_skip_reason(const struct fleet_fanout_plan *plan,
                                       const char *id)
{
    for (size_t i = 0; i < plan->skipped_machines; i++) {
        if (strcmp(plan->skipped[i].id, id) == 0)
            return plan->skipped[i].reason;
    }
    return NULL;
}

static int test_lpt_heterogeneous_pool(void)
{
    int failures = 0;
    TEST("fanout LPT: 3-host heterogeneous pool (r2 32c, r1 32c, r5 24c) >2x speedup") {
        struct fleet_fanout_machine pool[3];
        pool[0] = ff_make_machine("r2", "linux-x86_64", 32, 80, 32768, true, false, true);
        pool[1] = ff_make_machine("r1", "linux-x86_64", 32, 80, 32768, true, false, false);
        pool[2] = ff_make_machine("r5", "linux-x86_64", 24, 80, 16384, true, false, false);

        struct fleet_fanout_task tasks[9];
        const uint64_t weights[9] = {
            30000, 26000, 22000, 18000, 16000, 14000, 12000, 10000, 8000
        };
        for (size_t i = 0; i < 9; i++) {
            char name[32];
            (void)snprintf(name, sizeof(name), "test_slice_%zu", i);
            tasks[i] = ff_make_task(name, weights[i], "linux-x86_64", 4096, true, false);
        }

        struct fleet_fanout_plan plan1, plan2;
        ASSERT(fleet_fanout_plan_build(pool, 3, tasks, 9, 20, &plan1));
        ASSERT(fleet_fanout_plan_build(pool, 3, tasks, 9, 20, &plan2));
        ASSERT(memcmp(&plan1, &plan2, sizeof(plan1)) == 0);
        ASSERT_EQ(plan1.eligible_machines, 3);
        ASSERT_EQ(plan1.skipped_machines, 0);
        ASSERT_EQ(plan1.assignment_count, 9);
        ASSERT(!plan1.fell_back_to_local);
        ASSERT_EQ(plan1.local_only_ms, 156000);
        ASSERT(plan1.predicted_makespan_ms < 70000);
        ASSERT(plan1.predicted_speedup_pct >= 220);
        ASSERT(plan1.machine_task_count[0] >= 2);
        ASSERT(plan1.machine_task_count[1] >= 2);
        ASSERT(plan1.machine_task_count[2] >= 2);
        /* Largest task must be scheduled first by LPT. */
        ASSERT_EQ(plan1.assignments[0].task_index, 0);
        PASS();
    }
_test_next:;
    return failures;
}

static int test_filtering_and_fallback(void)
{
    int failures = 0;
    TEST("fanout filter: all 7 fail-closed skip reasons and local fallback") {
        struct fleet_fanout_machine pool[8];
        pool[0] = ff_make_machine("r2-local", "linux-x86_64", 32, 75, 32768, true, true, true);
        pool[1] = ff_make_machine("m-paused", "linux-x86_64", 32, 80, 32768, true, true, false);
        pool[1].paused = true;
        pool[2] = ff_make_machine("m-unhealthy", "linux-x86_64", 32, 80, 32768, true, true, false);
        pool[2].healthy = false;
        pool[3] = ff_make_machine("m-public-busy", "linux-x86_64", 32, 15, 32768, true, true, false);
        pool[4] = ff_make_machine("m-arm64", "linux-aarch64", 32, 80, 32768, true, true, false);
        pool[5] = ff_make_machine("m-lowram", "linux-x86_64", 32, 80, 2048, true, true, false);
        pool[6] = ff_make_machine("m-noc23", "linux-x86_64", 32, 80, 32768, false, true, false);
        pool[7] = ff_make_machine("m-noai", "linux-x86_64", 32, 80, 32768, true, false, false);

        struct fleet_fanout_task tasks[2];
        tasks[0] = ff_make_task("task_alpha", 15000, "linux-x86_64", 8192, true, true);
        tasks[1] = ff_make_task("task_beta", 10000, "linux-x86_64", 8192, true, true);

        struct fleet_fanout_plan plan;
        ASSERT(fleet_fanout_plan_build(pool, 8, tasks, 2, 20, &plan));
        ASSERT_EQ(plan.eligible_machines, 1);
        ASSERT_EQ(plan.skipped_machines, 7);
        ASSERT_STR_EQ(ff_find_skip_reason(&plan, "m-paused"), "paused");
        ASSERT_STR_EQ(ff_find_skip_reason(&plan, "m-unhealthy"), "unhealthy");
        ASSERT_STR_EQ(ff_find_skip_reason(&plan, "m-public-busy"), "no_spare_capacity");
        ASSERT_STR_EQ(ff_find_skip_reason(&plan, "m-arm64"), "arch_mismatch");
        ASSERT_STR_EQ(ff_find_skip_reason(&plan, "m-lowram"), "insufficient_ram");
        ASSERT_STR_EQ(ff_find_skip_reason(&plan, "m-noc23"), "missing_c23");
        ASSERT_STR_EQ(ff_find_skip_reason(&plan, "m-noai"), "missing_ai");
        ASSERT(plan.fell_back_to_local);
        ASSERT_EQ(plan.assignment_count, 2);
        ASSERT_EQ(plan.assignments[0].machine_index, 0);
        ASSERT_EQ(plan.assignments[1].machine_index, 0);
        ASSERT_EQ(plan.predicted_makespan_ms, 25000);
        ASSERT_EQ(plan.predicted_speedup_pct, 100);
        PASS();
    }

    TEST("fanout fallback: single task with equal remote stays local") {
        struct fleet_fanout_machine pool[2];
        pool[0] = ff_make_machine("r2", "linux-x86_64", 32, 80, 32768, true, false, true);
        pool[1] = ff_make_machine("r1", "linux-x86_64", 32, 80, 32768, true, false, false);
        struct fleet_fanout_task task = ff_make_task("test_one", 12000, "", 0, true, false);
        struct fleet_fanout_plan plan;
        ASSERT(fleet_fanout_plan_build(pool, 2, &task, 1, 20, &plan));
        ASSERT(plan.fell_back_to_local);
        ASSERT_EQ(plan.assignment_count, 1);
        ASSERT_EQ(plan.assignments[0].machine_index, 0);
        ASSERT_EQ(plan.predicted_speedup_pct, 100);
        PASS();
    }
_test_next:;
    return failures;
}

static int test_weights_tsv_parser(void)
{
    int failures = 0;
    TEST("fanout weights: parse comments, malformed, over-range, duplicates, CRLF") {
        static const char tsv[] =
            "# comment line\n"
            "\n"
            "not_a_tab_row\n"
            "test_rpc\t22\r\n"
            "bad name\t10\n"
            "test_neg\t-5\n"
            "test_huge\t999999\n"
            "test_models\t100\n"
            "test_models\t173\n"
            "test_empty_val\t\n";
        struct fleet_fanout_weight_entry rows[16];
        size_t n = fleet_fanout_parse_weights_buf(tsv, strlen(tsv), rows, 16);
        ASSERT_EQ(n, 2);
        ASSERT_STR_EQ(rows[0].name, "test_rpc");
        ASSERT_EQ(rows[0].weight_ms, 22000);
        ASSERT_STR_EQ(rows[1].name, "test_models");
        ASSERT_EQ(rows[1].weight_ms, 173000);

        struct fleet_fanout_task tasks[3];
        tasks[0] = ff_make_task("rpc", 0, "", 0, true, false);
        tasks[1] = ff_make_task("test_models", 0, "", 0, true, false);
        tasks[2] = ff_make_task("test_custom", 7000, "", 0, true, false);
        size_t applied = fleet_fanout_apply_weights(tasks, 3, rows, n, false);
        ASSERT_EQ(applied, 2);
        ASSERT_EQ(tasks[0].weight_ms, 22000);
        ASSERT_EQ(tasks[1].weight_ms, 173000);
        ASSERT_EQ(tasks[2].weight_ms, 7000);
        PASS();
    }
_test_next:;
    return failures;
}

static unsigned ff_mock_calls;
static bool ff_mock_fail_second;

static int ff_mock_transport(const char *const argv[], char *out, size_t cap,
                             int timeout_ms, bool *timed_out)
{
    (void)timeout_ms;
    *timed_out = false;
    ff_mock_calls++;
    const char *op = NULL;
    for (size_t i = 0; argv[i]; i++) {
        if (strncmp(argv[i], "--operation=", 12) == 0)
            op = argv[i] + 12;
    }
    if (op && strcmp(op, "start") == 0) {
        (void)snprintf(
            out, cap,
            "{\"schema\":\"zcl.result.v1\",\"command\":\"dev.fleet.job\","
            "\"ok\":true,\"data\":{\"state\":\"started\",\"job_id\":\"job%u\","
            "\"preflight_head\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}",
            ff_mock_calls);
        return 0;
    }
    bool fail = ff_mock_fail_second && ff_mock_calls == 4;
    const char *state = fail ? "failed" : "passed";
    int rc = fail ? 2 : 0;
    (void)snprintf(
        out, cap,
        "{\"schema\":\"zcl.result.v1\",\"command\":\"dev.fleet.job\","
        "\"ok\":true,\"data\":{\"state\":\"%s\",\"job_id\":\"job%u\","
        "\"exit_code\":%d}}",
        state, ff_mock_calls > 2 ? ff_mock_calls - 2 : 1, rc);
    return 0;
}

static int test_live_command_handler(void)
{
    int failures = 0;
    static const char pool_json[] =
        "[{\"id\":\"r2\",\"arch\":\"linux-x86_64\",\"cpu_cores\":32,\"spare_pct\":80,"
        "\"ram_free_mb\":32768,\"has_c23\":true,\"has_ai\":false,\"healthy\":true,"
        "\"is_local\":true,\"max_concurrent_jobs\":4},"
        "{\"id\":\"r1\",\"arch\":\"linux-x86_64\",\"cpu_cores\":32,\"spare_pct\":80,"
        "\"ram_free_mb\":32768,\"has_c23\":true,\"has_ai\":false,\"healthy\":true,"
        "\"is_local\":false,\"max_concurrent_jobs\":4,\"peer_binary\":\"/opt/z23-dev\"},"
        "{\"id\":\"r5\",\"arch\":\"linux-x86_64\",\"cpu_cores\":24,\"spare_pct\":80,"
        "\"ram_free_mb\":16384,\"has_c23\":true,\"has_ai\":false,\"healthy\":true,"
        "\"is_local\":false,\"max_concurrent_jobs\":4,\"peer_binary\":\"/opt/z23-dev\"},"
        "{\"id\":\"pub1\",\"arch\":\"linux-x86_64\",\"cpu_cores\":16,\"spare_pct\":10,"
        "\"ram_free_mb\":16384,\"has_c23\":true,\"has_ai\":false,\"healthy\":true,"
        "\"is_local\":false,\"max_concurrent_jobs\":4}]";

    TEST("dev.fleet.fanout handler: dry_run=true with machines_json returns zcl.fleet_fanout.v1") {
        struct ff_test_call c;
        char in[2048];
        ASSERT(snprintf(
            in, sizeof(in),
            "{\"kind\":\"test\",\"tasks\":\"test_models,test_rpc,test_sqlite,"
            "test_fleet_board,test_mining,test_api\","
            "\"dry_run\":true,\"min_spare_pct\":20,\"machines_json\":%s}",
            pool_json) > 0);
        ASSERT(ff_test_begin(&c, in));
        zcl_native_handle_dev_fleet_fanout(&c.request, &c.reply);
        ASSERT_EQ(c.reply.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(c.reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "schema")),
                      "zcl.fleet_fanout.v1");
        ASSERT_EQ(json_get_int(json_get(&c.reply.data, "eligible_machines")), 3);
        ASSERT_EQ(json_get_int(json_get(&c.reply.data, "skipped_machines")), 1);
        ASSERT_EQ(json_get_int(json_get(&c.reply.data, "task_count")), 6);
        ASSERT(json_get_int(json_get(&c.reply.data, "predicted_speedup_pct")) >= 180);
        ASSERT(json_size(json_get(&c.reply.data, "assignments")) == 6);
        ASSERT(json_size(json_get(&c.reply.data, "skipped")) == 1);
        ASSERT(json_get_str(json_get(&c.reply.data, "screen_summary"))[0] != '\0');
        ff_test_end(&c);

        /* Also verify CLI string machines_json passes registry input schema. */
        struct ff_test_call cs;
        char why[256] = {0};
        ASSERT(ff_test_begin(
            &cs,
            "{\"kind\":\"test\",\"tasks\":\"test_rpc,test_sqlite\","
            "\"dry_run\":true,\"min_spare_pct\":20,"
            "\"machines_json\":\"[{\\\"id\\\":\\\"r2\\\",\\\"cpu_cores\\\":32,"
            "\\\"spare_pct\\\":80,\\\"healthy\\\":true,\\\"is_local\\\":true},"
            "{\\\"id\\\":\\\"r1\\\",\\\"cpu_cores\\\":32,\\\"spare_pct\\\":80,"
            "\\\"healthy\\\":true,\\\"is_local\\\":false}]\"}"));
        ASSERT(zcl_command_registry_input_validate(cs.request.spec, &cs.input,
                                                   why, sizeof(why)));
        zcl_native_handle_dev_fleet_fanout(&cs.request, &cs.reply);
        ASSERT_EQ(cs.reply.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(json_get_int(json_get(&cs.reply.data, "eligible_machines")), 2);
        ASSERT(!json_get_bool(json_get(&cs.reply.data, "fell_back_to_local")));
        ff_test_end(&cs);
        PASS();
    }

    TEST("dev.fleet.fanout handler: refuses empty tasks and invalid kind") {
        struct ff_test_call c1, c2;
        ASSERT(ff_test_begin(&c1, "{\"kind\":\"test\",\"tasks\":\"\",\"dry_run\":true}"));
        zcl_native_handle_dev_fleet_fanout(&c1.request, &c1.reply);
        ASSERT(c1.reply.status != ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(c1.reply.error.code, "INVALID_TASKS");
        ff_test_end(&c1);

        ASSERT(ff_test_begin(&c2, "{\"kind\":\"quantum\",\"tasks\":\"test_rpc\",\"dry_run\":true}"));
        zcl_native_handle_dev_fleet_fanout(&c2.request, &c2.reply);
        ASSERT(c2.reply.status != ZCL_COMMAND_STATUS_PASSED);
        ASSERT_STR_EQ(c2.reply.error.code, "INVALID_KIND");
        ff_test_end(&c2);
        PASS();
    }

    TEST("dev.fleet.fanout handler: dry_run=false fail-closes on failing remote slice") {
        ff_mock_calls = 0;
        ff_mock_fail_second = true;
        zcl_fleet_job_set_test_transport(ff_mock_transport);
        struct ff_test_call c;
        ASSERT(ff_test_begin(
            &c,
            "{\"kind\":\"build\",\"tasks\":\"build,lint\",\"dry_run\":false,"
            "\"cwd\":\"/work/tree\","
            "\"expected_head\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
            "\"machines_json\":"
            "[{\"id\":\"r1\",\"cpu_cores\":32,\"spare_pct\":80,\"healthy\":true,"
            "\"has_c23\":true,\"is_local\":false,\"peer_binary\":\"/opt/z23-dev\"},"
            "{\"id\":\"r5\",\"cpu_cores\":32,\"spare_pct\":80,\"healthy\":true,"
            "\"has_c23\":true,\"is_local\":false,\"peer_binary\":\"/opt/z23-dev\"}]}"));
        zcl_native_handle_dev_fleet_fanout(&c.request, &c.reply);
        zcl_fleet_job_set_test_transport(NULL);
        ASSERT_EQ(c.reply.status, ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(c.reply.error.code, "FANOUT_SLICE_FAILED");
        ASSERT_EQ(json_get_int(json_get(&c.reply.data, "failed_exit_code")), 2);
        ASSERT(json_size(json_get(&c.reply.data, "results")) == 2);
        ff_test_end(&c);
        PASS();
    }

    TEST("dev.fleet.fanout pool: parses live mesh_machines pairing_state/observation_state rows") {
        struct ff_test_call c;
        ASSERT(ff_test_begin(
            &c,
            "{\"kind\":\"test\",\"tasks\":\"a,b,c\",\"dry_run\":true,"
            "\"machines_json\":["
            "{\"pairing_id\":\"0cdbe124cd899955d6d96e0db34b3a2de997f04d78e814f3796e978e6fcbaac5\","
            "\"pairing_state\":\"active\",\"observation_state\":\"fresh\","
            "\"live_reachability\":\"online\","
            "\"compute\":{\"arch\":\"linux-x86_64\",\"cpu_cores\":24,"
            "\"spare_cores_centi\":2132,\"ram_avail_mib\":72507,\"c23_ready\":true}},"
            "{\"pairing_id\":\"deae92c72158c81d34fc220c1dc118ef8f3da2c35ca4e02cb5eaf5fc3c35cf62\","
            "\"pairing_state\":\"expired\",\"observation_state\":\"stale\","
            "\"compute\":{\"arch\":\"linux-x86_64\",\"cpu_cores\":32,"
            "\"spare_cores_centi\":2000,\"ram_avail_mib\":64000,\"c23_ready\":true}}]}"));
        zcl_native_handle_dev_fleet_fanout(&c.request, &c.reply);
        ASSERT_EQ(c.reply.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(json_get_int(json_get(&c.reply.data, "eligible_machines")), 1);
        ASSERT_EQ(json_get_int(json_get(&c.reply.data, "skipped_machines")), 1);
        ff_test_end(&c);
        PASS();
    }
_test_next:;
    return failures;
}

int test_dev_fleet_fanout(void);
int test_dev_fleet_fanout(void)
{
    int failures = 0;
    failures += test_lpt_heterogeneous_pool();
    failures += test_filtering_and_fallback();
    failures += test_weights_tsv_parser();
    failures += test_live_command_handler();
    if (!failures)
        printf("test_dev_fleet_fanout: all passed\n");
    else
        printf("test_dev_fleet_fanout: %d FAILED\n", failures);
    return failures;
}
