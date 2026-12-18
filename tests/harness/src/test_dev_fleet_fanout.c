/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Focused tests for tools/dev/fleet_fanout_plan.{h,c} and
 *          dev.fleet.fanout (LPT balancing, public-node protection,
 *          fail-closed filtering, local fallback, TSV parsing, live handler). */

#include "test/test_core.h"

#include "base/safe_alloc.h"
#include "command/native_command.h"
#include "command/native_dev_fleet_fanout_internal.h"
#include "command/native_dev_fleet_job.h"
#include "command/native_host_compute_policy.h"
#include "config/boot_mesh_status_compute.h"
#include "config/command_catalog.h"
#include "config/mesh_distcc.h"
#include "controllers/rpc_client.h"
#include "dev/fleet_fanout_plan.h"
#include "json/json.h"
#include "kernel/command_registry.h"
#include "platform/time_compat.h"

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
    int id_len = snprintf(m.id, sizeof(m.id), "%s", id);
    int arch_len = snprintf(m.arch, sizeof(m.arch), "%s", arch);
    if (id_len < 0 || (size_t)id_len >= sizeof(m.id) ||
        arch_len < 0 || (size_t)arch_len >= sizeof(m.arch))
        return (struct fleet_fanout_machine){0};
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
    int name_len = snprintf(t.name, sizeof(t.name), "%s", name);
    int arch_len = snprintf(t.required_arch, sizeof(t.required_arch), "%s", arch);
    if (name_len < 0 || (size_t)name_len >= sizeof(t.name) ||
        arch_len < 0 || (size_t)arch_len >= sizeof(t.required_arch))
        return (struct fleet_fanout_task){0};
    t.weight_ms = ms;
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

static int case_lpt_heterogeneous_pool(void)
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
            int n = snprintf(name, sizeof(name), "test_slice_%zu", i);
            ASSERT(n > 0 && (size_t)n < sizeof(name));
            tasks[i] = ff_make_task(name, weights[i], "linux-x86_64", 4096, true, false);
        }

        struct fleet_fanout_plan plan1, plan2;
        ASSERT(fleet_fanout_plan_build(pool, 3, tasks, 9, 20, &plan1));
        ASSERT(fleet_fanout_plan_build(pool, 3, tasks, 9, 20, &plan2));
        ASSERT(memcmp(&plan1, &plan2, sizeof(plan1)) == 0);
        ASSERT_EQ(plan1.eligible_machines, 3);
        ASSERT_EQ(plan1.skipped_machines, 0);
        ASSERT_EQ(plan1.assignment_count, 9);
        ASSERT_EQ(plan1.unassigned_count, 0);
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

static int case_filtering_and_fallback(void)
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

static int case_fallback_compatibility(void)
{
    int failures = 0;
    TEST("fanout fallback: each requirement is checked with or without an eligible remote") {
        struct fleet_fanout_machine pool[] = {
            ff_make_machine("local", "linux-x86_64", 8, 80, 8192, false, false, true),
            ff_make_machine("peer", "linux-x86_64", 8, 80, 8192, false, false, false),
        };
        const struct fleet_fanout_task tasks[] = {
            ff_make_task("compatible", 1000, "linux-x86_64", 8192, false, false),
            ff_make_task("arch", 5000, "linux-aarch64", 0, false, false),
            ff_make_task("ram", 4000, "", 16384, false, false),
            ff_make_task("c23", 3000, "", 0, true, false),
            ff_make_task("ai", 2000, "", 0, false, true),
        };
        for (size_t count = 1; count <= 2; count++) {
            struct fleet_fanout_plan plan;
            ASSERT(fleet_fanout_plan_build(pool, count, tasks, 5, 20, &plan));
            ASSERT_EQ(plan.eligible_machines, count);
            ASSERT(plan.fell_back_to_local);
            ASSERT_EQ(plan.assignment_count, 1);
            ASSERT_EQ(plan.unassigned_count, 4);
            ASSERT_EQ(plan.assignments[0].task_index, 0);
            ASSERT_EQ(plan.assignments[0].machine_index, 0);
            ASSERT_EQ(plan.predicted_makespan_ms, 1000);
        }
        PASS();
    }
_test_next:;
    return failures;
}

static int case_unassigned_tasks(void)
{
    int failures = 0;
    TEST("fanout accounting: slow remote-only work survives and incompatible work is counted") {
        struct fleet_fanout_machine pool[] = {
            ff_make_machine("local", "linux-x86_64", 32, 80, 8192, true, false, true),
            ff_make_machine("peer", "linux-aarch64", 1, 80, 8192, true, false, false),
        };
        const struct fleet_fanout_task tasks[] = {
            ff_make_task("local", 1000, "linux-x86_64", 0, true, false),
            ff_make_task("remote", 1000, "linux-aarch64", 0, true, false),
            ff_make_task("incompatible", 1000, "", 0, true, true),
        };
        struct fleet_fanout_plan plan;
        ASSERT(fleet_fanout_plan_build(pool, 2, tasks, 3, 20, &plan));
        ASSERT(!plan.fell_back_to_local);
        ASSERT_EQ(plan.assignment_count, 2);
        ASSERT_EQ(plan.unassigned_count, 1);
        ASSERT_EQ(plan.machine_task_count[0], 1);
        ASSERT_EQ(plan.machine_task_count[1], 1);

        ASSERT(fleet_fanout_plan_build(pool, 2, &tasks[2], 1, 20, &plan));
        ASSERT_EQ(plan.assignment_count, 0);
        ASSERT_EQ(plan.unassigned_count, 1);
        ASSERT(fleet_fanout_plan_build(NULL, 0, tasks, 3, 20, &plan));
        ASSERT_EQ(plan.assignment_count, 0);
        ASSERT_EQ(plan.unassigned_count, 3);
        PASS();
    }
_test_next:;
    return failures;
}

static int case_machine_job_limits(void)
{
    int failures = 0;
    TEST("fanout capacity: a one-job host spills the second task or leaves it unassigned") {
        struct fleet_fanout_machine pool[] = {
            ff_make_machine("fast", "linux-x86_64", 32, 80, 8192, true, false, false),
            ff_make_machine("slow", "linux-x86_64", 4, 80, 8192, true, false, false),
        };
        const struct fleet_fanout_task tasks[] = {
            ff_make_task("first", 2000, "", 0, true, false),
            ff_make_task("second", 1000, "", 0, true, false),
        };
        struct fleet_fanout_plan plan;
        pool[0].max_concurrent_jobs = 1;

        ASSERT(fleet_fanout_plan_build(pool, 1, tasks, 2, 20, &plan));
        ASSERT_EQ(plan.machine_task_count[0], 1);
        ASSERT_EQ(plan.unassigned_count, 1);
        ASSERT_EQ(plan.assignments[0].task_index, 0);

        pool[0].is_local = true;
        ASSERT(fleet_fanout_plan_build(pool, 1, tasks, 2, 20, &plan));
        ASSERT(plan.fell_back_to_local);
        ASSERT_EQ(plan.machine_task_count[0], 1);
        ASSERT_EQ(plan.unassigned_count, 1);

        ASSERT(fleet_fanout_plan_build(pool, 2, tasks, 2, 20, &plan));
        ASSERT(!plan.fell_back_to_local);
        ASSERT_EQ(plan.machine_task_count[0], 1);
        ASSERT_EQ(plan.machine_task_count[1], 1);
        ASSERT_EQ(plan.unassigned_count, 0);
        ASSERT_EQ(plan.assignments[1].machine_index, 1);
        PASS();
    }
_test_next:;
    return failures;
}

static int case_aggregate_ram(void)
{
    int failures = 0;
    TEST("fanout capacity: concurrent tasks share each host's RAM budget") {
        struct fleet_fanout_machine pool[] = {
            ff_make_machine("fast", "windows-x86_64", 32, 80, 1024, true, false, false),
            ff_make_machine("slow", "windows-x86_64", 4, 80, 1024, true, false, false),
        };
        const struct fleet_fanout_task tasks[] = {
            ff_make_task("first", 2000, "", 1024, true, false),
            ff_make_task("second", 1000, "", 1024, true, false),
        };
        struct fleet_fanout_plan plan;

        ASSERT(pool[0].max_concurrent_jobs >= 2);
        ASSERT(fleet_fanout_plan_build(pool, 1, tasks, 2, 20, &plan));
        ASSERT_EQ(plan.machine_task_count[0], 1);
        ASSERT_EQ(plan.unassigned_count, 1);
        ASSERT_EQ(plan.assignments[0].task_index, 0);

        pool[0].is_local = true;
        ASSERT(fleet_fanout_plan_build(pool, 1, tasks, 2, 20, &plan));
        ASSERT(plan.fell_back_to_local);
        ASSERT_EQ(plan.machine_task_count[0], 1);
        ASSERT_EQ(plan.unassigned_count, 1);

        ASSERT(fleet_fanout_plan_build(pool, 2, tasks, 2, 20, &plan));
        ASSERT(!plan.fell_back_to_local);
        ASSERT_EQ(plan.machine_task_count[0], 1);
        ASSERT_EQ(plan.machine_task_count[1], 1);
        ASSERT_EQ(plan.unassigned_count, 0);
        PASS();
    }
_test_next:;
    return failures;
}

static int case_ram_retry(void)
{
    int failures = 0;
    TEST("fanout capacity: a whole-host job needs several earlier jobs moved") {
        struct fleet_fanout_machine pool[] = {
            ff_make_machine("a", "x86_64", 8, 80, 8192, true, false, false),
            ff_make_machine("b", "x86_64", 8, 80, 8192, true, false, false),
        };
        struct fleet_fanout_task tasks[] = {
            ff_make_task("large", 5000, "", 8192, true, false),
            ff_make_task("one", 15000, "", 2048, true, false),
            ff_make_task("two", 15000, "", 2048, true, false),
            ff_make_task("three", 15000, "", 2048, true, false),
            ff_make_task("four", 15000, "", 2048, true, false),
        };
        for (size_t m = 0; m < 2; m++) {
            pool[m].queue_delay_ms = 400;
            pool[m].missing_input_transfer_ms = 40;
            pool[m].result_transfer_ms = 60;
        }
        struct fleet_fanout_plan plan;
        ASSERT(fleet_fanout_plan_build(pool, 2, tasks, 5, 20, &plan));
        ASSERT_EQ(plan.assignment_count, 5);
        ASSERT_EQ(plan.unassigned_count, 0);
        ASSERT_EQ(plan.assignments[4].task_index, 0);
        ASSERT_EQ(plan.assignments[4].predicted_finish_ms, 5500);
        for (size_t i = 0; i < 4; i++) {
            ASSERT_EQ(plan.assignments[i].task_index, i + 1);
            ASSERT(plan.assignments[i].machine_index != plan.assignments[4].machine_index);
            ASSERT_EQ(plan.assignments[i].predicted_finish_ms, 400 + (i + 1) * 15100);
        }
        ASSERT_EQ(plan.predicted_makespan_ms, 60800);

        /* Pin one small job per host. A RAM-first retry cannot finish and
         * must leave the original four-job partial assignment intact. */
        memcpy(pool[0].os, "linux", sizeof("linux"));
        memcpy(pool[1].os, "windows", sizeof("windows"));
        memcpy(tasks[1].required_os, "linux", sizeof("linux"));
        memcpy(tasks[2].required_os, "windows", sizeof("windows"));
        ASSERT(fleet_fanout_plan_build(pool, 2, tasks, 5, 20, &plan));
        ASSERT_EQ(plan.assignment_count, 4);
        ASSERT_EQ(plan.unassigned_count, 1);
        for (size_t i = 0; i < 4; i++) {
            ASSERT_EQ(plan.assignments[i].task_index, i + 1);
            ASSERT_EQ(plan.assignments[i].machine_index, i % 2);
            ASSERT_EQ(plan.assignments[i].predicted_finish_ms, 400 + (i / 2 + 1) * 15100);
        }
        ASSERT_EQ(plan.predicted_makespan_ms, 30600);
        PASS();
    }
_test_next:;
    return failures;
}

static int case_constrained_task_first(void)
{
    int failures = 0;
    TEST("fanout capacity: a short high-RAM task gets the only compatible slot") {
        struct fleet_fanout_machine pool[] = {
            ff_make_machine("high-ram", "linux-x86_64", 32, 80, 32768, true, false, false),
            ff_make_machine("low-ram", "linux-x86_64", 4, 80, 8192, true, false, false),
        };
        const struct fleet_fanout_task tasks[] = {
            ff_make_task("long", 2000, "", 4096, true, false),
            ff_make_task("short", 1000, "", 16384, true, false),
        };
        struct fleet_fanout_plan plan;
        pool[0].max_concurrent_jobs = 1;

        ASSERT(fleet_fanout_plan_build(pool, 2, tasks, 2, 20, &plan));
        ASSERT_EQ(plan.assignment_count, 2);
        ASSERT_EQ(plan.unassigned_count, 0);
        ASSERT_EQ(plan.assignments[0].task_index, 1);
        ASSERT_EQ(plan.assignments[0].machine_index, 0);
        ASSERT_EQ(plan.assignments[1].task_index, 0);
        ASSERT_EQ(plan.assignments[1].machine_index, 1);
        PASS();
    }
_test_next:;
    return failures;
}

static int case_augmenting_path_assignment(void)
{
    int failures = 0;
    TEST("fanout capacity: moving one task opens a slot for another") {
        struct fleet_fanout_machine pool[] = {
            ff_make_machine("M1", "linux-x86_64", 32, 80, 8192, true, true, false),
            ff_make_machine("M2", "linux-x86_64", 8, 80, 8192, true, false, false),
            ff_make_machine("M3", "linux-aarch64", 16, 80, 8192, true, true, false),
        };
        struct fleet_fanout_task tasks[] = {
            ff_make_task("A", 4000, "linux-x86_64", 0, true, false),
            ff_make_task("B", 3000, "", 0, true, true),
            ff_make_task("C", 1000, "", 0, true, true),
        };
        for (size_t m = 0; m < 3; m++)
            pool[m].max_concurrent_jobs = 1;

        struct fleet_fanout_plan plan;
        ASSERT(fleet_fanout_plan_build(pool, 3, tasks, 3, 20, &plan));
        ASSERT_EQ(plan.assignment_count, 3);
        ASSERT_EQ(plan.unassigned_count, 0);
        for (size_t m = 0; m < 3; m++)
            ASSERT_EQ(plan.machine_task_count[m], 1);
        ASSERT_EQ(plan.assignments[0].task_index, 0);
        ASSERT_EQ(plan.assignments[0].machine_index, 1);
        ASSERT_EQ(plan.assignments[0].predicted_finish_ms, 16000);
        ASSERT_EQ(plan.machine_load_ms[0], 1000);
        ASSERT_EQ(plan.machine_load_ms[1], 16000);
        ASSERT_EQ(plan.machine_load_ms[2], 6000);
        ASSERT_EQ(plan.predicted_makespan_ms, 16000);

        for (size_t m = 0; m < 3; m++) {
            pool[m].max_concurrent_jobs = 2;
            pool[m].ram_free_mb = 1024;
            tasks[m].min_ram_mb = 1024;
        }
        ASSERT(fleet_fanout_plan_build(pool, 3, tasks, 3, 20, &plan));
        ASSERT_EQ(plan.assignment_count, 3);
        ASSERT_EQ(plan.unassigned_count, 0);
        for (size_t m = 0; m < 3; m++)
            ASSERT_EQ(plan.machine_task_count[m], 1);
        ASSERT_EQ(plan.assignments[0].machine_index, 1);
        PASS();
    }
_test_next:;
    return failures;
}

static int case_balance_after_augmentation(void)
{
    int failures = 0;
    TEST("fanout: trade a costly displaced job for a shorter compatible job") {
        struct fleet_fanout_machine pool[] = {
            {.id = "wide", .os = "linux", .cpu_cores = 32, .spare_pct = 100,
             .ram_free_mb = 8192, .disk_free_mb = 4096, .has_c23 = true,
             .healthy = true, .max_concurrent_jobs = 2},
            {.id = "small", .os = "linux", .cpu_cores = 4, .spare_pct = 100,
             .ram_free_mb = 4096, .disk_free_mb = 512, .has_c23 = true,
             .healthy = true, .max_concurrent_jobs = 1},
            {.id = "win", .os = "windows", .cpu_cores = 16, .spare_pct = 100,
             .ram_free_mb = 4096, .disk_free_mb = 4096, .has_c23 = true,
             .healthy = true, .max_concurrent_jobs = 1},
        };
        const struct fleet_fanout_task tasks[] = {
            {.name = "long", .weight_ms = 380000, .required_os = "linux",
             .requires_c23 = true, .min_ram_mb = 4096},
            {.name = "short", .weight_ms = 143000, .required_os = "linux",
             .requires_c23 = true, .min_ram_mb = 1024},
            {.name = "data", .weight_ms = 140000, .min_disk_free_mb = 1024,
             .requires_c23 = true, .min_ram_mb = 1024},
            {.name = "index", .weight_ms = 135000, .min_disk_free_mb = 1024,
             .requires_c23 = true, .min_ram_mb = 4096},
        };
        struct fleet_fanout_plan plan;
        ASSERT(fleet_fanout_plan_build(pool, 3, tasks, 4, 20, &plan));
        ASSERT_EQ(plan.assignment_count, 4);
        ASSERT_EQ(plan.unassigned_count, 0);
        ASSERT_EQ(plan.assignments[0].machine_index, 0);
        ASSERT_EQ(plan.assignments[1].machine_index, 1);
        ASSERT_EQ(plan.assignments[2].machine_index, 2);
        ASSERT_EQ(plan.assignments[3].machine_index, 0);
        ASSERT_EQ(plan.predicted_makespan_ms, 1144000);
        ASSERT_EQ(plan.assignments[3].predicted_finish_ms, 515000);

        pool[0].queue_delay_ms = 300;
        pool[0].missing_input_transfer_ms = 100;
        pool[0].result_transfer_ms = 50;
        ASSERT(fleet_fanout_plan_build(pool, 3, tasks, 4, 20, &plan));
        ASSERT_EQ(plan.assignments[0].predicted_finish_ms, 380450);
        ASSERT_EQ(plan.machine_load_ms[0], 515600);

        /* Each job alone fits, but long and index cannot share this host. */
        pool[0].ram_free_mb = 5120;
        ASSERT(fleet_fanout_plan_build(pool, 3, tasks, 4, 20, &plan));
        ASSERT_EQ(plan.assignment_count, 4);
        ASSERT_EQ(plan.assignments[0].machine_index, 1);
        ASSERT_EQ(plan.predicted_makespan_ms, 3040000);
        PASS();
    }
_test_next:;
    return failures;
}

static int case_weights_tsv_parser(void)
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

#define FF_LINUX_FP "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
#define FF_WINDOWS_FP "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

static const struct fleet_fanout_machine ff_mixed_pool[] = {
    {.id = "linux", .arch = "linux-x86_64", .os = "linux", .toolchain_fp = FF_LINUX_FP,
     .cpu_cores = 8, .spare_pct = 80, .disk_free_mb = 4096,
     .has_c23 = true, .healthy = true, .max_concurrent_jobs = 4},
    {.id = "windows", .arch = "windows-x86_64", .os = "windows", .toolchain_fp = FF_WINDOWS_FP,
     .cpu_cores = 8, .spare_pct = 80, .disk_free_mb = 1024,
     .has_c23 = true, .healthy = true, .is_local = true, .max_concurrent_jobs = 4},
    {.id = "unknown", .cpu_cores = 8, .spare_pct = 80,
     .has_c23 = true, .healthy = true, .max_concurrent_jobs = 4},
};

static int case_portable_whole_jobs(void)
{
    int failures = 0;
    TEST("fanout placement: portable whole jobs balance across Linux and Windows") {
        const struct fleet_fanout_task tasks[] = {
            {.name = "first", .weight_ms = 3000, .requires_c23 = true},
            {.name = "second", .weight_ms = 2000, .requires_c23 = true},
        };
        struct fleet_fanout_plan plan;
        ASSERT(fleet_fanout_plan_build(ff_mixed_pool, 2, tasks, 2, 20, &plan));
        ASSERT_EQ(plan.assignment_count, 2);
        ASSERT_EQ(plan.machine_task_count[0], 1);
        ASSERT_EQ(plan.machine_task_count[1], 1);
        ASSERT(!plan.fell_back_to_local);
        PASS();
    }
_test_next:;
    return failures;
}

static int case_placement_requirements(void)
{
    int failures = 0;
    TEST("fanout placement: OS, exact toolchain and disk floors fail closed") {
        const struct {
            struct fleet_fanout_task task;
            size_t host;
            const char *other;
            const char *unknown;
        } cases[] = {
            {{.required_os = "linux"}, 0, "os_mismatch", "os_unknown"},
            {{.required_os = "windows"}, 1, "os_mismatch", "os_unknown"},
            {{.required_toolchain_fp = FF_LINUX_FP}, 0, "toolchain_mismatch", "toolchain_unknown"},
            {{.min_disk_free_mb = 4096}, 0, "insufficient_disk", "insufficient_disk"},
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            struct fleet_fanout_plan plan;
            ASSERT(fleet_fanout_plan_build(ff_mixed_pool, 3, &cases[i].task, 1, 20, &plan));
            ASSERT_EQ(plan.assignment_count, 1);
            ASSERT_EQ(plan.assignments[0].machine_index, cases[i].host);
            ASSERT_STR_EQ(ff_find_skip_reason(&plan, ff_mixed_pool[1u - cases[i].host].id),
                          cases[i].other);
            ASSERT_STR_EQ(ff_find_skip_reason(&plan, "unknown"), cases[i].unknown);
        }
        PASS();
    }
_test_next:;
    return failures;
}

static unsigned ff_mock_calls;
static unsigned ff_pool_calls;
static unsigned ff_mock_starts;
static bool ff_mock_all_pass;
static const char *ff_rpc_body;

#define FF_PAIRING_ONE "0cdbe124cd899955d6d96e0db34b3a2de997f04d78e814f3796e978e6fcbaac5"
#define FF_PAIRING_TWO "deae92c72158c81d34fc220c1dc118ef8f3da2c35ca4e02cb5eaf5fc3c35cf62"
#define FF_ONLINE_COMPUTE_ROW(pairing) FF_ROUTED_ROW(pairing, "")
#define FF_ROUTED_ROW(pairing, route) \
    FF_ESTIMATED_ROW(pairing, route, "")
#define FF_ESTIMATED_ROW(pairing, route, estimates) \
    "{" route "\"pairing_id\":\"" pairing "\",\"pairing_state\":\"active\"," \
    "\"observation_state\":\"fresh\",\"live_reachability\":\"online\"," \
    "\"compute\":{" estimates "\"arch\":\"fixture-arch\",\"cpu_cores\":32," \
    "\"spare_cores_centi\":2560,\"cpu_busy_pct\":20," \
    "\"ram_avail_mib\":32768,\"ram_commit_avail_mib\":32768,\"c23_ready\":true," \
    "\"os\":\"Win32\",\"toolchain_fp\":\"" FF_WINDOWS_FP "\",\"disk_free_mib\":8192}}"

static char *ff_mock_rpc(const char *method, const char *params)
{
    (void)params;
    if (strcmp(method, "mesh_machines") != 0)
        return NULL;
    ff_pool_calls++;
    return zcl_strdup(ff_rpc_body, "fanout mesh_machines fixture");
}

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
        if (ff_mock_calls == ff_mock_starts + 1) ff_mock_starts++;
        int n = snprintf(
            out, cap,
            "{\"schema\":\"zcl.result.v1\",\"command\":\"dev.fleet.job\","
            "\"ok\":true,\"data\":{\"state\":\"started\",\"job_id\":\"job%u\","
            "\"preflight_head\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}",
            ff_mock_calls);
        return n >= 0 && (size_t)n < cap ? 0 : -1;
    }
    bool fail = !ff_mock_all_pass && ff_mock_calls == 4;
    const char *state = fail ? "failed" : "passed";
    int rc = fail ? 2 : 0;
    int n = snprintf(
        out, cap,
        "{\"schema\":\"zcl.result.v1\",\"command\":\"dev.fleet.job\","
        "\"ok\":true,\"data\":{\"state\":\"%s\",\"job_id\":\"job%u\","
        "\"exit_code\":%d}}",
        state, ff_mock_calls > 2 ? ff_mock_calls - 2 : 1, rc);
    return n >= 0 && (size_t)n < cap ? 0 : -1;
}

static int case_dry_run_command_handler(void)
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
        int n = snprintf(
            in, sizeof(in),
            "{\"kind\":\"test\",\"tasks\":\"test_models,test_rpc,test_sqlite,"
            "test_fleet_board,test_mining,test_api\","
            "\"dry_run\":true,\"min_spare_pct\":20,\"machines_json\":%s}",
            pool_json);
        ASSERT(n > 0 && (size_t)n < sizeof(in));
        ASSERT(ff_test_begin(&c, in));
        zcl_native_handle_dev_fleet_fanout(&c.request, &c.reply);
        ASSERT_EQ(c.reply.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(c.reply.exit_code, ZCL_COMMAND_EXIT_OK);
        ASSERT_STR_EQ(json_get_str(json_get(&c.reply.data, "schema")),
                      "zcl.fleet_fanout.v1");
        ASSERT_EQ(json_get_int(json_get(&c.reply.data, "eligible_machines")), 3);
        ASSERT_EQ(json_get_int(json_get(&c.reply.data, "skipped_machines")), 1);
        ASSERT_EQ(json_get_int(json_get(&c.reply.data, "task_count")), 6);
        ASSERT(json_get(&c.reply.data, "unassigned_count"));
        ASSERT_EQ(json_get_int(json_get(&c.reply.data, "unassigned_count")), 0);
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

    TEST("dev.fleet.fanout handler: dry run reports unassigned work") {
        struct ff_test_call c;
        ASSERT(ff_test_begin(
            &c, "{\"kind\":\"build\",\"tasks\":\"build,lint\",\"dry_run\":true,"
                "\"machines_json\":[{\"id\":\"r1\",\"cpu_cores\":32,\"spare_pct\":80,"
                "\"has_c23\":false}]}"));
        zcl_native_handle_dev_fleet_fanout(&c.request, &c.reply);
        ASSERT_EQ(c.reply.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(json_get_int(json_get(&c.reply.data, "unassigned_count")), 2);
        ASSERT_EQ(json_size(json_get(&c.reply.data, "assignments")), 0);
        ff_test_end(&c);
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
_test_next:;
    return failures;
}

static int case_live_command_handler(void)
{
    int failures = 0;
    TEST("dev.fleet.fanout handler: synthetic machines are refused before live dispatch") {
        struct ff_test_call c;
        ASSERT(ff_test_begin(
            &c, "{\"kind\":\"build\",\"tasks\":\"build,lint\",\"dry_run\":false,"
                "\"machines_json\":[{\"id\":\"r1\",\"cpu_cores\":32,\"spare_pct\":80}]}"));
        ff_mock_calls = 0;
        zcl_fleet_job_set_test_transport(ff_mock_transport);
        zcl_native_handle_dev_fleet_fanout(&c.request, &c.reply);
        zcl_fleet_job_set_test_transport(NULL);
        ASSERT_EQ(c.reply.status, ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(c.reply.error.code, "MACHINES_JSON_DRY_RUN_ONLY");
        ASSERT_EQ(ff_mock_calls, 0);
        ff_test_end(&c);
        PASS();
    }

    TEST("dev.fleet.fanout handler: dry_run=false fail-closes on failing remote slice") {
        struct ff_test_call c;
        ASSERT(ff_test_begin(
            &c, "{\"kind\":\"build\",\"tasks\":\"build,lint\",\"dry_run\":false,"
                "\"arch\":\"fixture-arch\",\"cwd\":\"/work/tree\",\"peer_binary\":\"/opt/z23-dev\","
                "\"required_os\":\"windows\",\"required_toolchain_fp\":\"" FF_WINDOWS_FP "\","
                "\"min_disk_free_mb\":8192,"
                "\"expected_head\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}"));
        ff_rpc_body = "{\"machines\":[" FF_ONLINE_COMPUTE_ROW(FF_PAIRING_ONE)
                      "," FF_ONLINE_COMPUTE_ROW(FF_PAIRING_TWO) "]}";
        ff_mock_calls = 0;
        node_rpc_client_set_test_hook(ff_mock_rpc);
        zcl_fleet_job_set_test_transport(ff_mock_transport);
        zcl_native_handle_dev_fleet_fanout(&c.request, &c.reply);
        zcl_fleet_job_set_test_transport(NULL);
        node_rpc_client_set_test_hook(NULL);
        ASSERT_EQ(c.reply.status, ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(c.reply.error.code, "FANOUT_SLICE_FAILED");
        ASSERT_EQ(json_get_int(json_get(&c.reply.data, "failed_exit_code")), 2);
        ASSERT(json_size(json_get(&c.reply.data, "results")) == 2);
        ff_test_end(&c);
        PASS();
    }
_test_next:;
    return failures;
}

static void ff_run_live(struct ff_test_call *c, const char *body)
{
    ff_rpc_body = body;
    ff_pool_calls = ff_mock_starts = ff_mock_calls = 0;
    ff_mock_all_pass = true;
    node_rpc_client_set_test_hook(ff_mock_rpc);
    zcl_fleet_job_set_test_transport(ff_mock_transport);
    zcl_native_handle_dev_fleet_fanout(&c->request, &c->reply);
    zcl_fleet_job_set_test_transport(NULL);
    node_rpc_client_set_test_hook(NULL);
    ff_mock_all_pass = false;
}

static int case_batch_admission(void)
{
    int failures = 0;
    TEST("fanout: start disjoint jobs together and refuse conflicts before transport") {
        const char *rows[] = {
            "{\"name\":\"lint\",\"read_mask\":4,\"write_mask\":2,\"critical_path_ms\":5000}",
            "{\"name\":\"lint\",\"write_mask\":1}",
            "{\"name\":\"lint\",\"read_mask\":1}",
            "{\"name\":\"lint\",\"write_mask\":4}",
            "{\"name\":\"build\"}",
            "{\"name\":\"lint\",\"write_mask\":-1}"
        };
        for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]); i++) {
            struct ff_test_call c;
            char input[768];
            int n = snprintf(input, sizeof(input),
                "{\"kind\":\"build\",\"tasks\":[{\"name\":\"build\",\"write_mask\":1,"
                "\"read_mask\":4},%s],\"dry_run\":false,\"arch\":\"fixture-arch\","
                "\"cwd\":\"/work/tree\",\"peer_binary\":\"/opt/z23-dev\","
                "\"expected_head\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}", rows[i]);
            ASSERT(n > 0 && (size_t)n < sizeof(input));
            ASSERT(ff_test_begin(&c, input));
            ff_run_live(&c, "{\"machines\":["
                FF_ROUTED_ROW(FF_PAIRING_ONE, "\"host_alias\":\"worker-one\",") ","
                FF_ROUTED_ROW(FF_PAIRING_TWO, "\"host_alias\":\"worker-two\",") "]}");
            if (i == 0) {
                ASSERT_EQ(c.reply.status, ZCL_COMMAND_STATUS_PASSED);
                ASSERT_EQ(ff_mock_starts, 2);
                const struct json_value *a = json_get(&c.reply.data, "assignments");
                ASSERT_STR_EQ(json_get_str(json_get(json_at(a, 0), "task")), "lint");
            } else {
                ASSERT_EQ(ff_pool_calls, 0);
                ASSERT_EQ(ff_mock_calls, 0);
                ASSERT_STR_EQ(c.reply.error.code, i == 5 ? "INVALID_TASKS" : "TASK_CONFLICT");
            }
            ff_test_end(&c);
        }
        PASS();
    }
_test_next:;
    return failures;
}

static int case_path_admission(void)
{
    int failures = 0;
    TEST("fanout: normalize file footprints before discovery and dispatch") {
        const struct { const char *tasks, *error; } cases[] = {
            {"{\"name\":\"build\",\"write_paths\":[\"./dir/a.c\"]},{\"name\":\"lint\",\"write_paths\":[\"dir/a.c\"]}",
             "TASK_CONFLICT"},
            {"{\"name\":\"build\",\"write_paths\":[\"dir/\"]},{\"name\":\"lint\",\"read_paths\":[\"dir/a.c\"]}",
             "TASK_CONFLICT"},
            {"{\"name\":\"build\",\"read_paths\":[\"dir/\"]},{\"name\":\"lint\",\"write_paths\":[\"dir/a.c\"]}",
             "TASK_CONFLICT"},
            {"{\"name\":\"build\",\"write_paths\":[\"dir/a.c\"]},{\"name\":\"lint\",\"write_paths\":[\"dir/\"]}",
             "TASK_CONFLICT"},
            {"{\"name\":\"build\",\"read_paths\":[\"dir/a.c\"]},{\"name\":\"lint\",\"write_paths\":[\"x\",\"./dir//./a.c/\"]}",
             "TASK_CONFLICT"},
            {"{\"name\":\"build\",\"write_paths\":[\"dir/\"]},{\"name\":\"lint\",\"read_paths\":[\"dir2/a.c\"]}",
             NULL},
            {"{\"name\":\"build\",\"read_paths\":[\"dir/a.c\"]},{\"name\":\"lint\",\"read_paths\":[\"dir/a.c\"]}",
             NULL},
            {"{\"name\":\"build\"},{\"name\":\"lint\",\"write_paths\":[\"\"]}",
             "INVALID_TASKS"},
            {"{\"name\":\"build\"},{\"name\":\"lint\",\"read_paths\":[\"/abs\"]}",
             "INVALID_TASKS"},
            {"{\"name\":\"build\"},{\"name\":\"lint\",\"write_paths\":[\"../escape\"]}",
             "INVALID_TASKS"},
            {"{\"name\":\"build\"},{\"name\":\"lint\",\"read_paths\":[\"ok\",\"dir/../a\"]}",
             "INVALID_TASKS"},
            {"{\"name\":\"build\"},{\"name\":\"lint\",\"write_paths\":[\"./\"]}",
             "INVALID_TASKS"},
            {"{\"name\":\"build\"},{\"name\":\"lint\",\"read_paths\":[1]}",
             "INVALID_TASKS"},
            {"{\"name\":\"build\"},{\"name\":\"lint\",\"write_paths\":\"dir\"}",
             "INVALID_TASKS"},
            {"{\"name\":\"build\"},{\"name\":\"lint\",\"read_paths\":[\"a\",\"a\",\"a\",\"a\",\"a\",\"a\",\"a\",\"a\",\"a\",\"a\",\"a\",\"a\",\"a\",\"a\",\"a\",\"a\",\"a\"]}",
             "INVALID_TASKS"},
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            struct ff_test_call c;
            char input[768];
            int n = snprintf(input, sizeof(input),
                "{\"kind\":\"build\",\"tasks\":[%s],\"dry_run\":false,\"arch\":\"fixture-arch\","
                "\"cwd\":\"/work/tree\",\"peer_binary\":\"/opt/z23-dev\","
                "\"expected_head\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}", cases[i].tasks);
            ASSERT(n > 0 && (size_t)n < sizeof(input));
            ASSERT(ff_test_begin(&c, input));
            ff_run_live(&c, "{\"machines\":["
                FF_ROUTED_ROW(FF_PAIRING_ONE, "\"host_alias\":\"worker-one\",") ","
                FF_ROUTED_ROW(FF_PAIRING_TWO, "\"host_alias\":\"worker-two\",") "]}");
            if (cases[i].error) {
                ASSERT_EQ(c.reply.status, ZCL_COMMAND_STATUS_FAILED);
                ASSERT_STR_EQ(c.reply.error.code, cases[i].error);
                ASSERT_EQ(ff_pool_calls, 0);
                ASSERT_EQ(ff_mock_calls, 0);
            } else {
                ASSERT_EQ(c.reply.status, ZCL_COMMAND_STATUS_PASSED);
                ASSERT_EQ(ff_mock_starts, 2);
            }
            ff_test_end(&c);
        }
        PASS();
    }
_test_next:;
    return failures;
}

static int case_live_completion_time(void)
{
    int failures = 0;
    TEST("fanout: live compute estimates change placement, absent estimates preserve tie break") {
        /* Equal compute. Omitting any one of the three costs would leave worker one ahead. */
        const char *pools[] = {
            "{\"machines\":["
            FF_ROUTED_ROW(FF_PAIRING_ONE, "\"host_alias\":\"worker-one\",") ","
            FF_ROUTED_ROW(FF_PAIRING_TWO, "\"host_alias\":\"worker-two\",") "]}",
            "{\"machines\":["
            FF_ESTIMATED_ROW(FF_PAIRING_ONE, "\"host_alias\":\"worker-one\",",
                "\"queue_delay_ms\":100,\"input_transfer_ms\":100,\"result_transfer_ms\":100,") ","
            FF_ESTIMATED_ROW(FF_PAIRING_TWO, "\"host_alias\":\"worker-two\",",
                "\"queue_delay_ms\":250,") "]}"
        };
        for (size_t i = 0; i < 2; i++) {
            struct ff_test_call c;
            ASSERT(ff_test_begin(&c,
                "{\"kind\":\"build\",\"tasks\":\"build\",\"dry_run\":false,\"arch\":\"fixture-arch\","
                "\"cwd\":\"/work/tree\",\"peer_binary\":\"/opt/z23-dev\","
                "\"expected_head\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}"));
            ff_run_live(&c, pools[i]);
            ASSERT_EQ(c.reply.status, ZCL_COMMAND_STATUS_PASSED);
            ASSERT_EQ(ff_pool_calls, 1);
            ASSERT_EQ(ff_mock_starts, 1);
            const struct json_value *a = json_get(&c.reply.data, "assignments");
            ASSERT_EQ(json_size(a), 1);
            ASSERT_STR_EQ(json_get_str(json_get(json_at(a, 0), "machine")),
                          i ? FF_PAIRING_TWO : FF_PAIRING_ONE);
            ff_test_end(&c);
        }
        PASS();
    }
_test_next:;
    return failures;
}

static int case_completion_time(void)
{
    int failures = 0;
    TEST("fanout: queue once and transfers per job change the fastest host") {
        struct fleet_fanout_machine pool[] = {
            ff_make_machine("local", "", 4, 100, 8192, true, false, true),
            ff_make_machine("remote", "", 8, 100, 8192, true, false, false)
        };
        struct fleet_fanout_task tasks[] = {
            ff_make_task("long", 1000, "", 0, true, false),
            ff_make_task("urgent", 200, "", 0, true, false)
        };
        struct fleet_fanout_plan plan;
        ASSERT(fleet_fanout_plan_build(pool, 2, tasks, 1, 20, &plan));
        ASSERT_EQ(plan.assignments[0].machine_index, 1);
        ASSERT_EQ(plan.predicted_makespan_ms, 500);
        pool[1].queue_delay_ms = 200;
        pool[1].missing_input_transfer_ms = 200;
        pool[1].result_transfer_ms = 200;
        ASSERT(fleet_fanout_plan_build(pool, 2, tasks, 1, 20, &plan));
        ASSERT_EQ(plan.assignments[0].machine_index, 0);
        ASSERT_EQ(plan.predicted_makespan_ms, 1000);
        pool[0].queue_delay_ms = 300;
        ASSERT(fleet_fanout_plan_build(pool, 2, tasks, 1, 20, &plan));
        ASSERT_EQ(plan.assignments[0].machine_index, 1);
        ASSERT_EQ(plan.predicted_makespan_ms, 1100);
        tasks[1].critical_path_ms = 3000;
        ASSERT(fleet_fanout_plan_build(pool + 1, 1, tasks, 2, 20, &plan));
        ASSERT_EQ(plan.assignments[0].task_index, 1);
        ASSERT_EQ(plan.assignments[0].predicted_finish_ms, 800);
        ASSERT_EQ(plan.predicted_makespan_ms, 2200);
        PASS();
    }
_test_next:;
    return failures;
}

static int case_partial_live_plan(void)
{
    int failures = 0;
    TEST("dev.fleet.fanout handler: partially assigned live plan refuses before dispatch") {
        struct ff_test_call c;
        ASSERT(ff_test_begin(
            &c, "{\"kind\":\"build\",\"tasks\":[{\"name\":\"build\"},"
                "{\"name\":\"lint\",\"min_ram_mb\":65536}],\"dry_run\":false,"
                "\"arch\":\"fixture-arch\",\"cwd\":\"/work/tree\",\"peer_binary\":\"/opt/z23-dev\","
                "\"expected_head\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}"));
        ff_rpc_body = "{\"machines\":[" FF_ONLINE_COMPUTE_ROW(FF_PAIRING_ONE) "]}";
        ff_mock_calls = 0;
        node_rpc_client_set_test_hook(ff_mock_rpc);
        zcl_fleet_job_set_test_transport(ff_mock_transport);
        zcl_native_handle_dev_fleet_fanout(&c.request, &c.reply);
        zcl_fleet_job_set_test_transport(NULL);
        node_rpc_client_set_test_hook(NULL);
        ASSERT_EQ(c.reply.status, ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(c.reply.error.code, "UNASSIGNED_TASKS");
        ASSERT_EQ(json_get_int(json_get(&c.reply.data, "unassigned_count")), 1);
        const struct json_value *assignments = json_get(&c.reply.data, "assignments");
        ASSERT_EQ(json_size(assignments), 1);
        ASSERT_STR_EQ(json_get_str(json_get(json_at(assignments, 0), "task")), "build");
        ASSERT_EQ(ff_mock_calls, 0);
        ff_test_end(&c);
        PASS();
    }
_test_next:;
    return failures;
}

static int case_mesh_pool_shapes(void)
{
    int failures = 0;
    TEST("dev.fleet.fanout pool: dry run parses mesh_machines pairing and observation rows") {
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

static const char *ff_reply_skip_reason(const struct zcl_command_reply *reply,
                                       const char *id)
{
    const struct json_value *rows = json_get(&reply->data, "skipped");
    for (size_t i = 0; i < json_size(rows); i++) {
        const struct json_value *row = json_at(rows, i);
        const char *machine = json_get_str(json_get(row, "machine"));
        if (machine && strcmp(machine, id) == 0)
            return json_get_str(json_get(row, "reason"));
    }
    return "";
}

static const struct json_value *ff_reply_assignment(const struct zcl_command_reply *reply,
                                                     const char *name)
{
    const struct json_value *rows = json_get(&reply->data, "assignments");
    for (size_t i = 0; i < json_size(rows); i++) {
        const struct json_value *row = json_at(rows, i);
        if (strcmp(json_get_str(json_get(row, "task")), name) == 0)
            return row;
    }
    return NULL;
}

static int case_json_placement_requirements(void)
{
    int failures = 0;
    TEST("fanout JSON: placement fields support flat and nested machine snapshots") {
        struct ff_test_call c;
        char why[256];
        ASSERT(ff_test_begin(&c,
            "{\"kind\":\"build\",\"dry_run\":true,\"required_os\":\"\","
            "\"required_toolchain_fp\":\"\",\"min_disk_free_mb\":0,\"tasks\":["
            "{\"name\":\"compile\",\"required_os\":\"LINUX\",\"required_toolchain_fp\":\"" FF_LINUX_FP "\","
            "\"min_disk_free_mb\":4096},{\"name\":\"lint\",\"required_os\":\"windows\",\"min_disk_free_mb\":1024},"
            "{\"name\":\"dev-bin\",\"required_os\":\"macos\",\"min_disk_free_mb\":2048}],\"machines_json\":["
            "{\"id\":\"linux\",\"os\":\"Linux\",\"toolchain_fp\":\"" FF_LINUX_FP "\",\"disk_free_mib\":4096,"
            "\"cpu_cores\":8,\"spare_pct\":80,\"c23_ready\":true},"
            "{\"id\":\"other-linux\",\"os\":\"linux\",\"toolchain_fp\":\"" FF_WINDOWS_FP "\","
            "\"disk_free_mb\":4096,\"cpu_cores\":16,\"spare_pct\":80,\"c23_ready\":true},"
            "{\"id\":\"arch-only\",\"compute\":{\"arch\":\"linux-x86_64\",\"toolchain_fp\":\"" FF_LINUX_FP "\","
            "\"disk_free_mib\":4096,\"cpu_cores\":16,\"spare_pct\":80,\"c23_ready\":true}},"
            "{\"id\":\"windows\",\"cpu_cores\":8,\"spare_pct\":80,"
            "\"capabilities\":{\"os\":\"Win32\",\"toolchain_fp\":\"" FF_WINDOWS_FP "\","
            "\"disk_free_mb\":1024,\"c23_ready\":true}},"
            "{\"id\":\"mac\",\"compute\":{\"os\":\"Darwin\",\"toolchain_fp\":\"" FF_WINDOWS_FP "\","
            "\"disk_free_mib\":2048,\"cpu_cores\":8,\"spare_cores_centi\":640,\"c23_ready\":true}}]}"));
        ASSERT(zcl_command_registry_input_validate(c.request.spec, &c.input, why, sizeof(why)));
        zcl_native_handle_dev_fleet_fanout(&c.request, &c.reply);
        ASSERT_EQ(c.reply.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(json_get_int(json_get(&c.reply.data, "unassigned_count")), 0);
        ASSERT_STR_EQ(ff_reply_skip_reason(&c.reply, "other-linux"), "toolchain_mismatch");
        ASSERT_STR_EQ(ff_reply_skip_reason(&c.reply, "arch-only"), "os_unknown");
        const struct json_value *linux_job = ff_reply_assignment(&c.reply, "compile");
        const struct json_value *win_job = ff_reply_assignment(&c.reply, "lint");
        const struct json_value *mac_job = ff_reply_assignment(&c.reply, "dev-bin");
        ASSERT_STR_EQ(json_get_str(json_get(linux_job, "machine")), "linux");
        ASSERT_STR_EQ(json_get_str(json_get(linux_job, "os")), "linux");
        ASSERT_STR_EQ(json_get_str(json_get(win_job, "machine")), "windows");
        ASSERT_STR_EQ(json_get_str(json_get(win_job, "os")), "windows");
        ASSERT_STR_EQ(json_get_str(json_get(mac_job, "machine")), "mac");
        ASSERT_STR_EQ(json_get_str(json_get(mac_job, "os")), "macos");
        ff_test_end(&c);
        PASS();
    }
_test_next:;
    return failures;
}

static int case_json_readiness_and_defaults(void)
{
    int failures = 0;
    TEST("fanout JSON: snapshot readiness fails closed and CSV tasks inherit requirements") {
        struct ff_test_call c;
        ASSERT(ff_test_begin(&c,
            "{\"kind\":\"build\",\"dry_run\":true,\"tasks\":\"build\",\"required_os\":\"linux\","
            "\"required_toolchain_fp\":\"" FF_LINUX_FP "\",\"min_disk_free_mb\":8192,\"machines_json\":["
            "{\"id\":\"no-ready\",\"cpu_cores\":8,\"spare_pct\":80,\"has_c23\":true,"
            "\"toolchain_fp\":\"" FF_LINUX_FP "\"},"
            "{\"id\":\"caps-false\",\"cpu_cores\":8,\"spare_pct\":80,\"c23_ready\":true,"
            "\"capabilities\":{\"c23_ready\":false}},"
            "{\"id\":\"compute-false\",\"compute\":{\"cpu_cores\":8,\"spare_pct\":80,"
            "\"has_c23\":true,\"c23_ready\":false}},"
            "{\"id\":\"no-disk\",\"cpu_cores\":8,\"spare_pct\":80,\"c23_ready\":true,"
            "\"os\":\"linux\",\"toolchain_fp\":\"" FF_LINUX_FP "\"},"
            "{\"id\":\"low-disk\",\"compute\":{\"cpu_cores\":8,\"spare_pct\":80,\"c23_ready\":true,"
            "\"os\":\"linux\",\"toolchain_fp\":\"" FF_LINUX_FP "\",\"disk_free_mb\":8191}}]}"));
        zcl_native_handle_dev_fleet_fanout(&c.request, &c.reply);
        ASSERT_EQ(c.reply.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(json_get_int(json_get(&c.reply.data, "unassigned_count")), 1);
        ASSERT_STR_EQ(ff_reply_skip_reason(&c.reply, "no-ready"), "missing_c23");
        ASSERT_STR_EQ(ff_reply_skip_reason(&c.reply, "caps-false"), "missing_c23");
        ASSERT_STR_EQ(ff_reply_skip_reason(&c.reply, "compute-false"), "missing_c23");
        ASSERT_STR_EQ(ff_reply_skip_reason(&c.reply, "no-disk"), "insufficient_disk");
        ASSERT_STR_EQ(ff_reply_skip_reason(&c.reply, "low-disk"), "insufficient_disk");
        ff_test_end(&c);
        PASS();
    }
_test_next:;
    return failures;
}

static int case_json_compute_requires_c23_ready(void)
{
    int failures = 0;
    TEST("fanout JSON: capability metadata requires affirmative C23 readiness") {
        struct ff_test_call c;
        ASSERT(ff_test_begin(&c,
            "{\"kind\":\"build\",\"dry_run\":true,\"tasks\":\"build\",\"machines_json\":["
            "{\"id\":\"nested-has-c23\",\"compute\":{\"cpu_cores\":8,\"spare_pct\":80,\"has_c23\":true}},"
            "{\"id\":\"disk-only\",\"compute\":{\"cpu_cores\":8,\"spare_pct\":80,\"disk_free_mib\":10000}},"
            "{\"id\":\"empty-capabilities\",\"cpu_cores\":8,\"spare_pct\":80,\"capabilities\":{},\"has_c23\":true},"
            "{\"id\":\"null-compute\",\"cpu_cores\":8,\"spare_pct\":80,\"compute\":null,\"has_c23\":true},"
            "{\"id\":\"null-capabilities\",\"cpu_cores\":8,\"spare_pct\":80,\"capabilities\":null,\"has_c23\":true},"
            "{\"id\":\"null-fingerprint\",\"cpu_cores\":8,\"spare_pct\":80,\"toolchain_fp\":null,\"has_c23\":true},"
            "{\"id\":\"legacy\",\"cpu_cores\":8,\"spare_pct\":80}]}"));
        zcl_native_handle_dev_fleet_fanout(&c.request, &c.reply);
        ASSERT_EQ(c.reply.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(json_get_int(json_get(&c.reply.data, "eligible_machines")), 1);
        ASSERT_STR_EQ(ff_reply_skip_reason(&c.reply, "nested-has-c23"), "missing_c23");
        ASSERT_STR_EQ(ff_reply_skip_reason(&c.reply, "disk-only"), "missing_c23");
        ASSERT_STR_EQ(ff_reply_skip_reason(&c.reply, "empty-capabilities"), "missing_c23");
        ASSERT_STR_EQ(ff_reply_skip_reason(&c.reply, "null-compute"), "missing_c23");
        ASSERT_STR_EQ(ff_reply_skip_reason(&c.reply, "null-capabilities"), "missing_c23");
        ASSERT_STR_EQ(ff_reply_skip_reason(&c.reply, "null-fingerprint"), "missing_c23");
        ASSERT_STR_EQ(json_get_str(json_get(ff_reply_assignment(&c.reply, "build"),
                                          "machine")), "legacy");
        ff_test_end(&c);
        PASS();
    }
_test_next:;
    return failures;
}

static int case_task_memory(void)
{
    int failures = 0;
    TEST("fanout JSON: individual tasks can raise the batch RAM floor") {
        struct ff_test_call c;
        ASSERT(ff_test_begin(&c,
            "{\"kind\":\"build\",\"dry_run\":true,\"min_ram_mb\":1024,"
            "\"tasks\":[{\"name\":\"lint\"},{\"name\":\"compile\",\"min_ram_mb\":24576}],"
            "\"machines_json\":["
            "{\"id\":\"small\",\"cpu_cores\":8,\"spare_pct\":80,\"c23_ready\":true,\"ram_free_mb\":1024},"
            "{\"id\":\"large\",\"cpu_cores\":8,\"spare_pct\":80,\"c23_ready\":true,\"ram_free_mb\":24576},"
            "{\"id\":\"below\",\"cpu_cores\":32,\"spare_pct\":90,\"c23_ready\":true,\"ram_free_mb\":1023}]}"));
        zcl_native_handle_dev_fleet_fanout(&c.request, &c.reply);
        ASSERT_EQ(c.reply.status, ZCL_COMMAND_STATUS_PASSED);
        ASSERT_EQ(json_get_int(json_get(&c.reply.data, "unassigned_count")), 0);
        ASSERT_STR_EQ(json_get_str(json_get(ff_reply_assignment(&c.reply, "compile"),
                                            "machine")), "large");
        ASSERT_STR_EQ(json_get_str(json_get(ff_reply_assignment(&c.reply, "lint"),
                                            "machine")), "small");
        ASSERT_STR_EQ(ff_reply_skip_reason(&c.reply, "below"), "insufficient_ram");
        ff_test_end(&c);
        ASSERT(ff_test_begin(&c,
            "{\"kind\":\"build\",\"min_ram_mb\":1024,\"tasks\":["
            "{\"name\":\"lint\",\"min_ram_mb\":1023}],\"dry_run\":true}"));
        zcl_native_handle_dev_fleet_fanout(&c.request, &c.reply);
        ASSERT_EQ(c.reply.status, ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(c.reply.error.code, "INVALID_TASKS");
        ASSERT(strstr(c.reply.error.message, "min_ram_mb") != NULL);
        ff_test_end(&c);
        PASS();
    }
_test_next:;
    return failures;
}

static int case_invalid_json_requirements(void)
{
    int failures = 0;
    TEST("fanout JSON: wrong types, oversized tokens and negative floors are rejected") {
        const struct { const char *key; const char *value; } cases[] = {
            {"required_os", "true"},
            {"required_os", "\"abcdefghijklmnopqrstuvwxyzabcdef\""},
            {"required_toolchain_fp", "null"},
            {"required_toolchain_fp", "\"" FF_LINUX_FP "0\""},
            {"required_toolchain_fp", "\"bad-fingerprint\""},
            {"min_disk_free_mb", "\"123\""},
            {"min_disk_free_mb", "-1"},
            {"min_disk_free_mb", "1.5"},
            {"min_ram_mb", "-1"},
            {"min_ram_mb", "1048577"},
            {"min_ram_mb", "1.5"},
            {"min_ram_mb", "null"},
            {"min_ram_mb", "\"1024\""},
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            struct ff_test_call c;
            char input[256];
            int n = snprintf(input, sizeof(input),
                             "{\"tasks\":[{\"name\":\"build\",\"%s\":%s}],\"dry_run\":true}",
                             cases[i].key, cases[i].value);
            ASSERT(n >= 0 && (size_t)n < sizeof(input));
            ASSERT(ff_test_begin(&c, input));
            zcl_native_handle_dev_fleet_fanout(&c.request, &c.reply);
            ASSERT_EQ(c.reply.status, ZCL_COMMAND_STATUS_FAILED);
            ASSERT_STR_EQ(c.reply.error.code, "INVALID_TASKS");
            ASSERT(strstr(c.reply.error.message, cases[i].key) != NULL);
            ff_test_end(&c);
        }
        PASS();
    }
_test_next:;
    return failures;
}

static int case_unknown_live_remote_facts(void)
{
    int failures = 0;
    TEST("fanout live pool: C23, current reachability and observed capacity are required") {
        struct ff_test_call c;
        ASSERT(ff_test_begin(
            &c, "{\"kind\":\"build\",\"tasks\":\"build,lint\",\"dry_run\":false,"
                "\"arch\":\"fixture-arch\"}"));
        ff_rpc_body =
            "{\"machines\":["
            "{\"id\":\"unknown-c23\",\"pairing_state\":\"active\",\"observation_state\":\"fresh\","
            "\"live_reachability\":\"online\",\"compute\":{\"arch\":\"fixture-arch\","
            "\"cpu_cores\":32,\"spare_cores_centi\":2560}},"
            "{\"id\":\"unknown-health\",\"pairing_state\":\"active\",\"observation_state\":\"fresh\","
            "\"compute\":{\"arch\":\"fixture-arch\",\"cpu_cores\":32,"
            "\"spare_cores_centi\":2560,\"c23_ready\":true}},"
            "{\"id\":\"unknown-capacity\",\"pairing_state\":\"active\",\"observation_state\":\"fresh\","
            "\"live_reachability\":\"online\",\"compute\":{\"arch\":\"fixture-arch\","
            "\"cpu_cores\":32,\"c23_ready\":true}},"
            "{\"id\":\"fractional-capacity\",\"pairing_state\":\"active\",\"observation_state\":\"fresh\","
            "\"live_reachability\":\"online\",\"compute\":{\"arch\":\"fixture-arch\","
            "\"cpu_cores\":4,\"spare_cores_centi\":99,\"c23_ready\":true}},"
            "{\"id\":\"missing-compute\",\"pairing_state\":\"active\",\"observation_state\":\"fresh\","
            "\"live_reachability\":\"online\",\"arch\":\"fixture-arch\",\"cpu_cores\":32,"
            "\"spare_pct\":80,\"c23_ready\":true,\"max_concurrent_jobs\":4}]}";
        ff_mock_calls = 0;
        node_rpc_client_set_test_hook(ff_mock_rpc);
        zcl_fleet_job_set_test_transport(ff_mock_transport);
        zcl_native_handle_dev_fleet_fanout(&c.request, &c.reply);
        zcl_fleet_job_set_test_transport(NULL);
        node_rpc_client_set_test_hook(NULL);
        ASSERT_EQ(c.reply.status, ZCL_COMMAND_STATUS_FAILED);
        ASSERT_STR_EQ(c.reply.error.code, "NO_ELIGIBLE_MACHINE");
        ASSERT_EQ(json_get_int(json_get(&c.reply.data, "unassigned_count")), 2);
        ASSERT_STR_EQ(ff_reply_skip_reason(&c.reply, "unknown-c23"), "missing_c23");
        ASSERT_STR_EQ(ff_reply_skip_reason(&c.reply, "unknown-health"), "unhealthy");
        ASSERT_STR_EQ(ff_reply_skip_reason(&c.reply, "unknown-capacity"), "no_spare_capacity");
        ASSERT_STR_EQ(ff_reply_skip_reason(&c.reply, "fractional-capacity"), "no_spare_capacity");
        ASSERT_STR_EQ(ff_reply_skip_reason(&c.reply, "missing-compute"), "no_spare_capacity");
        ASSERT_EQ(ff_mock_calls, 0);
        ff_test_end(&c);
        PASS();
    }
_test_next:;
    return failures;
}

void zcl_fleet_fanout_test_local_machine(
    struct fleet_fanout_machine *m, const struct mesh_status_compute *c);

static void ff_local_machine_at_policy(struct fleet_fanout_machine *local,
                                       const struct mesh_status_compute *compute,
                                       const char *path)
{
    zcl_host_compute_policy_set_test_path(path);
    zcl_fleet_fanout_test_local_machine(local, compute);
    zcl_host_compute_policy_set_test_path(NULL);
}

static int case_local_placement_facts(void)
{
    int failures = 0;
    TEST("fanout live pool: local OS and unknown fingerprint and disk") {
        struct mesh_status_compute compute = {0};
        struct fleet_fanout_machine local;
        zcl_fleet_fanout_test_local_machine(&local, &compute);
#if defined(_WIN32)
        ASSERT_STR_EQ(local.os, "windows");
#elif defined(__APPLE__)
        ASSERT_STR_EQ(local.os, "macos");
#elif defined(__linux__)
        ASSERT_STR_EQ(local.os, "linux");
#endif
        ASSERT_STR_EQ(local.toolchain_fp, "");
        ASSERT_EQ(local.disk_free_mb, 0);
        memset(compute.toolchain_fp, 0xab, sizeof(compute.toolchain_fp));
        compute.toolchain_fp_valid = true;
        zcl_fleet_fanout_test_local_machine(&local, &compute);
        ASSERT_STR_EQ(local.toolchain_fp, "abababababababababababababababab"
                                          "abababababababababababababababab");
        ASSERT(!local.has_c23);
        compute.toolchain_fp_valid = false;
        zcl_fleet_fanout_test_local_machine(&local, &compute);
        ASSERT_EQ(local.disk_free_mb, 0);
        ASSERT_STR_EQ(local.toolchain_fp, "");
        PASS();
    }
_test_next:;
    return failures;
}

static int case_local_workspace_floor(void)
{
    int failures = 0;
    char dir[512] = {0}, missing[ZCL_HOST_POLICY_PATH_MAX];
    TEST("fanout checks the job workspace even if the cached node volume has space") {
        ASSERT(test_mkdtemp(dir, sizeof(dir), "fanout_disk"));
        int n = snprintf(missing, sizeof(missing), "%s/absent", dir);
        ASSERT(n > 0 && (size_t)n < sizeof(missing));
        zcl_host_compute_policy_set_test_path(missing);
        struct mesh_status_compute compute = {
            .cpu_cores = 8, .spare_cores_centi = 640, .ai_count = 1,
            .ram_avail_mib = 4096, .ram_commit_avail_mib = 2048,
            .ram_commit_measured = true,
        };
        for (int i = 0; i < 2; i++) {
            struct ff_test_call c;
            ASSERT(ff_test_begin(&c, "{\"kind\":\"ai\",\"dry_run\":true,"
                "\"tasks\":[{\"name\":\"review\",\"min_disk_free_mb\":1}]}"));
            ASSERT(json_push_kv_str(&c.input, "cwd", i ? missing : dir));
            compute.disk_free_mib = i ? 4096 : -1;
            mesh_status_compute_cache_set(&compute, platform_time_monotonic_ms());
            ff_run_live(&c, "{\"machines\":[]}");
            ASSERT_EQ(c.reply.status, ZCL_COMMAND_STATUS_PASSED);
            ASSERT_EQ(json_get_int(json_get(&c.reply.data, "unassigned_count")), i);
            if (i) ASSERT_STR_EQ(ff_reply_skip_reason(&c.reply, "local"), "insufficient_disk");
            ASSERT_EQ(ff_mock_calls, 0);
            ff_test_end(&c);
        }
        PASS();
    }
_test_next:
    mesh_status_compute_cache_reset();
    zcl_host_compute_policy_set_test_path(NULL);
    if (dir[0] && rmdir(dir) != 0) ++failures;
    return failures;
}

/* A CLI process does not share the node's periodically refreshed probes. */
static int case_local_compiler_discovery(void)
{
    int failures = 0;
    TEST("fanout refreshes compiler evidence for live C23 plans only, without starting jobs") {
        const uint8_t fingerprint[32] = {0x4d};
        mesh_distcc_test_set_toolchain_fp(fingerprint);
        const char *inputs[] = {
            "{\"kind\":\"ai\",\"tasks\":\"review\",\"dry_run\":true}",
            ("{\"kind\":\"test\",\"tasks\":\"test_lab_check\",\"dry_run\":true,"
             "\"machines_json\":[{\"id\":\"fixture\",\"cpu_cores\":8,\"spare_pct\":80}]}"),
            "{\"kind\":\"test\",\"tasks\":\"test_lab_check\",\"dry_run\":true}",
            "{\"kind\":\"build\",\"tasks\":\"build\",\"dry_run\":true}"
        };
        for (size_t i = 0; i < sizeof(inputs) / sizeof(inputs[0]); ++i) {
            struct ff_test_call c;
            mesh_status_compute_test_reset_toolchain();
            ASSERT(ff_test_begin(&c, inputs[i]));
            ff_run_live(&c, "{\"machines\":[]}");
            bool passed = c.reply.status == ZCL_COMMAND_STATUS_PASSED;
            ff_test_end(&c);
            ASSERT(passed);
            ASSERT_EQ(ff_mock_calls, 0);
            ASSERT_EQ(ff_mock_starts, 0);
            struct mesh_status_compute snapshot;
            mesh_status_compute_snapshot(&snapshot);
            ASSERT_EQ(snapshot.toolchain_fp_valid, i >= 2);
            if (snapshot.toolchain_fp_valid)
                ASSERT(!memcmp(snapshot.toolchain_fp, fingerprint, sizeof(fingerprint)));
        }
        PASS();
    }
_test_next:
    mesh_distcc_test_clear_toolchain_fp();
    mesh_status_compute_test_reset_toolchain();
    return failures;
}

/* Exercise the same capsule and field projection used for paired machines. */
static bool ff_observed_machine(const char *arch, const char *os, bool ready,
                                bool fresh, struct fleet_fanout_machine *machine)
{
    struct mesh_status_compute compute = {
        .cpu_cores = 8, .spare_cores_centi = 640, .ram_avail_mib = 4096,
        .toolchain_verified_c23 = ready,
    };
    int n = snprintf(compute.arch, sizeof(compute.arch), "%s", arch);
    if (n < 0 || (size_t)n >= sizeof(compute.arch))
        return false;
    uint8_t bytes[MESH_STATUS_CAPSULE_MAX];
    size_t len;
    struct json_value capsule = {0}, row = {0};
    bool ok = mesh_status_capsule_with_compute("{}", 2, &compute, bytes, &len) &&
              json_read(&capsule, (const char *)bytes, len);
    if (ok) {
        json_set_object(&row);
        mesh_status_compute_test_project(&row, &capsule);
        ok = json_push_kv_str(&row, "pairing_id", "worker") &&
             json_push_kv_str(&row, "pairing_state", "active") &&
             json_push_kv_str(&row, "observation_state", fresh ? "fresh" : "stale") &&
             json_push_kv_str(&row, "live_reachability", "online") &&
             (!os || json_push_kv_str(&row, "os", os)) &&
             zcl_fleet_fanout_test_live_machine(&row, machine);
    }
    json_free(&row);
    json_free(&capsule);
    return ok;
}

static int case_observed_platforms(void)
{
    int failures = 0;
    TEST("fanout live pool: match the advertised platform and preserve admission checks") {
        const struct fleet_fanout_task lab = {
            .name = "test_lab_check", .required_os = "linux", .requires_c23 = true,
        };
        const struct fleet_fanout_task mac = {
            .name = "build", .required_os = "macos", .requires_c23 = true,
        };
        const struct {
            const char *arch, *os;
            bool ready, fresh;
            const struct fleet_fanout_task *task;
            const char *skip;
        } cases[] = {
            {"linux-x86_64", NULL, true, true, &lab, NULL},
            {"linux-arm64", NULL, true, true, &lab, NULL},
            {"macos-x86_64", NULL, true, true, &mac, NULL},
            {"macos-arm64", NULL, true, true, &mac, NULL},
            {"macos-arm64", NULL, true, true, &lab, "os_mismatch"},
            {"linux-arm64", "Darwin", true, true, &lab, "os_mismatch"},
            {"linux-arm64", "Darwin", true, true, &mac, NULL},
            {"linux-arm64", "unknown", true, true, &lab, "os_unknown"},
            {"linux-arm64-extra", NULL, true, true, &lab, "os_unknown"},
            {"macos-aarch64", NULL, true, true, &mac, "os_unknown"},
            {"unknown", NULL, true, true, &lab, "os_unknown"},
            {"linux-x86_64", NULL, false, true, &lab, "missing_c23"},
            {"linux-x86_64", NULL, true, false, &lab, "unhealthy"},
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            struct fleet_fanout_machine machine;
            ASSERT(ff_observed_machine(cases[i].arch, cases[i].os, cases[i].ready,
                                       cases[i].fresh, &machine));
            struct fleet_fanout_plan plan;
            ASSERT(fleet_fanout_plan_build(&machine, 1, cases[i].task, 1, 20, &plan));
            ASSERT_EQ(plan.assignment_count, cases[i].skip ? 0u : 1u);
            if (cases[i].skip) {
                ASSERT_EQ(plan.skipped_machines, 1);
                ASSERT_STR_EQ(plan.skipped[0].reason, cases[i].skip);
            }
        }
        PASS();
    }
_test_next:;
    return failures;
}

static int case_windows_live_capacity(void)
{
    int failures = 0;
    TEST("fanout live Windows pool: measured spare CPU and both memory limits") {
        const struct {
            const char *capacity;
            uint32_t spare_pct;
            uint64_t ram;
            size_t assigned;
        } cases[] = {
            {",\"spare_cores_centi\":640,\"cpu_busy_pct\":20,\"ram_commit_avail_mib\":2048",
             80, 2048, 1},
            {",\"spare_cores_centi\":640,\"cpu_busy_pct\":20,\"ram_commit_avail_mib\":8192",
             80, 4096, 1},
            {",\"spare_cores_centi\":0,\"cpu_busy_pct\":100,\"ram_commit_avail_mib\":2048",
             0, 2048, 0},
            {",\"spare_cores_centi\":640,\"ram_commit_avail_mib\":2048", 0, 2048, 0},
            {",\"spare_cores_centi\":640,\"cpu_busy_pct\":101,\"ram_commit_avail_mib\":2048",
             0, 2048, 0},
            {",\"spare_cores_centi\":640,\"cpu_busy_pct\":100,\"ram_commit_avail_mib\":2048",
             0, 2048, 0},
            {",\"cpu_busy_pct\":20,\"ram_commit_avail_mib\":2048", 0, 2048, 0},
            {",\"spare_cores_centi\":801,\"cpu_busy_pct\":20,\"ram_commit_avail_mib\":2048",
             0, 2048, 0},
            {",\"spare_cores_centi\":640,\"cpu_busy_pct\":20,\"ram_commit_avail_mib\":0",
             80, 0, 0},
            {",\"spare_cores_centi\":640,\"cpu_busy_pct\":20", 80, 0, 0},
        };
        const struct fleet_fanout_task task = {
            .name = "build", .required_os = "windows",
            .required_toolchain_fp = FF_WINDOWS_FP, .requires_c23 = true,
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            char row[512];
            int n = snprintf(row, sizeof(row),
                "{\"id\":\"win\",\"pairing_state\":\"active\",\"observation_state\":\"fresh\","
                "\"live_reachability\":\"online\",\"compute\":{\"arch\":\"windows-x86_64\","
                "\"toolchain_fp\":\"" FF_WINDOWS_FP "\",\"c23_ready\":true,"
                "\"cpu_cores\":8,\"ram_avail_mib\":4096%s}}", cases[i].capacity);
            ASSERT(n > 0 && (size_t)n < sizeof(row));
            struct json_value value = {0};
            ASSERT(json_read(&value, row, (size_t)n));
            struct fleet_fanout_machine machine;
            bool parsed = zcl_fleet_fanout_test_live_machine(&value, &machine);
            json_free(&value);
            ASSERT(parsed);
            ASSERT_STR_EQ(machine.os, "windows");
            ASSERT_EQ(machine.ram_free_mb, cases[i].ram);
            ASSERT_EQ(machine.spare_pct, cases[i].spare_pct);
            struct fleet_fanout_plan plan;
            ASSERT(fleet_fanout_plan_build(&machine, 1, &task, 1, 20, &plan));
            ASSERT_EQ(plan.assignment_count, cases[i].assigned);
            ASSERT_EQ(plan.unassigned_count, 1 - cases[i].assigned);
        }
        PASS();
    }
_test_next:;
    return failures;
}

static int case_unknown_live_local_facts(void)
{
    int failures = 0;
    TEST("fanout live pool: absent local policy uses two slots, invalid policy fails closed") {
        char dir[512], path[ZCL_HOST_POLICY_PATH_MAX];
        ASSERT(test_mkdtemp(dir, sizeof(dir), "fanout_host_policy"));
        int n = snprintf(path, sizeof(path), "%s/host-compute-policy.json", dir);
        ASSERT(n > 0 && (size_t)n < sizeof(path));
        const struct fleet_fanout_task tasks[] = {
            ff_make_task("build", 1000, "", 0, true, false),
            ff_make_task("lint", 1000, "", 0, true, false),
        };
        struct mesh_status_compute compute = {
            .cpu_cores = 8, .spare_cores_centi = 640, .c23_ready = true,
            .ram_avail_mib = 4096, .ram_commit_avail_mib = 2048,
            .ram_commit_measured = true,
        };
        struct fleet_fanout_machine local;
        struct fleet_fanout_plan plan;
        ff_local_machine_at_policy(&local, &compute, path);
        ASSERT_EQ(local.max_concurrent_jobs, 2);
        ASSERT(fleet_fanout_plan_build(&local, 1, tasks, 2, 0, &plan));
        ASSERT_EQ(plan.assignment_count, 2);

        FILE *invalid = fopen(path, "wb");
        ASSERT(invalid);
        ASSERT_EQ(fclose(invalid), 0);
        ff_local_machine_at_policy(&local, &compute, path);
        ASSERT_EQ(remove(path), 0);
        ASSERT_EQ(local.max_concurrent_jobs, 0);
        ASSERT(fleet_fanout_plan_build(&local, 1, tasks, 1, 0, &plan));
        ASSERT_EQ(plan.unassigned_count, 1);
        compute.spare_cores_centi = -1;
        ff_local_machine_at_policy(&local, &compute, path);
        ASSERT_EQ(local.spare_pct, 0);
        ASSERT(fleet_fanout_plan_build(&local, 1, tasks, 1, 0, &plan));
        ASSERT_EQ(plan.unassigned_count, 1);
        compute.cpu_cores = 0;
        compute.spare_cores_centi = 640;
        ff_local_machine_at_policy(&local, &compute, path);
        ASSERT_EQ(local.cpu_cores, 0);
        ASSERT(fleet_fanout_plan_build(&local, 1, tasks, 1, 0, &plan));
        ASSERT_EQ(plan.unassigned_count, 1);
        ASSERT_EQ(rmdir(dir), 0);
        PASS();
    }
_test_next:;
    return failures;
}

int test_dev_fleet_fanout(void);
int test_dev_fleet_fanout(void)
{
    int failures = 0;
    failures += case_lpt_heterogeneous_pool();
    failures += case_filtering_and_fallback();
    failures += case_fallback_compatibility();
    failures += case_unassigned_tasks();
    failures += case_machine_job_limits();
    failures += case_aggregate_ram();
    failures += case_ram_retry();
    failures += case_constrained_task_first();
    failures += case_augmenting_path_assignment();
    failures += case_balance_after_augmentation();
    failures += case_weights_tsv_parser();
    failures += case_portable_whole_jobs();
    failures += case_placement_requirements();
    failures += case_dry_run_command_handler();
    failures += case_live_command_handler();
    failures += case_batch_admission();
    failures += case_completion_time();
    failures += case_live_completion_time();
    failures += case_path_admission();
    failures += case_partial_live_plan();
    failures += case_mesh_pool_shapes();
    failures += case_json_placement_requirements();
    failures += case_json_readiness_and_defaults();
    failures += case_json_compute_requires_c23_ready();
    failures += case_task_memory();
    failures += case_invalid_json_requirements();
    failures += case_unknown_live_remote_facts();
    failures += case_local_placement_facts();
    failures += case_local_workspace_floor();
    failures += case_local_compiler_discovery();
    failures += case_observed_platforms();
    failures += case_windows_live_capacity();
    failures += case_unknown_live_local_facts();
    if (!failures)
        printf("test_dev_fleet_fanout: all passed\n");
    else
        printf("test_dev_fleet_fanout: %d FAILED\n", failures);
    return failures;
}
