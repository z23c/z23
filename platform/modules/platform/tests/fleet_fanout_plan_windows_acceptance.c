/* Copyright 2026 Rhett Creighton - Apache License 2.0
 * SPDX-License-Identifier: Apache-2.0
 * purpose: Native Windows acceptance for mixed-platform fleet placement. */

#include "fleet_fanout_plan.h"

#include <stdio.h>
#include <string.h>

#define LINUX_FP "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
#define WINDOWS_FP "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

static const struct fleet_fanout_machine machines[] = {
    {.id = "linux", .arch = "linux-x86_64", .os = "linux", .toolchain_fp = LINUX_FP,
     .cpu_cores = 8, .spare_pct = 80, .disk_free_mb = 1024,
     .has_c23 = true, .healthy = true, .max_concurrent_jobs = 4},
    {.id = "windows", .arch = "windows-x86_64", .os = "windows", .toolchain_fp = WINDOWS_FP,
     .cpu_cores = 8, .spare_pct = 80, .disk_free_mb = 4096,
     .has_c23 = true, .healthy = true, .is_local = true, .max_concurrent_jobs = 4},
    {.id = "unknown", .cpu_cores = 8, .spare_pct = 80,
     .has_c23 = true, .healthy = true, .max_concurrent_jobs = 4},
};

static bool check_portable_jobs(void)
{
    const char tsv[] = "test_compile\t7\r\nverify\t5\r\n";
    struct fleet_fanout_weight_entry weights[2];
    struct fleet_fanout_task tasks[] = {
        {.name = "compile", .requires_c23 = true},
        {.name = "verify", .requires_c23 = true},
    };
    struct fleet_fanout_plan plan;
    return fleet_fanout_parse_weights_buf(tsv, sizeof(tsv) - 1u, weights, 2) == 2 &&
           fleet_fanout_apply_weights(tasks, 2, weights, 2, false) == 2 &&
           tasks[0].weight_ms == 7000 && tasks[1].weight_ms == 5000 &&
           fleet_fanout_plan_build(machines, 2, tasks, 2, 20, &plan) &&
           plan.machine_task_count[0] == 1 && plan.machine_task_count[1] == 1 &&
           plan.unassigned_count == 0 && !plan.fell_back_to_local &&
           plan.predicted_makespan_ms == 7000;
}

static const char *skip_reason(const struct fleet_fanout_plan *plan, size_t machine)
{
    for (size_t i = 0; i < plan->skipped_machines; i++) {
        if (plan->skipped[i].machine_index == machine)
            return plan->skipped[i].reason;
    }
    return "";
}

static bool check_constrained_jobs(void)
{
    const struct {
        struct fleet_fanout_task task;
        size_t host;
        const char *other_reason;
        const char *unknown_reason;
    } cases[] = {
        {{.name = "linux-job", .required_os = "linux"},
         0, "os_mismatch", "os_unknown"},
        {{.name = "windows-job", .required_os = "windows"},
         1, "os_mismatch", "os_unknown"},
        {{.name = "object-build", .required_toolchain_fp = LINUX_FP},
         0, "toolchain_mismatch", "toolchain_unknown"},
        {{.name = "disk-bound", .min_disk_free_mb = 4096},
         1, "insufficient_disk", "insufficient_disk"},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        struct fleet_fanout_plan plan;
        if (!fleet_fanout_plan_build(machines, 3, &cases[i].task, 1, 20, &plan) ||
            plan.assignment_count != 1 || plan.unassigned_count != 0 ||
            plan.assignments[0].machine_index != cases[i].host ||
            strcmp(skip_reason(&plan, 1u - cases[i].host), cases[i].other_reason) != 0 ||
            strcmp(skip_reason(&plan, 2), cases[i].unknown_reason) != 0) {
            fprintf(stderr, "Placement failed for %s\n", cases[i].task.name);
            return false;
        }
    }
    return true;
}

int main(void)
{
    if (!check_portable_jobs()) {
        fputs("Portable job balancing or weight handling failed\n", stderr);
        return 1;
    }
    if (!check_constrained_jobs())
        return 1;
    puts("fleet_fanout_plan_windows_acceptance: PASS (5/5 cases)");
    return 0;
}
