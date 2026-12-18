/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zframegraph/zframegraph.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static bool zfg_ok(zfg_status status)
{
    if (status != ZFG_OK) fprintf(stderr, "zframegraph step: %s\n", zfg_status_name(status));
    return status == ZFG_OK;
}

static bool zfg_smoke(zfg_plan *plan)
{
    zfg_resource resources[3];
    zfg_pass passes[3];
    zfg_usage usages[5];
    zfg_dependency dependencies[8];
    zfg_scheduled_pass schedule[3];
    zfg_barrier barriers[16];
    zfg_semaphore semaphores[8];
    zfg_allocation allocations[3];
    _Alignas(64) unsigned char bytes[1024];
    zfg_graph graph;
    if (!zfg_ok(zfg_init(&graph, resources, 3, passes, 3, usages, 5, dependencies, 8)))
        return false;
    for (uint32_t i = 0; i < 3; ++i) {
        zfg_resource_desc desc = {
            .id = i, .size = 256, .alignment = 64,
            .initial_layout = i == 2 ? ZFG_LAYOUT_PRESENT : ZFG_LAYOUT_UNDEFINED,
            .initial_access = i == 2 ? ZFG_ACCESS_PRESENT_READ : ZFG_ACCESS_NONE,
            .transient = i < 2, .external = i == 2
        };
        if (!zfg_ok(zfg_add_resource(&graph, &desc))) return false;
        zfg_pass_desc pass = { .id = i, .queue = i == 0 ? ZFG_ASYNC_COMPUTE : ZFG_GRAPHICS };
        if (!zfg_ok(zfg_add_pass(&graph, &pass))) return false;
    }
    const zfg_usage uses[] = {
        { 0, 0, ZFG_WRITE, ZFG_LAYOUT_GENERAL, ZFG_ACCESS_SHADER_WRITE },
        { 1, 0, ZFG_READ, ZFG_LAYOUT_SHADER_READ, ZFG_ACCESS_SHADER_READ },
        { 1, 1, ZFG_WRITE, ZFG_LAYOUT_GENERAL, ZFG_ACCESS_SHADER_WRITE },
        { 2, 1, ZFG_READ, ZFG_LAYOUT_SHADER_READ, ZFG_ACCESS_SHADER_READ },
        { 2, 2, ZFG_PRESENT, ZFG_LAYOUT_PRESENT, ZFG_ACCESS_PRESENT_READ }
    };
    for (size_t i = 0; i < sizeof uses / sizeof uses[0]; ++i)
        if (!zfg_ok(zfg_add_usage(&graph, &uses[i]))) return false;
    *plan = (zfg_plan){
        .passes = schedule, .pass_capacity = 3,
        .barriers = barriers, .barrier_capacity = 16,
        .semaphores = semaphores, .semaphore_capacity = 8,
        .allocations = allocations, .allocation_capacity = 3
    };
    zfg_workspace workspace = { bytes, sizeof bytes };
    return zfg_ok(zfg_compile(&graph, &workspace, plan)) && plan->pass_count == 3 &&
        plan->semaphore_count == 1 && plan->semaphores[0].signal_pass == 0 &&
        plan->semaphores[0].wait_pass == 1 && plan->allocation_count == 2;
}

int main(int argc, char **argv)
{
    if (argc != 2 || strcmp(argv[1], "selftest") != 0) {
        fputs("usage: zframegraph selftest\n", stderr);
        return 2;
    }
    zfg_plan plan;
    if (!zfg_smoke(&plan)) {
        fputs("zframegraph selftest: failed\n", stderr);
        return 1;
    }
    if (printf("zframegraph selftest: ok, peak %" PRIu64 " bytes, digest %016" PRIx64 "\n",
               plan.peak_bytes, plan.digest) < 0) return 1;
    return fflush(stdout) != 0;
}
