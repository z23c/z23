/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zgpu/zgpu.h"
#include "deferred.h"

#include <stdio.h>
#include <string.h>

static bool selftest(void)
{
    alignas(16) float arena[12];
    struct zgpu_slot slots[3];
    struct zgpu_device d;
    if (!zgpu_device_init_cpu(&d, arena, sizeof(arena), sizeof(arena), slots, 3)) return false;
    zgpu_buf_t a = zgpu_alloc(&d, 4 * sizeof(float), 16, true);
    zgpu_buf_t b = zgpu_alloc(&d, 4 * sizeof(float), 16, true);
    zgpu_buf_t out = zgpu_alloc(&d, 4 * sizeof(float), 16, true);
    if (!a || !b || !out) return false;
    memcpy(zgpu_map(&d, a), (float[]){1, 2, 3, 4}, 4 * sizeof(float));
    memcpy(zgpu_map(&d, b), (float[]){4, 3, 2, 1}, 4 * sizeof(float));
    struct zgpu_verify_report report;
    if (!zgpu_dispatch_vec_add_f32(&d, out, a, b, 4) ||
        !zgpu_verify_f32((float[]){5, 5, 5, 5}, zgpu_map(&d, out), 4, 0, 0, &report))
        return false;
    return zgpu_device_mark_lost(&d) && zgpu_device_recover(&d) && !zgpu_map(&d, out);
}

int main(int argc, char **argv)
{
    if (argc != 2 || strcmp(argv[1], "selftest") != 0) {
        fputs("usage: zgpu selftest\n", stderr);
        return 2;
    }
    struct zgpu_plan plan;
    if (!selftest() || !zgpu_graph_compile(&deferred, &plan) ||
        !zgpu_graph_exec_cpu_ref(&deferred, &plan)) {
        fputs("zgpu selftest: failed\n", stderr);
        return 1;
    }
    if (printf("Deferred PBR graph %u passes, %u barriers, %.2f%% VRAM savings\n",
               plan.count, plan.barrier_count, plan.savings_pct) < 0) return 1;
    return puts("zgpu selftest: ok") < 0 || fflush(stdout) != 0;
}
