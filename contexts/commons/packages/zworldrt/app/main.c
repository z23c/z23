/* SPDX-License-Identifier: Apache-2.0 */
#include "zworldrt/zworldrt.h"
#include <stdio.h>
#include <time.h>

enum { COUNT = 10000, FRAMES = 120 };
static zwrt_block blocks[3 * ((COUNT + ZWRT_WIDTH - 1) / ZWRT_WIDTH)];
static zwrt_edit edits[COUNT];
static zwrt_instance instances[COUNT];

int main(void)
{
    zwrt_world w;
    if (!zwrt_init(&w, blocks, sizeof(blocks)/sizeof(*blocks), COUNT, 4, COUNT))
        return 1;
    for (int i = 0; i < COUNT; i++) {
        edits[i] = (zwrt_edit){.action = ZWRT_SPAWN, .value = {
            .kind = i % 6, .world_pos = {i%100 - 50, 0, i/100 - 20},
            .vel = {0.25,0,0}, .quat = {0,0,0,1}, .bounds_radius = 0.5}};
    }
    zwrt_frame f = {.edits = edits, .edit_count = COUNT, .out = instances,
        .capacity = COUNT, .camera = {{0}, 0.1, 100, 1, 1}};
    if (!zwrt_run(&w, &f))
        return 1;
    f.edit_count = 0;
    uint64_t worst = 0;
    uint32_t peak = 0;
    for (int i = 0; i < FRAMES; i++) {
        struct timespec a, b;
        f.elapsed_ns = i % 3 == 0 ? 8333334 : 8333333;
        if (!timespec_get(&a, TIME_UTC) || !zwrt_run(&w, &f) || !timespec_get(&b, TIME_UTC))
            return 1;
        double ns = difftime(b.tv_sec, a.tv_sec) * 1e9 + (b.tv_nsec - a.tv_nsec);
        if (!(ns > 0 && ns < 1e15))
            return 1;
        if (ns > worst)
            worst = (uint64_t)ns;
        if (f.visible > peak)
            peak = f.visible;
    }
    /* Model instanced batches of 32 and 256 KiB resident per authored asset. */
    uint32_t draws = (peak + 31) / 32, mib = COUNT / 4;
    printf("CPU worst %.3f ms over %d frames, peak visible %u, modeled %u draws, %u MiB\n",
           worst / 1e6, FRAMES, peak, draws, mib);
    for (int i = 0; i < 3; i++)
        printf("%s %s\n", zwrt_profile_budget(i)->name,
               zwrt_qualifies(i, worst, draws, mib) ? "pass" : "over budget");
    return 0;
}
