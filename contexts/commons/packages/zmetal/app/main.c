/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "frame.h"

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    frame_result frame;
    if (!build_frame(&frame)) {
        fputs("Frame planning failed\n", stderr);
        return 1;
    }
    size_t fences = 0;
    for (size_t i = 0; i < frame.sync_count; ++i)
        fences += frame.sync[i].kind == ZMT_FENCE;

    printf("DRAM bandwidth saved per frame: %" PRIu64 " bytes\n", frame.render.dram_saved);
    printf("VRAM alias reduction: %" PRIu32 ".%02" PRIu32 "%% (%" PRIu64 " bytes)\n",
           frame.heap.reduction_basis_points / 100, frame.heap.reduction_basis_points % 100,
           frame.heap.saved_bytes);
    printf("Fences: %zu, cross-queue event edges: %zu\n", fences, frame.sync_count - fences);
    printf("Session digest: %016" PRIx64 "\n", frame.digest);
    return 0;
}
