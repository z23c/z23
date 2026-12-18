/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zrenderqual/zrenderqual.h"
#include <inttypes.h>
#include <stdio.h>

static uint64_t tick(void *ctx)
{
    uint64_t *ns = ctx;
    *ns += 1000;
    return *ns;
}

int main(void)
{
    struct zrq_frame frame;
    uint64_t ns = 0;
    for (unsigned i = 0; i < ZRQ_VIEWS; ++i) {
        if (!zrq_render_frame(&frame, i, tick, &ns, 3000)) {
            fprintf(stderr, "render failed for view %u\n", i);
            return 1;
        }
        printf("view %u rgba %016" PRIx64 " simulated %" PRIu64 " ns peak %" PRIu64 " bytes\n",
               i, frame.digest, frame.stats.max_ns, frame.memory.peak);
    }
    return 0;
}
