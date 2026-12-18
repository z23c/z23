/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "znpcqual/znpcqual.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    struct znq_report r;
    if (!znq_run_suite(&r)) {
        fputs("NPC courtyard qualification failed\n", stderr);
        return 1;
    }
    printf("paths=%u longest=%u cells, min distance=%.6f m, arrivals=%u\n"
           "patrol/evade/recover/goal=%u/%u/%u/%u, steps=%u, fnv1a64=%016" PRIx64 "\n",
           r.paths, r.longest_path, r.min_distance, r.arrivals,
           r.entries[0], r.entries[1], r.entries[2], r.entries[3], r.steps, r.digest);
    return 0;
}
