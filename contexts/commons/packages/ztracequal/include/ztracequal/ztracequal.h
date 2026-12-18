/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZTRACEQUAL_H
#define ZTRACEQUAL_H

#include "zraytrace/zraytrace.h"

enum { ZTQ_SIDE = 16, ZTQ_PIXELS = ZTQ_SIDE * ZTQ_SIDE };

typedef struct {
    double floor_distance, box_distance, blocker_distance;
    double lit, shadow;
    double variance[3]; /* Mean per-channel variance across seeds at 1, 8, 64 spp. */
    double furnace_error, peak;
    uint8_t rgba[4 * ZTQ_PIXELS];
    uint64_t digest;
} ztq_report;

/* Supply separate writable objects. The BVH is reusable scratch (prefer
 * static storage on small stacks). Both objects are cleared on failure. */
bool ztq_qualify_all(zrt_bvh *scratch, ztq_report *out);

#endif
