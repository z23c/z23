/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "ztracequal/ztracequal.h"

#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

#define CHECK(test) do { if (!(test)) { fprintf(stderr, "failed %s\n", #test); return 1; } } while (0)

static bool cleared(const void *object, size_t size)
{
    const unsigned char *bytes = object;
    for (size_t i = 0; i < size; ++i)
        if (bytes[i]) return false;
    return true;
}

static int failures(zrt_bvh *tree)
{
    ztq_report report;
    memset(&report, 0xa5, sizeof report);
    CHECK(!ztq_qualify_all(NULL, &report));
    CHECK(cleared(&report, sizeof report));
    memset(tree, 0xa5, sizeof *tree);
    CHECK(!ztq_qualify_all(tree, NULL));
    CHECK(cleared(tree, sizeof *tree));
    CHECK(!ztq_qualify_all(NULL, NULL));
    return 0;
}

int main(void)
{
    static zrt_bvh tree;
    ztq_report a, b;
    CHECK(!failures(&tree));
    CHECK(ztq_qualify_all(&tree, &a));
    CHECK(cleared(&tree, sizeof tree));
    CHECK(fabs(a.floor_distance - 5) < 1e-12);
    CHECK(fabs(a.box_distance - 2) < 1e-12);
    CHECK(fabs(a.blocker_distance - 2.5) < 1e-12);
    CHECK(a.shadow == 0 && a.lit > a.shadow && isfinite(a.lit));
    CHECK(a.peak > 0 && a.peak <= 1);
    CHECK(a.furnace_error >= 0 && a.furnace_error <= 1e-6);
    CHECK(a.variance[0] > a.variance[1] && a.variance[1] > a.variance[2]);
    CHECK(a.variance[2] > 0 && isfinite(a.variance[0]));
    CHECK(ztq_qualify_all(&tree, &b));
    CHECK(!memcmp(a.rgba, b.rgba, sizeof a.rgba));
    CHECK(a.digest == b.digest);
    printf("fnv1a64=%016" PRIx64 "\n", a.digest);
    CHECK(a.digest == UINT64_C(0x2947f5ad9530f57d));
    return 0;
}
