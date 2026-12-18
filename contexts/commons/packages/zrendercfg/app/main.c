/* SPDX-License-Identifier: Apache-2.0 */
/* purpose: Print a reproducible reference profile and lighting sample. */
#include "zrendercfg/zrendercfg.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    const zrc_caps caps = {12288, 8192, true, true, true, true, true};
    zrc_budget b;
    uint64_t digest;
    double cd, depth;
    if (!zrc_point_cd(1000, &cd) || !zrc_depth(0.1, -100, &depth) ||
        !zrc_select(&caps, &b) || !zrc_digest(&caps, &digest)) {
        fputs("Reference profile rejected\n", stderr);
        return 1;
    }
    printf("1000 lm = %.5f cd, depth %.6f, tier %u, frame %" PRIu32
           " MB, zrc_digest %016" PRIx64 "\n",
           cd, depth, (unsigned)b.tier, b.frame_mb, digest);
    return 0;
}
