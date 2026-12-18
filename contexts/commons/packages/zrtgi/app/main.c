/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "cornell.h"

#include <inttypes.h>
#include <stdio.h>
#include <time.h>

int main(void)
{
    static cornell_workspace workspace;
    cornell_result result;
    clock_t start = clock();
    if (!cornell_run(&workspace, &result, 1)) {
        fputs("zrtgi: Cornell render failed\n", stderr);
        return 1;
    }
    clock_t end = clock();
    double seconds = start != (clock_t)-1 && end > start ?
                     ((double)end - (double)start) / CLOCKS_PER_SEC : 0;
    printf("zrtgi Cornell %dx%d, %d frames, FNV-1a %016" PRIx64 "\n",
           BOX_SIDE, BOX_SIDE, BOX_FRAMES, result.digest);
    printf("left face R %.6f G %.6f (%u px), right face R %.6f G %.6f (%u px)\n",
           result.left_red, result.left_green, result.left_pixels,
           result.right_red, result.right_green, result.right_pixels);
    printf("temporal luminance variance raw %.8f ReSTIR %.8f filtered %.8f\n",
           result.variance[0], result.variance[1], result.variance[2]);
    printf("%" PRIu64 " traced rays, %.3f Mrays/sec\n",
           result.rays, seconds > 0 ? (double)result.rays / (seconds * 1e6) : 0);
    return cornell_passed(&result) ? 0 : 1;
}
