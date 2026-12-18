// SPDX-License-Identifier: Apache-2.0
// purpose: Demonstrate page assignment and a chart corner in atlas UVs.
#include "zatlas/zatlas.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    zatl_config cfg = {128, 64, 2, 2, true};
    zatl_rect charts[] = {{1, 40, 80}, {2, 96, 36}, {3, 28, 28}};
    zatl_placement out[3];
    zatl_space scratch[32];
    zatl_stats stats;
    if (zatl_pack(cfg, charts, 3, out, 3, scratch, 32, &stats) != ZATL_OK) {
        fputs("Atlas packing failed\n", stderr);
        return 1;
    }
    printf("pages=%" PRIu32 " occupancy=%.2f%% digest=%016" PRIx64 "\n",
           stats.pages, stats.occupancy * 100, zatl_digest(out, 3));
    for (size_t i = 0; i < 3; ++i) {
        zatl_transform t;
        if (!zatl_make_transform(cfg, &out[i], true, &t))
            return 1;
        zatl_uv uv = zatl_forward(t, (zatl_uv){0, 0});
        printf("chart=%" PRIu32 " page=%" PRIu32 " origin=(%.6f, %.6f)\n",
               out[i].id, out[i].page_index, uv.u, uv.v);
    }
    return 0;
}
