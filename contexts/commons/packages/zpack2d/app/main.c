/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zpack2d/zpack2d.h"

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    const struct zp2_rect_in glyphs[] = {{65, 11, 16}, {66, 10, 16}, {67, 15, 9}, {68, 8, 12}};
    struct zp2_cfg cfg = {.padding = 1, .allow_rotate = true};
    struct zp2_rect_out out[4];
    struct zp2_stats stats;
    bool ok;
    if (!zp2_min_pow2_atlas(glyphs, 4, cfg.padding, cfg.allow_rotate, 64,
                            &cfg.atlas_w, &cfg.atlas_h) ||
        !zp2_pack(&cfg, glyphs, 4, out, &stats) || stats.failed_count ||
        !zp2_verify_disjoint(cfg.atlas_w, cfg.atlas_h, cfg.padding, out, 4, &ok) || !ok) {
        fputs("Glyph layout could not be verified.\n", stderr);
        return 1;
    }
    printf("%ux%u atlas, %.1f%% occupied\n", (unsigned)cfg.atlas_w, (unsigned)cfg.atlas_h,
           100.0 * stats.occupancy);
    for (unsigned i = 0; i < 4; ++i) {
        const struct zp2_rect_out *r = &out[i];
        printf("glyph %" PRIu32 " at (%u,%u)%s UV (%.4f,%.4f)-(%.4f,%.4f)\n",
               r->id, (unsigned)r->x, (unsigned)r->y, r->rotated ? " rotated" : "",
               r->u0, r->v0, r->u1, r->v1);
    }
    return 0;
}
