/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include <inttypes.h>
#include <stdio.h>
#include "fixture.h"

static void moving_stats(struct fixture *f)
{
    const struct zup_config cfg = zup_default_config(SW, SH, DW, DH);
    size_t disoccluded = 0, clipped = 0;
    for (unsigned frame = 0; frame < 12; ++frame) {
        struct zup_frame_io io = fixture_io(f, frame);
        struct zup_jitter j;
        assert(zup_jitter_sample(SW, DW, frame, &j) == ZCONTRACT_OK);
        io.jitter_x = 0.45f * j.x;
        io.jitter_y = 0.45f * j.y;
        render_mover(f, frame, &io);
        struct zup_stats stats;
        assert(zup_resolve(&cfg, &io, &stats) == ZCONTRACT_OK);
        disoccluded += stats.disoccluded;
        clipped += stats.history_clipped;
    }
    printf("Moving sequence disoccluded %zu (%.6f), history clipped %zu (%.6f)\n",
           disoccluded, (double)disoccluded / (11 * DN), clipped, (double)clipped / (11 * DN));
}

int main(void)
{
    static struct fixture f;
    const struct benchmark b = fixture_benchmark(&f);
    printf("Bilinear %.6f dB, temporal %.6f dB, gain %.6f dB, RMSE %.6f\n",
           b.bilinear.psnr_db, b.upscale.psnr_db, b.upscale.psnr_db - b.bilinear.psnr_db,
           b.upscale.rmse);
    printf("Disoccluded %.6f, history clipped %.6f\n",
           b.upscale.disoccluded_ratio, b.upscale.history_clipped_ratio);
    for (unsigned i = 0; i < FRAMES; ++i)
        printf("Frame %u %.6f dB\n", i + 1, b.psnr[i]);
    moving_stats(&f);
    printf("digest=%016" PRIx64 "\n", b.digest);
    return 0;
}
