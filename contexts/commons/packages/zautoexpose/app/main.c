/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zautoexpose/zautoexpose.h"

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    struct zae_params params;
    struct zae_histogram histogram;
    struct zae_state state = {0.0f, 0.0f, 1.0f};
    float source[48];
    float destination[48];
    uint64_t digest = 0;
    unsigned i;
    if (zae_params_init(&params) != ZCONTRACT_OK)
        return 1;
    for (i = 0; i < 48u; ++i)
        source[i] = 0.20f;
    source[0] = 8.0f;
    source[1] = 8.0f;
    source[2] = 8.0f;
    if (zae_build_histogram(source, 4, 4, &params, &histogram) != ZCONTRACT_OK)
        return 1;
    if (zae_adapt_step(&state, histogram.target_ev, 0.25f, false, &params) != ZCONTRACT_OK)
        return 1;
    if (zae_apply_exposure_and_flare(source, destination, 4, 4, state.exposure_scale, &params) !=
        ZCONTRACT_OK)
        return 1;
    if (zae_image_digest(destination, 4, 4, &digest) != ZCONTRACT_OK)
        return 1;
    printf("avg %.6f ev %.6f scale %.6f digest %016" PRIx64 "\n", (double)histogram.avg_lum,
           (double)histogram.target_ev, (double)state.exposure_scale, digest);
    return 0;
}
