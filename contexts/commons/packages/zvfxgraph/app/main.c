/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "scenario.h"

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    uint64_t digest = 0;
    uint32_t visible = 0;
    enum zvfx_err status = zvfx_demo(&digest, &visible);
    if (status != ZVFX_OK) {
        fprintf(stderr, "zvfxgraph: %s\n", zvfx_err_str(status));
        return 1;
    }
    printf("visible=%" PRIu32 " digest=%016" PRIx64 "\n", visible, digest);
    return 0;
}
