/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zinterior/zinterior.h"
#include <inttypes.h>
#include <stdio.h>

static zint_scratch g_scratch;

int main(void)
{
    const zint_spec spec = {ZINT_TAVERN, 12000, 9000, 4000, 7};
    static zint_layout layout;
    const zint_status made = zint_generate(&spec, &layout);
    if (made != ZINT_OK) {
        printf("generate failed: %d\n", (int)made);
        return 1;
    }
    const zint_status path = zint_validate_clear_path(&layout, &g_scratch);
    printf("furniture=%u walls=%u path=%d digest=%016" PRIx64 "\n", layout.furniture_count,
           layout.wall_count, (int)path, zint_digest(&layout));
    return path == ZINT_OK ? 0 : 1;
}
