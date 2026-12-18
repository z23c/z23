// SPDX-License-Identifier: Apache-2.0
#include "zvtex/zvtex.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    zvtx_cache cache;
    size_t pages[21];
    zvtx_slot slots[4];
    zvtx_config config = {1, 2, 2, 2, 1};
    zvtx_tile feedback[] = {{0, 0, 3, 2}, {0, 0, 3, 2}};
    zvtx_request scratch[4], queue[1];
    if (!zvtx_init(&cache, config, pages, 21, slots, 4))
        return 1;
    zvtx_mapping before = zvtx_resolve_indirection(&cache, feedback[0], 1);
    if (zvtx_plan(&cache, 1, feedback, 2, scratch, 4, queue, 1) != 1)
        return 1;
    zvtx_mapping dst = zvtx_target(&cache, queue[0].tile);
    // Simulate a completed copy into dst.
    if (!dst.valid || !zvtx_publish(&cache, queue[0].tile, 1))
        return 1;
    zvtx_mapping after = zvtx_resolve_indirection(&cache, feedback[0], 1);
    printf("mip %" PRIu32 " -> %" PRIu32 ", hits %zu, digest %016" PRIx64 "\n",
           before.resident_mip, after.resident_mip, queue[0].count, zvtx_digest(&cache));
    return !(before.valid && before.resident_mip == 2 && after.valid &&
             after.resident_mip == 0 && queue[0].count == 2);
}
