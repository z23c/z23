/* SPDX-License-Identifier: Apache-2.0 */
#include "zreplay/zreplay.h"

#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    zrp_run runs[4];
    uint64_t hashes[16];
    uint8_t frames[4], position = 0;
    zrp_log log;
    zrp_storage storage = {runs, 4, hashes, 16, frames, sizeof frames};
    if (!zrp_init(&log, storage, 4, 1))
        return 1;
    for (uint32_t t = 0; t < 16; ++t) {
        uint32_t input = t / 4;
        position += input;
        if (!zrp_append(&log, input, &position))
            return 1;
    }
    zrp_event event;
    if (!zrp_inspect(&log, 12, &event) || !event.frame || *event.frame != 15)
        return 1;
    printf("tick 12 position %u, replay digest %016" PRIx64 "\n",
           (unsigned)*event.frame, zrp_digest(&log));
    return 0;
}
