// SPDX-License-Identifier: Apache-2.0
#include "zworldcrdt/zworldcrdt.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    zcrdt_state s;
    zcrdt_delta batch[2];
    if (zcrdt_init(&s, 1, 100) || zcrdt_put(&s, 42, 10, 1000) ||
        zcrdt_add(&s, 42, 2, 1001) || zcrdt_delete(&s, 7, 1002) ||
        zcrdt_drain(&s, batch, 2) != 2 || zcrdt_compact_epoch(&s, s.clock))
        return 1;
    printf("records=%zu digest=%016" PRIx64 "\n", s.count, zcrdt_state_digest(&s));
    return 0;
}
