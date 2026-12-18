/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcoinpush/zcoinpush.h"
#include <inttypes.h>
#include <stdio.h>

/* Seed a bed, play a short session and print what a renderer would read. */
int main(void)
{
    static struct zcp_machine m;
    if (!zcp_init(&m, 0.5f) || !zcp_seed_bed(&m, UINT64_C(1), 48))
        return 1;
    for (int t = 0; t < 900; ++t) {
        if (t % 45 == 0) {
            float x = -0.20f + 0.05f * (float)((t / 45 * 3) % 9);
            if (!zcp_insert_coin(&m, x, 0))
                return 1;
        }
        if (!zcp_step(&m, 1.0f / 60.0f))
            return 1;
        if (t % 150 == 0)
            printf("t=%d pusher_z=%.3f won=%" PRIu32 " lost=%" PRIu32 "\n", t,
                   (double)m.pusher_z, m.coins_won, m.coins_lost);
    }
    printf("score=%" PRIu32 " digest=%016" PRIx64 "\n", m.score, zcp_digest(&m));
    return 0;
}
