/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zquestgm/zquestgm.h"
#include <inttypes.h>
#include <stdio.h>

int main(void)
{
    static const zqgm_quest_def beacon = {
        .id = 1, .xp = 50, .gold = 10, .faction = 0,
        .win_rep = 120, .fail_rep = -60,
        .stages = {{9, 1, ZQGM_LOSS, 0},
                   {14, ZQGM_WIN, ZQGM_WIN, ZQGM_OMEN_SOLSTICE},
                   {1, ZQGM_WIN, ZQGM_LOSS, 0},
                   {1, ZQGM_WIN, ZQGM_LOSS, 0}},
    };
    zqgm_state state;
    zqgm_event event;
    uint32_t revealed;
    uint64_t digest;
    if (!zqgm_init(&state) || !zqgm_add_quest(&state, &beacon) ||
        !zqgm_apply_omen(&state, ZQGM_OMEN_SOLSTICE, &revealed) ||
        !zqgm_advance_event(&state, 1, 11, &event) ||
        !zqgm_digest(&state, &digest))
        return 1;
    printf("stage=%u revealed=%" PRIu32 " digest=%016" PRIx64 "\n",
           (unsigned)event.to_stage, revealed, digest);
    return 0;
}
