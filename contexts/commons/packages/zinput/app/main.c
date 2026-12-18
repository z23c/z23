/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zinput/zinput.h"

#include <inttypes.h>
#include <stdio.h>

enum { ACT_MOVE, ACT_JUMP, ACT_DROP_COIN };
enum { BTN_SPACE = 1 };

static int setup(zin_map *m)
{
    const zin_curve aim = {0.15f, 0.95f, 1.5f, 0.25f, 0.1f};
    uint8_t curve = 0;
    if (zin_map_init(m) || zin_map_add_curve(m, &aim, &curve))
        return 1;
    const zin_binding binds[] = {
        {ZIN_CTX_ON_FOOT, ZIN_BIND_STICK, ACT_MOVE, 0, 1, curve},
        {ZIN_CTX_ON_FOOT, ZIN_BIND_BUTTON, ACT_JUMP, BTN_SPACE, 0, 0},
        {ZIN_CTX_MINIGAME, ZIN_BIND_BUTTON, ACT_DROP_COIN, BTN_SPACE, 0, 0},
    };
    for (size_t i = 0; i < sizeof binds / sizeof binds[0]; ++i)
        if (zin_map_bind(m, &binds[i]))
            return 1;
    return 0;
}

/* Walk, jump, then step up to a coin pusher and press the same key. */
int main(void)
{
    static zin_map map;
    static zin_tracker tracker;
    if (setup(&map) || zin_tracker_init(&tracker, ZIN_BUFFER_US))
        return 1;
    for (unsigned frame = 0; frame < 120; ++frame) {
        zin_raw raw = {0};
        zin_frame f;
        uint64_t now = (uint64_t)frame * 16667u;
        raw.axes[0] = 0.6f;
        raw.axes[1] = 0.6f;
        if (zin_raw_set(&raw, BTN_SPACE, frame % 40u < 8u))
            return 1;
        if (frame == 60 &&
            zin_map_set_active(&map, map.active | zin_ctx_bit(ZIN_CTX_MINIGAME)))
            return 1;
        if (zin_map_evaluate(&map, &raw, &f) ||
            zin_tracker_update(&tracker, &f, now))
            return 1;
        if (zin_buffer_consume(&tracker, ACT_JUMP, now))
            printf("frame %u: jump (move %.3f %.3f)\n", frame,
                   (double)tracker.x[ACT_MOVE], (double)tracker.y[ACT_MOVE]);
        if (zin_buffer_consume(&tracker, ACT_DROP_COIN, now))
            printf("frame %u: drop coin\n", frame);
    }
    printf("digest=%016" PRIx64 "\n", zin_digest(&tracker));
    return 0;
}
