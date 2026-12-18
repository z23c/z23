/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "ztrigger3d/ztrigger3d.h"

#include <inttypes.h>
#include <stdio.h>

static const char *event_name(enum ztr3_event_kind kind)
{
    static const char *const names[] = {"enter", "stay", "exit", "dwell"};
    return (unsigned)kind < 4 ? names[kind] : "unknown";
}

int main(void)
{
    struct ztr3_volume volumes[1];
    struct ztr3_pair pairs[2];
    struct ztr3_event events[4];
    struct ztr3_system sys;
    if (ztr3_init(&sys, volumes, 1, pairs, 2) != ZTR3_OK) return 1;
    struct ztr3_volume_desc desc = {
        .volume_id = 7, .actor_mask = 1, .kind = ZTR3_BOX,
        .shape.box = {.min = {-1, -2, -1}, .max = {1, 2, 1}},
        .exit_pad_m = 0.25f, .dwell_s = 0.5, .enabled = true
    };
    zcontract_handle handle;
    if (ztr3_add(&sys, &desc, &handle) != ZTR3_OK) return 1;
    struct ztr3_actor player = {.actor_id = 42, .mask = 1,
        .position = {-2, 0, 0}};
    const float path[] = {-2, 0, 1.1f, 0, 1.3f};
    for (unsigned i = 0; i < sizeof path / sizeof path[0]; ++i) {
        player.position.x = path[i];
        size_t count = 0;
        if (ztr3_step(&sys, &player, 1, 0.25, events, 4, &count) != ZTR3_OK)
            return 1;
        for (size_t j = 0; j < count; ++j)
            printf("%s volume=%" PRIu64 " actor=%" PRIu64 " dwell=%.2f\n",
                   event_name(events[j].kind), events[j].volume_id,
                   events[j].actor_id, events[j].dwell_elapsed_s);
    }
    return 0;
}
