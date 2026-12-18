/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/* A four-second two-character scene: camera cuts, an emotion, two speech
 * bubbles, a dolly move and a spotlight curve, played at 30 Hz. */
#include "zsequencer/zsequencer.h"

#include <inttypes.h>
#include <stdio.h>

static const zseq_key light_keys[] = { { 0.0, 0.2, 0.0, 0.0 },
                                       { 4.0, 1.0, 0.0, 0.0 } };
static const zseq_xform_key dolly_keys[] = {
    { 0.0, { 0.0, 1.6, 6.0 }, { 0.0, 0.0, 0.0, 1.0 } },
    { 4.0, { 2.0, 1.6, 4.0 }, { 0.0, 1.0, 0.0, 0.0 } }
};
static const zseq_event events[] = {
    { 0.0, 0.0, 0.0, ZSEQ_CAMERA_CUT, 0u, 1u, "" },
    { 0.5, 1.5, 0.0, ZSEQ_BUBBLE_TEXT, 1u, 0u, "You came back." },
    { 1.0, 2.0, 0.0, ZSEQ_SET_EMOTION, 2u, 4u, "" },
    { 2.0, 0.0, 0.5, ZSEQ_CAMERA_CUT, 0u, 2u, "" },
    { 2.5, 1.0, 0.0, ZSEQ_BUBBLE_TEXT, 2u, 0u, "I said I would." },
    { 3.5, 0.0, 0.0, ZSEQ_PLAY_SOUND, 0u, 9u, "" }
};

int main(void)
{
    zseq_curve light;
    zseq_xform_track dolly;
    if (zseq_curve_init(&light, light_keys, 2u, ZSEQ_HERMITE) != ZSEQ_OK ||
        zseq_xform_init(&dolly, dolly_keys, 2u, ZSEQ_LINEAR) != ZSEQ_OK)
        return 1;
    const zseq_sequence scene = { 4.0, &light, 1u, &dolly, 1u,
                                  events, 6u, 0u };
    zseq_player player;
    if (zseq_player_init(&player, &scene) != ZSEQ_OK ||
        zseq_play(&player) != ZSEQ_OK)
        return 1;
    while (player.playing) {
        zseq_fired fired[8];
        uint32_t count = 0u;
        if (zseq_update(&player, 1.0 / 30.0, fired, 8u, &count) != ZSEQ_OK)
            return 1;
        for (uint32_t i = 0; i < count; ++i) {
            const zseq_event *e = &events[fired[i].event_index];
            printf("%.2f kind=%d actor=%" PRIu32 " value=%" PRIu32 " %s\n",
                   fired[i].time, (int)e->kind, e->actor, e->value, e->text);
        }
    }
    uint64_t digest = 0u;
    if (zseq_digest(&player, &digest) != ZSEQ_OK) return 1;
    printf("zsequencer demo digest %016" PRIx64 "\n", digest);
    return 0;
}
