/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zexpression/zexpression.h"

#include <stdio.h>

static void line(zdg_node *node, uint16_t id, uint16_t speaker, uint16_t mood,
                 uint16_t next)
{
    node->id = id;
    node->speaker_id = speaker;
    node->text_id = id;
    node->mood = mood;
    node->next_node = next;
    node->choice_count = 0;
    node->effect_count = 0;
}

static uint64_t talk(void)
{
    zdg_node nodes[3] = {0};
    zdg_graph graph;
    zdg_state state;
    zexp_actor actor;
    zb_cue cues[4];
    uint64_t fold = UINT64_C(14695981039346656037);
    int i;
    line(&nodes[0], 1, 1, ZFAC_JOY, 2);
    line(&nodes[1], 2, 2, ZFAC_NEUTRAL, 3);
    line(&nodes[2], 3, 1, ZFAC_SURPRISE, 0);
    graph.nodes = nodes;
    graph.count = 3;
    graph.start_id = 1;
    cues[0] = (zb_cue){ZFAC_MBP, 1.35, 1.42, 1.50, 1.0};
    cues[1] = (zb_cue){ZFAC_AA, 1.50, 1.66, 1.86, 1.0};
    cues[2] = (zb_cue){ZFAC_EE, 1.86, 2.02, 2.20, 0.9};
    cues[3] = (zb_cue){ZFAC_OO, 2.20, 2.36, 2.55, 1.0};
    if (zdg_begin(&state, &graph) != ZDG_OK)
        return 0;
    if (zexp_init(&actor, 1, 1) != ZEXP_OK)
        return 0;
    for (i = 0; i < 300; ++i) {
        zexp_output out;
        enum zfac_emotion emotion = i < 180 ? ZFAC_JOY : ZFAC_SURPRISE;
        zfac_vec gaze;
        if (i == 160 && zdg_advance(&graph, &state) != ZDG_OK)
            return 0;
        if (i == 230 && zdg_advance(&graph, &state) != ZDG_OK)
            return 0;
        gaze = (zfac_vec){0.0, 0.0, 1.0};
        if (i < 100)
            gaze.x = -0.8;
        else if (i < 200)
            gaze.x = 0.8;
        else
            gaze.y = 0.6;
        if (zexp_step(&actor, 1.0 / 60.0, emotion, gaze, cues, 4, &graph, &state,
                      &out) != ZEXP_OK)
            return 0;
        fold = (fold ^ zexp_digest(&out)) * UINT64_C(1099511628211);
    }
    return fold;
}

int main(void)
{
    uint64_t digest = talk();
    if (!digest)
        return 1;
    printf("%016llx\n", (unsigned long long)digest);
    return 0;
}
