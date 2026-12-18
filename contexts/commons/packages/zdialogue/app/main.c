/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zdialogue/zdialogue.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static void line(const zdg_node *node)
{
    printf("speaker %u mood %u text %u\n", (unsigned)node->speaker_id,
           (unsigned)node->mood, (unsigned)node->text_id);
}

int main(void)
{
    zdg_node nodes[2];
    memset(nodes, 0, sizeof nodes);
    nodes[0].id = 1;
    nodes[0].speaker_id = 3;
    nodes[0].text_id = 10;
    nodes[0].mood = 2;
    nodes[0].choice_count = 1;
    nodes[0].choice[0].text_id = 11;
    nodes[0].choice[0].target = 2;
    nodes[0].choice[0].effect_count = 1;
    nodes[0].choice[0].effect[0].kind = ZDG_EFF_ADD;
    nodes[0].choice[0].effect[0].slot = 0;
    nodes[0].choice[0].effect[0].amount = 1;
    nodes[1].id = 2;
    nodes[1].speaker_id = 3;
    nodes[1].text_id = 12;
    nodes[1].mood = 4;
    zdg_graph graph = {nodes, 2, 1};
    zdg_issue iss[4];
    uint32_t count = 0;
    zdg_state st;
    if (zdg_validate(&graph, iss, 4, &count) != ZDG_OK)
        return 1;
    if (count != 0)
        return 1;
    if (zdg_begin(&st, &graph) != ZDG_OK)
        return 1;
    line(zdg_at(&graph, &st));
    if (zdg_choose(&graph, &st, 0) != ZDG_OK)
        return 1;
    line(zdg_at(&graph, &st));
    if (zdg_advance(&graph, &st) != ZDG_OK)
        return 1;
    if (!st.ended)
        return 1;
    printf("%016" PRIx64 "\n", zdg_digest(&st));
    return 0;
}
