/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "znpcsocial/znpcsocial.h"

#include <stdio.h>

int main(void)
{
    znsoc_graph graph;
    znsoc_edge edges[8] = {0}, opinion;
    znsoc_gossip gossip[4] = {0};
    znsoc_edge trust = {.from_id = 3, .to_id = 2, .affinity = 0.6,
                        .trust = 0.9, .respect = 0.5, .familiarity = 0.5,
                        .bond_kind = ZNSOC_FRIEND,
                        .last_event_kind = ZNSOC_EVENT_COUNT};
    const znsoc_event help = {ZNSOC_HELP, 1, 2, 1.0, 1.0};
    size_t shared;
    if (znsoc_init(&graph, edges, 8, gossip, 4) != ZNSOC_OK ||
        znsoc_put_edge(&graph, &trust) != ZNSOC_OK ||
        znsoc_apply_event(&graph, &help) != ZNSOC_OK ||
        znsoc_step_gossip(&graph, 2, 3, 2.0, 0.5, &shared) != ZNSOC_OK ||
        znsoc_get_edge(&graph, 3, 1, &opinion) != ZNSOC_OK) {
        fputs("social simulation failed\n", stderr);
        return 1;
    }
    printf("shared=%zu affinity=%.6f trust=%.6f bond=%d\n",
           shared, opinion.affinity, opinion.trust, (int)opinion.bond_kind);
    return 0;
}
