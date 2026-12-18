/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zquest/zquest.h"

static bool node_valid(const zqst_dialogue *g, const zqst_node *n)
{
    if (n->choices > ZQST_CHOICES)
        return false;
    for (uint32_t i = 0; i < n->choices; ++i) {
        const zqst_choice *c = &n->choice[i];
        if ((c->next != ZQST_END && c->next >= g->count) ||
            (c->required_flags & c->forbidden_flags))
            return false;
    }
    return true;
}

bool zqst_dialogue_valid(const zqst_dialogue *g)
{
    if (!g || !g->count || g->count > ZQST_NODES)
        return false;
    for (uint32_t i = 0; i < g->count; ++i)
        if (!node_valid(g, &g->node[i]))
            return false;
    return true;
}

uint32_t zqst_dialogue_visible(const zqst_dialogue *g, uint32_t node,
                               uint64_t flags)
{
    if (!zqst_dialogue_valid(g) || node >= g->count)
        return 0;
    const zqst_node *n = &g->node[node];
    uint32_t mask = 0;
    for (uint32_t i = 0; i < n->choices; ++i) {
        const zqst_choice *c = &n->choice[i];
        if ((flags & c->required_flags) == c->required_flags &&
            !(flags & c->forbidden_flags))
            mask |= UINT32_C(1) << i;
    }
    return mask;
}

bool zqst_dialogue_choose(const zqst_dialogue *g, uint32_t *node,
                          uint64_t *flags, uint32_t choice)
{
    if (!node || !flags || choice >= ZQST_CHOICES ||
        !(zqst_dialogue_visible(g, *node, *flags) & (UINT32_C(1) << choice)))
        return false;
    const zqst_choice *c = &g->node[*node].choice[choice];
    *flags |= c->set_flags;
    *node = c->next;
    return true;
}
