/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zdialog/zdialog.h"

#include <stddef.h>

static uint64_t id_bit(uint32_t id)
{
    if (id == 0 || id > 64)
        return 0;
    return UINT64_C(1) << (id - 1);
}

static uint64_t node_set(const struct zdlg_graph *g)
{
    uint64_t ids = 0;
    for (uint32_t i = 0; i < g->node_count; ++i) {
        const struct zdlg_node *n = &g->nodes[i];
        uint64_t bit = id_bit(n->node_id);
        if (!bit || (ids & bit) || n->choice_start > g->choice_count ||
            n->choice_count > g->choice_count - n->choice_start)
            return 0;
        ids |= bit;
    }
    return ids;
}

static bool choice_ok(const struct zdlg_choice *c, uint64_t nodes)
{
    return (!c->next_node_id || (nodes & id_bit(c->next_node_id))) &&
           c->cond.var_id < 32 && c->eff.var_id < 32 &&
           (unsigned)c->cond.op <= ZDLG_CMP_LE &&
           (unsigned)c->eff.op <= ZDLG_EFF_ADD;
}

bool zdlg_graph_validate(const struct zdlg_graph *g)
{
    if (!g || !g->nodes || g->node_count > 64 || g->choice_count > 64 ||
        (g->choice_count && !g->choices))
        return false;
    uint64_t nodes = node_set(g);
    if (!(nodes & id_bit(g->start_node_id)))
        return false;
    uint64_t choices = 0;
    for (uint32_t i = 0; i < g->choice_count; ++i) {
        const struct zdlg_choice *c = &g->choices[i];
        uint64_t bit = id_bit(c->choice_id);
        if (!bit || (choices & bit) || !choice_ok(c, nodes))
            return false;
        choices |= bit;
    }
    return true;
}

bool zdlg_session_start(struct zdlg_session *s, const struct zdlg_graph *g)
{
    if (!s)
        return false;
    *s = (struct zdlg_session){0};
    if (!zdlg_graph_validate(g))
        return false;
    s->current_node_id = g->start_node_id;
    s->visited_nodes_mask = id_bit(s->current_node_id);
    return true;
}

static const struct zdlg_node *current(const struct zdlg_session *s, const struct zdlg_graph *g)
{
    if (!s || s->finished || !zdlg_graph_validate(g))
        return NULL;
    for (uint32_t i = 0; i < g->node_count; ++i)
        if (g->nodes[i].node_id == s->current_node_id)
            return &g->nodes[i];
    return NULL;
}

static bool available(const struct zdlg_session *s, const struct zdlg_choice *c)
{
    if (c->once_only && (s->used_choices_mask & id_bit(c->choice_id)))
        return false;
    int64_t value = s->vars[c->cond.var_id];
    switch (c->cond.op) {
    case ZDLG_CMP_ANY: return true;
    case ZDLG_CMP_EQ: return value == c->cond.rhs;
    case ZDLG_CMP_NE: return value != c->cond.rhs;
    case ZDLG_CMP_GE: return value >= c->cond.rhs;
    case ZDLG_CMP_LE: return value <= c->cond.rhs;
    }
    return false;
}

static bool clear_list(uint32_t *out, uint32_t cap, uint32_t *count)
{
    if (count)
        *count = 0;
    if (out)
        for (uint32_t i = 0; i < cap; ++i)
            out[i] = 0;
    return count && (out || !cap);
}

static bool emit(const uint32_t ids[64], uint32_t size, uint32_t *out, uint32_t cap,
                 uint32_t *count)
{
    if (size > cap)
        return false;
    for (uint32_t i = 0; i < size; ++i)
        out[i] = ids[i];
    *count = size;
    return true;
}

bool zdlg_list_available(const struct zdlg_session *s, const struct zdlg_graph *g,
                         uint32_t *out, uint32_t cap, uint32_t *count)
{
    if (!clear_list(out, cap, count))
        return false;
    const struct zdlg_node *n = current(s, g);
    if (!n)
        return false;
    uint32_t ids[64], size = 0;
    for (uint32_t i = 0; i < n->choice_count; ++i) {
        const struct zdlg_choice *c = &g->choices[n->choice_start + i];
        if (available(s, c))
            ids[size++] = c->choice_id;
    }
    return emit(ids, size, out, cap, count);
}

static bool apply(struct zdlg_session *s, struct zdlg_effect e)
{
    int64_t *v = &s->vars[e.var_id];
    if (e.op == ZDLG_EFF_SET)
        *v = e.val;
    if (e.op == ZDLG_EFF_ADD) {
        if ((e.val > 0 && *v > INT64_MAX - e.val) ||
            (e.val < 0 && *v < INT64_MIN - e.val))
            return false;
        *v += e.val;
    }
    return true;
}

bool zdlg_choose(struct zdlg_session *s, const struct zdlg_graph *g,
                 uint32_t choice_id, uint32_t *next)
{
    if (!next)
        return false;
    *next = 0;
    const struct zdlg_node *n = current(s, g);
    if (!n || s->steps == UINT32_MAX)
        return false;
    for (uint32_t i = 0; i < n->choice_count; ++i) {
        const struct zdlg_choice *c = &g->choices[n->choice_start + i];
        if (c->choice_id != choice_id)
            continue;
        if (!available(s, c) || !apply(s, c->eff))
            return false;
        s->used_choices_mask |= id_bit(choice_id);
        s->visited_nodes_mask |= id_bit(c->next_node_id);
        s->current_node_id = c->next_node_id;
        s->finished = !c->next_node_id;
        ++s->steps;
        *next = c->next_node_id;
        return true;
    }
    return false;
}

bool zdlg_audit_reachable(const struct zdlg_graph *g, uint32_t *out, uint32_t cap,
                          uint32_t *count)
{
    if (!clear_list(out, cap, count) || !zdlg_graph_validate(g))
        return false;
    uint64_t frontier = id_bit(g->start_node_id), seen = 0;
    while (frontier) {
        seen |= frontier;
        uint64_t targets = 0;
        for (uint32_t i = 0; i < g->node_count; ++i) {
            const struct zdlg_node *n = &g->nodes[i];
            if (!(frontier & id_bit(n->node_id)))
                continue;
            for (uint32_t j = 0; j < n->choice_count; ++j)
                targets |= id_bit(g->choices[n->choice_start + j].next_node_id);
        }
        frontier = targets & ~seen;
    }
    uint64_t missing = node_set(g) & ~seen;
    uint32_t ids[64], size = 0;
    for (uint32_t id = 1; id <= 64; ++id)
        if (missing & id_bit(id))
            ids[size++] = id;
    return emit(ids, size, out, cap, count);
}

static uint64_t hash_bytes(uint64_t hash, uint64_t value, unsigned bytes)
{
    for (unsigned i = 0; i < bytes; ++i) {
        hash ^= value & 255;
        hash *= UINT64_C(1099511628211);
        value >>= 8;
    }
    return hash;
}

uint64_t zdlg_session_digest(const struct zdlg_session *s)
{
    if (!s)
        return 0;
    uint64_t hash = hash_bytes(UINT64_C(14695981039346656037), s->current_node_id, 4);
    hash = hash_bytes(hash, s->finished, 1);
    for (unsigned i = 0; i < 32; ++i)
        hash = hash_bytes(hash, (uint64_t)s->vars[i], 8);
    hash = hash_bytes(hash, s->visited_nodes_mask, 8);
    hash = hash_bytes(hash, s->used_choices_mask, 8);
    return hash_bytes(hash, s->steps, 4);
}
