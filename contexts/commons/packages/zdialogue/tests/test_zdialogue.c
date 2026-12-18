/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#undef NDEBUG
#include <assert.h>
#include "zdialogue/zdialogue.h"
#include <inttypes.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
static void zero_node(zdg_node *n, uint16_t id, uint16_t speaker, uint32_t text,
                      uint16_t mood)
{
    memset(n, 0, sizeof *n);
    n->id = id;
    n->speaker_id = speaker;
    n->text_id = text;
    n->mood = mood;
}

static void push_choice(zdg_node *n, uint16_t text, uint16_t target)
{
    zdg_choice *c = &n->choice[n->choice_count++];
    c->text_id = text;
    c->target = target;
}

static void push_cond(zdg_node *n, uint8_t kind, uint8_t slot, int32_t threshold)
{
    zdg_choice *c = &n->choice[n->choice_count - 1];
    zdg_cond *cond = &c->cond[c->cond_count++];
    cond->kind = kind;
    cond->slot = slot;
    cond->threshold = threshold;
}

static void push_ceff(zdg_node *n, uint8_t kind, uint8_t slot, int32_t amount)
{
    zdg_choice *c = &n->choice[n->choice_count - 1];
    zdg_effect *e = &c->effect[c->effect_count++];
    e->kind = kind;
    e->slot = slot;
    e->amount = amount;
}

static void push_neff(zdg_node *n, uint8_t kind, uint8_t slot, int32_t amount)
{
    zdg_effect *e = &n->effect[n->effect_count++];
    e->kind = kind;
    e->slot = slot;
    e->amount = amount;
}

static void build_story(zdg_node *n)
{
    zero_node(&n[0], 1, 7, 100, 1);
    push_choice(&n[0], 101, 2);
    push_choice(&n[0], 102, 3);
    push_cond(&n[0], ZDG_COND_GE, 0, 5);
    push_ceff(&n[0], ZDG_EFF_SET_FLAG, 0, 0);
    push_ceff(&n[0], ZDG_EFF_ADD, 1, 10);
    push_choice(&n[0], 103, 4);
    push_cond(&n[0], ZDG_COND_UNSEEN, 4, 0);
    push_choice(&n[0], 104, 5);
    push_cond(&n[0], ZDG_COND_FLAG_SET, 0, 0);
    zero_node(&n[1], 2, 7, 200, 2);
    n[1].next_node = 1;
    push_neff(&n[1], ZDG_EFF_ADD, 0, 2);
    zero_node(&n[2], 3, 7, 300, 3);
    push_choice(&n[2], 301, 1);
    zero_node(&n[3], 4, 7, 400, 4);
    push_neff(&n[3], ZDG_EFF_ADD, 1, 1);
    push_choice(&n[3], 401, 1);
    zero_node(&n[4], 5, 7, 500, 5);
    push_neff(&n[4], ZDG_EFF_SET_FLAG, 1, 0);
    push_choice(&n[4], 501, 0);
}

static void expect_offer(const zdg_offer *o, uint8_t index, uint8_t open,
                         uint8_t reason, uint16_t text, uint16_t target)
{
    assert(o->index == index); assert(o->open == open);
    assert(o->reason == reason); assert(o->text_id == text);
    assert(o->target == target);
}

static void expect_state(const zdg_state *a, const zdg_state *b)
{
    assert(a->node_id == b->node_id);
    assert(a->ended == b->ended);
    assert(a->pad == b->pad);
    assert(a->flags == b->flags);
    assert(a->visited == b->visited);
    for (unsigned i = 0; i < ZDG_VARS; i++)
        assert(a->var[i] == b->var[i]);
    assert(a->steps == b->steps);
    assert(zdg_digest(a) == zdg_digest(b));
}

static void reject(const zdg_graph *g, zdg_state *st, uint8_t index, int expect)
{
    zdg_state before = *st;
    assert(zdg_choose(g, st, index) == expect);
    expect_state(st, &before);
}

static void play(const zdg_graph *g, zdg_state *st)
{
    zdg_offer o[4];
    uint32_t n = 0;
    assert(zdg_begin(st, g) == ZDG_OK); assert(zdg_at(g, st)->mood == 1);
    assert(zdg_at(g, st)->speaker_id == 7); assert(zdg_at(g, st)->text_id == 100);
    st->var[0] = 3;
    assert(zdg_advance(g, st) == ZDG_ERR_STATE); assert(st->steps == 0);
    assert(zdg_offers(g, st, o, 4, &n, 1) == ZDG_OK); assert(n == 4);
    expect_offer(&o[0], 0, 1, ZDG_OPEN, 101, 2); expect_offer(&o[1], 1, 0, ZDG_LOCK_STAT, 102, 3);
    expect_offer(&o[2], 2, 1, ZDG_OPEN, 103, 4); expect_offer(&o[3], 3, 0, ZDG_LOCK_FLAG_OFF, 104, 5);
    assert(zdg_offers(g, st, o, 4, &n, 0) == ZDG_OK); assert(n == 2);
    assert(o[0].index == 0); assert(o[1].index == 2);
    reject(g, st, 1, ZDG_ERR_LOCKED); reject(g, st, 4, ZDG_ERR_CHOICE);
    assert(zdg_choose(g, st, 2) == ZDG_OK); assert(st->node_id == 4);
    assert(st->var[1] == 1); assert(st->visited == UINT64_C(0x9));
    assert(zdg_choose(g, st, 0) == ZDG_OK); assert(zdg_offers(g, st, o, 4, &n, 1) == ZDG_OK);
    assert(o[2].reason == ZDG_LOCK_SEEN); assert(zdg_offers(g, st, o, 4, &n, 0) == ZDG_OK);
    assert(n == 1); assert(o[0].index == 0);
    assert(zdg_choose(g, st, 0) == ZDG_OK); assert(st->node_id == 2);
    assert(st->var[0] == 5); assert(zdg_at(g, st)->mood == 2);
    assert(zdg_advance(g, st) == ZDG_OK); assert(st->node_id == 1);
    assert(zdg_offers(g, st, o, 4, &n, 1) == ZDG_OK); assert(o[1].open == 1);
    assert(o[2].reason == ZDG_LOCK_SEEN); assert(zdg_choose(g, st, 1) == ZDG_OK);
    assert(st->node_id == 3); assert(st->flags == 1);
    assert(st->var[1] == 11); assert(zdg_choose(g, st, 0) == ZDG_OK);
    assert(zdg_offers(g, st, o, 4, &n, 0) == ZDG_OK); assert(n == 3);
    assert(o[0].index == 0); assert(o[1].index == 1);
    assert(o[2].index == 3); assert(zdg_choose(g, st, 3) == ZDG_OK);
    assert(st->node_id == 5); assert(st->flags == 3);
    assert(zdg_at(g, st)->mood == 5); assert(zdg_choose(g, st, 0) == ZDG_OK);
    assert(st->ended == 1); assert(st->node_id == 0);
    assert(st->var[0] == 5); assert(st->var[1] == 11);
    assert(st->visited == UINT64_C(0x1f)); assert(st->steps == 8);
    reject(g, st, 0, ZDG_ERR_STATE); assert(zdg_advance(g, st) == ZDG_ERR_STATE);
    assert(st->steps == 8);
}

static uint64_t test_story(void)
{
    zdg_node nodes[5];
    build_story(nodes);
    zdg_graph g = {nodes, 5, 1};
    zdg_issue iss[4];
    uint32_t n = 3;
    zdg_state a, b;
    assert(zdg_validate(&g, iss, 4, &n) == ZDG_OK); assert(n == 0);
    play(&g, &a);
    play(&g, &b);
    expect_state(&a, &b);
    return zdg_digest(&a);
}

static void one_add(int32_t start, int32_t delta, int32_t expect)
{
    zdg_node node;
    zero_node(&node, 1, 1, 1, 1);
    push_choice(&node, 1, 0);
    push_ceff(&node, ZDG_EFF_ADD, 0, delta);
    zdg_graph g = {&node, 1, 1};
    zdg_state st;
    assert(zdg_begin(&st, &g) == ZDG_OK);
    st.var[0] = start;
    assert(zdg_choose(&g, &st, 0) == ZDG_OK); assert(st.var[0] == expect);
    assert(st.ended == 1);
}

static void test_clamp(void)
{
    one_add(INT32_MAX, 1, INT32_MAX); one_add(INT32_MIN, -1, INT32_MIN);
    one_add(INT32_MIN, INT32_MIN, INT32_MIN); one_add(10, -3, 7);
    one_add(2, 40, 42);
    zdg_node node;
    zero_node(&node, 1, 1, 1, 1);
    push_choice(&node, 1, 1);
    push_ceff(&node, ZDG_EFF_SET, 2, 40);
    push_ceff(&node, ZDG_EFF_SET_FLAG, 1, 0);
    push_ceff(&node, ZDG_EFF_CLEAR_FLAG, 4, 0);
    zdg_graph g = {&node, 1, 1};
    zdg_state st;
    assert(zdg_begin(&st, &g) == ZDG_OK);
    st.flags = UINT64_C(1) << 4;
    assert(zdg_choose(&g, &st, 0) == ZDG_OK); assert(st.var[2] == 40);
    assert(st.flags == (UINT64_C(1) << 1)); assert(st.node_id == 1);
}

static int same_issue(const zdg_issue *a, uint8_t code, uint16_t id, uint16_t target)
{
    if (a->code != code)
        return 0;
    if (a->node_id != id)
        return 0;
    return a->target == target;
}

static int find_issue(const zdg_issue *a, uint32_t n, uint8_t code, uint16_t id,
                      uint16_t target)
{
    uint32_t i = 0;
    while (i < n) {
        if (same_issue(&a[i], code, id, target))
            return 1;
        i++;
    }
    return 0;
}

static void test_validate(void)
{
    zdg_node dang, orphan[2], ok[2], loop[2], dup[2];
    zdg_issue iss[8];
    uint32_t n = 0;
    zdg_graph g;
    zero_node(&dang, 1, 1, 1, 1);
    dang.next_node = 9;
    g = (zdg_graph){&dang, 1, 1};
    assert(zdg_validate(&g, iss, 8, &n) == ZDG_OK); assert(find_issue(iss, n, ZDG_ISSUE_DANGLING, 1, 9));
    zero_node(&orphan[0], 1, 1, 1, 1); zero_node(&orphan[1], 2, 2, 2, 2);
    g = (zdg_graph){orphan, 2, 1};
    assert(zdg_validate(&g, iss, 8, &n) == ZDG_OK); assert(n == 1);
    assert(find_issue(iss, n, ZDG_ISSUE_ORPHAN, 2, 0)); zero_node(&ok[0], 1, 1, 1, 1);
    ok[0].next_node = 2;
    zero_node(&ok[1], 2, 1, 2, 1);
    g = (zdg_graph){ok, 2, 1};
    assert(zdg_validate(&g, iss, 8, &n) == ZDG_OK); assert(n == 0);
    zero_node(&loop[0], 1, 1, 1, 1);
    loop[0].next_node = 2;
    zero_node(&loop[1], 2, 1, 2, 1);
    loop[1].next_node = 1;
    g = (zdg_graph){loop, 2, 1};
    assert(zdg_validate(&g, iss, 8, &n) == ZDG_OK); assert(find_issue(iss, n, ZDG_ISSUE_DEAD, 1, 0));
    assert(find_issue(iss, n, ZDG_ISSUE_DEAD, 2, 0)); zero_node(&dup[0], 1, 1, 1, 1);
    zero_node(&dup[1], 1, 1, 1, 1);
    g = (zdg_graph){dup, 2, 1};
    assert(zdg_validate(&g, iss, 8, &n) == ZDG_OK); assert(n == 1);
    assert(find_issue(iss, n, ZDG_ISSUE_DUP, 1, 0));
}

static void test_issue_capacity(void)
{
    zdg_node nodes[32];
    zdg_graph g = {nodes, 32, 0};
    zdg_issue issues[512];
    uint32_t n = 0;
    for (uint16_t i = 0; i < 32; i++) {
        zero_node(&nodes[i], i + 1, 1, 1, 1);
        for (uint16_t target = 33; target <= 36; target++)
            push_choice(&nodes[i], 1, target);
    }
    assert(zdg_validate(&g, issues, 512, &n) == ZDG_OK);
    assert(n == 161);
    assert(find_issue(issues, n, ZDG_ISSUE_DANGLING, 0, 0));
    assert(find_issue(issues, n, ZDG_ISSUE_DANGLING, 32, 36));
    assert(find_issue(issues, n, ZDG_ISSUE_ORPHAN, 32, 0));
    assert(zdg_validate(&g, issues, 161, &n) == ZDG_OK);
    assert(n == 161);
    issues[0].code = 99;
    assert(zdg_validate(&g, issues, 160, &n) == ZDG_ERR_FULL);
    assert(n == 0 && issues[0].code == 99);
}

static void test_count_alias(void)
{
    zdg_node node;
    zdg_state st;
    union { zdg_graph graph; uint32_t count; } g;
    union { zdg_offer offer; zdg_issue issue; uint32_t count; } out;
    zero_node(&node, 1, 1, 8, 1);
    g.graph = (zdg_graph){&node, 1, 1};
    assert(zdg_begin(&st, &g.graph) == ZDG_OK);
    st.steps = 7;
    out.count = 9;
    assert(zdg_offers(&g.graph, &st, NULL, 0, &st.steps, 1) == ZDG_ERR_ALIAS);
    assert(st.steps == 7);
    assert(zdg_offers(&g.graph, &st, NULL, 0, &node.text_id, 1) == ZDG_ERR_ALIAS);
    assert(zdg_validate(&g.graph, NULL, 0, &node.text_id) == ZDG_ERR_ALIAS);
    assert(node.text_id == 8);
    assert(zdg_offers(&g.graph, &st, NULL, 0, &g.count, 1) == ZDG_ERR_ALIAS);
    assert(zdg_validate(&g.graph, NULL, 0, &g.count) == ZDG_ERR_ALIAS);
    assert(g.graph.nodes == &node);
    assert(zdg_offers(&g.graph, &st, &out.offer, 1, &out.count, 1) == ZDG_ERR_ALIAS);
    assert(zdg_validate(&g.graph, &out.issue, 1, &out.count) == ZDG_ERR_ALIAS);
    assert(out.count == 9);
}

static void fill_chain(zdg_node *n, uint16_t count)
{
    uint16_t i = 0;
    while (i < count) {
        zero_node(&n[i], (uint16_t)(i + 1), 1, 1, 1);
        if (i + 1 < count)
            n[i].next_node = (uint16_t)(i + 2);
        i++;
    }
}

static void test_preds(void)
{
    zdg_node node;
    zdg_state st;
    zdg_offer o[3];
    uint32_t n = 0;
    zero_node(&node, 1, 1, 1, 1);
    push_choice(&node, 1, 1);
    push_cond(&node, ZDG_COND_LE, 0, 0);
    push_choice(&node, 2, 1);
    push_cond(&node, ZDG_COND_EQ, 1, 4);
    push_choice(&node, 3, 1);
    push_cond(&node, ZDG_COND_FLAG_CLEAR, 3, 0);
    zdg_graph g = {&node, 1, 1};
    assert(zdg_begin(&st, &g) == ZDG_OK);
    st.var[0] = 1;
    st.var[1] = 4;
    assert(zdg_offers(&g, &st, o, 3, &n, 1) == ZDG_OK); assert(n == 3);
    assert(o[0].open == 0); assert(o[0].reason == ZDG_LOCK_STAT);
    assert(o[1].open == 1); assert(o[2].reason == ZDG_OPEN);
    st.flags = UINT64_C(1) << 3;
    assert(zdg_offers(&g, &st, o, 3, &n, 1) == ZDG_OK); assert(o[2].reason == ZDG_LOCK_FLAG_ON);
    st.var[0] = -2;
    st.var[1] = 0;
    assert(zdg_offers(&g, &st, o, 3, &n, 0) == ZDG_OK); assert(n == 1);
    assert(o[0].index == 0);
}

static void test_guards(void)
{
    zdg_issue iss[2];
    uint32_t n = 5;
    zdg_node nodes[ZDG_NODES], bad, one;
    zdg_state st;
    zdg_offer hold;
    union { zdg_node node; zdg_state st; } alias;
    unsigned char before[sizeof alias];
    zdg_graph empty = {NULL, 0, 1};
    assert(zdg_validate(&empty, NULL, 0, &n) == ZDG_ERR_EMPTY); assert(n == 0);
    assert(zdg_validate(NULL, NULL, 0, NULL) == ZDG_ERR_NULL); assert(zdg_begin(NULL, &empty) == ZDG_ERR_NULL);
    assert(zdg_digest(NULL) == 0); assert(zdg_choose(NULL, NULL, 0) == ZDG_ERR_NULL);
    assert(zdg_advance(NULL, NULL) == ZDG_ERR_NULL); assert(zdg_offers(NULL, NULL, NULL, 0, NULL, 0) == ZDG_ERR_NULL);
    assert(zdg_at(NULL, NULL) == NULL);
    fill_chain(nodes, ZDG_NODES);
    zdg_graph full = {nodes, ZDG_NODES, 1};
    assert(zdg_validate(&full, iss, 2, &n) == ZDG_OK); assert(n == 0);
    zdg_graph over = {nodes, (uint16_t)(ZDG_NODES + 1), 1};
    assert(zdg_validate(&over, iss, 2, &n) == ZDG_ERR_RANGE); zero_node(&bad, 0, 1, 1, 1);
    zdg_graph gb = {&bad, 1, 1};
    assert(zdg_validate(&gb, iss, 2, &n) == ZDG_ERR_RANGE); zero_node(&one, 1, 1, 8, 3);
    push_choice(&one, 9, 0);
    zdg_graph g = {&one, 1, 1};
    assert(zdg_begin(&st, &g) == ZDG_OK);
    hold.index = 9;
    assert(zdg_offers(&g, &st, &hold, 0, &n, 1) == ZDG_ERR_FULL); assert(n == 0);
    assert(hold.index == 9);
    memset(&alias, 0x5a, sizeof alias);
    zero_node(&alias.node, 1, 1, 1, 1);
    push_choice(&alias.node, 1, 0);
    zdg_graph ga = {&alias.node, 1, 1};
    memcpy(before, &alias, sizeof alias);
    assert(zdg_choose(&ga, &alias.st, 0) == ZDG_ERR_ALIAS); assert(memcmp(before, &alias, sizeof alias) == 0);
    assert(zdg_begin(&alias.st, &ga) == ZDG_ERR_ALIAS); assert(memcmp(before, &alias, sizeof alias) == 0);
    assert(zdg_offers(&g, &st, (zdg_offer *)(void *)&st, 1, &n, 1) == ZDG_ERR_ALIAS); assert(n == 0);
    one.choice[0].effect_count = 1;
    one.choice[0].effect[0].kind = ZDG_EFF_ADD;
    one.choice[0].effect[0].slot = ZDG_VARS;
    reject(&g, &st, 0, ZDG_ERR_RANGE);
    one.choice[0].effect_count = 0;
    one.choice_count = 9;
    assert(zdg_choose(&g, &st, 0) == ZDG_ERR_RANGE); assert(zdg_offers(&g, &st, &hold, 1, &n, 1) == ZDG_ERR_RANGE);
}

int main(void)
{
    uint64_t digest = test_story();
    test_clamp();
    test_validate();
    test_issue_capacity();
    test_count_alias();
    test_preds();
    test_guards();
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
