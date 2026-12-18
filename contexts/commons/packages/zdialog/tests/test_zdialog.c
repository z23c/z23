/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zdialog/zdialog.h"

#include <assert.h>
#include <inttypes.h>
#include <stdio.h>

static const struct zdlg_node nodes[] = {
    {51, 0, 0, 0, 0}, {64, 2, 20, 2, 2}, {1, 1, 10, 0, 2}, {7, 0, 0, 4, 0}
};
static const struct zdlg_choice choices[] = {
    {1, 1, 11, {}, {0, ZDLG_EFF_SET, 5}, true},
    {2, 64, 12, {0, ZDLG_CMP_GE, 3}, {0, ZDLG_EFF_ADD, -3}, false},
    {3, 64, 21, {}, {1, ZDLG_EFF_ADD, 1}, true},
    {64, 0, 22, {1, ZDLG_CMP_EQ, 1}, {}, false}
};
static const struct zdlg_graph story = {nodes, 4, choices, 4, 1};

static void rejected(struct zdlg_session *s, const struct zdlg_graph *g, uint32_t id)
{
    uint64_t before = zdlg_session_digest(s);
    uint32_t next = 99;
    assert(!zdlg_choose(s, g, id, &next));
    assert(next == 0);
    assert(before == zdlg_session_digest(s));
}

static void expect_one(const struct zdlg_session *s, uint32_t id)
{
    uint32_t out[4], count;
    assert(zdlg_list_available(s, &story, out, 4, &count));
    assert(count == 1);
    assert(out[0] == id);
}

static void replay(void)
{
    struct zdlg_session s;
    uint32_t next;
    assert(zdlg_session_start(&s, &story));
    assert(s.visited_nodes_mask == 1);
    expect_one(&s, 1);
    rejected(&s, &story, 2);
    rejected(&s, &story, 3);
    assert(zdlg_choose(&s, &story, 1, &next));
    assert(s.vars[0] == 5);
    expect_one(&s, 2);
    rejected(&s, &story, 1);
    assert(zdlg_choose(&s, &story, 2, &next));
    assert(next == 64);
    assert(s.vars[0] == 2);
    expect_one(&s, 3);
    rejected(&s, &story, 64);
    assert(zdlg_choose(&s, &story, 3, &next));
    expect_one(&s, 64);
    assert(zdlg_choose(&s, &story, 64, &next));
    assert(next == 0);
    assert(s.finished);
    assert(s.steps == 4);
    assert(s.visited_nodes_mask == UINT64_C(0x8000000000000001));
    assert(s.used_choices_mask == UINT64_C(0x8000000000000007));
    rejected(&s, &story, 64);
    uint64_t digest = zdlg_session_digest(&s);
    assert(digest == UINT64_C(0x88c6f7063474aad));
    printf("%016" PRIx64 "\n", digest);
}

static void limits(void)
{
    struct zdlg_choice c = {1, 1, 0, {}, {31, ZDLG_EFF_ADD, 1}, false};
    const struct zdlg_node n = {1, 0, 0, 0, 1};
    const struct zdlg_graph g = {&n, 1, &c, 1, 1};
    struct zdlg_session s;
    uint32_t next;
    assert(zdlg_session_start(&s, &g));
    s.vars[31] = INT64_MAX;
    rejected(&s, &g, 1);
    c.eff.val = INT64_MIN;
    assert(zdlg_choose(&s, &g, 1, &next));
    assert(s.vars[31] == -1);
    rejected(&s, &g, 1);
    c.eff.val = -1;
    s.vars[31] = INT64_MIN;
    rejected(&s, &g, 1);
    c.eff.val = 1;
    s.steps = UINT32_MAX;
    rejected(&s, &g, 1);
}

static void audit(void)
{
    uint32_t out[2] = {9, 9}, count = 9;
    assert(!zdlg_audit_reachable(&story, out, 1, &count));
    assert(!count && !out[0] && out[1] == 9);
    assert(zdlg_audit_reachable(&story, out, 2, &count));
    assert(count == 2 && out[0] == 7 && out[1] == 51);
    const struct zdlg_graph dead = {nodes, 1, NULL, 0, 51};
    struct zdlg_session s;
    assert(zdlg_session_start(&s, &dead));
    assert(zdlg_list_available(&s, &dead, NULL, 0, &count));
    assert(!count && !s.finished);
    assert(zdlg_audit_reachable(&dead, NULL, 0, &count));
    assert(!count);
}

static void guards(void)
{
    struct zdlg_choice cs[] = {choices[0], choices[1]};
    struct zdlg_graph g = {nodes + 2, 1, cs, 2, 1};
    cs[0].cond = (struct zdlg_cond){0, ZDLG_CMP_NE, 1};
    cs[1].next_node_id = 0;
    cs[1].cond = (struct zdlg_cond){0, ZDLG_CMP_LE, 0};
    struct zdlg_session s;
    uint32_t out[2], count;
    assert(zdlg_session_start(&s, &g));
    assert(zdlg_list_available(&s, &g, out, 2, &count));
    assert(count == 2 && out[0] == 1 && out[1] == 2);
    assert(!zdlg_list_available(&s, &g, out, 1, &count));
    assert(!count && !out[0]);
    s.vars[0] = 1;
    rejected(&s, &g, 1);
    rejected(&s, &g, 2);
}

static void bad_graphs(void)
{
    struct zdlg_graph g = story;
    struct zdlg_node ns[] = {nodes[2], nodes[1]};
    g.nodes = ns;
    g.node_count = 2;
    assert(zdlg_graph_validate(&g));
    ns[1].node_id = 1;
    assert(!zdlg_graph_validate(&g));
    ns[1] = nodes[1];
    ns[0].choice_start = UINT32_MAX;
    assert(!zdlg_graph_validate(&g));
    ns[0] = nodes[2];
    ns[0].choice_count = UINT32_MAX;
    assert(!zdlg_graph_validate(&g));
    g = story;
    g.start_node_id = 2;
    assert(!zdlg_graph_validate(&g));
    g.node_count = 65;
    assert(!zdlg_graph_validate(&g));
    struct zdlg_session s = {.steps = 1};
    assert(!zdlg_session_start(&s, &g));
    assert(!s.steps);
    assert(!zdlg_graph_validate(NULL));
    assert(!zdlg_session_digest(NULL));
}

static void bad_choices(void)
{
    struct zdlg_choice cs[] = {choices[0], choices[1], choices[2], choices[3]};
    struct zdlg_graph g = story;
    g.choices = cs;
    cs[0].choice_id = 2;
    assert(!zdlg_graph_validate(&g));
    cs[0].choice_id = 65;
    assert(!zdlg_graph_validate(&g));
    cs[0].choice_id = 0;
    assert(!zdlg_graph_validate(&g));
    cs[0] = choices[0];
    cs[0].next_node_id = 4;
    assert(!zdlg_graph_validate(&g));
    cs[0] = choices[0];
    cs[0].cond.var_id = 32;
    assert(!zdlg_graph_validate(&g));
    cs[0] = choices[0];
    cs[0].eff.var_id = 32;
    assert(!zdlg_graph_validate(&g));
    cs[0] = choices[0];
    cs[0].cond.op = (enum zdlg_cmp)5;
    assert(!zdlg_graph_validate(&g));
    cs[0] = choices[0];
    cs[0].eff.op = (enum zdlg_eff_op)-1;
    assert(!zdlg_graph_validate(&g));
}

int main(void)
{
    replay();
    limits();
    audit();
    guards();
    bad_graphs();
    bad_choices();
    return 0;
}
