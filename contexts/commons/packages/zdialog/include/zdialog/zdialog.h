/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZDIALOG_H
#define ZDIALOG_H

#include <stdint.h>

enum zdlg_cmp {
    ZDLG_CMP_ANY = 0, ZDLG_CMP_EQ = 1, ZDLG_CMP_NE = 2,
    ZDLG_CMP_GE = 3, ZDLG_CMP_LE = 4
};

struct zdlg_cond {
    uint16_t var_id;
    enum zdlg_cmp op;
    int64_t rhs;
};

enum zdlg_eff_op { ZDLG_EFF_NONE = 0, ZDLG_EFF_SET = 1, ZDLG_EFF_ADD = 2 };

struct zdlg_effect {
    uint16_t var_id;
    enum zdlg_eff_op op;
    int64_t val;
};

struct zdlg_choice {
    uint32_t choice_id;
    uint32_t next_node_id; /* Zero ends the conversation. */
    uint32_t text_key;
    struct zdlg_cond cond;
    struct zdlg_effect eff;
    bool once_only;
};

struct zdlg_node {
    uint32_t node_id;
    uint32_t speaker_id;
    uint32_t line_key;
    uint32_t choice_start;
    uint32_t choice_count;
};

struct zdlg_graph {
    const struct zdlg_node *nodes;
    uint32_t node_count;
    const struct zdlg_choice *choices;
    uint32_t choice_count;
    uint32_t start_node_id;
};

struct zdlg_session {
    uint32_t current_node_id;
    bool finished;
    int64_t vars[32];
    uint64_t visited_nodes_mask;
    uint64_t used_choices_mask;
    uint32_t steps;
};

bool zdlg_graph_validate(const struct zdlg_graph *g);
bool zdlg_session_start(struct zdlg_session *s, const struct zdlg_graph *g);
bool zdlg_list_available(const struct zdlg_session *s, const struct zdlg_graph *g,
                         uint32_t *out_choice_ids, uint32_t out_cap, uint32_t *out_count);
bool zdlg_choose(struct zdlg_session *s, const struct zdlg_graph *g,
                 uint32_t choice_id, uint32_t *out_next_node_id);
bool zdlg_audit_reachable(const struct zdlg_graph *g, uint32_t *out_unreachable_nodes,
                          uint32_t out_cap, uint32_t *out_unreachable_count);
uint64_t zdlg_session_digest(const struct zdlg_session *s);

#endif
