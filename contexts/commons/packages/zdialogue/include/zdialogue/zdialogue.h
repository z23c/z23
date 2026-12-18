/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZDIALOGUE_H
#define ZDIALOGUE_H

#include <stddef.h>
#include <stdint.h>

enum {
    ZDG_NODES = 32,
    ZDG_CHOICES = 4,
    ZDG_CONDS = 4,
    ZDG_EFFECTS = 4,
    ZDG_VARS = 8,
    ZDG_FLAG_BITS = 64,
    ZDG_ID_MAX = 32
};

enum {
    ZDG_OK = 0,
    ZDG_ERR_NULL = 1,
    ZDG_ERR_RANGE = 2,
    ZDG_ERR_STATE = 3,
    ZDG_ERR_LOCKED = 4,
    ZDG_ERR_CHOICE = 5,
    ZDG_ERR_ALIAS = 6,
    ZDG_ERR_FULL = 7,
    ZDG_ERR_EMPTY = 8,
    ZDG_ERR_GRAPH = 9
};

enum {
    ZDG_OPEN = 0,
    ZDG_LOCK_FLAG_OFF = 1,
    ZDG_LOCK_FLAG_ON = 2,
    ZDG_LOCK_STAT = 3,
    ZDG_LOCK_SEEN = 4
};

enum {
    ZDG_COND_ALWAYS = 0,
    ZDG_COND_FLAG_SET = 1,
    ZDG_COND_FLAG_CLEAR = 2,
    ZDG_COND_GE = 3,
    ZDG_COND_LE = 4,
    ZDG_COND_EQ = 5,
    ZDG_COND_UNSEEN = 6
};

enum {
    ZDG_EFF_NONE = 0,
    ZDG_EFF_SET_FLAG = 1,
    ZDG_EFF_CLEAR_FLAG = 2,
    ZDG_EFF_ADD = 3,
    ZDG_EFF_SET = 4
};

enum {
    ZDG_ISSUE_DANGLING = 1,
    ZDG_ISSUE_DUP = 2,
    ZDG_ISSUE_ORPHAN = 3,
    ZDG_ISSUE_DEAD = 4
};

typedef struct zdg_cond {
    uint8_t kind;
    uint8_t slot;
    int32_t threshold;
} zdg_cond;

typedef struct zdg_effect {
    uint8_t kind;
    uint8_t slot;
    int32_t amount;
} zdg_effect;

typedef struct zdg_choice {
    uint16_t text_id;
    uint16_t target;
    uint8_t cond_count;
    uint8_t effect_count;
    zdg_cond cond[ZDG_CONDS];
    zdg_effect effect[ZDG_EFFECTS];
} zdg_choice;

/* mood is an expression tag for facial blend weights and the line bubble. */
typedef struct zdg_node {
    uint16_t id;
    uint16_t speaker_id;
    uint32_t text_id;
    uint16_t mood;
    uint16_t next_node;
    uint8_t choice_count;
    uint8_t effect_count;
    zdg_effect effect[ZDG_EFFECTS];
    zdg_choice choice[ZDG_CHOICES];
} zdg_node;

typedef struct zdg_graph {
    const zdg_node *nodes;
    uint16_t count;
    uint16_t start_id;
} zdg_graph;

typedef struct zdg_state {
    uint16_t node_id;
    uint8_t ended;
    uint8_t pad;
    uint64_t flags;
    uint64_t visited;
    int32_t var[ZDG_VARS];
    uint32_t steps;
} zdg_state;

typedef struct zdg_offer {
    uint8_t index;
    uint8_t open;
    uint8_t reason;
    uint16_t text_id;
    uint16_t target;
} zdg_offer;

typedef struct zdg_issue {
    uint8_t code;
    uint8_t pad;
    uint16_t node_id;
    uint16_t target;
} zdg_issue;

int zdg_begin(zdg_state *st, const zdg_graph *graph);
const zdg_node *zdg_at(const zdg_graph *graph, const zdg_state *st);
int zdg_offers(const zdg_graph *graph, const zdg_state *st, zdg_offer *out,
               uint32_t cap, uint32_t *count, int keep_locked);
int zdg_choose(const zdg_graph *graph, zdg_state *st, uint8_t index);
int zdg_advance(const zdg_graph *graph, zdg_state *st);
int zdg_validate(const zdg_graph *graph, zdg_issue *out, uint32_t cap,
                 uint32_t *count);
uint64_t zdg_digest(const zdg_state *st);

#endif
