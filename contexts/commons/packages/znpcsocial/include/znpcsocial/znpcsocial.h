/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZNPCSOCIAL_H
#define ZNPCSOCIAL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ZNSOC_FORMAT_VERSION 1u
#define ZNSOC_GOSSIP_MAX_HOPS 4u
#define ZNSOC_GOSSIP_MIN_TRUST 0.3
#define ZNSOC_SPAM_LIMIT 32u

typedef enum {
    ZNSOC_OK = 0,
    ZNSOC_INVALID_ARG,
    ZNSOC_OUT_OF_RANGE,
    ZNSOC_CAPACITY,
    ZNSOC_NOT_FOUND,
    ZNSOC_CORRUPT,
    ZNSOC_OVERFLOW,
    ZNSOC_UNSUPPORTED
} znsoc_err;

typedef enum {
    ZNSOC_STRANGER = 0,
    ZNSOC_ACQUAINTANCE,
    ZNSOC_FRIEND,
    ZNSOC_FAMILY,
    ZNSOC_COWORKER,
    ZNSOC_RIVAL,
    ZNSOC_ENEMY
} znsoc_bond_kind;

typedef enum {
    ZNSOC_GREET = 0,
    ZNSOC_HELP,
    ZNSOC_GIFT,
    ZNSOC_INSULT,
    ZNSOC_BETRAY,
    ZNSOC_DEFEND,
    ZNSOC_WITNESS_CRIME,
    ZNSOC_TRADE_FAIR,
    ZNSOC_EVENT_COUNT
} znsoc_event_kind;

enum { ZNSOC_ROLE_FAMILY = 1u, ZNSOC_ROLE_COWORKER = 2u };

typedef struct {
    uint64_t from_id, to_id;
    double affinity, trust, respect, familiarity;
    znsoc_bond_kind bond_kind;
    uint32_t role_flags;
    double last_interaction_s;
    uint64_t interaction_count;
    uint32_t repeat_count;
    uint32_t last_event_kind;
} znsoc_edge;

typedef struct {
    uint64_t id, knower_id, subject_id, origin_id;
    double affinity_delta, trust_delta, respect_delta;
    double created_s;
    uint32_t hop_count;
} znsoc_gossip;

typedef struct {
    znsoc_edge *edges;
    size_t edge_count, edge_capacity;
    znsoc_gossip *gossip;
    size_t gossip_count, gossip_capacity;
    uint64_t next_gossip_id;
    double time_s;
} znsoc_graph;

typedef struct {
    znsoc_event_kind kind;
    uint64_t actor_id, target_id;
    double timestamp_s, strength;
} znsoc_event;

typedef struct {
    uint64_t id;
    double weight;
} znsoc_faction_member;

typedef struct {
    double affinity, trust, respect, score, total_weight;
    size_t contributors;
} znsoc_standing;

/* All storage remains caller-owned. Capacities must be nonzero. */
znsoc_err znsoc_init(znsoc_graph *graph, znsoc_edge *edges, size_t edge_capacity,
                     znsoc_gossip *gossip, size_t gossip_capacity);
const char *znsoc_err_str(znsoc_err error);
znsoc_err znsoc_get_edge(const znsoc_graph *graph, uint64_t from_id, uint64_t to_id,
                         znsoc_edge *out);
znsoc_err znsoc_put_edge(znsoc_graph *graph, const znsoc_edge *edge);
znsoc_err znsoc_adjust(znsoc_graph *graph, uint64_t from_id, uint64_t to_id,
                       double affinity_delta, double trust_delta, double respect_delta,
                       double familiarity_delta, double timestamp_s);
znsoc_err znsoc_set_roles(znsoc_graph *graph, uint64_t from_id, uint64_t to_id,
                          uint32_t role_flags, double timestamp_s);

/* Events alter the target's directed opinion of the actor. */
znsoc_err znsoc_apply_event(znsoc_graph *graph, const znsoc_event *event);
znsoc_err znsoc_decay(znsoc_graph *graph, double elapsed_s);
/* The listener must trust the teller. Already known rumors are ignored. */
znsoc_err znsoc_step_gossip(znsoc_graph *graph, uint64_t teller_id,
                            uint64_t listener_id, double timestamp_s,
                            double gossip_attenuation, size_t *out_shared);

znsoc_err znsoc_query_allies(const znsoc_graph *graph, uint64_t id, uint64_t *out,
                             size_t top_k, size_t capacity, size_t *out_count);
znsoc_err znsoc_query_enemies(const znsoc_graph *graph, uint64_t id, uint64_t *out,
                              size_t top_k, size_t capacity, size_t *out_count);
znsoc_err znsoc_faction_standing(const znsoc_graph *graph, uint64_t subject_id,
                                 const znsoc_faction_member *members, size_t count,
                                 znsoc_standing *out);

/* Versioned records use explicit little-endian fields and a trailing checksum. */
znsoc_err znsoc_encode_size(const znsoc_graph *graph, size_t *out_size);
znsoc_err znsoc_encode(const znsoc_graph *graph, uint8_t *out, size_t capacity,
                       size_t *out_written);
/* No graph or backing-table byte changes unless the entire blob is valid. */
znsoc_err znsoc_decode(znsoc_graph *graph, znsoc_edge *edges, size_t edge_capacity,
                       znsoc_gossip *gossip, size_t gossip_capacity,
                       const uint8_t *data, size_t size);

#endif
