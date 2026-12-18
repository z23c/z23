/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "znpcsocial/znpcsocial.h"

#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    znsoc_graph graph;
    znsoc_edge edges[12];
    znsoc_gossip gossip[24];
} fixture;

static void init(fixture *f)
{
    memset(f, 0, sizeof *f);
    assert(znsoc_init(&f->graph, f->edges, 12, f->gossip, 24) == ZNSOC_OK);
}

static void put(fixture *f, uint64_t from, uint64_t to, double affinity,
                double trust, double familiarity)
{
    znsoc_edge edge = {.from_id = from, .to_id = to, .affinity = affinity,
                       .trust = trust, .respect = affinity / 2.0,
                       .familiarity = familiarity, .bond_kind = ZNSOC_FRIEND,
                       .last_interaction_s = f->graph.time_s,
                       .last_event_kind = ZNSOC_EVENT_COUNT};
    assert(znsoc_put_edge(&f->graph, &edge) == ZNSOC_OK);
}

static znsoc_edge get(const znsoc_graph *g, uint64_t from, uint64_t to)
{
    znsoc_edge edge;
    assert(znsoc_get_edge(g, from, to, &edge) == ZNSOC_OK);
    return edge;
}

static void event(fixture *f, znsoc_event_kind kind, uint64_t actor, uint64_t target,
                  double at)
{
    assert(znsoc_apply_event(&f->graph, &(znsoc_event){kind, actor, target, at, 1.0}) ==
           ZNSOC_OK);
}

static void progression(void)
{
    fixture f, spam;
    znsoc_edge before, after;
    double greet_gain, trust_drop;
    init(&f);
    event(&f, ZNSOC_HELP, 1, 2, 1);
    assert(get(&f.graph, 2, 1).bond_kind == ZNSOC_ACQUAINTANCE);
    event(&f, ZNSOC_TRADE_FAIR, 1, 2, 2);
    event(&f, ZNSOC_HELP, 1, 2, 3);
    event(&f, ZNSOC_TRADE_FAIR, 1, 2, 4);
    before = get(&f.graph, 2, 1);
    assert(before.bond_kind == ZNSOC_FRIEND);
    assert(znsoc_adjust(&f.graph, 2, 1, -0.05, 0, 0, 0, 4) == ZNSOC_OK);
    assert(get(&f.graph, 2, 1).bond_kind == ZNSOC_FRIEND);
    assert(znsoc_adjust(&f.graph, 2, 1, -0.20, 0, 0, 0, 4) == ZNSOC_OK);
    assert(get(&f.graph, 2, 1).bond_kind == ZNSOC_ACQUAINTANCE);
    assert(znsoc_adjust(&f.graph, 2, 1, 0.25, 0, 0, 0, 4) == ZNSOC_OK);
    before = get(&f.graph, 2, 1);
    assert(before.bond_kind == ZNSOC_FRIEND);
    event(&f, ZNSOC_BETRAY, 1, 2, 5);
    after = get(&f.graph, 2, 1);
    greet_gain = 0.06;
    trust_drop = before.trust - after.trust;
    assert(trust_drop > 3.0 * greet_gain);
    assert(after.bond_kind == ZNSOC_ENEMY);
    before = after;
    event(&f, ZNSOC_HELP, 1, 2, 6);
    after = get(&f.graph, 2, 1);
    assert(after.trust > before.trust && after.trust - before.trust < 0.04);

    init(&spam);
    event(&spam, ZNSOC_GREET, 7, 8, 1);
    assert(fabs(get(&spam.graph, 8, 7).affinity - greet_gain) < 1e-15);
    for (unsigned i = 1; i < ZNSOC_SPAM_LIMIT; ++i)
        event(&spam, ZNSOC_GREET, 7, 8, i + 1.0);
    before = get(&spam.graph, 8, 7);
    for (unsigned i = ZNSOC_SPAM_LIMIT; i < ZNSOC_SPAM_LIMIT + 8; ++i)
        event(&spam, ZNSOC_GREET, 7, 8, i + 1.0);
    after = get(&spam.graph, 8, 7);
    assert(after.affinity == before.affinity && after.trust == before.trust);
    assert(after.respect == before.respect && after.familiarity == before.familiarity);
    assert(after.interaction_count == before.interaction_count + 8);

    assert(znsoc_set_roles(&spam.graph, 9, 10, ZNSOC_ROLE_FAMILY, 40) == ZNSOC_OK);
    event(&spam, ZNSOC_BETRAY, 10, 9, 41);
    assert(get(&spam.graph, 9, 10).bond_kind == ZNSOC_FAMILY);
}

static void gossip(fixture *f)
{
    znsoc_edge alice, bob, carol, unchanged;
    size_t shared;
    double delta_alice, delta_bob, delta_carol;
    init(f);
    put(f, 2, 3, 0.6, 0.9, 0.5);
    put(f, 3, 2, 0.6, 0.9, 0.5);
    put(f, 4, 3, 0.4, 0.6, 0.4);
    put(f, 6, 5, -0.5, -0.8, 0.4);
    event(f, ZNSOC_HELP, 1, 2, 1);
    alice = get(&f->graph, 2, 1);
    delta_alice = alice.affinity;
    assert(znsoc_step_gossip(&f->graph, 2, 3, 2, 0.5, &shared) == ZNSOC_OK && shared == 1);
    bob = get(&f->graph, 3, 1);
    delta_bob = bob.affinity;
    assert(znsoc_step_gossip(&f->graph, 3, 4, 3, 0.5, &shared) == ZNSOC_OK && shared == 1);
    carol = get(&f->graph, 4, 1);
    delta_carol = carol.affinity;
    assert(0.0 < delta_carol && delta_carol < delta_bob && delta_bob < delta_alice);
    assert(fabs(delta_bob - delta_alice * 0.9 * 0.5) < 1e-15);
    assert(fabs(delta_carol - delta_bob * 0.6 * 0.5) < 1e-15);
    assert(znsoc_step_gossip(&f->graph, 3, 4, 4, 0.5, &shared) == ZNSOC_OK && shared == 0);
    unchanged = get(&f->graph, 4, 1);
    assert(unchanged.affinity == carol.affinity && unchanged.trust == carol.trust);
    event(f, ZNSOC_HELP, 1, 5, 4);
    assert(znsoc_step_gossip(&f->graph, 5, 6, 4, 0.5, &shared) == ZNSOC_OK && shared == 0);
    assert(znsoc_get_edge(&f->graph, 6, 1, &unchanged) == ZNSOC_NOT_FOUND);
}

static void hop_limit(void)
{
    fixture f;
    size_t shared;
    init(&f);
    for (uint64_t i = 2; i <= 7; ++i) put(&f, i, i - 1, 0.5, 0.9, 0.5);
    event(&f, ZNSOC_HELP, 1, 2, 1);
    for (uint64_t i = 2; i <= 6; ++i) {
        assert(znsoc_step_gossip(&f.graph, i, i + 1, i, 0.5, &shared) == ZNSOC_OK);
        assert(shared == (i <= 5));
    }
    assert(znsoc_get_edge(&f.graph, 6, 1, &(znsoc_edge){0}) == ZNSOC_OK);
    assert(znsoc_get_edge(&f.graph, 7, 1, &(znsoc_edge){0}) == ZNSOC_NOT_FOUND);
}

static void decay_and_queries(void)
{
    fixture f, q;
    znsoc_edge slight, family;
    uint64_t ids[3];
    size_t count;
    znsoc_standing standing;
    const znsoc_faction_member members[] = {{2, 1.0}, {4, 3.0}};
    init(&f);
    put(&f, 1, 2, -0.2, -0.1, 0.0);
    put(&f, 3, 4, -0.2, -0.1, 0.8);
    assert(znsoc_set_roles(&f.graph, 3, 4, ZNSOC_ROLE_FAMILY, 0) == ZNSOC_OK);
    assert(znsoc_decay(&f.graph, 86400.0) == ZNSOC_OK);
    slight = get(&f.graph, 1, 2);
    family = get(&f.graph, 3, 4);
    assert(fabs(slight.affinity) < 0.2 && fabs(family.affinity) > fabs(slight.affinity));
    assert(slight.trust < 0.0 && slight.trust > -0.1 && family.bond_kind == ZNSOC_FAMILY);

    init(&q);
    put(&q, 1, 2, 0.4, 0.4, 0.4);
    put(&q, 1, 3, 0.4, 0.4, 0.4);
    put(&q, 1, 4, 0.6, 0.6, 0.5);
    put(&q, 1, 5, -0.4, -0.4, 0.2);
    put(&q, 1, 6, -0.8, -0.8, 0.4);
    assert(znsoc_query_allies(&q.graph, 1, ids, 2, 3, &count) == ZNSOC_OK);
    assert(count == 2 && ids[0] == 4 && ids[1] == 2);
    assert(znsoc_query_enemies(&q.graph, 1, ids, 2, 3, &count) == ZNSOC_OK);
    assert(count == 2 && ids[0] == 6 && ids[1] == 5);
    put(&q, 2, 9, 0.2, 0.4, 0.3);
    put(&q, 4, 9, 0.8, 0.6, 0.5);
    assert(znsoc_faction_standing(&q.graph, 9, members, 2, &standing) == ZNSOC_OK);
    assert(fabs(standing.affinity - 0.65) < 1e-15);
    assert(fabs(standing.trust - 0.55) < 1e-15 && standing.contributors == 2);
    assert(standing.total_weight == 4.0);
}

static uint64_t digest_bytes(const uint8_t *bytes, size_t size)
{
    uint64_t hash = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < size; ++i)
        hash = (hash ^ bytes[i]) * UINT64_C(1099511628211);
    return hash;
}

static uint64_t digest_graph(const znsoc_graph *g)
{
    uint8_t bytes[4096];
    size_t size;
    assert(znsoc_encode(g, bytes, sizeof bytes, &size) == ZNSOC_OK);
    return digest_bytes(bytes, size);
}

static void persistence(const fixture *source)
{
    fixture decoded, before;
    uint8_t first[4096], second[4096];
    size_t size, second_size, count_a, count_b;
    uint64_t allies_a[6], allies_b[6];
    znsoc_standing standing_a, standing_b;
    const znsoc_faction_member members[] = {{2, 1.0}, {3, 2.0}, {4, 0.5}};
    memset(&decoded, 0, sizeof decoded);
    assert(znsoc_encode(&source->graph, first, sizeof first, &size) == ZNSOC_OK);
    assert(znsoc_decode(&decoded.graph, decoded.edges, 12, decoded.gossip, 24,
                        first, size) == ZNSOC_OK);
    assert(decoded.graph.edge_count == source->graph.edge_count);
    assert(decoded.graph.gossip_count == source->graph.gossip_count);
    assert(memcmp(decoded.edges, source->edges,
                  source->graph.edge_count * sizeof *source->edges) == 0);
    assert(memcmp(decoded.gossip, source->gossip,
                  source->graph.gossip_count * sizeof *source->gossip) == 0);
    assert(znsoc_query_allies(&source->graph, 2, allies_a, 6, 6, &count_a) == ZNSOC_OK);
    assert(znsoc_query_allies(&decoded.graph, 2, allies_b, 6, 6, &count_b) == ZNSOC_OK);
    assert(count_a == count_b && memcmp(allies_a, allies_b, count_a * sizeof(uint64_t)) == 0);
    assert(znsoc_faction_standing(&source->graph, 1, members, 3, &standing_a) == ZNSOC_OK);
    assert(znsoc_faction_standing(&decoded.graph, 1, members, 3, &standing_b) == ZNSOC_OK);
    assert(memcmp(&standing_a, &standing_b, sizeof standing_a) == 0);
    assert(znsoc_encode(&decoded.graph, second, sizeof second, &second_size) == ZNSOC_OK);
    assert(size == second_size && memcmp(first, second, size) == 0);

    before = decoded;
    first[20] ^= 1;
    assert(znsoc_decode(&decoded.graph, decoded.edges, 12, decoded.gossip, 24,
                        first, size) == ZNSOC_CORRUPT);
    assert(memcmp(&before, &decoded, sizeof decoded) == 0);
    assert(znsoc_decode(&decoded.graph, decoded.edges, 12, decoded.gossip, 24,
                        second, size - 1) == ZNSOC_CORRUPT);
    assert(memcmp(&before, &decoded, sizeof decoded) == 0);
    assert(znsoc_decode(&decoded.graph, decoded.edges, 12, decoded.gossip, 24,
                        (const uint8_t *)decoded.edges, size) == ZNSOC_INVALID_ARG);
    assert(memcmp(&before, &decoded, sizeof decoded) == 0);
}

#define ASSERT_UNCHANGED(f, expression) do { \
    fixture snapshot = (f); \
    assert((expression) != ZNSOC_OK); \
    assert(memcmp(&snapshot, &(f), sizeof(f)) == 0); \
} while (0)

static void invalid_inputs(void)
{
    fixture f;
    znsoc_event invalid[] = {
        {ZNSOC_HELP, 1, 1, 0, 1}, {ZNSOC_HELP, 1, 2, NAN, 1},
        {ZNSOC_HELP, 1, 2, INFINITY, 1}, {ZNSOC_HELP, 1, 2, 0, NAN},
        {ZNSOC_HELP, 1, 2, 0, 0}, {ZNSOC_EVENT_COUNT, 1, 2, 0, 1}
    };
    znsoc_edge edge = {.from_id = 1, .to_id = 2, .last_event_kind = ZNSOC_EVENT_COUNT};
    uint64_t ids[2];
    size_t count;
    init(&f);
    assert(znsoc_put_edge(&f.graph, &edge) == ZNSOC_OK);
    for (size_t i = 0; i < sizeof invalid / sizeof invalid[0]; ++i)
        ASSERT_UNCHANGED(f, znsoc_apply_event(&f.graph, &invalid[i]));
    ASSERT_UNCHANGED(f, znsoc_apply_event(&f.graph, NULL));
    ASSERT_UNCHANGED(f, znsoc_apply_event(NULL, &invalid[1]));
    ASSERT_UNCHANGED(f, znsoc_adjust(&f.graph, 1, 1, 0, 0, 0, 0, 0));
    ASSERT_UNCHANGED(f, znsoc_adjust(&f.graph, 1, 2, NAN, 0, 0, 0, 0));
    ASSERT_UNCHANGED(f, znsoc_adjust(&f.graph, 1, 2, 2, 0, 0, 0, 0));
    ASSERT_UNCHANGED(f, znsoc_decay(&f.graph, NAN));
    ASSERT_UNCHANGED(f, znsoc_decay(&f.graph, -1));
    ASSERT_UNCHANGED(f, znsoc_step_gossip(&f.graph, 1, 2, 0, NAN, &count));
    ASSERT_UNCHANGED(f, znsoc_step_gossip(&f.graph, 1, 2, 0, 1, &count));
    ASSERT_UNCHANGED(f, znsoc_step_gossip(&f.graph, 1, 2, 0, 0.5, NULL));
    ASSERT_UNCHANGED(f, znsoc_query_allies(&f.graph, 1, NULL, 2, 2, &count));
    ASSERT_UNCHANGED(f, znsoc_query_allies(&f.graph, 1, ids, 3, 2, &count));
    ASSERT_UNCHANGED(f, znsoc_query_allies(&f.graph, 1, (uint64_t *)f.edges,
                                           2, 2, &count));
    ASSERT_UNCHANGED(f, znsoc_encode(&f.graph, (uint8_t *)f.edges, 100, &count));
    edge.from_id = edge.to_id;
    ASSERT_UNCHANGED(f, znsoc_put_edge(&f.graph, &edge));
    edge.to_id = 2;
    edge.affinity = INFINITY;
    ASSERT_UNCHANGED(f, znsoc_put_edge(&f.graph, &edge));
    edge.from_id = 1;
    edge.affinity = 0;
    edge.interaction_count = UINT64_MAX;
    assert(znsoc_put_edge(&f.graph, &edge) == ZNSOC_OK);
    ASSERT_UNCHANGED(f, znsoc_apply_event(&f.graph,
        &(znsoc_event){ZNSOC_HELP, 2, 1, 0, 1}));
}

static void capacity_is_atomic(void)
{
    struct { znsoc_graph graph; znsoc_edge edges[1]; znsoc_gossip gossip[1]; } f;
    memset(&f, 0, sizeof f);
    assert(znsoc_init(&f.graph, f.edges, 1, f.gossip, 1) == ZNSOC_OK);
    assert(znsoc_apply_event(&f.graph, &(znsoc_event){ZNSOC_HELP, 1, 2, 0, 1}) == ZNSOC_OK);
    {
        unsigned char snapshot[sizeof f];
        memcpy(snapshot, &f, sizeof f);
        assert(znsoc_apply_event(&f.graph, &(znsoc_event){ZNSOC_HELP, 3, 4, 1, 1}) ==
               ZNSOC_CAPACITY);
        assert(memcmp(snapshot, &f, sizeof f) == 0);
    }
}

static void hardening_edges(void)
{
    fixture a, b;
    const znsoc_faction_member members[] = {{2, 1.0}};
    znsoc_edge ea, eb;
    init(&a);
    assert(znsoc_adjust(&a.graph, 1, 2, -0.35, 0.0, 0.0, 0.0, 1.0) == ZNSOC_OK);
    assert(get(&a.graph, 1, 2).bond_kind == ZNSOC_RIVAL);
    assert(znsoc_adjust(&a.graph, 1, 2, -0.40, 0.0, 0.0, 0.0, 2.0) == ZNSOC_OK);
    assert(get(&a.graph, 1, 2).bond_kind == ZNSOC_ENEMY);
    ASSERT_UNCHANGED(a, znsoc_faction_standing(&a.graph, 1, members, 1,
                                               (znsoc_standing *)(void *)&a.graph));

    init(&a);
    init(&b);
    assert(znsoc_adjust(&a.graph, 1, 2, 0.50, 0.40, 0.30, 0.0, 0.0) == ZNSOC_OK);
    assert(znsoc_adjust(&b.graph, 1, 2, 0.50, 0.40, 0.30, 0.0, 0.0) == ZNSOC_OK);
    assert(znsoc_decay(&a.graph, 86400.0) == ZNSOC_OK);
    assert(znsoc_decay(&a.graph, 86400.0) == ZNSOC_OK);
    assert(znsoc_decay(&b.graph, 2.0 * 86400.0) == ZNSOC_OK);
    ea = get(&a.graph, 1, 2);
    eb = get(&b.graph, 1, 2);
    assert(fabs(ea.affinity - eb.affinity) < 1e-12);
    assert(fabs(ea.trust - eb.trust) < 1e-12);
    assert(fabs(ea.respect - eb.respect) < 1e-12);
}

int main(void)
{
    fixture social;
    uint64_t digest;
    progression();
    gossip(&social);
    hop_limit();
    decay_and_queries();
    digest = digest_graph(&social.graph);
    persistence(&social);
    invalid_inputs();
    capacity_is_atomic();
    hardening_edges();
    printf("fnv1a64=%016" PRIx64 "\n", digest);
    assert(digest == UINT64_C(0xd11f75b6bda87ea6));
    puts("znpcsocial tests passed");
    return 0;
}
