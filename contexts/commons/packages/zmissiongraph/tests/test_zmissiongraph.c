/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#undef NDEBUG
#include <assert.h>

#include "zmissiongraph/zmissiongraph.h"

#include <float.h>
#include <inttypes.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

enum { Pickup = 10, Stealth = 20, Speed = 30, Deliver = 40, Recovery = 50,
       Debrief = 60, Bonus = 70 };

static zmg_node objective(uint32_t id, zmg_kind kind, uint32_t count, double time, bool all)
{
    return (zmg_node){ .node_id = id, .kind = kind, .target_count = count,
                       .time_limit_s = time, .require_all_prereqs = all };
}

static void edge(zmg_graph *graph, uint32_t from, uint32_t to, zmg_edge_kind kind)
{
    assert(zmg_add_edge(graph, (zmg_edge){from, to, kind}));
}

static zmg_node node(const zmg_graph *graph, uint32_t id)
{
    for (size_t i = 0; i < graph->node_count; ++i)
        if (graph->nodes[i].node_id == id) return graph->nodes[i];
    assert(false);
    return (zmg_node){0};
}

static void setup(zmg_graph *graph)
{
    const zmg_node nodes[] = {
        objective(Bonus, ZMG_OPTIONAL_BONUS, 5, 0, true),
        objective(Recovery, ZMG_ESCORT, 2, 3, true),
        objective(Deliver, ZMG_DELIVER, 1, 2.5, true),
        objective(Stealth, ZMG_CHOICE, 1, 0, true),
        objective(Debrief, ZMG_INTERACT, 1, 0, false),
        objective(Pickup, ZMG_COLLECT, 2, 0, true),
        objective(Speed, ZMG_CHOICE, 1, 0, true),
    };
    for (size_t i = 0; i < sizeof(nodes) / sizeof(nodes[0]); ++i)
        assert(zmg_add_node(graph, nodes[i]));
    edge(graph, Stealth, Speed, ZMG_MUTUAL_EXCLUSION);
    edge(graph, Pickup, Speed, ZMG_PREREQUISITE);
    edge(graph, Pickup, Stealth, ZMG_PREREQUISITE);
    edge(graph, Pickup, Bonus, ZMG_PREREQUISITE);
    edge(graph, Speed, Deliver, ZMG_BRANCH_ON_SUCCESS);
    edge(graph, Stealth, Deliver, ZMG_BRANCH_ON_SUCCESS);
    edge(graph, Deliver, Recovery, ZMG_BRANCH_ON_FAIL);
    edge(graph, Deliver, Debrief, ZMG_PREREQUISITE);
    edge(graph, Recovery, Debrief, ZMG_PREREQUISITE);
}

static uint64_t fnv(uint64_t digest, const uint8_t *bytes, size_t len)
{
    for (size_t i = 0; i < len; ++i)
        digest = (digest ^ bytes[i]) * UINT64_C(1099511628211);
    return digest;
}

static uint64_t record(uint64_t digest, const zmg_graph *graph)
{
    uint8_t bytes[ZMG_BLOB_MAX];
    size_t size = zmg_encode(graph, bytes, sizeof(bytes));
    assert(size != 0);
    return fnv(digest, bytes, size);
}

static void check_choices(const zmg_graph *graph)
{
    uint32_t ids[3] = {0};
    zmg_active_counts counts;
    assert(zmg_list_active(graph, ids, 2, &counts));
    assert(counts.total_active == 3 && counts.returned == 2);
    assert(ids[0] == Stealth && ids[1] == Speed && ids[2] == 0);
    assert(zmg_list_active(graph, ids, 3, &counts));
    assert(counts.returned == 3 && ids[2] == Bonus);
    assert(zmg_list_active(graph, NULL, 0, &counts));
    assert(counts.total_active == 3 && counts.returned == 0);
}

static uint64_t city_delivery(void)
{
    zmg_graph graph = {0};
    zmg_checkpoint checkpoint;
    uint64_t digest = UINT64_C(14695981039346656037);
    setup(&graph);
    assert(zmg_start(&graph) && graph.status == ZMG_IN_PROGRESS);
    assert(zmg_progress(&graph, Pickup, 1));
    assert(node(&graph, Pickup).state == ZMG_ACTIVE);
    assert(node(&graph, Stealth).state == ZMG_LOCKED);
    assert(zmg_progress(&graph, Pickup, UINT32_MAX));
    assert(node(&graph, Pickup).current_count == 2);
    check_choices(&graph);
    digest = record(digest, &graph);
    assert(zmg_progress(&graph, Stealth, 1));
    assert(node(&graph, Speed).state == ZMG_SKIPPED);
    assert(node(&graph, Deliver).state == ZMG_ACTIVE);
    assert(zmg_save_checkpoint(&graph, &checkpoint));
    assert(zmg_step(&graph, 1) && node(&graph, Deliver).elapsed_s == 1);
    assert(zmg_step(&graph, 1.5));
    assert(node(&graph, Deliver).state == ZMG_FAILED);
    assert(node(&graph, Recovery).state == ZMG_ACTIVE);
    assert(node(&graph, Recovery).elapsed_s == 0);
    assert(graph.status == ZMG_IN_PROGRESS);
    digest = record(digest, &graph);
    assert(zmg_restore_checkpoint(&graph, &checkpoint));
    assert(memcmp(&graph, &checkpoint.graph, sizeof(graph)) == 0);
    assert(node(&graph, Deliver).state == ZMG_ACTIVE && node(&graph, Deliver).elapsed_s == 0);
    assert(node(&graph, Recovery).state == ZMG_LOCKED);
    assert(zmg_step(&graph, DBL_MAX));
    assert(node(&graph, Recovery).elapsed_s == 0);
    assert(zmg_progress(&graph, Recovery, 2));
    assert(node(&graph, Debrief).state == ZMG_ACTIVE && graph.status == ZMG_IN_PROGRESS);
    assert(zmg_progress(&graph, Debrief, 1) && graph.status == ZMG_COMPLETED);
    assert(node(&graph, Bonus).state == ZMG_ACTIVE);
    digest = record(digest, &graph);
    assert(zmg_restore_checkpoint(&graph, &checkpoint));
    assert(zmg_progress(&graph, Deliver, 1));
    assert(node(&graph, Recovery).state == ZMG_SKIPPED);
    assert(zmg_progress(&graph, Debrief, 1) && graph.status == ZMG_COMPLETED);
    return record(digest, &graph);
}

static void invalid_draft(void)
{
    zmg_graph graph = {0}, before;
    setup(&graph);
    memcpy(&before, &graph, sizeof(graph));
    assert(!zmg_add_edge(&graph, before.edges[0]));
    assert(memcmp(&graph, &before, sizeof(graph)) == 0);
    const zmg_edge invalid_edges[] = {
        {Deliver, Pickup, ZMG_PREREQUISITE}, {Deliver, Pickup, ZMG_BRANCH_ON_FAIL},
        {Deliver, Pickup, ZMG_BRANCH_ON_SUCCESS}, {Deliver, Pickup, ZMG_MUTUAL_EXCLUSION},
        {Pickup, Pickup, ZMG_PREREQUISITE}, {0, Pickup, ZMG_PREREQUISITE},
        {Pickup, 0, ZMG_BRANCH_ON_FAIL},
        {Speed, Stealth, ZMG_MUTUAL_EXCLUSION}, {Pickup, Deliver, (zmg_edge_kind)9},
    };
    for (size_t i = 0; i < sizeof(invalid_edges) / sizeof(invalid_edges[0]); ++i) {
        assert(!zmg_add_edge(&graph, invalid_edges[i]));
        assert(memcmp(&graph, &before, sizeof(graph)) == 0);
    }
    const zmg_node invalid_nodes[] = {
        objective(Pickup, ZMG_COLLECT, 1, 0, false),
        objective(99, ZMG_COLLECT, 0, 0, false),
        objective(99, ZMG_COLLECT, 1, NAN, false),
        objective(99, ZMG_COLLECT, 1, INFINITY, false),
        objective(99, ZMG_COLLECT, 1, -1, false),
        objective(99, (zmg_kind)99, 1, 0, false),
    };
    for (size_t i = 0; i < sizeof(invalid_nodes) / sizeof(invalid_nodes[0]); ++i) {
        assert(!zmg_add_node(&graph, invalid_nodes[i]));
        assert(memcmp(&graph, &before, sizeof(graph)) == 0);
    }
    /* Insert a back edge at its canonical position without using the API. */
    size_t at = 5;
    assert(graph.edges[at].from_id == Speed && graph.edges[at + 1].from_id == Deliver);
    ++at;
    memmove(graph.edges + at + 1, graph.edges + at,
            (graph.edge_count - at) * sizeof(graph.edges[0]));
    graph.edges[at] = (zmg_edge){Deliver, Pickup, ZMG_PREREQUISITE};
    ++graph.edge_count;
    memcpy(&before, &graph, sizeof(graph));
    assert(!zmg_validate(&graph) && !zmg_start(&graph));
    assert(memcmp(&graph, &before, sizeof(graph)) == 0);
}

static void rewrite_checksum(uint8_t *blob, size_t size)
{
    uint64_t digest = fnv(UINT64_C(14695981039346656037), blob, size - 8);
    for (size_t i = 0; i < 8; ++i) blob[size - 8 + i] = (uint8_t)(digest >> (8 * i));
}

static void persistence(void)
{
    zmg_graph graph = {0}, decoded, before;
    uint8_t blob[ZMG_BLOB_MAX], other[ZMG_BLOB_MAX];
    setup(&graph);
    assert(zmg_start(&graph) && zmg_progress(&graph, Pickup, 2));
    assert(zmg_progress(&graph, Speed, 1));
    assert(node(&graph, Stealth).state == ZMG_SKIPPED);
    assert(zmg_step(&graph, 0.125));
    size_t size = zmg_encode(&graph, blob, sizeof(blob));
    assert(size > 16 && zmg_decode(&decoded, blob, size));
    assert(memcmp(&decoded, &graph, sizeof(graph)) == 0);
    assert(zmg_encode(&decoded, other, sizeof(other)) == size && memcmp(other, blob, size) == 0);
    assert(!zmg_encode(&graph, other, size - 1) && memcmp(other, blob, size) == 0);
    memcpy(&before, &decoded, sizeof(before));
    for (size_t len = 0; len < size; ++len) {
        assert(!zmg_decode(&decoded, blob, len));
        assert(memcmp(&decoded, &before, sizeof(decoded)) == 0);
    }
    for (size_t i = 0; i < size; ++i) {
        blob[i] ^= 1;
        assert(!zmg_decode(&decoded, blob, size));
        assert(memcmp(&decoded, &before, sizeof(decoded)) == 0);
        blob[i] ^= 1;
    }
    const size_t offsets[] = {4, 5, 6, 7, 8, 20, 45, 46};
    for (size_t i = 0; i < sizeof(offsets) / sizeof(offsets[0]); ++i) {
        memcpy(other, blob, size);
        other[offsets[i]] = 0xff;
        rewrite_checksum(other, size);
        assert(!zmg_decode(&decoded, other, size));
        assert(memcmp(&decoded, &before, sizeof(decoded)) == 0);
    }
    assert(!zmg_decode(&decoded, blob, size + 1));
    assert(memcmp(&decoded, &before, sizeof(decoded)) == 0);
}

static void invalid_runtime(void)
{
    zmg_checkpoint checkpoint = {0};
    zmg_graph *graph = &checkpoint.graph;
    zmg_graph before;
    zmg_active_counts counts = {123, 456};
    uint32_t id = 99;
    setup(graph);
    assert(zmg_start(graph));
    memcpy(&before, graph, sizeof(before));
    const double invalid_dt[] = {-1, NAN, INFINITY, -INFINITY};
    for (size_t i = 0; i < sizeof(invalid_dt) / sizeof(invalid_dt[0]); ++i) {
        assert(!zmg_step(graph, invalid_dt[i]));
        assert(memcmp(graph, &before, sizeof(*graph)) == 0);
    }
    assert(!zmg_validate(NULL) && !zmg_start(NULL));
    assert(!zmg_add_node(NULL, objective(0, ZMG_INTERACT, 1, 0, true)));
    assert(!zmg_add_edge(NULL, (zmg_edge){0, 1, ZMG_PREREQUISITE}));
    assert(!zmg_step(NULL, 1) && !zmg_progress(NULL, Pickup, 1));
    assert(!zmg_progress(graph, Stealth, 1) && !zmg_progress(graph, 99, 1));
    assert(!zmg_save_checkpoint(graph, NULL) && !zmg_save_checkpoint(NULL, &checkpoint));
    assert(!zmg_restore_checkpoint(graph, NULL) && !zmg_restore_checkpoint(NULL, &checkpoint));
    assert(!zmg_save_checkpoint(graph, &checkpoint) && !zmg_restore_checkpoint(graph, &checkpoint));
    assert(!zmg_encode(graph, (uint8_t *)graph + 1, sizeof(*graph) - 1));
    assert(!zmg_decode(graph, (const uint8_t *)graph + 1, sizeof(*graph) - 1));
    assert(!zmg_encode(graph, NULL, 0) && !zmg_decode(graph, NULL, 0));
    assert(!zmg_list_active(graph, &id, 1, NULL));
    assert(!zmg_list_active(graph, NULL, 1, &counts));
    assert(!zmg_list_active(graph, &id, SIZE_MAX, &counts));
    assert(!zmg_list_active(graph, &graph->nodes[0].node_id, 1, &counts));
    union { zmg_active_counts counts; uint32_t id; } overlap = { .counts = {123, 456} };
    assert(!zmg_list_active(graph, &overlap.id, 1, &overlap.counts));
    assert(overlap.counts.total_active == 123 && overlap.counts.returned == 456);
    assert(counts.total_active == 123 && counts.returned == 456 && id == 99);
    assert(memcmp(graph, &before, sizeof(*graph)) == 0);
}

static void invalid_exclusions(void)
{
    zmg_graph graph = {0}, before;
    assert(zmg_add_node(&graph, objective(1, ZMG_CHOICE, 1, 0, true)));
    assert(zmg_add_node(&graph, objective(2, ZMG_CHOICE, 1, 0, true)));
    edge(&graph, 1, 2, ZMG_MUTUAL_EXCLUSION);
    assert(zmg_start(&graph));
    uint8_t blob[ZMG_BLOB_MAX], bad[ZMG_BLOB_MAX];
    size_t size = zmg_encode(&graph, blob, sizeof(blob));
    assert(size > 78);
    memcpy(&before, &graph, sizeof(graph));
    memcpy(bad, blob, size);
    bad[45] = ZMG_SKIPPED;
    rewrite_checksum(bad, size);
    assert(!zmg_decode(&graph, bad, size));
    assert(memcmp(&graph, &before, sizeof(graph)) == 0);

    memcpy(bad, blob, size);
    bad[6] = ZMG_COMPLETED;
    bad[25] = bad[56] = 1;
    bad[45] = bad[76] = ZMG_SUCCEEDED;
    rewrite_checksum(bad, size);
    assert(!zmg_decode(&graph, bad, size));
    assert(memcmp(&graph, &before, sizeof(graph)) == 0);
}

static void exclusive_activation(void)
{
    zmg_graph graph = {0};
    for (uint32_t id = 1; id <= 5; ++id)
        assert(zmg_add_node(&graph, objective(id, ZMG_INTERACT, 1, 0, true)));
    edge(&graph, 1, 2, ZMG_BRANCH_ON_SUCCESS);
    edge(&graph, 1, 3, ZMG_BRANCH_ON_SUCCESS);
    edge(&graph, 2, 3, ZMG_MUTUAL_EXCLUSION);
    edge(&graph, 3, 4, ZMG_PREREQUISITE);
    edge(&graph, 5, 2, ZMG_PREREQUISITE);
    assert(zmg_start(&graph) && zmg_progress(&graph, 5, 1));
    assert(node(&graph, 2).state == ZMG_LOCKED);
    assert(zmg_progress(&graph, 1, 1));
    assert(node(&graph, 2).state == ZMG_ACTIVE);
    assert(node(&graph, 3).state == ZMG_SKIPPED && node(&graph, 4).state == ZMG_SKIPPED);
    assert(zmg_progress(&graph, 2, 1) && graph.status == ZMG_COMPLETED);
}

static void joins_and_failures(void)
{
    zmg_graph graph = {0};
    assert(zmg_add_node(&graph, objective(1, ZMG_REACH_ZONE, 1, DBL_MAX, true)));
    assert(zmg_add_node(&graph, objective(2, ZMG_INTERACT, 1, 0, true)));
    assert(zmg_add_node(&graph, objective(3, ZMG_INTERACT, 1, 0, true)));
    assert(zmg_add_node(&graph, objective(4, ZMG_OPTIONAL_BONUS, 1, 1, true)));
    edge(&graph, 1, 3, ZMG_PREREQUISITE);
    edge(&graph, 2, 3, ZMG_PREREQUISITE);
    assert(zmg_start(&graph) && zmg_progress(&graph, 2, 1));
    assert(node(&graph, 3).state == ZMG_LOCKED);
    zmg_checkpoint checkpoint;
    assert(zmg_save_checkpoint(&graph, &checkpoint));
    assert(zmg_step(&graph, DBL_MAX));
    assert(graph.status == ZMG_MISSION_FAILED && node(&graph, 3).state == ZMG_STRANDED);
    assert(zmg_restore_checkpoint(&graph, &checkpoint));
    assert(zmg_step(&graph, 1) && node(&graph, 4).state == ZMG_FAILED);
    assert(zmg_progress(&graph, 1, 1) && node(&graph, 3).state == ZMG_ACTIVE);
    assert(zmg_progress(&graph, 3, 1) && graph.status == ZMG_COMPLETED);
}

static void stranded_mandatory(bool any, bool own_recovery)
{
    zmg_graph graph = {0};
    assert(zmg_add_node(&graph, objective(Deliver, ZMG_DELIVER, 1, 1, true)));
    assert(zmg_add_node(&graph, objective(Recovery, ZMG_ESCORT, 1, 0, true)));
    assert(zmg_add_node(&graph, objective(Debrief, ZMG_INTERACT, 1, 0, !any)));
    edge(&graph, Deliver, Recovery, ZMG_BRANCH_ON_FAIL);
    edge(&graph, Deliver, Debrief, ZMG_PREREQUISITE);
    if (any) edge(&graph, Recovery, Debrief, ZMG_PREREQUISITE);
    if (own_recovery) {
        assert(zmg_add_node(&graph, objective(Pickup, ZMG_INTERACT, 1, 0, true)));
        edge(&graph, Debrief, Pickup, ZMG_BRANCH_ON_FAIL);
    }
    assert(zmg_start(&graph));
    assert(zmg_step(&graph, 1));
    assert(node(&graph, Deliver).state == ZMG_FAILED);
    assert(node(&graph, Recovery).state == ZMG_ACTIVE);
    assert(zmg_progress(&graph, Recovery, 1));
    if (any) {
        assert(node(&graph, Debrief).state == ZMG_ACTIVE);
        assert(graph.status == ZMG_IN_PROGRESS);
        assert(zmg_progress(&graph, Debrief, 1));
        assert(graph.status == ZMG_COMPLETED);
    } else {
        assert(node(&graph, Debrief).state == ZMG_STRANDED);
        if (own_recovery) {
            assert(node(&graph, Pickup).state == ZMG_ACTIVE && graph.status == ZMG_IN_PROGRESS);
            assert(zmg_progress(&graph, Pickup, 1) && graph.status == ZMG_COMPLETED);
        } else {
            assert(graph.status == ZMG_MISSION_FAILED);
        }
    }
    uint8_t blob[ZMG_BLOB_MAX];
    zmg_graph restored;
    size_t size = zmg_encode(&graph, blob, sizeof(blob));
    assert(size && zmg_decode(&restored, blob, size));
    assert(memcmp(&restored, &graph, sizeof(graph)) == 0);
}

int main(void)
{
    uint64_t digest = city_delivery();
    invalid_draft();
    persistence();
    invalid_runtime();
    invalid_exclusions();
    exclusive_activation();
    joins_and_failures();
    stranded_mandatory(false, false);
    stranded_mandatory(true, false);
    stranded_mandatory(false, true);
    assert(digest == UINT64_C(0xb834d0fb62f53211));
    printf("%016" PRIx64 "\n", digest);
    return 0;
}
