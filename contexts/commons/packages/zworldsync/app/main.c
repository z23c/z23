/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zworldsync/zworldsync.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#define CHECK(condition) do { if (!(condition)) return __LINE__; } while (0)
enum { ASSETS = 4, CHUNKS = 8, WIDTH = 16, SLOTS = 12 };

typedef struct demo {
    struct zcc_cache cache;
    struct zcc_slot cache_slots[SLOTS];
    uint8_t slab[SLOTS][WIDTH];
    zhotload manager;
    zhotload_slot slots[ASSETS];
    zhotload_revision revisions[12];
    zhotload_candidate staged[ASSETS];
    zhotload_dependency hotload_deps[ASSETS];
    zag_dag graphs[2];
    zag_node nodes[2][ASSETS];
    zag_arc arcs[2][ASSETS];
    uint64_t graph_work[2][8];
    zworldsync_revision revisions_desc[2];
    zworldsync_asset ranges[ASSETS];
    zcs_chunk chunks[2][CHUNKS];
    zcc_id ids[2][CHUNKS];
    uint8_t payload[2][CHUNKS][WIDTH];
    zworldsync sync;
    zcs_request requests[CHUNKS];
    zcc_id missing[CHUNKS];
    uint64_t merkle[CHUNKS];
    uint32_t order[ASSETS], changed[ASSETS];
    zhotload_dependency deps[ASSETS];
    uint64_t available[2][ZCS_CHUNK_WORDS];
    zcs_peer peers[2];
} demo;

static demo d;

static bool accept_all(const zhotload_candidate *candidate, void *context)
{
    (void)candidate;
    (void)context;
    return true;
}

static int make_revision(size_t revision)
{
    zag_dag *graph = &d.graphs[revision];
    CHECK(zag_dag_init(graph, d.nodes[revision], ASSETS, d.arcs[revision],
                       ASSETS, d.graph_work[revision],
                       sizeof(d.graph_work[revision])) == ZAG_OK);
    for (size_t i = 0; i < CHUNKS; ++i) {
        bool changed = revision && (i == 4 || i == 5 || i == 7);
        for (size_t j = 0; j < WIDTH; ++j)
            d.payload[revision][i][j] =
                (uint8_t)(1 + i * 17 + j * 3 + (changed ? 64 : 0));
        CHECK(zag_sha3_256(d.payload[revision][i], WIDTH,
                           d.ids[revision][i]) == ZAG_OK);
        d.chunks[revision][i] = (zcs_chunk){
            .offset = i * WIDTH, .length = WIDTH,
            .digest = zcs_fnv1a64(d.payload[revision][i], WIDTH)
        };
    }
    for (size_t i = 0; i < ASSETS; ++i) {
        d.ranges[i] = (zworldsync_asset){(uint32_t)i, i * 2, 2};
        zag_asset asset = {
            .asset_id = (uint32_t)i, .version = revision && i >= 2 ? 2u : 1u,
            .kind = ZAG_KIND_MESH
        };
        uint8_t raw[2 * ZAG_HASH_LEN];
        memcpy(raw, d.ids[revision][i * 2], ZAG_HASH_LEN);
        memcpy(raw + ZAG_HASH_LEN, d.ids[revision][i * 2 + 1], ZAG_HASH_LEN);
        CHECK(zag_sha3_256(raw, sizeof(raw), asset.content_hash) == ZAG_OK);
        CHECK(zag_add_node(graph, &asset) == ZAG_OK);
    }
    CHECK(zag_add_edge(graph, 0, 2) == ZAG_OK);
    CHECK(zag_add_edge(graph, 1, 2) == ZAG_OK);
    CHECK(zag_add_edge(graph, 2, 3) == ZAG_OK);
    d.revisions_desc[revision] = (zworldsync_revision){
        .revision_id = revision + 1, .graph = graph, .assets = d.ranges,
        .asset_count = ASSETS, .chunks = d.chunks[revision],
        .chunk_ids = d.ids[revision], .chunk_count = CHUNKS
    };
    CHECK(zworldsync_revision_root(&d.revisions_desc[revision],
                                   d.revisions_desc[revision].merkle_root) == ZWORLDSYNC_OK);
    return 0;
}

static int stage_initial(uint32_t id)
{
    zag_asset asset;
    CHECK(zag_find_node(&d.graphs[0], id, &asset) == ZAG_OK);
    zhotload_dependency deps[ASSETS];
    size_t count = 0;
    for (uint32_t arc = d.graphs[0].nodes[id].first_in; arc != ZAG_NIL;
         arc = d.graphs[0].arcs[arc].next_in) {
        uint32_t parent = d.graphs[0].arcs[arc].parent;
        zag_asset p;
        CHECK(zag_find_node(&d.graphs[0], parent, &p) == ZAG_OK);
        deps[count] = (zhotload_dependency){.asset_id = parent, .revision_id = 1};
        memcpy(deps[count++].content_digest, p.content_hash, ZAG_HASH_LEN);
    }
    zhotload_candidate candidate = {
        .asset_id = id, .revision_id = 1, .byte_size = 2 * WIDTH,
        .dependencies = count ? deps : NULL, .dependency_count = count
    };
    memcpy(candidate.content_digest, asset.content_hash, ZAG_HASH_LEN);
    CHECK(zhotload_stage(&d.manager, &candidate) == ZHOTLOAD_OK);
    return 0;
}

static int setup(void)
{
    memset(&d, 0, sizeof(d));
    CHECK(zcc_init(&d.cache, &d.slab[0][0], sizeof(d.slab), d.cache_slots,
                   SLOTS, WIDTH) == ZCC_OK);
    CHECK(zhotload_init(&d.manager, d.slots, ASSETS, d.revisions, 12,
                        d.staged, ASSETS, d.hotload_deps, ASSETS) == ZHOTLOAD_OK);
    CHECK(make_revision(0) == 0);
    CHECK(make_revision(1) == 0);
    for (size_t i = 0; i < CHUNKS; ++i)
        CHECK(zcc_put(&d.cache, d.ids[0][i], d.payload[0][i], WIDTH,
                      1, true, false) == ZCC_OK);
    CHECK(zhotload_tx_begin(&d.manager) == ZHOTLOAD_OK);
    for (uint32_t i = 0; i < ASSETS; ++i) CHECK(stage_initial(i) == 0);
    CHECK(zhotload_tx_validate(&d.manager, accept_all, NULL) == ZHOTLOAD_OK);
    CHECK(zhotload_tx_commit(&d.manager, 1, 1) == ZHOTLOAD_OK);
    for (size_t i = 0; i < CHUNKS; ++i) {
        d.available[0][i / 64] |= UINT64_C(1) << (i % 64);
        d.available[1][i / 64] |= UINT64_C(1) << (i % 64);
    }
    d.peers[0] = (zcs_peer){d.available[0], 1, 1000, true, false};
    d.peers[1] = (zcs_peer){d.available[1], 2, 1000, true, false};
    return 0;
}

static int begin_sync(uint64_t *initial)
{
    zworldsync_workspace work = {
        .requests = d.requests, .request_capacity = CHUNKS,
        .missing_ids = d.missing, .missing_capacity = CHUNKS,
        .merkle_work = d.merkle, .merkle_capacity = CHUNKS,
        .topo_order = d.order, .topo_capacity = ASSETS,
        .dependencies = d.deps, .dependency_capacity = ASSETS,
        .changed_assets = d.changed, .changed_capacity = ASSETS
    };
    CHECK(zworldsync_init(&d.sync, &d.cache, &d.manager, &work) == ZWORLDSYNC_OK);
    zworldsync_plan plan;
    CHECK(zworldsync_begin(&d.sync, &d.revisions_desc[0], &d.revisions_desc[1],
                           d.peers, 2, &plan) == ZWORLDSYNC_OK);
    CHECK(plan.cached_chunks == 5 && plan.missing_chunks == 3 &&
          plan.changed_assets == 2 && plan.request_count == 3);
    *initial = zhotload_table_digest(&d.manager);
    CHECK(zworldsync_activate(&d.sync, 2, 2, accept_all, NULL) ==
          ZWORLDSYNC_ERR_INCOMPLETE);
    CHECK(zhotload_table_digest(&d.manager) == *initial);
    return 0;
}

static int deliver_missing(void)
{
    uint8_t bad[WIDTH];
    memcpy(bad, d.payload[1][4], WIDTH);
    bad[3] ^= 1;
    CHECK(zworldsync_deliver(&d.sync, 0, 4, bad, WIDTH) == ZWORLDSYNC_ERR_DIGEST);
    CHECK(d.sync.swarm.peers[0].banned);
    const zcs_request *requests;
    size_t count;
    CHECK(zworldsync_schedule(&d.sync, &requests, &count) == ZWORLDSYNC_OK);
    CHECK(count == 3 && requests[0].chunk_index == 4 &&
          requests[1].chunk_index == 5 && requests[2].chunk_index == 7);
    for (size_t i = 0; i < count; ++i) {
        size_t at = requests[i].chunk_index;
        CHECK(requests[i].peer_index == 1);
        CHECK(zworldsync_deliver(&d.sync, 1, at, d.payload[1][at], WIDTH) ==
              ZWORLDSYNC_OK);
    }
    return 0;
}

static int synchronize(void)
{
    uint64_t initial = 0;
    CHECK(begin_sync(&initial) == 0);
    CHECK(deliver_missing() == 0);
    CHECK(d.sync.state == ZWORLDSYNC_READY && d.sync.fetched_chunks == 3);
    CHECK(zworldsync_activate(&d.sync, 2, 2, accept_all, NULL) == ZWORLDSYNC_OK);
    CHECK(zhotload_table_digest(&d.manager) != initial);
    CHECK(zworldsync_rollback(&d.sync, 3, 3) == ZWORLDSYNC_OK);
    CHECK(zhotload_table_digest(&d.manager) == initial);
    CHECK(zworldsync_digest(&d.sync) == UINT64_C(0x7d4836d7b7d9a150));
    return 0;
}

int main(void)
{
    int failure = setup();
    if (!failure) failure = synchronize();
    if (failure) {
        fprintf(stderr, "zworldsync demo failed at line %d\n", failure);
        return 1;
    }
    printf("zworldsync: 5 cached, 3 fetched, 1 rejected, rollback ok; "
           "golden=%016" PRIx64 "\n", zworldsync_digest(&d.sync));
    return 0;
}
