/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zworldsync/zworldsync.h"
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

enum { ASSETS = 4, CHUNKS = 8, WIDTH = 16, SLOTS = 11, REVISIONS = 4 };

typedef struct fixture {
    struct zcc_cache cache;
    struct zcc_slot cache_slots[SLOTS];
    uint8_t slab[SLOTS][WIDTH];
    zhotload manager;
    zhotload_slot slots[ASSETS];
    zhotload_revision revisions[12];
    zhotload_candidate staged[ASSETS];
    zhotload_dependency hotload_deps[ASSETS];
    zag_dag graphs[REVISIONS];
    zag_node nodes[REVISIONS][ASSETS];
    zag_arc arcs[REVISIONS][ASSETS];
    uint64_t graph_work[REVISIONS][8];
    zworldsync_revision revisions_desc[REVISIONS];
    zworldsync_asset ranges[ASSETS];
    zcs_chunk chunks[REVISIONS][CHUNKS];
    zcc_id ids[REVISIONS][CHUNKS];
    uint8_t payload[REVISIONS][CHUNKS][WIDTH];
    zworldsync sync;
    zcs_request requests[CHUNKS];
    zcc_id missing[CHUNKS];
    uint64_t merkle[CHUNKS];
    uint32_t order[ASSETS], changed[ASSETS];
    zhotload_dependency deps[ASSETS];
    uint64_t available[2][ZCS_CHUNK_WORDS];
    zcs_peer peers[2];
} fixture;

static bool accept_all(const zhotload_candidate *candidate, void *context)
{
    (void)candidate;
    (void)context;
    return true;
}

static bool reject_two(const zhotload_candidate *candidate, void *context)
{
    (void)context;
    return candidate->asset_id != 2;
}

static void make_revision(fixture *f, size_t revision)
{
    zag_dag *graph = &f->graphs[revision];
    assert(zag_dag_init(graph, f->nodes[revision], ASSETS, f->arcs[revision],
                        ASSETS, f->graph_work[revision],
                        sizeof(f->graph_work[revision])) == ZAG_OK);
    for (size_t i = 0; i < CHUNKS; ++i) {
        bool changed = revision && (i == 4 || i == 5 || i == 7);
        for (size_t j = 0; j < WIDTH; ++j)
            f->payload[revision][i][j] =
                (uint8_t)(1 + i * 17 + j * 3 + (changed ? revision * 64 : 0));
        assert(zag_sha3_256(f->payload[revision][i], WIDTH,
                            f->ids[revision][i]) == ZAG_OK);
        f->chunks[revision][i] = (zcs_chunk){
            .offset = i * WIDTH, .length = WIDTH,
            .digest = zcs_fnv1a64(f->payload[revision][i], WIDTH)
        };
    }
    for (size_t i = 0; i < ASSETS; ++i) {
        f->ranges[i] = (zworldsync_asset){(uint32_t)i, i * 2, 2};
        zag_asset asset = {
            .asset_id = (uint32_t)i, .version = revision && i >= 2 ? (uint32_t)revision + 1 : 1u,
            .kind = ZAG_KIND_MESH
        };
        uint8_t raw[2 * ZAG_HASH_LEN];
        memcpy(raw, f->ids[revision][i * 2], ZAG_HASH_LEN);
        memcpy(raw + ZAG_HASH_LEN, f->ids[revision][i * 2 + 1], ZAG_HASH_LEN);
        assert(zag_sha3_256(raw, sizeof(raw), asset.content_hash) == ZAG_OK);
        assert(zag_add_node(graph, &asset) == ZAG_OK);
    }
    assert(zag_add_edge(graph, 0, 2) == ZAG_OK);
    assert(zag_add_edge(graph, 1, 2) == ZAG_OK);
    assert(zag_add_edge(graph, 2, 3) == ZAG_OK);
    f->revisions_desc[revision] = (zworldsync_revision){
        .revision_id = revision + 1, .graph = graph, .assets = f->ranges,
        .asset_count = ASSETS, .chunks = f->chunks[revision],
        .chunk_ids = f->ids[revision], .chunk_count = CHUNKS
    };
    assert(zworldsync_revision_root(&f->revisions_desc[revision],
                                    f->revisions_desc[revision].merkle_root) == ZWORLDSYNC_OK);
}

static void stage_asset(fixture *f, size_t revision, uint32_t id)
{
    const zag_dag *graph = &f->graphs[revision];
    zag_asset asset;
    assert(zag_find_node(graph, id, &asset) == ZAG_OK);
    zhotload_dependency deps[ASSETS];
    size_t count = 0;
    for (uint32_t arc = graph->nodes[id].first_in; arc != ZAG_NIL;
         arc = graph->arcs[arc].next_in) {
        uint32_t parent = graph->arcs[arc].parent;
        zag_asset p;
        assert(zag_find_node(graph, parent, &p) == ZAG_OK);
        deps[count] = (zhotload_dependency){.asset_id = parent, .revision_id = p.version};
        memcpy(deps[count++].content_digest, p.content_hash, ZAG_HASH_LEN);
    }
    zhotload_candidate candidate = {
        .asset_id = id, .revision_id = asset.version, .byte_size = 2 * WIDTH,
        .dependencies = count ? deps : NULL, .dependency_count = count
    };
    memcpy(candidate.content_digest, asset.content_hash, ZAG_HASH_LEN);
    assert(zhotload_stage(&f->manager, &candidate) == ZHOTLOAD_OK);
}

static void init_fixture(fixture *f)
{
    memset(f, 0, sizeof(*f));
    assert(zcc_init(&f->cache, &f->slab[0][0], sizeof(f->slab), f->cache_slots,
                    SLOTS, WIDTH) == ZCC_OK);
    assert(zhotload_init(&f->manager, f->slots, ASSETS, f->revisions, 12,
                         f->staged, ASSETS, f->hotload_deps, ASSETS) ==
           ZHOTLOAD_OK);
    make_revision(f, 0);
    make_revision(f, 1);
    for (size_t i = 0; i < CHUNKS; ++i)
        assert(zcc_put(&f->cache, f->ids[0][i], f->payload[0][i], WIDTH,
                       1, true, false) == ZCC_OK);
    assert(zhotload_tx_begin(&f->manager) == ZHOTLOAD_OK);
    for (uint32_t i = 0; i < ASSETS; ++i) stage_asset(f, 0, i);
    assert(zhotload_tx_validate(&f->manager, accept_all, NULL) == ZHOTLOAD_OK);
    assert(zhotload_tx_commit(&f->manager, 1, 1) == ZHOTLOAD_OK);
    memset(f->available, 0, sizeof(f->available));
    for (size_t i = 0; i < CHUNKS; ++i) {
        f->available[0][i / 64] |= UINT64_C(1) << (i % 64);
        f->available[1][i / 64] |= UINT64_C(1) << (i % 64);
    }
    f->peers[0] = (zcs_peer){f->available[0], 1, 1000, true, false};
    f->peers[1] = (zcs_peer){f->available[1], 2, 1000, true, false};
}

static zworldsync_workspace *workspace(fixture *f)
{
    static zworldsync_workspace work;
    work = (zworldsync_workspace){
        .requests = f->requests, .request_capacity = CHUNKS,
        .missing_ids = f->missing, .missing_capacity = CHUNKS,
        .merkle_work = f->merkle, .merkle_capacity = CHUNKS,
        .topo_order = f->order, .topo_capacity = ASSETS,
        .dependencies = f->deps, .dependency_capacity = ASSETS,
        .changed_assets = f->changed, .changed_capacity = ASSETS
    };
    return &work;
}

static zworldsync_plan begin(fixture *f)
{
    zworldsync_plan plan;
    assert(zworldsync_init(&f->sync, &f->cache, &f->manager, workspace(f)) ==
           ZWORLDSYNC_OK);
    assert(zworldsync_begin(&f->sync, &f->revisions_desc[0],
                            &f->revisions_desc[1], f->peers, 2, &plan) ==
           ZWORLDSYNC_OK);
    return plan;
}

static void check_revision(const fixture *f, uint64_t changed_version)
{
    for (uint64_t i = 0; i < ASSETS; ++i) {
        zhotload_view view;
        assert(zhotload_lookup(&f->manager, i, &view) == ZHOTLOAD_OK);
        assert(view.revision_id == (i >= 2 ? changed_version : 1));
    }
}

static uint64_t acceptance(fixture *f)
{
    init_fixture(f);
    uint64_t initial = zhotload_table_digest(&f->manager);
    zworldsync_plan plan = begin(f);
    assert(plan.cached_chunks == 5 && plan.missing_chunks == 3);
    assert(plan.changed_assets == 2 && plan.request_count == 3);
    const zcs_request *requests;
    size_t count;
    assert(zworldsync_schedule(&f->sync, &requests, &count) == ZWORLDSYNC_OK);
    assert(count == 3 && requests[0].chunk_index == 4 &&
           requests[1].chunk_index == 5 && requests[2].chunk_index == 7);
    for (size_t i = 0; i < count; ++i) assert(requests[i].peer_index == 0);
    assert(zworldsync_activate(&f->sync, 2, 2, accept_all, NULL) ==
           ZWORLDSYNC_ERR_INCOMPLETE);
    assert(zhotload_table_digest(&f->manager) == initial);
    uint8_t bad[WIDTH];
    memcpy(bad, f->payload[1][4], WIDTH);
    bad[3] ^= 1;
    assert(zworldsync_deliver(&f->sync, 0, 4, bad, WIDTH) ==
           ZWORLDSYNC_ERR_DIGEST);
    assert(f->sync.swarm.peers[0].banned && f->sync.rejected_chunks == 1);
    assert(zworldsync_schedule(&f->sync, &requests, &count) == ZWORLDSYNC_OK);
    assert(count == 3);
    for (size_t i = 0; i < count; ++i) {
        size_t at = requests[i].chunk_index;
        assert(requests[i].peer_index == 1);
        assert(zworldsync_deliver(&f->sync, 1, at, f->payload[1][at], WIDTH) ==
               ZWORLDSYNC_OK);
    }
    assert(f->sync.state == ZWORLDSYNC_READY && f->sync.fetched_chunks == 3);
    uint64_t ready = zworldsync_digest(&f->sync);
    assert(zworldsync_activate(&f->sync, 2, 2, accept_all, NULL) == ZWORLDSYNC_OK);
    check_revision(f, 2);
    assert(zhotload_table_digest(&f->manager) != initial);
    assert(zworldsync_digest(&f->sync) != ready);
    assert(zworldsync_rollback(&f->sync, 3, 3) == ZWORLDSYNC_OK);
    assert(f->manager.current_frame == 3 && f->manager.issued_fence == 3);
    check_revision(f, 1);
    assert(zhotload_table_digest(&f->manager) == initial);
    return zworldsync_digest(&f->sync);
}

static void guards(fixture *f)
{
    init_fixture(f);
    uint64_t initial = zhotload_table_digest(&f->manager);
    assert(zcc_init(&f->cache, &f->slab[0][0], 8 * WIDTH, f->cache_slots,
                    8, WIDTH) == ZCC_OK);
    for (size_t i = 0; i < CHUNKS; ++i)
        assert(zcc_put(&f->cache, f->ids[0][i], f->payload[0][i], WIDTH,
                       1, true, false) == ZCC_OK);
    zworldsync_plan plan = begin(f);
    assert(plan.cached_chunks == 5 && plan.missing_chunks == 3);
    assert(zworldsync_deliver(&f->sync, 0, 4, f->payload[1][4], WIDTH) ==
           ZWORLDSYNC_ERR_CAPACITY);
    assert(!zcs_swarm_received(&f->sync.swarm, 4));
    assert(!f->sync.swarm.peers[0].banned);
    assert(zworldsync_deliver(NULL, 0, 0, NULL, 0) == ZWORLDSYNC_ERR_ARG);
    assert(zworldsync_begin(&f->sync, NULL, &f->revisions_desc[1], f->peers,
                            2, &plan) == ZWORLDSYNC_ERR_ARG);
    f->revisions_desc[1].merkle_root[0] ^= 1;
    assert(zworldsync_begin(&f->sync, &f->revisions_desc[0],
                            &f->revisions_desc[1], f->peers, 2, &plan) ==
           ZWORLDSYNC_ERR_ROOT);
    f->revisions_desc[1].merkle_root[0] ^= 1;
    zworldsync_workspace *w = workspace(f);
    w->request_capacity = 2;
    assert(zworldsync_init(&f->sync, &f->cache, &f->manager, w) == ZWORLDSYNC_OK);
    assert(zworldsync_begin(&f->sync, &f->revisions_desc[0],
                            &f->revisions_desc[1], f->peers, 2, &plan) ==
           ZWORLDSYNC_ERR_CAPACITY);
    assert(zhotload_table_digest(&f->manager) == initial);
}

static void fetch_revision(fixture *f, size_t revision)
{
    const zcs_request *requests;
    size_t count;
    for (;;) {
        assert(zworldsync_schedule(&f->sync, &requests, &count) == ZWORLDSYNC_OK);
        if (!count) break;
        size_t at = requests[0].chunk_index;
        size_t peer = requests[0].peer_index;
        assert(zworldsync_deliver(&f->sync, peer, at, f->payload[revision][at], WIDTH) ==
               ZWORLDSYNC_OK);
    }
}

static void cached_validation_failure(fixture *f)
{
    init_fixture(f);
    uint64_t initial = zhotload_table_digest(&f->manager);
    begin(f);
    fetch_revision(f, 1);
    assert(zworldsync_activate(&f->sync, 2, 2, reject_two, NULL) ==
           ZWORLDSYNC_ERR_VALIDATION);
    assert(zhotload_table_digest(&f->manager) == initial);
    check_revision(f, 1);
    zworldsync_plan plan = begin(f);
    assert(plan.cached_chunks == 8 && plan.missing_chunks == 0 &&
           plan.request_count == 0);
}

static void manifest_guards(fixture *f)
{
    init_fixture(f);
    assert(zworldsync_init(&f->sync, &f->cache, &f->manager, workspace(f)) ==
           ZWORLDSYNC_OK);
    zworldsync_revision *target = &f->revisions_desc[1];
    const zworldsync_revision *active = &f->revisions_desc[0];
    zworldsync_plan plan;
    --target->asset_count;
    assert(zworldsync_begin(&f->sync, active, target, f->peers, 2, &plan) ==
           ZWORLDSYNC_ERR_MANIFEST);
    ++target->asset_count;
    f->ranges[2].chunk_count = 0;
    assert(zworldsync_begin(&f->sync, active, target, f->peers, 2, &plan) ==
           ZWORLDSYNC_ERR_MANIFEST);
    f->ranges[2].chunk_count = 2;
    zag_asset *asset = &f->nodes[1][2].asset;
    asset->content_hash[0] ^= 1;
    assert(zworldsync_begin(&f->sync, active, target, f->peers, 2, &plan) ==
           ZWORLDSYNC_ERR_MANIFEST);
    f->ids[1][4][0] ^= 1; // Keep the entire FNV descriptor table unchanged.
    assert(zag_sha3_256(&f->ids[1][4], 2 * sizeof(zcc_id), asset->content_hash) == ZAG_OK);
    assert(zworldsync_begin(&f->sync, active, target, f->peers, 2, &plan) ==
           ZWORLDSYNC_ERR_ROOT);
}

static void repair_cache(fixture *f)
{
    init_fixture(f);
    const zcc_id unrelated = {1};
    const zcc_id *bad_id = &f->ids[1][4];
    assert(zcc_put(&f->cache, unrelated, f->payload[0][0], WIDTH, 1, false, false) == ZCC_OK);
    assert(zcc_put(&f->cache, *bad_id, f->payload[0][4], WIDTH, 1, true, false) == ZCC_OK);
    zworldsync_plan plan = begin(f);
    const uint8_t *bytes;
    size_t length;
    assert(plan.missing_chunks == 3 && plan.cached_chunks == 5);
    assert(zcc_get(&f->cache, *bad_id, &bytes, &length) == ZCC_ERR_MISS);
    assert(zcc_get(&f->cache, unrelated, &bytes, &length) == ZCC_OK);
    assert(zworldsync_deliver(&f->sync, 0, 4, NULL, 0) == ZWORLDSYNC_ERR_DIGEST);
    assert(f->sync.swarm.peers[0].banned && f->sync.rejected_chunks == 1);
    fetch_revision(f, 1);
    assert(zcc_get(&f->cache, *bad_id, &bytes, &length) == ZCC_OK);
    assert(length == WIDTH && !memcmp(bytes, f->payload[1][4], WIDTH));
    assert(zworldsync_activate(&f->sync, 2, 2, NULL, NULL) == ZWORLDSYNC_OK);
}

#include "round2.h"

static void successive_activations(fixture *f)
{
    init_fixture(f);
    begin(f);
    for (size_t i = 1; i < REVISIONS; ++i) {
        if (i > 1) {
            make_revision(f, i);
            zworldsync_plan plan;
            assert(zworldsync_begin(&f->sync, &f->revisions_desc[i - 1],
                &f->revisions_desc[i], f->peers, 2, &plan) == ZWORLDSYNC_OK);
            assert(plan.cached_chunks == 5 && plan.missing_chunks == 3);
        }
        fetch_revision(f, i);
        assert(zworldsync_activate(&f->sync, i + 1, i + 1, NULL, NULL) == ZWORLDSYNC_OK);
        check_revision(f, i + 1);
        assert(pinned_slots(&f->cache) == CHUNKS);
    }
}

static void active_table_drift(fixture *f)
{
    init_fixture(f);
    begin(f);
    fetch_revision(f, 1);
    const zhotload_candidate intervening = {.asset_id = 3, .revision_id = 77};
    assert(zhotload_tx_begin(&f->manager) == ZHOTLOAD_OK);
    assert(zhotload_stage(&f->manager, &intervening) == ZHOTLOAD_OK);
    assert(zhotload_tx_validate(&f->manager, accept_all, NULL) == ZHOTLOAD_OK);
    assert(zhotload_tx_commit(&f->manager, 2, 2) == ZHOTLOAD_OK);
    uint64_t active = zhotload_table_digest(&f->manager);
    assert(zworldsync_activate(&f->sync, 3, 3, NULL, NULL) == ZWORLDSYNC_ERR_STATE);
    assert(zhotload_table_digest(&f->manager) == active && !f->manager.tx_active);
}

int main(void)
{
    static fixture f;
    uint64_t golden = acceptance(&f);
    assert(golden == UINT64_C(0x7d4836d7b7d9a150));
    cached_validation_failure(&f);
    guards(&f);
    manifest_guards(&f);
    repair_cache(&f);
    successive_activations(&f);
    active_table_drift(&f);
    unchanged_child_guards(&f);
    changed_asset_capacity();
    restart_pins(&f);
    printf("zworldsync tests ok; golden=%016" PRIx64 "\n", golden);
    return 0;
}
