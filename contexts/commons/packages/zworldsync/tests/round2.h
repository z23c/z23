/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#ifndef ZWORLDSYNC_ROUND2_H
#define ZWORLDSYNC_ROUND2_H

static size_t pinned_slots(const struct zcc_cache *cache)
{
    size_t pinned = 0;
    for (size_t i = 0; i < cache->count; ++i) pinned += cache->slots[i].pinned;
    return pinned;
}

static void check_dependency_refused(fixture *f)
{
    const zworldsync_revision *active = &f->revisions_desc[0];
    zworldsync_revision *target = &f->revisions_desc[1];
    assert(zworldsync_revision_root(target, target->merkle_root) == ZWORLDSYNC_OK);
    assert(zworldsync_init(&f->sync, &f->cache, &f->manager, workspace(f)) ==
           ZWORLDSYNC_OK);
    uint64_t initial = zhotload_table_digest(&f->manager);
    zworldsync_plan plan;
    assert(zworldsync_begin(&f->sync, active, target, f->peers, 2, &plan) ==
           ZWORLDSYNC_ERR_DEPENDENCY);
    assert(f->sync.state == ZWORLDSYNC_IDLE && !f->manager.tx_active);
    assert(pinned_slots(&f->cache) == CHUNKS);
    assert(zhotload_table_digest(&f->manager) == initial);
}

static void unchanged_child_guards(fixture *f)
{
    init_fixture(f);
    // Keep child 3's content and version while parent 2 changes.
    f->nodes[1][3].asset = f->nodes[0][3].asset;
    memcpy(f->ids[1][7], f->ids[0][7], sizeof(zcc_id));
    f->chunks[1][7] = f->chunks[0][7];
    check_dependency_refused(f);

    init_fixture(f);
    zag_dag *graph = &f->graphs[1];
    assert(zag_dag_init(graph, f->nodes[1], ASSETS, f->arcs[1], ASSETS,
                        f->graph_work[1], sizeof(f->graph_work[1])) == ZAG_OK);
    for (size_t i = 0; i < ASSETS; ++i)
        assert(zag_add_node(graph, &f->nodes[0][i].asset) == ZAG_OK);
    assert(zag_add_edge(graph, 1, 2) == ZAG_OK);
    assert(zag_add_edge(graph, 0, 2) == ZAG_OK);
    assert(zag_add_edge(graph, 1, 3) == ZAG_OK);
    // Replace child 3's parent with the same number of incoming edges.
    f->revisions_desc[1].chunks = f->chunks[0];
    f->revisions_desc[1].chunk_ids = f->ids[0];
    check_dependency_refused(f);
}

static void changed_asset_capacity(void)
{
    enum { COUNT = ZCC_MAX_SLOTS + 1 };
    zag_dag graphs[2];
    static zag_node nodes[2][COUNT];
    zag_arc arcs[2][1];
    static uint64_t graph_work[2][2 * COUNT];
    static zworldsync_asset ranges[COUNT];
    static zcs_chunk chunks[COUNT];
    static zcc_id ids[COUNT], missing[COUNT];
    static uint64_t merkle[COUNT];
    static uint32_t order[COUNT], changed[COUNT];
    static zcs_request requests[COUNT];
    zhotload manager;
    static zhotload_slot slots[COUNT];
    static zhotload_revision revisions[2 * COUNT];
    static zhotload_candidate staged[COUNT];
    uint64_t available[ZCS_CHUNK_WORDS] = {0};
    assert(zhotload_init(&manager, slots, COUNT, revisions, 2 * COUNT,
                         staged, COUNT, NULL, 0) == ZHOTLOAD_OK);
    for (size_t i = 0; i < 2; ++i)
        assert(zag_dag_init(&graphs[i], nodes[i], COUNT, arcs[i], 1,
                            graph_work[i], sizeof(graph_work[i])) == ZAG_OK);
    assert(zhotload_tx_begin(&manager) == ZHOTLOAD_OK);
    for (uint32_t i = 0; i < COUNT; ++i) {
        uint8_t bytes[] = {(uint8_t)i, (uint8_t)(i >> 8)};
        chunks[i] = (zcs_chunk){i * sizeof bytes, sizeof bytes,
                                zcs_fnv1a64(bytes, sizeof bytes)};
        assert(zag_sha3_256(bytes, sizeof bytes, ids[i]) == ZAG_OK);
        available[i / 64] |= UINT64_C(1) << (i % 64);
        ranges[i] = (zworldsync_asset){i, i, 1};
        zag_asset asset = {.asset_id = i, .version = 1, .kind = ZAG_KIND_MESH};
        assert(zag_sha3_256(ids[i], sizeof(zcc_id), asset.content_hash) == ZAG_OK);
        assert(zag_add_node(&graphs[0], &asset) == ZAG_OK);
        zhotload_candidate candidate = {
            .asset_id = i, .revision_id = 1, .byte_size = sizeof bytes
        };
        memcpy(candidate.content_digest, asset.content_hash, ZAG_HASH_LEN);
        assert(zhotload_stage(&manager, &candidate) == ZHOTLOAD_OK);
        asset.version = 2;
        assert(zag_add_node(&graphs[1], &asset) == ZAG_OK);
    }
    assert(zhotload_tx_validate(&manager, accept_all, NULL) == ZHOTLOAD_OK);
    assert(zhotload_tx_commit(&manager, 1, 1) == ZHOTLOAD_OK);
    zworldsync_revision desc[2];
    for (size_t i = 0; i < 2; ++i) {
        desc[i] = (zworldsync_revision){
            .revision_id = i + 1, .graph = &graphs[i], .assets = ranges,
            .asset_count = COUNT, .chunks = chunks, .chunk_ids = ids,
            .chunk_count = COUNT
        };
        assert(zworldsync_revision_root(&desc[i], desc[i].merkle_root) == ZWORLDSYNC_OK);
    }
    struct zcc_cache cache;
    struct zcc_slot cache_slot;
    uint8_t slab;
    assert(zcc_init(&cache, &slab, 1, &cache_slot, 1, 1) == ZCC_OK);
    zcs_peer peer = {available, 1, 1000, true, false};
    const zworldsync_workspace work = {
        .requests = requests, .request_capacity = COUNT,
        .missing_ids = missing, .missing_capacity = COUNT,
        .merkle_work = merkle, .merkle_capacity = COUNT,
        .topo_order = order, .topo_capacity = COUNT,
        .changed_assets = changed, .changed_capacity = COUNT
    };
    static zworldsync sync;
    assert(zworldsync_init(&sync, &cache, &manager, &work) == ZWORLDSYNC_OK);
    uint64_t initial = zhotload_table_digest(&manager);
    zworldsync_plan plan;
    assert(zworldsync_begin(&sync, &desc[0], &desc[1], &peer, 1, &plan) ==
           ZWORLDSYNC_ERR_CAPACITY);
    assert(sync.changed_count == ZCC_MAX_SLOTS);
    assert(sync.state == ZWORLDSYNC_IDLE && !manager.tx_active);
    assert(zhotload_table_digest(&manager) == initial);
}

static void restart_pins(fixture *f)
{
    init_fixture(f);
    begin(f);
    fetch_revision(f, 1);
    assert(pinned_slots(&f->cache) == SLOTS);

    // Advance the hotload table externally, leaving the old session's pins.
    assert(zhotload_tx_begin(&f->manager) == ZHOTLOAD_OK);
    stage_asset(f, 1, 2);
    stage_asset(f, 1, 3);
    assert(zhotload_tx_validate(&f->manager, accept_all, NULL) == ZHOTLOAD_OK);
    assert(zhotload_tx_commit(&f->manager, 2, 2) == ZHOTLOAD_OK);
    make_revision(f, 2);
    const zworldsync_revision *active = &f->revisions_desc[1];
    zworldsync_revision *target = &f->revisions_desc[2];
    zworldsync_plan plan;
    assert(zworldsync_begin(&f->sync, active, target, f->peers, 2, &plan) ==
           ZWORLDSYNC_OK);
    assert(pinned_slots(&f->cache) == CHUNKS);

    for (size_t i = 4; i <= 5; ++i)
        assert(zcc_put(&f->cache, f->ids[2][i], f->payload[2][i], WIDTH,
                       1, false, false) == ZCC_OK);
    // Fail after prepare has pinned active hits and the first target-only hit.
    f->chunks[2][5].digest ^= 1;
    assert(zworldsync_revision_root(target, target->merkle_root) == ZWORLDSYNC_OK);
    assert(zworldsync_begin(&f->sync, active, target, f->peers, 2, &plan) ==
           ZWORLDSYNC_ERR_MANIFEST);
    assert(f->sync.state == ZWORLDSYNC_IDLE && pinned_slots(&f->cache) == 0);

    f->chunks[2][5].digest ^= 1;
    assert(zworldsync_revision_root(target, target->merkle_root) == ZWORLDSYNC_OK);
    assert(zworldsync_begin(&f->sync, active, target, f->peers, 2, &plan) ==
           ZWORLDSYNC_OK);
    assert(plan.cached_chunks == 7 && pinned_slots(&f->cache) == CHUNKS + 2);
    fetch_revision(f, 2);
    assert(pinned_slots(&f->cache) == SLOTS);
    assert(zworldsync_activate(&f->sync, 3, 3, NULL, NULL) == ZWORLDSYNC_OK);
    assert(pinned_slots(&f->cache) == CHUNKS);
}

#endif
