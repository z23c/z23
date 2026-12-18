/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zsi_internal.h"

#include <string.h>

static_assert(ZSI_MAX_NODES <= 256);

static bool hash_equal(const struct zcook_hash *a, const struct zcook_hash *b)
{
    return memcmp(a->b, b->b, sizeof a->b) == 0;
}

static bool has_node(const zsi_pipeline *p, uint32_t id)
{
    return id < ZSI_MAX_NODES && p->graph_nodes[id].present;
}

static zsi_status graph_status(zag_status status)
{
    switch (status) {
    case ZAG_OK: return ZSI_OK;
    case ZAG_ERR_DUPLICATE: return ZSI_ERR_DUPLICATE;
    case ZAG_ERR_SELF_LOOP:
    case ZAG_ERR_CYCLE: return ZSI_ERR_CYCLE;
    case ZAG_ERR_FULL: return ZSI_ERR_FULL;
    default: return ZSI_ERR_STATE;
    }
}

zsi_status zsi_init(zsi_pipeline *p, zsi_cook_fn cook, void *context,
                    zhotload *live, zhotload_validator validator)
{
    if (!p || !cook) return ZSI_ERR_ARG;
    memset(p, 0, sizeof *p);
    zag_status status = zag_dag_init(&p->graph, p->graph_nodes, ZSI_MAX_NODES,
                                     p->arcs, ZSI_MAX_EDGES,
                                     p->graph_work, sizeof p->graph_work);
    if (status != ZAG_OK) return graph_status(status);
    p->cook = cook;
    p->context = context;
    p->live = live;
    p->validator = validator;
    return ZSI_OK;
}

static zsi_status add_node(zsi_pipeline *p, uint32_t id, struct zsi_node node)
{
    if (!p || !p->cook || id >= ZSI_MAX_NODES) return ZSI_ERR_ARG;
    if (p->active) return ZSI_ERR_STATE;
    const zag_asset asset = {.asset_id = id, .kind = ZAG_KIND_PREFAB};
    zsi_status status = graph_status(zag_add_node(&p->graph, &asset));
    if (status == ZSI_OK) p->nodes[id] = node;
    return status;
}

zsi_status zsi_add_input(zsi_pipeline *p, uint32_t id, zsi_dep tier,
                         const void *bytes, size_t size)
{
    struct zsi_node node = {.tier = tier};
    if (tier != ZSI_DEP_SOURCE && tier != ZSI_DEP_PROCESS) return ZSI_ERR_ARG;
    if (zcook_hash_bytes(bytes, size, &node.input) != ZCOOK_OK) return ZSI_ERR_ARG;
    return add_node(p, id, node);
}

zsi_status zsi_add_product(zsi_pipeline *p, uint32_t id, enum zap_kind kind,
                           uint32_t priority)
{
    if ((unsigned)kind > ZAP_KIND_MESH) return ZSI_ERR_ARG;
    return add_node(p, id, (struct zsi_node){
        .tier = ZSI_DEP_RUNTIME, .kind = kind, .priority = priority
    });
}

zsi_status zsi_add_dependency(zsi_pipeline *p, uint32_t product, zsi_dep tier,
                              uint32_t dependency)
{
    if (!p || !p->cook) return ZSI_ERR_ARG;
    if (p->active) return ZSI_ERR_STATE;
    if (!has_node(p, product) || !has_node(p, dependency)) return ZSI_ERR_NOT_FOUND;
    if (p->nodes[product].tier != ZSI_DEP_RUNTIME || p->nodes[dependency].tier != tier)
        return ZSI_ERR_ARG;
    zsi_status status = graph_status(zag_add_edge(&p->graph, dependency, product));
    if (status == ZSI_OK && tier == ZSI_DEP_RUNTIME)
        p->nodes[product].runtime_edges_changed = true;
    return status;
}

zsi_status zsi_set_input(zsi_pipeline *p, uint32_t id, const void *bytes, size_t size)
{
    if (!p || !p->cook) return ZSI_ERR_ARG;
    if (!has_node(p, id)) return ZSI_ERR_NOT_FOUND;
    if (p->nodes[id].tier == ZSI_DEP_RUNTIME) return ZSI_ERR_ARG;
    struct zcook_hash hash;
    if (zcook_hash_bytes(bytes, size, &hash) != ZCOOK_OK) return ZSI_ERR_ARG;
    if (!hash_equal(&p->nodes[id].input, &hash)) {
        p->nodes[id].input = hash;
        p->active = false;
    }
    return ZSI_OK;
}

static uint32_t collect_dependencies(const zsi_pipeline *p, uint32_t id,
                                      zsi_dependency deps[ZSI_MAX_NODES])
{
    uint32_t count = 0;
    for (uint32_t arc = p->graph_nodes[id].first_in; arc != ZAG_NIL;
         arc = p->arcs[arc].next_in) {
        uint32_t parent = p->arcs[arc].parent;
        const struct zsi_node *node = &p->nodes[parent];
        deps[count++] = (zsi_dependency){
            .id = parent, .tier = node->tier,
            .digest = node->tier == ZSI_DEP_RUNTIME ? p->work[parent].cooked.hash : node->input
        };
    }
    return count;
}

static struct zcook_hash recipe_hash(const zsi_pipeline *p, uint32_t id)
{
    zsi_dependency deps[ZSI_MAX_NODES];
    uint32_t count = collect_dependencies(p, id, deps);
    uint8_t bytes[3 + ZSI_MAX_NODES * (2 + ZCOOK_HASH_BYTES)] = {
        1, (uint8_t)id, (uint8_t)p->nodes[id].kind
    };
    size_t used = 3;
    for (uint32_t i = 0; i < count; ++i) {
        bytes[used++] = (uint8_t)deps[i].tier;
        bytes[used++] = (uint8_t)deps[i].id;
        memcpy(bytes + used, deps[i].digest.b, ZCOOK_HASH_BYTES);
        used += ZCOOK_HASH_BYTES;
    }
    struct zcook_hash hash;
    zcook_hash_bytes(bytes, used, &hash);
    return hash;
}

static bool is_product(const zsi_pipeline *p, uint32_t id)
{
    return p->nodes[id].tier == ZSI_DEP_RUNTIME;
}

zsi_status zsi_recompute_dirty(zsi_pipeline *p, uint32_t *candidate_count)
{
    if (!p || !p->cook) return ZSI_ERR_ARG;
    if (p->active) return ZSI_ERR_STATE;
    const struct zap_config config = {
        .max_inflight_bytes = 1, .max_inflight_jobs = 1, .max_pending = ZSI_MAX_NODES
    };
    if (zap_init(&p->queue, p->queue_nodes, ZSI_MAX_NODES, &config) != ZAP_OK)
        return ZSI_ERR_STATE;
    p->stats = (zsi_build_stats){0};
    for (uint32_t id = 0; id < ZSI_MAX_NODES; ++id)
        p->work[id] = (struct zsi_work){.cooked = p->nodes[id].cooked};

    uint32_t seeds[ZSI_MAX_NODES], count = 0;
    for (uint32_t id = 0; id < ZSI_MAX_NODES; ++id) {
        if (!is_product(p, id)) continue;
        ++p->stats.total_products;
        struct zcook_hash key = recipe_hash(p, id);
        if (!p->nodes[id].built || p->nodes[id].runtime_edges_changed ||
            !hash_equal(&key, &p->nodes[id].recipe))
            seeds[count++] = id;
    }
    zag_status status = zag_dirty_recook(&p->graph, seeds, count, p->order,
                                         ZSI_MAX_NODES, &p->order_count);
    if (status != ZAG_OK) return graph_status(status);
    for (uint32_t i = 0; i < p->order_count; ++i)
        p->work[p->order[i]].pending = true;
    if (candidate_count) *candidate_count = p->order_count;
    p->active = true;
    return ZSI_OK;
}

static bool inputs_ready(const zsi_pipeline *p, uint32_t id)
{
    for (uint32_t arc = p->graph_nodes[id].first_in; arc != ZAG_NIL;
         arc = p->arcs[arc].next_in)
        if (p->work[p->arcs[arc].parent].pending) return false;
    return true;
}

static bool queue_product(zsi_pipeline *p, uint32_t id)
{
    const struct zap_asset asset = {
        .source = zap_hash_256(p->work[id].recipe.b), .options = zap_hash_64(id),
        .kind = p->nodes[id].kind, .bytes = 1
    };
    zap_id job;
    if (zap_register(&p->queue, &asset, &job) != ZAP_OK) return false;
    if (zap_request(&p->queue, job, p->nodes[id].priority) != ZAP_OK) return false;
    p->job_products[job] = id;
    p->work[id].queued = true;
    return true;
}

static bool queue_ready(zsi_pipeline *p)
{
    for (uint32_t i = 0; i < p->order_count; ++i) {
        uint32_t id = p->order[i];
        struct zsi_work *work = &p->work[id];
        if (!work->pending || work->queued || !inputs_ready(p, id)) continue;
        work->recipe = recipe_hash(p, id);
        if (p->nodes[id].built && hash_equal(&work->recipe, &p->nodes[id].recipe)) {
            ++p->stats.restat_pruned;
            work->pending = false;
        } else if (!queue_product(p, id)) {
            return false;
        }
    }
    return true;
}

static zsi_status cook_product(zsi_pipeline *p)
{
    struct zap_job dispatch;
    if (zap_dispatch(&p->queue, &dispatch) != ZAP_OK) return ZSI_ERR_STATE;
    uint32_t id = p->job_products[dispatch.id];
    struct zsi_work *work = &p->work[id];
    zsi_dependency deps[ZSI_MAX_NODES];
    const zsi_job job = {
        .id = id, .kind = p->nodes[id].kind, .recipe = work->recipe,
        .dependencies = deps, .dependency_count = collect_dependencies(p, id, deps)
    };
    const void *bytes = NULL;
    size_t size = 0;
    bool cooked = p->cook(&job, p->context, &bytes, &size) &&
        zcook_hash_bytes(bytes, size, &work->cooked.hash) == ZCOOK_OK;
    enum zap_state state = cooked ? ZAP_STATE_READY : ZAP_STATE_FAILED;
    if (zap_finish(&p->queue, dispatch.id, dispatch.generation, state) != ZAP_OK)
        return ZSI_ERR_STATE;
    if (!cooked) return ZSI_ERR_COOK;
    work->cooked.disk_bytes = size;
    work->pending = false;
    ++p->stats.rebuilt;
    return ZSI_OK;
}

static struct zcook_hash manifest_hash(const zsi_pipeline *p)
{
    uint8_t bytes[1 + ZSI_MAX_NODES * (2 + ZCOOK_HASH_BYTES + 8)] = {1};
    size_t used = 1;
    for (uint32_t id = 0; id < ZSI_MAX_NODES; ++id) {
        if (!is_product(p, id)) continue;
        const struct zcook_cooked *artifact = &p->work[id].cooked;
        bytes[used++] = (uint8_t)id;
        bytes[used++] = (uint8_t)p->nodes[id].kind;
        memcpy(bytes + used, artifact->hash.b, ZCOOK_HASH_BYTES);
        used += ZCOOK_HASH_BYTES;
        for (unsigned byte = 0; byte < 8; ++byte)
            bytes[used++] = (uint8_t)(artifact->disk_bytes >> (8 * byte));
    }
    struct zcook_hash hash;
    zcook_hash_bytes(bytes, used, &hash);
    return hash;
}

static zsi_status finish_build(zsi_pipeline *p, uint64_t frame, uint64_t fence,
                               zsi_build_stats *out)
{
    for (uint32_t i = 0; i < p->order_count; ++i) {
        if (p->work[p->order[i]].pending) {
            p->active = false;
            return ZSI_ERR_STATE;
        }
    }
    if (p->live && zsi_publish(p, frame, fence) != ZSI_OK) return ZSI_ERR_PUBLISH;
    for (uint32_t i = 0; i < p->order_count; ++i) {
        uint32_t id = p->order[i];
        p->nodes[id].cooked = p->work[id].cooked;
        p->nodes[id].recipe = p->work[id].recipe;
        p->nodes[id].built = true;
        p->nodes[id].runtime_edges_changed = false;
    }
    p->stats.skipped = p->stats.total_products - p->stats.rebuilt;
    p->stats.manifest_digest = manifest_hash(p);
    if (out) *out = p->stats;
    p->active = false;
    return ZSI_OK;
}

zsi_status zsi_step_background(zsi_pipeline *p, uint32_t max_jobs,
                               uint64_t frame, uint64_t fence, zsi_build_stats *stats)
{
    if (!p || !p->cook) return ZSI_ERR_ARG;
    if (!p->active) return ZSI_ERR_STATE;
    for (;;) {
        if (!queue_ready(p)) {
            p->active = false;
            return ZSI_ERR_STATE;
        }
        if (!zap_pending_count(&p->queue)) return finish_build(p, frame, fence, stats);
        if (!max_jobs) return ZSI_MORE;
        zsi_status status = cook_product(p);
        if (status != ZSI_OK) {
            p->active = false;
            return status;
        }
        --max_jobs;
    }
}

zsi_status zsi_get_product(const zsi_pipeline *p, uint32_t id, struct zcook_cooked *out)
{
    if (!p || !p->cook || !out) return ZSI_ERR_ARG;
    if (!has_node(p, id) || !p->nodes[id].built) return ZSI_ERR_NOT_FOUND;
    *out = p->nodes[id].cooked;
    return ZSI_OK;
}
