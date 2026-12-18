/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zcook_internal.h"
#include <string.h>

struct buffer {
    const void *data;
    size_t size;
};

static bool overlap(struct buffer a, struct buffer b)
{
    if (!a.size || !b.size)
        return false;
    uintptr_t x = (uintptr_t)a.data, y = (uintptr_t)b.data;
    return x <= y ? y - x < a.size : x - y < b.size;
}

static bool disjoint(const struct buffer *buffers, size_t count)
{
    for (size_t i = 0; i < count; ++i)
        for (size_t j = 0; j < i; ++j)
            if (overlap(buffers[i], buffers[j]))
                return false;
    return true;
}

static bool valid_node(const struct zcook_dag *dag, uint32_t i)
{
    const struct zcook_node *node = &dag->nodes[i];
    return node->id && (!i || dag->nodes[i - 1].id < node->id) &&
           node->kind >= ZCOOK_KIND_MESH && node->kind <= ZCOOK_KIND_SCENE &&
           node->dep_count <= ZCOOK_MAX_NODE_DEPS &&
           node->first_dep <= dag->edge_count &&
           node->dep_count <= dag->edge_count - node->first_dep;
}

static enum zcook_status validated_order(const struct zcook_dag *dag, struct zcook_plan *order)
{
    if (dag->node_count > ZCOOK_MAX_NODES || dag->edge_count > ZCOOK_MAX_EDGES)
        return ZCOOK_ERR_ARG;
    bool used[ZCOOK_MAX_EDGES] = {0};
    uint32_t count = 0;
    for (uint32_t i = 0; i < dag->node_count; ++i) {
        if (!valid_node(dag, i))
            return ZCOOK_ERR_ARG;
        const struct zcook_node *node = &dag->nodes[i];
        for (uint32_t j = 0; j < node->dep_count; ++j) {
            uint32_t at = node->first_dep + j;
            if (used[at] || (j && dag->edges[at - 1] >= dag->edges[at]))
                return ZCOOK_ERR_ARG;
            used[at] = true;
            ++count;
        }
    }
    if (count != dag->edge_count)
        return ZCOOK_ERR_ARG;
    return zcook_dag_plan(dag, order);
}

enum zcook_status zcook_wave_key(enum zcook_kind kind, const struct zcook_hash *source_hash,
                                 const struct zcook_hash *dep_hashes, uint32_t dep_count,
                                 struct zcook_hash *out)
{
    if (kind < ZCOOK_KIND_MESH || kind > ZCOOK_KIND_SCENE || !source_hash || !out ||
        dep_count > ZCOOK_MAX_NODE_DEPS || (dep_count && !dep_hashes))
        return ZCOOK_ERR_ARG;
    struct zcook_sha3 sha;
    zcook_sha3_init(&sha);
    zcook_sha3_u32(&sha, kind);
    zcook_sha3_update(&sha, source_hash->b, ZCOOK_HASH_BYTES);
    zcook_sha3_sorted_hashes(&sha, dep_hashes, dep_count);
    zcook_sha3_final(&sha, out);
    return ZCOOK_OK;
}

struct batch_node {
    const struct zcook_hash *edit;
    struct zcook_hash key;
    uint32_t stage; /* Scheduled wave plus one. Zero for clean nodes and hits. */
    bool dirty;
};

struct batch {
    const struct zcook_dag *dag;
    const struct zcook_cache *cache;
    zcook_predict_fn predict;
    struct zcook_wave_plan plan;
    struct batch_node nodes[ZCOOK_MAX_NODES];
};

static enum zcook_status assign_edits(struct batch *batch, const struct zcook_source_edit *edits,
                                      size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        uint32_t at = zcook_dag_index(batch->dag, edits[i].source_id);
        if (at == batch->dag->node_count)
            return ZCOOK_ERR_NOT_FOUND;
        if (batch->nodes[at].edit)
            return ZCOOK_ERR_DUPLICATE;
        batch->nodes[at].edit = &edits[i].source_hash;
    }
    return ZCOOK_OK;
}

static enum zcook_status resolve_dirty(struct batch *batch, uint32_t at, struct zcook_node *node,
                                       const struct zcook_hash *deps, uint32_t dep_stage)
{
    struct batch_node *state = &batch->nodes[at];
    struct zcook_hash *artifact = &batch->plan.artifacts[at];
    enum zcook_status status = zcook_wave_key(node->kind, &node->source_hash,
                                             deps, node->dep_count, &state->key);
    if (status != ZCOOK_OK)
        return status;
    const struct zcook_cooked *hit = zcook_cache_peek(batch->cache, &state->key);
    if (hit) {
        *artifact = hit->hash;
        ++batch->plan.cache_hits;
        return ZCOOK_OK;
    }

    *artifact = state->key;
    node->dirty = true;
    if (batch->predict && !batch->predict(node, &state->key, artifact))
        return ZCOOK_ERR_COOK;
    state->stage = dep_stage + 1;
    if (state->stage > batch->plan.wave_count)
        batch->plan.wave_count = state->stage;
    ++batch->plan.dirty_to_cook;
    return ZCOOK_OK;
}

static enum zcook_status resolve_node(struct batch *batch, uint32_t at)
{
    const struct zcook_dag *dag = batch->dag;
    struct zcook_node node = dag->nodes[at];
    struct batch_node *state = &batch->nodes[at];
    struct zcook_hash deps[ZCOOK_MAX_NODE_DEPS];
    uint32_t dep_stage = 0;
    state->dirty = state->edit != nullptr;
    for (uint32_t i = 0; i < node.dep_count; ++i) {
        uint32_t d = zcook_dag_index(dag, dag->edges[node.first_dep + i]);
        deps[i] = batch->plan.artifacts[d];
        state->dirty |= batch->nodes[d].dirty;
        if (batch->nodes[d].stage > dep_stage)
            dep_stage = batch->nodes[d].stage;
    }
    if (state->dirty) {
        if (state->edit)
            node.source_hash = *state->edit;
        return resolve_dirty(batch, at, &node, deps, dep_stage);
    }
    if (node.dirty)
        return ZCOOK_ERR_COOK;
    batch->plan.artifacts[at] = node.cooked_hash;
    ++batch->plan.clean_nodes;
    return ZCOOK_OK;
}

struct plan_digest {
    struct zcook_sha3 sha;
    uint64_t fnv;
};

static void digest_bytes(struct plan_digest *digest, const void *bytes, size_t count)
{
    const uint8_t *p = bytes;
    zcook_sha3_update(&digest->sha, bytes, count);
    for (size_t i = 0; i < count; ++i)
        digest->fnv = (digest->fnv ^ p[i]) * UINT64_C(1099511628211);
}

static void digest_u32(struct plan_digest *digest, uint32_t value)
{
    uint8_t bytes[4];
    for (unsigned i = 0; i < sizeof bytes; ++i)
        bytes[i] = (uint8_t)(value >> (8 * i));
    digest_bytes(digest, bytes, sizeof bytes);
}

static void emit_plan(struct batch *batch, struct zcook_wave_entry *entries)
{
    static const uint8_t domain[] = "zcook.wave.v1";
    struct zcook_wave_plan *plan = &batch->plan;
    struct plan_digest digest = {.fnv = UINT64_C(14695981039346656037)};
    zcook_sha3_init(&digest.sha);
    digest_bytes(&digest, domain, sizeof domain);
    digest_u32(&digest, plan->total_nodes);
    digest_u32(&digest, plan->clean_nodes);
    digest_u32(&digest, plan->cache_hits);
    digest_u32(&digest, plan->dirty_to_cook);
    digest_u32(&digest, plan->wave_count);

    uint32_t offsets[ZCOOK_MAX_NODES + 1] = {0};
    for (uint32_t i = 0; i < plan->total_nodes; ++i)
        ++offsets[batch->nodes[i].stage];
    for (uint32_t s = 1, offset = 0; s <= plan->wave_count; ++s) {
        uint32_t count = offsets[s];
        offsets[s] = offset;
        offset += count;
    }
    for (uint32_t i = 0; i < plan->total_nodes; ++i) {
        const struct batch_node *node = &batch->nodes[i];
        if (node->stage)
            entries[offsets[node->stage]++] =
                (struct zcook_wave_entry){batch->dag->nodes[i].id, node->stage - 1, node->key};
    }
    for (uint32_t i = 0; i < plan->dirty_to_cook; ++i) {
        digest_u32(&digest, entries[i].node_id);
        digest_u32(&digest, entries[i].wave_index);
        digest_bytes(&digest, entries[i].cook_key.b, ZCOOK_HASH_BYTES);
    }
    for (uint32_t i = 0; i < plan->total_nodes; ++i) {
        digest_u32(&digest, batch->dag->nodes[i].id);
        digest_bytes(&digest, plan->artifacts[i].b, ZCOOK_HASH_BYTES);
    }
    zcook_sha3_final(&digest.sha, &plan->digest);
    plan->digest_fnv1a64 = digest.fnv;
}

static bool cache_shape_ok(const struct zcook_cache *cache)
{
    return cache->entries && cache->capacity && cache->count <= cache->capacity &&
           sizeof *cache->entries <= SIZE_MAX / cache->capacity;
}

static bool plan_buffers_ok(const struct zcook_dag *dag, const struct zcook_source_edit *edits,
                            size_t edit_count, const struct zcook_cache *cache,
                            struct zcook_wave_entry *entries, size_t entry_capacity,
                            struct zcook_wave_plan *out)
{
    if (!dag || !cache || !out || (!edits && edit_count) || (!entries && entry_capacity))
        return false;
    if (edit_count > SIZE_MAX / sizeof *edits ||
        entry_capacity > SIZE_MAX / sizeof *entries || !cache_shape_ok(cache))
        return false;
    const struct buffer buffers[] = {
        {dag, sizeof *dag}, {edits, edit_count * sizeof *edits}, {cache, sizeof *cache},
        {cache->entries, cache->capacity * sizeof *cache->entries},
        {entries, entry_capacity * sizeof *entries}, {out, sizeof *out}
    };
    return disjoint(buffers, sizeof buffers / sizeof buffers[0]);
}

enum zcook_status zcook_plan_incremental_waves(
    const struct zcook_dag *dag, const struct zcook_source_edit *edits,
    size_t edit_count, const struct zcook_cache *cache, zcook_predict_fn predict,
    struct zcook_wave_entry *entries, size_t entry_capacity, struct zcook_wave_plan *out)
{
    if (!plan_buffers_ok(dag, edits, edit_count, cache, entries, entry_capacity, out))
        return ZCOOK_ERR_ARG;
    struct zcook_plan order;
    enum zcook_status status = validated_order(dag, &order);
    if (status != ZCOOK_OK)
        return status;
    struct batch batch = {.dag = dag, .cache = cache, .predict = predict};
    batch.plan.total_nodes = dag->node_count;
    status = assign_edits(&batch, edits, edit_count);
    for (uint32_t i = 0; status == ZCOOK_OK && i < order.count; ++i)
        status = resolve_node(&batch, zcook_dag_index(dag, order.id[i]));
    if (status != ZCOOK_OK)
        return status;
    if (batch.plan.dirty_to_cook > entry_capacity)
        return ZCOOK_ERR_FULL;
    emit_plan(&batch, entries);
    *out = batch.plan;
    return ZCOOK_OK;
}

enum zcook_status zcook_verify_dag_equivalence(const struct zcook_dag *a,
                                               const struct zcook_dag *b)
{
    if (!a || !b || overlap((struct buffer){a, sizeof *a}, (struct buffer){b, sizeof *b}))
        return ZCOOK_ERR_ARG;
    struct zcook_plan order;
    enum zcook_status status = validated_order(a, &order);
    if (status == ZCOOK_OK)
        status = validated_order(b, &order);
    if (status != ZCOOK_OK)
        return status;
    if (a->node_count != b->node_count)
        return ZCOOK_ERR_NOT_FOUND;
    for (uint32_t i = 0; i < a->node_count; ++i)
        if (a->nodes[i].id != b->nodes[i].id)
            return ZCOOK_ERR_NOT_FOUND;
    for (uint32_t i = 0; i < a->node_count; ++i) {
        const struct zcook_node *x = &a->nodes[i], *y = &b->nodes[i];
        if (x->dirty || y->dirty || memcmp(x->cooked_hash.b, y->cooked_hash.b, ZCOOK_HASH_BYTES))
            return ZCOOK_ERR_COOK;
    }
    return ZCOOK_OK;
}
