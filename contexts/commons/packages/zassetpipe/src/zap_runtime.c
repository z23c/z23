/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "zap_internal.h"

uint16_t zap_closure(const struct zap *p, zap_id root, zap_id out[ZAP_MAX_NODES])
{
    uint8_t seen[ZAP_MAX_NODES] = {0};
    zap_id stack[ZAP_MAX_NODES];
    uint16_t count = 0;
    size_t sp = 0;
    stack[sp++] = root;
    seen[root] = 1;
    while (sp) {
        zap_id v = stack[--sp];
        out[count++] = v;
        for (uint16_t d = 0; d < p->nodes[v].dep_count; ++d) {
            zap_id next = p->nodes[v].deps[d];
            if (!seen[next]) { seen[next] = 1; stack[sp++] = next; }
        }
    }
    return count;
}

static bool deps_ready(const struct zap *p, const struct zap_node *n)
{
    for (uint16_t d = 0; d < n->dep_count; ++d)
        if (p->nodes[n->deps[d]].state != ZAP_STATE_READY) return false;
    return true;
}

static zap_id cached(const struct zap *p, zap_id id)
{
    if (!deps_ready(p, &p->nodes[id])) return ZAP_ID_NONE;
    for (zap_id i = 0; i < p->node_count; ++i)
        if (p->nodes[i].state == ZAP_STATE_READY &&
            zap_same_recipe(&p->nodes[i], &p->nodes[id])) return i;
    return ZAP_ID_NONE;
}

static void release_root(struct zap *p, zap_id root)
{
    zap_id list[ZAP_MAX_NODES];
    uint16_t count = zap_closure(p, root, list);
    p->nodes[root].root_active = 0;
    for (uint16_t i = 0; i < count; ++i) {
        struct zap_node *n = &p->nodes[list[i]];
        if (n->refs) --n->refs;
        if (!n->refs && n->state == ZAP_STATE_PENDING) {
            n->state = ZAP_STATE_CANCELLED;
            --p->pending_count;
        } else if (!n->refs && n->state == ZAP_STATE_INFLIGHT) {
            n->state = ZAP_STATE_CANCELLING;
        }
    }
}

static enum zap_state blocked(const struct zap *p, const struct zap_node *n)
{
    bool cancelled = false;
    for (uint16_t d = 0; d < n->dep_count; ++d) {
        enum zap_state state = p->nodes[n->deps[d]].state;
        if (state == ZAP_STATE_FAILED) return ZAP_STATE_FAILED;
        if (state == ZAP_STATE_CANCELLED || state == ZAP_STATE_CANCELLING)
            cancelled = true;
    }
    return cancelled ? ZAP_STATE_CANCELLED : ZAP_STATE_INVALID;
}

static void propagate(struct zap *p)
{
    bool changed;
    do {
        changed = false;
        for (zap_id i = 0; i < p->node_count; ++i) {
            if (p->nodes[i].state != ZAP_STATE_PENDING) continue;
            enum zap_state state = cached(p, i) != ZAP_ID_NONE ?
                ZAP_STATE_READY : blocked(p, &p->nodes[i]);
            if (zap_terminal(state)) {
                p->nodes[i].state = state;
                --p->pending_count;
                changed = true;
            }
        }
    } while (changed);
}

void zap_settle(struct zap *p)
{
    propagate(p);
    for (zap_id i = 0; i < p->node_count; ++i)
        if (p->nodes[i].root_active && zap_terminal(p->nodes[i].state))
            release_root(p, i);
}

static bool restartable(enum zap_state state)
{
    return state == ZAP_STATE_IDLE || state == ZAP_STATE_FAILED ||
           state == ZAP_STATE_CANCELLED;
}

static enum zap_status request_plan(const struct zap *p,
                                    const zap_id list[ZAP_MAX_NODES],
                                    uint16_t count, uint32_t *added)
{
    *added = 0;
    for (uint16_t i = 0; i < count; ++i) {
        const struct zap_node *n = &p->nodes[list[i]];
        if (n->refs == UINT16_MAX) return ZAP_ERR_OVERFLOW;
        if (restartable(n->state)) ++*added;
    }
    return *added > p->max_pending - p->pending_count ? ZAP_ERR_CAPACITY : ZAP_OK;
}

static void request_apply(struct zap *p, const zap_id list[ZAP_MAX_NODES],
                          uint16_t count, uint32_t priority, bool acquire)
{
    for (uint16_t i = 0; i < count; ++i) {
        struct zap_node *n = &p->nodes[list[i]];
        if (acquire) {
            ++n->refs;
            if (restartable(n->state)) n->state = ZAP_STATE_PENDING;
        }
        if (!zap_terminal(n->state) && n->priority < priority) n->priority = priority;
    }
}

enum zap_status zap_request(struct zap *p, zap_id id, uint32_t priority)
{
    if (!zap_valid(p)) return ZAP_ERR_ARG;
    if (id >= p->node_count) return ZAP_ERR_UNKNOWN;
    zap_id list[ZAP_MAX_NODES];
    uint16_t count = zap_closure(p, id, list);
    for (uint16_t i = 0; i < count; ++i)
        if (p->nodes[list[i]].state == ZAP_STATE_CANCELLING) return ZAP_ERR_STATE;
    struct zap_node *root = &p->nodes[id];
    if (root->state == ZAP_STATE_READY) return ZAP_READY;
    if (root->state != ZAP_STATE_INFLIGHT && cached(p, id) != ZAP_ID_NONE) {
        if (root->state == ZAP_STATE_PENDING) --p->pending_count;
        root->state = ZAP_STATE_READY;
        zap_settle(p);
        return ZAP_READY;
    }
    bool joined = root->state != ZAP_STATE_IDLE && !zap_terminal(root->state);
    uint32_t added;
    enum zap_status status = request_plan(p, list, count, &added);
    if (status != ZAP_OK) return status;
    request_apply(p, list, count, priority, !root->root_active);
    root->root_active = 1;
    p->pending_count += added;
    return joined ? ZAP_JOINED : ZAP_OK;
}

static bool duplicate_active(const struct zap *p, zap_id id)
{
    for (zap_id i = 0; i < p->node_count; ++i)
        if (i != id && (p->nodes[i].state == ZAP_STATE_INFLIGHT ||
            p->nodes[i].state == ZAP_STATE_CANCELLING) &&
            zap_same_recipe(&p->nodes[i], &p->nodes[id])) return true;
    return false;
}

static bool candidate(const struct zap *p, zap_id id)
{
    const struct zap_node *n = &p->nodes[id];
    return n->state == ZAP_STATE_PENDING && deps_ready(p, n) &&
           !duplicate_active(p, id);
}

static bool fits(const struct zap *p, const struct zap_node *n)
{
    return p->inflight_jobs < p->max_inflight_jobs &&
           n->bytes <= p->max_inflight_bytes - p->active_bytes;
}

enum zap_status zap_dispatch(struct zap *p, struct zap_job *out)
{
    if (!zap_valid(p) || !out) return ZAP_ERR_ARG;
    if (zap_overlap(out, sizeof *out, p, sizeof *p) ||
        zap_overlap(out, sizeof *out, p->nodes, p->node_cap * sizeof *p->nodes))
        return ZAP_ERR_ALIAS;
    zap_id best = ZAP_ID_NONE;
    bool waiting = false;
    for (zap_id i = 0; i < p->node_count; ++i) {
        const struct zap_node *n = &p->nodes[i];
        if (!candidate(p, i)) continue;
        waiting = true;
        if (!fits(p, n)) continue;
        if (best == ZAP_ID_NONE || n->priority > p->nodes[best].priority) best = i;
    }
    if (best == ZAP_ID_NONE) return waiting ? ZAP_BACKPRESSURE : ZAP_EMPTY;
    struct zap_node *n = &p->nodes[best];
    if (n->generation == UINT64_MAX) return ZAP_ERR_OVERFLOW;
    struct zap_job job = {.source = n->source, .options = n->options, .bytes = n->bytes,
        .generation = n->generation + 1, .kind = n->kind, .priority = n->priority, .id = best};
    n->generation = job.generation;
    n->state = ZAP_STATE_INFLIGHT;
    --p->pending_count;
    ++p->inflight_jobs;
    p->active_bytes += n->bytes;
    *out = job;
    return ZAP_OK;
}

enum zap_status zap_finish(struct zap *p, zap_id id, uint64_t generation,
                           enum zap_state result)
{
    if (!zap_valid(p)) return ZAP_ERR_ARG;
    if (id >= p->node_count) return ZAP_ERR_UNKNOWN;
    struct zap_node *n = &p->nodes[id];
    if (n->state != ZAP_STATE_INFLIGHT && n->state != ZAP_STATE_CANCELLING)
        return ZAP_ERR_STATE;
    if (n->generation != generation) return ZAP_ERR_MISMATCH;
    if (!zap_terminal(result) ||
        (n->state == ZAP_STATE_CANCELLING && result != ZAP_STATE_CANCELLED))
        return ZAP_ERR_STATE;
    n->state = result;
    --p->inflight_jobs;
    p->active_bytes -= n->bytes;
    zap_settle(p);
    return ZAP_OK;
}

enum zap_status zap_cancel(struct zap *p, zap_id id)
{
    if (!zap_valid(p)) return ZAP_ERR_ARG;
    if (id >= p->node_count) return ZAP_ERR_UNKNOWN;
    struct zap_node *n = &p->nodes[id];
    if (!n->root_active) return ZAP_ERR_STATE;
    release_root(p, id);
    zap_settle(p);
    return ZAP_OK;
}
