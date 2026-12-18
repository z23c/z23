/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/*
 * VRAM-budgeted streaming.  Each plan builds one priority queue over every
 * resource that is wanted or present (mandatory, then needed by urgency,
 * then cached by nearness), fills the budget greedily in that order, evicts
 * what did not make the cut and starts the loads that did.
 */
#include "zhlod/zhlod.h"
#include "hlod_math.h"

#define RANK_MANDATORY 0u
#define RANK_NEEDED    1u
#define RANK_CACHED    2u

static uint32_t block_of(const zhlod_tree *t, uint32_t id)
{
    return id < t->node_count ? id : id - t->node_count;
}

uint64_t zhlod_stream_bytes(const zhlod_tree *t, uint32_t id)
{
    if (!t || t->built != 1u || id >= t->node_count + t->level_count[0])
        return 0u;
    const zhlod_node *n = &t->nodes[block_of(t, id)];
    if (id < t->node_count) return t->cfg.proxy_bytes[n->level];
    return (uint64_t)n->triangles * t->cfg.bytes_per_triangle;
}

int zhlod_stream_init(zhlod_stream *s, const zhlod_tree *t,
                      uint64_t max_vram_bytes, uint8_t *state, uint8_t *pinned,
                      zhlod_stream_entry *queue, uint32_t cap)
{
    if (!s || !t || !state || !pinned || !queue) return ZHLOD_E_ARGS;
    if (t->built != 1u) return ZHLOD_E_STATE;
    const uint32_t total = t->node_count + t->level_count[0];
    if (cap < total) return ZHLOD_E_CAPACITY;
    const uint64_t roots = (uint64_t)t->level_count[2] * t->cfg.proxy_bytes[2];
    if (roots > max_vram_bytes) return ZHLOD_E_BUDGET;
    memset(state, ZHLOD_RES_ABSENT, total);
    memset(pinned, 0, total);
    memset(state + t->level_first[2], ZHLOD_RES_RESIDENT, t->level_count[2]);
    *s = (zhlod_stream){ .tree = t, .state = state, .pinned = pinned,
                         .queue = queue, .resources = total,
                         .max_vram_bytes = max_vram_bytes,
                         .used_bytes = roots };
    return ZHLOD_OK;
}

int zhlod_stream_pin(zhlod_stream *s, uint32_t id, int pinned)
{
    if (!s || id >= s->resources) return ZHLOD_E_ARGS;
    s->pinned[id] = pinned != 0;
    return ZHLOD_OK;
}

int zhlod_stream_complete(zhlod_stream *s, uint32_t id)
{
    if (!s || id >= s->resources) return ZHLOD_E_ARGS;
    if (s->state[id] != ZHLOD_RES_LOADING) return ZHLOD_E_STATE;
    s->state[id] = ZHLOD_RES_RESIDENT;
    return ZHLOD_OK;
}

/* Larger of the projected sizes now and at the predicted eye. */
static float urgency(const zhlod_node *n, const zhlod_stream_request *rq,
                     const float ahead[3])
{
    const float now = zhlod_node_px(n, rq->view.eye, rq->view.focal_px);
    const float soon = zhlod_node_px(n, ahead, rq->view.focal_px);
    return soon > now ? soon : now;
}

/* needed[id] = 1 when every ancestor is, or is about to be, refined. */
static void mark_needed(const zhlod_stream *s, const zhlod_stream_request *rq,
                        const float ahead[3], uint8_t *needed)
{
    const zhlod_tree *t = s->tree;
    memset(needed, 0, s->resources);
    for (uint32_t i = t->node_count; i-- > 0u;) {
        const zhlod_node *n = &t->nodes[i];
        if (n->level == 2u) needed[i] = 1u;
        if (!needed[i] ||
            !(n->open || urgency(n, rq, ahead) > t->cfg.enter_px[n->level]))
            continue;
        if (n->level == 0u) needed[t->node_count + i] = 1u;
        else memset(needed + n->child_first, 1, n->child_count);
    }
}

static int queue_before(const zhlod_stream_entry *a, const zhlod_stream_entry *b)
{
    if (a->rank != b->rank) return a->rank < b->rank;
    if (a->score != b->score) return a->score > b->score;
    if (a->tier != b->tier) return a->tier > b->tier;
    return a->id < b->id;
}

/* Max-heap on "comes last", so repeated extraction leaves best first. */
static void queue_sift(zhlod_stream_entry *q, uint32_t root, uint32_t n)
{
    for (uint32_t c = 2u * root + 1u; c < n; c = 2u * root + 1u) {
        if (c + 1u < n && queue_before(&q[c], &q[c + 1u])) ++c;
        if (!queue_before(&q[root], &q[c])) return;
        const zhlod_stream_entry tmp = q[root];
        q[root] = q[c];
        q[c] = tmp;
        root = c;
    }
}

static void queue_sort(zhlod_stream_entry *q, uint32_t n)
{
    for (uint32_t i = n / 2u; i-- > 0u;) queue_sift(q, i, n);
    for (uint32_t end = n; end-- > 1u;) {
        const zhlod_stream_entry tmp = q[0];
        q[0] = q[end];
        q[end] = tmp;
        queue_sift(q, 0u, end);
    }
}

static zhlod_stream_entry entry_for(const zhlod_stream *s, uint32_t id,
                                    int needed, const zhlod_stream_request *rq,
                                    const float ahead[3])
{
    const zhlod_tree *t = s->tree;
    const zhlod_node *n = &t->nodes[block_of(t, id)];
    zhlod_stream_entry e = { .id = id, .rank = RANK_CACHED };
    const int present = s->state[id] != ZHLOD_RES_ABSENT;
    if (s->state[id] == ZHLOD_RES_LOADING || (present && s->pinned[id]) ||
        (id < t->node_count && n->level == 2u))
        e.rank = RANK_MANDATORY;
    else if (needed)
        e.rank = RANK_NEEDED;
    e.tier = (uint8_t)(id < t->node_count ? n->level + 1u : 0u);
    /* Cached entries rank by their own distance: farthest is evicted first. */
    if (e.rank == RANK_CACHED) {
        e.score = -zhlod_dist2(ahead, n->center);
        return e;
    }
    /* Siblings share their parent's urgency: a parent can only split once
     * all of them are usable, so they must load together, before detail. */
    if (id < t->node_count && n->parent != ZHLOD_NO_PARENT)
        n = &t->nodes[n->parent];
    e.score = urgency(n, rq, ahead);
    return e;
}

static uint32_t queue_fill(const zhlod_stream *s,
                           const zhlod_stream_request *rq,
                           const float ahead[3])
{
    uint8_t needed[ZHLOD_TREE_MAX_ITEMS * ZHLOD_RESOURCES_PER_ITEM];
    uint32_t n = 0u;
    mark_needed(s, rq, ahead, needed);
    for (uint32_t id = 0; id < s->resources; ++id) {
        if (!needed[id] && s->state[id] == ZHLOD_RES_ABSENT) continue;
        s->queue[n++] = entry_for(s, id, needed[id], rq, ahead);
    }
    queue_sort(s->queue, n);
    return n;
}

/* Greedy fill in queue order; reports the loads and evictions implied. */
static uint64_t choose(const zhlod_stream *s, uint32_t n, uint32_t max_loads,
                       uint32_t *loads, uint32_t *evicts)
{
    uint64_t used = 0u;
    *loads = *evicts = 0u;
    for (uint32_t i = 0; i < n; ++i) {
        zhlod_stream_entry *e = &s->queue[i];
        const uint64_t bytes = zhlod_stream_bytes(s->tree, e->id);
        const int absent = s->state[e->id] == ZHLOD_RES_ABSENT;
        e->keep = e->rank == RANK_MANDATORY ||
                  (bytes <= s->max_vram_bytes - used &&
                   (!absent || *loads < max_loads));
        if (e->keep) used += bytes;
        if (e->keep && absent) *loads += 1u;
        if (!e->keep && !absent) *evicts += 1u;
        /* Mandatory entries sort first; stop if they alone do not fit. */
        if (used > s->max_vram_bytes) break;
    }
    return used;
}

static void apply(zhlod_stream *s, uint32_t n, zhlod_stream_plan_out *out)
{
    out->load_count = out->evict_count = 0u;
    for (uint32_t i = 0; i < n; ++i) {
        const zhlod_stream_entry *e = &s->queue[i];
        const int absent = s->state[e->id] == ZHLOD_RES_ABSENT;
        if (e->keep && absent) {
            out->loads[out->load_count++] = e->id;
            s->state[e->id] = ZHLOD_RES_LOADING;
        } else if (!e->keep && !absent) {
            out->evicts[out->evict_count++] = e->id;
            s->state[e->id] = ZHLOD_RES_ABSENT;
        }
    }
}

static int request_ok(const zhlod_stream_request *rq, float ahead[3])
{
    if (!(rq->view.focal_px > 0.0f) || !(rq->view.focal_px <= 1.0e9f) ||
        !(rq->lookahead_s >= 0.0f) || !zhlod_finite(rq->lookahead_s)) return 0;
    for (int k = 0; k < 3; ++k) {
        ahead[k] = rq->view.eye[k] + rq->velocity[k] * rq->lookahead_s;
        if (!zhlod_finite(rq->view.eye[k]) || !zhlod_finite(ahead[k])) return 0;
    }
    return 1;
}

int zhlod_stream_plan(zhlod_stream *s, const zhlod_stream_request *rq,
                      zhlod_stream_plan_out *out)
{
    float ahead[3];
    uint32_t loads, evicts;

    if (!s || !rq || !out || !out->loads || !out->evicts || !s->tree ||
        !request_ok(rq, ahead)) return ZHLOD_E_ARGS;
    const uint32_t n = queue_fill(s, rq, ahead);
    const uint64_t used = choose(s, n, rq->max_loads, &loads, &evicts);
    if (used > s->max_vram_bytes) return ZHLOD_E_BUDGET;
    if (loads > out->load_cap || evicts > out->evict_cap)
        return ZHLOD_E_CAPACITY;
    apply(s, n, out);
    s->used_bytes = used;
    return ZHLOD_OK;
}
