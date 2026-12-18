/* SPDX-License-Identifier: Apache-2.0 */
#include "zgpu/zgpu.h"

#include <string.h>

void zgpu_plan_digest(const struct zgpu_graph *, const struct zgpu_plan *, uint8_t out[32]);

static uint32_t bit(unsigned id)
{
    return UINT32_C(1) << id;
}

static bool reads(enum zgpu_state s)
{
    return s == ZGPU_STATE_SHADER_READ || s == ZGPU_STATE_TRANSFER_SRC;
}

static bool compatible(enum zgpu_resource_kind kind, enum zgpu_state s)
{
    if (s == ZGPU_STATE_COLOR_ATTACHMENT || s == ZGPU_STATE_PRESENT)
        return kind == ZGPU_RES_IMAGE_2D;
    if (s == ZGPU_STATE_DEPTH_WRITE)
        return kind == ZGPU_RES_DEPTH_STENCIL || kind == ZGPU_RES_SHADOW_MAP;
    if (s == ZGPU_STATE_SHADER_WRITE)
        return kind == ZGPU_RES_BUFFER || kind == ZGPU_RES_IMAGE_2D;
    return (unsigned)s <= ZGPU_STATE_TRANSFER_SRC;
}

static bool resource_ok(const struct zgpu_resource *r)
{
    if ((unsigned)r->kind > ZGPU_RES_SHADOW_MAP || !r->bytes || !r->alignment ||
        (r->alignment & (r->alignment - 1))) return false;
    if (!r->imported && (r->initial || r->present)) return false;
    if (r->present && r->kind != ZGPU_RES_IMAGE_2D) return false;
    return compatible(r->kind, r->initial);
}

static bool use_ok(enum zgpu_pass_kind kind, enum zgpu_state s)
{
    if (s == ZGPU_STATE_TRANSFER_SRC || s == ZGPU_STATE_TRANSFER_DST)
        return kind == ZGPU_PASS_TRANSFER;
    if (s == ZGPU_STATE_SHADER_READ || s == ZGPU_STATE_SHADER_WRITE)
        return kind != ZGPU_PASS_TRANSFER;
    return kind == ZGPU_PASS_GRAPHICS &&
           (s == ZGPU_STATE_COLOR_ATTACHMENT || s == ZGPU_STATE_DEPTH_WRITE);
}

struct edges {
    uint32_t deps[ZGPU_MAX_PASSES], live;
};

static bool connect_resource(const struct zgpu_graph *g, unsigned r, struct edges *e)
{
    const struct zgpu_resource *res = &g->resources[r];
    if (!resource_ok(res)) return false;
    uint32_t writer = 0, readers = 0;
    for (unsigned i = 0; i < g->pass_count; ++i) {
        enum zgpu_state s = g->passes[i].use[r];
        if (!s) continue;
        if (!compatible(res->kind, s) || !use_ok(g->passes[i].kind, s)) return false;
        if (reads(s)) readers |= bit(i);
        else if (writer) return false;
        else writer = bit(i);
    }
    if (!writer && (res->present || (readers && !res->initial))) return false;
    if (res->imported) e->live |= writer;
    for (unsigned i = 0; i < g->pass_count; ++i)
        if (readers & bit(i)) e->deps[i] |= writer;
    return true;
}

static bool dependencies(const struct zgpu_graph *g, struct edges *e)
{
    if (!g || g->pass_count > ZGPU_MAX_PASSES || g->resource_count > ZGPU_MAX_RESOURCES)
        return false;
    for (unsigned i = 0; i < g->pass_count; ++i) {
        if ((unsigned)g->passes[i].kind > ZGPU_PASS_TRANSFER) return false;
        for (unsigned r = g->resource_count; r < ZGPU_MAX_RESOURCES; ++r)
            if (g->passes[i].use[r]) return false;
    }
    for (unsigned r = 0; r < g->resource_count; ++r)
        if (!connect_resource(g, r, e)) return false;
    return true;
}

/* Sort the full graph so even a disconnected cycle fails before pruning. */
static bool schedule(const struct zgpu_graph *g, struct zgpu_plan *p)
{
    struct edges e = {0};
    if (!dependencies(g, &e)) return false;
    uint32_t done = 0;
    for (unsigned i = 0; i < g->pass_count; ++i) {
        unsigned j = 0;
        while (j < g->pass_count && ((done & bit(j)) || (e.deps[j] & ~done))) ++j;
        if (j == g->pass_count) return false;
        done |= bit(j);
        p->order[i] = j;
    }
    for (unsigned i = g->pass_count; i > 0; --i) {
        unsigned id = p->order[i - 1];
        if (e.live & bit(id)) e.live |= e.deps[id];
    }
    p->count = 0;
    for (unsigned i = 0; i < g->pass_count; ++i)
        if (e.live & bit(p->order[i])) p->order[p->count++] = p->order[i];
    return true;
}

static unsigned access_mask(enum zgpu_state s)
{
    static const unsigned masks[] = {
        0, ZGPU_ACCESS_TRANSFER_WRITE, ZGPU_ACCESS_SHADER_READ, ZGPU_ACCESS_SHADER_WRITE,
        ZGPU_ACCESS_COLOR_WRITE, ZGPU_ACCESS_DEPTH_WRITE, 0, ZGPU_ACCESS_TRANSFER_READ
    };
    return masks[s];
}

static unsigned stage(enum zgpu_state s, unsigned shader)
{
    if (s == ZGPU_STATE_SHADER_READ || s == ZGPU_STATE_SHADER_WRITE) return shader;
    if (s == ZGPU_STATE_COLOR_ATTACHMENT) return ZGPU_STAGE_COLOR;
    if (s == ZGPU_STATE_DEPTH_WRITE) return ZGPU_STAGE_DEPTH;
    if (s == ZGPU_STATE_PRESENT) return ZGPU_STAGE_PRESENT;
    return s ? ZGPU_STAGE_TRANSFER : 0;
}

static enum zgpu_state usage(const struct zgpu_graph *g, const struct zgpu_plan *p,
                             unsigned i, unsigned r)
{
    if (i == p->count) return g->resources[r].present ? ZGPU_STATE_PRESENT : 0;
    return g->passes[p->order[i]].use[r];
}

/* One visibility transition covers every consecutive reader of the same layout. */
static unsigned stages(const struct zgpu_graph *g, const struct zgpu_plan *p,
                       unsigned i, unsigned r, enum zgpu_state s)
{
    unsigned mask = 0;
    for (; i < p->count; ++i) {
        enum zgpu_state next = usage(g, p, i, r);
        if (!next) continue;
        if (s != next) break;
        mask |= g->passes[p->order[i]].kind == ZGPU_PASS_COMPUTE ?
                ZGPU_STAGE_COMPUTE : ZGPU_STAGE_GRAPHICS;
    }
    return stage(s, mask);
}

static uint32_t aliases(const struct zgpu_graph *g, const struct zgpu_plan *p, unsigned r)
{
    const struct zgpu_lifetime *a = &p->life[r];
    if (a->offset == SIZE_MAX) return 0;
    uint32_t mask = 0;
    for (unsigned j = 0; j < g->resource_count; ++j) {
        const struct zgpu_lifetime *b = &p->life[j];
        if (b->offset == SIZE_MAX || b->last_pass >= a->first_pass) continue;
        if (b->offset < a->offset + g->resources[r].bytes &&
            a->offset < b->offset + g->resources[j].bytes) mask |= bit(j);
    }
    return mask;
}

struct scope {
    enum zgpu_state layout;
    unsigned stages;
};

static void transition(const struct zgpu_graph *g, struct zgpu_plan *p, unsigned i,
                       unsigned r, struct scope scopes[])
{
    enum zgpu_state s = usage(g, p, i, r);
    if (!s) return;
    struct scope old = scopes[r];
    if (old.layout == s && reads(s)) return;
    unsigned dst = stages(g, p, i, r, s);
    struct zgpu_barrier b = {
        old.stages, dst, access_mask(old.layout), access_mask(s), old.layout, s, r, i,
        old.layout ? 0 : aliases(g, p, r)
    };
    for (unsigned j = 0; j < g->resource_count; ++j) {
        if (!(b.alias_mask & bit(j))) continue;
        b.src_stage |= scopes[j].stages;
        b.src_access |= access_mask(scopes[j].layout);
    }
    scopes[r] = (struct scope){s, dst};
    /* Fresh buffers have no image layout or previous memory hazard. */
    if (g->resources[r].kind == ZGPU_RES_BUFFER && !old.layout && !b.alias_mask) return;
    p->barriers[p->barrier_count++] = b;
}

bool zgpu_graph_compile(const struct zgpu_graph *g, struct zgpu_plan *p)
{
    if (!p) return false;
    p->valid = false;
    p->barrier_count = p->count = 0;
    if (!schedule(g, p) || !zgpu_graph_alias_memory(g, p)) {
        p->count = 0;
        return false;
    }
    struct scope scopes[ZGPU_MAX_RESOURCES];
    for (unsigned r = 0; r < g->resource_count; ++r) {
        enum zgpu_state s = g->resources[r].initial;
        scopes[r] = (struct scope){s, stage(s, ZGPU_STAGE_COMPUTE | ZGPU_STAGE_GRAPHICS)};
    }
    for (unsigned i = 0; i <= p->count; ++i)
        for (unsigned r = 0; r < g->resource_count; ++r)
            transition(g, p, i, r, scopes);
    zgpu_plan_digest(g, p, p->digest);
    p->valid = true;
    return true;
}

static bool equal_barrier(const struct zgpu_barrier *a, const struct zgpu_barrier *b)
{
    return a->resource_id == b->resource_id && a->before_pass == b->before_pass &&
           a->old_layout == b->old_layout && a->new_layout == b->new_layout &&
           a->src_access == b->src_access && a->dst_access == b->dst_access &&
           a->src_stage == b->src_stage && a->dst_stage == b->dst_stage &&
           a->alias_mask == b->alias_mask;
}

static bool equal_placement(const struct zgpu_graph *g, const struct zgpu_plan *a,
                            const struct zgpu_plan *b)
{
    if (a->aliased_bytes != b->aliased_bytes || a->unaliased_bytes != b->unaliased_bytes ||
        a->savings_pct != b->savings_pct) return false;
    for (unsigned i = 0; i < g->resource_count; ++i) {
        const struct zgpu_lifetime *x = &a->life[i], *y = &b->life[i];
        if (x->offset != y->offset || x->first_pass != y->first_pass ||
            x->last_pass != y->last_pass) return false;
    }
    return true;
}

static bool replay_pass(const struct zgpu_graph *g, const struct zgpu_plan *p, unsigned i,
                        enum zgpu_state state[])
{
    for (unsigned r = 0; r < g->resource_count; ++r) {
        enum zgpu_state s = usage(g, p, i, r);
        if (!s) continue;
        if (!state[r] && g->resources[r].kind == ZGPU_RES_BUFFER && !reads(s)) state[r] = s;
        if (state[r] != s) return false;
    }
    return true;
}

static bool same_plan(const struct zgpu_graph *g, const struct zgpu_plan *p,
                      const struct zgpu_plan *expected)
{
    return p->count == expected->count && p->barrier_count == expected->barrier_count &&
           !memcmp(p->digest, expected->digest, sizeof(p->digest)) &&
           equal_placement(g, p, expected);
}

bool zgpu_graph_exec_cpu_ref(const struct zgpu_graph *g, const struct zgpu_plan *p)
{
    struct zgpu_plan expected;
    if (!p || !p->valid || !zgpu_graph_compile(g, &expected)) return false;
    if (!same_plan(g, p, &expected)) return false;

    enum zgpu_state state[ZGPU_MAX_RESOURCES];
    for (unsigned r = 0; r < g->resource_count; ++r) state[r] = g->resources[r].initial;
    unsigned k = 0;
    for (unsigned i = 0; i <= p->count; ++i) {
        if (i < p->count && p->order[i] != expected.order[i]) return false;
        while (k < p->barrier_count && expected.barriers[k].before_pass == i) {
            const struct zgpu_barrier *b = &p->barriers[k];
            if (!equal_barrier(b, &expected.barriers[k])) return false;
            if (state[b->resource_id] != b->old_layout) return false;
            state[b->resource_id] = b->new_layout;
            ++k;
        }
        if (!replay_pass(g, p, i, state)) return false;
    }
    return k == p->barrier_count;
}

static bool complete_ops(const struct zgpu_graph_backend_ops *ops)
{
    return ops && ops->begin_frame && ops->emit_barrier && ops->execute_pass && ops->end_frame;
}

bool zgpu_graph_execute(const struct zgpu_graph *g, const struct zgpu_plan *p,
                        const struct zgpu_graph_backend_ops *ops, void *ctx)
{
    if (!complete_ops(ops) || !zgpu_graph_exec_cpu_ref(g, p)) return false;
    if (!ops->begin_frame(ctx, g, p)) return false;
    unsigned k = 0;
    bool ok = true;
    for (unsigned i = 0; ok && i <= p->count; ++i) {
        while (ok && k < p->barrier_count && p->barriers[k].before_pass == i)
            ok = ops->emit_barrier(ctx, &p->barriers[k++]);
        if (ok && i < p->count) ok = ops->execute_pass(ctx, p->order[i]);
    }
    return ops->end_frame(ctx, ok) && ok;
}
