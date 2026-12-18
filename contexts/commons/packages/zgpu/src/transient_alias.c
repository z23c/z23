/* SPDX-License-Identifier: Apache-2.0 */
#include "zgpu/zgpu.h"

static bool intervals(const struct zgpu_graph *g, struct zgpu_plan *p)
{
    for (unsigned r = 0; r < g->resource_count; ++r)
        p->life[r] = (struct zgpu_lifetime){ZGPU_MAX_PASSES, ZGPU_MAX_PASSES, SIZE_MAX};

    uint32_t seen = 0;
    for (unsigned i = 0; i < p->count; ++i) {
        unsigned id = p->order[i];
        if (id >= g->pass_count || (seen & (UINT32_C(1) << id))) return false;
        seen |= UINT32_C(1) << id;
        for (unsigned r = 0; r < g->resource_count; ++r) {
            if (!g->passes[id].use[r]) continue;
            if (p->life[r].first_pass == ZGPU_MAX_PASSES) p->life[r].first_pass = i;
            p->life[r].last_pass = i;
        }
    }
    return true;
}

static bool aligned(size_t start, const struct zgpu_resource *res, size_t *offset)
{
    size_t mask = res->alignment - 1;
    if (!res->bytes || !res->alignment || (mask & res->alignment)) return false;
    if (start > SIZE_MAX - mask) return false;
    *offset = (start + mask) & ~mask;
    return res->bytes <= SIZE_MAX - *offset;
}

/* Move past every intersecting allocation, then retry at the next aligned gap. */
static bool place(const struct zgpu_graph *g, struct zgpu_plan *p, unsigned id)
{
    const struct zgpu_resource *res = &g->resources[id];
    struct zgpu_lifetime *life = &p->life[id];
    size_t next = 0, start;
    do {
        if (!aligned(next, res, &start)) return false;
        next = start;
        for (unsigned j = 0; j < g->resource_count; ++j) {
            const struct zgpu_lifetime *other = &p->life[j];
            if (other->offset >= start + res->bytes || other->last_pass < life->first_pass ||
                life->last_pass < other->first_pass) continue;
            size_t end = other->offset + g->resources[j].bytes;
            if (end > next) next = end;
        }
    } while (next != start);
    life->offset = start;
    if (start + res->bytes > p->aliased_bytes) p->aliased_bytes = start + res->bytes;
    return true;
}

bool zgpu_graph_alias_memory(const struct zgpu_graph *g, struct zgpu_plan *p)
{
    if (!p) return false;
    p->valid = false;
    if (!g || g->resource_count > ZGPU_MAX_RESOURCES || g->pass_count > ZGPU_MAX_PASSES ||
        p->count > g->pass_count || !intervals(g, p)) return false;
    p->unaliased_bytes = p->aliased_bytes = 0;
    for (unsigned i = 0; i < p->count; ++i) {
        for (unsigned r = 0; r < g->resource_count; ++r) {
            const struct zgpu_resource *res = &g->resources[r];
            if (res->imported || p->life[r].first_pass != i) continue;
            size_t start;
            if (!aligned(p->unaliased_bytes, res, &start) || !place(g, p, r)) return false;
            p->unaliased_bytes = start + res->bytes;
        }
    }
    size_t saved = p->unaliased_bytes - p->aliased_bytes;
    p->savings_pct = p->unaliased_bytes ? 100.0 * saved / p->unaliased_bytes : 0;
    return true;
}
