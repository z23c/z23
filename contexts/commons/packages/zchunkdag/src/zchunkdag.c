/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zchunkdag/zchunkdag.h"
#include <string.h>

struct analysis {
    uint64_t ready;
    struct zcd_path path;
    uint64_t finish[ZCD_NODES], chain[ZCD_NODES];
};

static uint64_t bit(unsigned id)
{
    return UINT64_C(1) << id;
}

static bool present(const uint8_t *root)
{
    static const uint8_t empty[ZCD_ROOT] = {0};
    return root && memcmp(root, empty, ZCD_ROOT) != 0;
}

static bool valid_spec(const struct zcd_spec *s)
{
    if ((unsigned)s->task_class > ZCD_OPT || !s->duration_s || s->dep_count > ZCD_DEPS)
        return false;
    if (s->task_class == ZCD_REVIEW && !s->author_family)
        return false;
    if (s->kind == ZCD_LEAF)
        return s->max_lines && s->max_lines <= ZCD_LINES;
    return (s->kind == ZCD_T3 || s->kind == ZCD_T4) && s->dep_count && !s->max_lines;
}

static bool valid_state(const struct zcd_node *n)
{
    if (n->state == ZCD_ACCEPTED)
        return present(n->chunk_root) && !n->remaining_s && !n->idle_s;
    if (present(n->chunk_root) || !n->remaining_s)
        return false;
    return n->state == ZCD_RUNNING ||
           (n->state == ZCD_PENDING && !n->idle_s && n->remaining_s == n->spec.duration_s);
}

static bool dependencies(const struct zcd_dag *d, unsigned id, uint64_t *mask)
{
    const struct zcd_spec *s = &d->nodes[id].spec;
    if (!valid_spec(s) || !valid_state(&d->nodes[id]))
        return false;
    bool has_t3 = false;
    for (unsigned j = 0; j < s->dep_count; ++j) {
        unsigned p = s->deps[j];
        if (p >= d->count || (*mask & bit(p)) || d->nodes[p].spec.kind > s->kind)
            return false;
        *mask |= bit(p);
        has_t3 |= d->nodes[p].spec.kind == ZCD_T3;
    }
    return s->kind != ZCD_T4 || has_t3;
}

/* Once all predecessors have been visited, extend the longest unfinished chain. */
static void extend(struct analysis *a, const struct zcd_node *n, unsigned id)
{
    uint64_t start = 0, prefix = 0;
    for (unsigned j = 0; j < n->spec.dep_count; ++j) {
        unsigned p = n->spec.deps[j];
        if (a->finish[p] > start) {
            start = a->finish[p];
            prefix = a->chain[p];
        }
    }
    a->finish[id] = start + n->remaining_s;
    a->chain[id] = prefix | bit(id);
    if (a->finish[id] > a->path.remaining_s) {
        a->path.remaining_s = a->finish[id];
        a->path.critical_mask = a->chain[id];
    }
}

static bool visit(struct analysis *a, const struct zcd_node *n, unsigned id,
                  bool blocked, uint32_t stall_s)
{
    if (blocked && n->state != ZCD_PENDING)
        return false;
    if (n->state == ZCD_ACCEPTED)
        return true;
    if (blocked)
        a->path.blocked_mask |= bit(id);
    else if (n->state == ZCD_PENDING)
        a->ready |= bit(id);
    else if (n->idle_s >= stall_s)
        a->path.stalled_mask |= bit(id);
    extend(a, n, id);
    return true;
}

static bool analyze(const struct zcd_dag *d, uint32_t stall_s, struct analysis *a)
{
    if (!d || !d->count || d->count > ZCD_NODES)
        return false;
    uint64_t deps[ZCD_NODES] = {0}, accepted = 0, seen = 0;
    for (unsigned i = 0; i < d->count; ++i) {
        if (!dependencies(d, i, &deps[i]))
            return false;
        if (d->nodes[i].state == ZCD_ACCEPTED)
            accepted |= bit(i);
    }
    unsigned left = d->count;
    while (left) {
        uint64_t before = seen;
        for (unsigned i = 0; i < d->count; ++i) {
            if ((seen & bit(i)) || (deps[i] & ~seen))
                continue;
            if (!visit(a, &d->nodes[i], i, (deps[i] & ~accepted) != 0, stall_s))
                return false;
            seen |= bit(i);
            --left;
        }
        if (before == seen)
            return false;
    }
    return true;
}

bool zcd_plan(const struct zcd_spec *specs, size_t count, struct zcd_dag *out)
{
    if (!out)
        return false;
    memset(out, 0, sizeof *out);
    if (!specs || !count || count > ZCD_NODES)
        return false;
    out->count = (unsigned)count;
    for (unsigned i = 0; i < count; ++i) {
        out->nodes[i].spec = specs[i];
        out->nodes[i].remaining_s = specs[i].duration_s;
    }
    struct analysis a = {0};
    if (analyze(out, 0, &a))
        return true;
    memset(out, 0, sizeof *out);
    return false;
}

bool zcd_ready_queue(const struct zcd_dag *d, struct zcd_queue *out)
{
    if (!out)
        return false;
    memset(out, 0, sizeof *out);
    struct analysis a = {0};
    if (!analyze(d, 0, &a))
        return false;
    for (unsigned i = 0; i < d->count; ++i)
        if (a.ready & bit(i))
            out->ids[out->count++] = i;
    return true;
}

bool zcd_critical_path(const struct zcd_dag *d, uint32_t stall_s, struct zcd_path *out)
{
    if (!out)
        return false;
    memset(out, 0, sizeof *out);
    struct analysis a = {0};
    if (!stall_s || !analyze(d, stall_s, &a))
        return false;
    *out = a.path;
    return true;
}

static bool actionable(const struct zcd_dag *d, unsigned id)
{
    struct analysis a = {0};
    return analyze(d, 0, &a) && id < d->count &&
           ((a.ready & bit(id)) || d->nodes[id].state == ZCD_RUNNING);
}

bool zcd_progress(struct zcd_dag *d, unsigned id, uint32_t remaining_s, uint32_t idle_s)
{
    if (!remaining_s || !actionable(d, id))
        return false;
    struct zcd_node *n = &d->nodes[id];
    n->state = ZCD_RUNNING;
    n->remaining_s = remaining_s;
    n->idle_s = idle_s;
    return true;
}

bool zcd_mark_accepted(struct zcd_dag *d, unsigned id, const uint8_t root[ZCD_ROOT])
{
    if (!present(root) || !actionable(d, id))
        return false;
    struct zcd_node *n = &d->nodes[id];
    memcpy(n->chunk_root, root, ZCD_ROOT);
    n->state = ZCD_ACCEPTED;
    n->remaining_s = n->idle_s = 0;
    return true;
}

/* Compare cost * weighted attempts / accepts^2 by cross multiplication.
   Each product needs at most 64 + 18 + 16 + 16 bits. */
struct product { uint32_t limb[4]; };

static void scale(struct product *p, uint32_t factor)
{
    uint64_t carry = 0;
    for (unsigned i = 0; i < 4; ++i) {
        uint64_t v = (uint64_t)p->limb[i] * factor + carry;
        p->limb[i] = (uint32_t)v;
        carry = v >> 32;
    }
}

static struct product weighted(const struct zcd_family *f, uint32_t other, bool time)
{
    uint64_t total = time ? f->total_elapsed_s : f->total_cost_microusd;
    struct product p = {{(uint32_t)total, (uint32_t)(total >> 32)}};
    if (!time) {
        scale(&p, (uint32_t)f->accepted_count + f->failed_count + 2UL * f->stalled_count);
        scale(&p, other);
    }
    scale(&p, other);
    return p;
}

static int compare(const struct zcd_family *x, const struct zcd_family *y, bool time)
{
    struct product l = weighted(x, y->accepted_count, time);
    struct product r = weighted(y, x->accepted_count, time);
    for (unsigned i = 4; i > 0; --i) {
        if (l.limb[i-1] != r.limb[i-1])
            return l.limb[i-1] < r.limb[i-1] ? -1 : 1;
    }
    return 0;
}

static bool better(const struct zcd_family *x, const struct zcd_family *y)
{
    if (!y)
        return true;
    int order = compare(x, y, false);
    if (!order)
        order = compare(x, y, true);
    return order < 0 || (!order && x->family_id < y->family_id);
}

static bool healthy(const struct zcd_family *f, const struct zcd_spec *s)
{
    return f->accepted_count >= f->failed_count && f->accepted_count > f->stalled_count &&
           (s->task_class != ZCD_REVIEW || f->family_id != s->author_family);
}

bool zcd_route_node(const struct zcd_dag *d, unsigned id,
                    const struct zcd_family *families, size_t count, uint32_t *out)
{
    if (!out)
        return false;
    *out = 0;
    struct analysis a = {0};
    if (!families || !analyze(d, 0, &a) || id >= d->count || !(a.ready & bit(id)))
        return false;
    const struct zcd_family *best = NULL;
    for (size_t i = 0; i < count; ++i) {
        const struct zcd_family *f = &families[i];
        if (!f->family_id)
            return false;
        for (size_t j = 0; j < i; ++j)
            if (families[j].family_id == f->family_id)
                return false;
        if (healthy(f, &d->nodes[id].spec) && better(f, best))
            best = f;
    }
    if (!best)
        return false;
    *out = best->family_id;
    return true;
}
