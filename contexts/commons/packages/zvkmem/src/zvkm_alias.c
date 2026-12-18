/* SPDX-License-Identifier: Apache-2.0 */
#include "zvkm_internal.h"

struct search {
    const struct zvkm_resource *resources;
    struct zvkm_alias_work *work;
    size_t count;
    uint64_t granularity, lower, best;
    long double sum;
};

static bool concurrent(const struct zvkm_resource *a, const struct zvkm_resource *b)
{
    return a->first_pass <= b->last_pass && b->first_pass <= a->last_pass;
}
static bool validate_resources(struct search *s)
{
    for (size_t i = 0; i < s->count; ++i) {
        const struct zvkm_resource *r = &s->resources[i];
        if (!r->size || !zvkm_power2(r->alignment) || !zvkm_kind_valid(r->kind) ||
            r->first_pass > r->last_pass)
            return false;
        s->sum += (long double)r->size;
        for (size_t j = 0; j < i; ++j)
            if (s->resources[j].id == r->id)
                return false;
    }
    return true;
}

static bool bound_peak(struct search *s)
{
    for (size_t i = 0; i < s->count; ++i) {
        uint64_t bytes = 0;
        uint32_t pass = s->resources[i].first_pass;
        for (size_t j = 0; j < s->count; ++j) {
            const struct zvkm_resource *r = &s->resources[j];
            if (pass < r->first_pass || pass > r->last_pass)
                continue;
            if (r->size > UINT64_MAX - bytes)
                return false;
            bytes += r->size;
        }
        s->lower = zvkm_max(s->lower, bytes);
    }
    return true;
}

static bool serial(struct search *s, bool store)
{
    uint64_t end = 0;
    enum zvkm_resource_kind previous = ZVKM_LINEAR;
    for (size_t i = 0; i < s->count; ++i) {
        const struct zvkm_resource *r = &s->resources[i];
        uint64_t offset;
        if (!zvkm_after(end, r->alignment, s->granularity, previous != r->kind, &offset) ||
            r->size > UINT64_MAX - offset)
            return false;
        if (store)
            s->work[i] = (struct zvkm_alias_work){.best_offset = offset};
        end = offset + r->size;
        previous = r->kind;
    }
    s->best = end;
    return true;
}

struct prefix {
    const struct prefix *prev;
    size_t index;
    uint64_t end;
};

static bool prefix_fit(const struct search *s, const struct prefix *prefix,
                       size_t i, uint64_t *offset)
{
    const struct zvkm_resource *r = &s->resources[i];
    uint64_t start = 0;
    for (const struct prefix *p = prefix; p; p = p->prev) {
        if (p->index == i)
            return false;
        const struct zvkm_resource *other = &s->resources[p->index];
        if (!concurrent(r, other))
            continue;
        uint64_t after;
        if (!zvkm_after(p->end, r->alignment, s->granularity, r->kind != other->kind, &after))
            return false;
        start = zvkm_max(start, after);
    }
    if (r->size > UINT64_MAX - start)
        return false;
    *offset = start;
    return true;
}

/* The serial upper bound can overflow even when a valid layout exists.
 * Keep that search's tentative state on the stack. Only a complete witness
 * writes caller storage, as its frames unwind. */
static bool find_witness(struct search *s, const struct prefix *prefix, size_t depth,
                         uint64_t high)
{
    if (depth == s->count) {
        s->best = high;
        return true;
    }
    for (size_t i = 0; i < s->count; ++i) {
        uint64_t offset;
        if (!prefix_fit(s, prefix, i, &offset))
            continue;
        struct prefix next = {prefix, i, offset + s->resources[i].size};
        if (find_witness(s, &next, depth + 1, zvkm_max(high, next.end))) {
            s->work[i] = (struct zvkm_alias_work){.best_offset = offset};
            return true;
        }
    }
    return false;
}


static void save_layout(struct search *s, uint64_t high)
{
    s->best = high;
    for (size_t i = 0; i < s->count; ++i)
        s->work[i].best_offset = s->work[i].offset;
}

static bool touches(uint64_t start, uint64_t end, uint64_t other, uint64_t other_end,
                    uint64_t page)
{
    return start / page <= (other_end - 1) / page &&
           other / page <= (end - 1) / page;
}

static bool first_gap(const struct search *s, const struct zvkm_resource *r,
                      uint64_t *offset)
{
    uint64_t start = 0;
    for (size_t i = 0; i < s->count;) {
        if (start > s->best || r->size > s->best - start)
            return false;
        const struct zvkm_resource *other = &s->resources[i];
        uint64_t at = s->work[i].offset, end = at + other->size;
        bool mixed = r->kind != other->kind;
        if (s->work[i].placed && concurrent(r, other) &&
            touches(start, start + r->size, at, end, mixed ? s->granularity : 1)) {
            if (!zvkm_after(end, r->alignment, s->granularity, mixed, &start))
                return false;
            i = 0;
        } else {
            ++i;
        }
    }
    *offset = start;
    return true;
}

static size_t largest_pending(const struct search *s)
{
    size_t best = s->count;
    for (size_t i = 0; i < s->count; ++i)
        if (!s->work[i].placed &&
            (best == s->count || s->resources[i].size > s->resources[best].size))
            best = i;
    return best;
}

static void greedy(struct search *s)
{
    uint64_t high = 0;
    size_t done = 0;
    for (; done < s->count; ++done) {
        size_t i = largest_pending(s);
        const struct zvkm_resource *r = &s->resources[i];
        uint64_t offset;
        if (!first_gap(s, r, &offset))
            break;
        s->work[i].placed = true;
        s->work[i].offset = offset;
        high = zvkm_max(high, offset + r->size);
    }
    if (done == s->count)
        save_layout(s, high);
    for (size_t i = 0; i < s->count; ++i)
        s->work[i].placed = false;
}

static bool equivalent(const struct zvkm_resource *a, const struct zvkm_resource *b)
{
    return a->size == b->size && a->alignment == b->alignment &&
           a->kind == b->kind && a->first_pass == b->first_pass &&
           a->last_pass == b->last_pass;
}

static bool candidate(const struct search *s, size_t i)
{
    if (s->work[i].placed)
        return false;
    for (size_t j = 0; j < i; ++j)
        if (!s->work[j].placed && equivalent(&s->resources[i], &s->resources[j]))
            return false;
    return true;
}

static bool append(const struct search *s, size_t i, uint64_t *offset)
{
    const struct zvkm_resource *r = &s->resources[i];
    uint64_t start = 0;
    for (size_t j = 0; j < s->count; ++j) {
        const struct zvkm_resource *other = &s->resources[j];
        if (!s->work[j].placed || !concurrent(r, other))
            continue;
        uint64_t after;
        if (!zvkm_after(s->work[j].offset + other->size, r->alignment, s->granularity,
                        r->kind != other->kind, &after))
            return false;
        start = zvkm_max(start, after);
    }
    if (start >= s->best || r->size >= s->best - start)
        return false;
    *offset = start;
    return true;
}

static void backtrack(struct search *s, size_t *depth)
{
    s->work[*depth].next = 0;
    --*depth;
    s->work[s->work[*depth].choice].placed = false;
}

static void minimize(struct search *s)
{
    size_t depth = 0;
    while (s->best > s->lower) {
        struct zvkm_alias_work *frame = &s->work[depth];
        if (frame->next == s->count) {
            if (!depth)
                break;
            backtrack(s, &depth);
            continue;
        }
        size_t i = frame->next++;
        uint64_t offset;
        if (!candidate(s, i) || !append(s, i, &offset))
            continue;
        uint64_t prior = depth ? s->work[depth - 1].high : 0;
        frame->high = zvkm_max(prior, offset + s->resources[i].size);
        if (frame->high >= s->best)
            continue;
        frame->choice = i;
        s->work[i].offset = offset;
        if (depth + 1 == s->count) {
            save_layout(s, frame->high);
            continue;
        }
        s->work[i].placed = true;
        ++depth;
    }
}

static bool valid_spans(const struct zvkm_resource *resources, size_t count,
                        struct zvkm_alias_work *work, size_t work_count,
                        struct zvkm_placement *placements, size_t placement_count,
                        struct zvkm_alias_plan *out)
{
    if (count > work_count || count > placement_count ||
        count > SIZE_MAX / sizeof *resources || work_count > SIZE_MAX / sizeof *work ||
        placement_count > SIZE_MAX / sizeof *placements)
        return false;
    const struct zvkm_span spans[] = {
        {resources, count * sizeof *resources}, {work, work_count * sizeof *work},
        {placements, placement_count * sizeof *placements}, {out, sizeof *out}
    };
    return zvkm_disjoint(spans, 4);
}

bool zvkm_plan_aliasing(const struct zvkm_resource *resources, size_t count,
                        uint64_t buffer_image_granularity,
                        struct zvkm_alias_work *work, size_t work_count,
                        struct zvkm_placement *placements, size_t placement_count,
                        struct zvkm_alias_plan *out)
{
    if (!zvkm_power2(buffer_image_granularity) ||
        !valid_spans(resources, count, work, work_count, placements, placement_count, out))
        return false;
    struct search s = {.resources = resources, .work = work, .count = count,
                       .granularity = buffer_image_granularity};
    if (!validate_resources(&s) || !bound_peak(&s))
        return false;
    if (serial(&s, false))
        serial(&s, true);
    else if (!find_witness(&s, nullptr, 0, 0))
        return false;
    greedy(&s);
    minimize(&s);
    for (size_t i = 0; i < count; ++i)
        placements[i] = (struct zvkm_placement){resources[i].id, work[i].best_offset};
    *out = (struct zvkm_alias_plan){
        .total_heap_bytes = s.best,
        .aliasing_savings_ratio = s.sum ? (double)(1.0L - (long double)s.best / s.sum) : 0
    };
    return true;
}
