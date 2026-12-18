/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zassetquery/zassetquery.h"

#include <stddef.h>

static bool valid_storage(const struct zaq_asset *entries, uint32_t cap)
{
    return entries && cap && (uint64_t)cap * sizeof(*entries) <= SIZE_MAX;
}

bool zaq_catalog_init(struct zaq_catalog *cat, struct zaq_asset *storage, uint32_t cap)
{
    if (!cat) return false;
    *cat = (struct zaq_catalog){0};
    if (!valid_storage(storage, cap)) return false;
    cat->entries = storage;
    cat->cap = cap;
    return true;
}

static bool valid_asset(const struct zaq_asset *a)
{
    if (!a || !a->id || a->ref_count > 8) return false;
    for (uint32_t i = 0; i < a->ref_count; ++i)
        if (!a->refs[i] || a->refs[i] == a->id) return false;
    return true;
}

static bool valid_catalog(const struct zaq_catalog *cat)
{
    if (!cat || cat->count > cat->cap || !valid_storage(cat->entries, cat->cap))
        return false;
    uint32_t last = 0;
    for (uint32_t i = 0; i < cat->count; ++i) {
        const struct zaq_asset *a = &cat->entries[i];
        if (!valid_asset(a) || a->id <= last) return false;
        last = a->id;
    }
    return true;
}

static uint32_t lower_bound(const struct zaq_catalog *cat, uint32_t id)
{
    uint32_t lo = 0, hi = cat->count;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (cat->entries[mid].id < id) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

bool zaq_catalog_upsert(struct zaq_catalog *cat, const struct zaq_asset *asset)
{
    if (!valid_catalog(cat) || !valid_asset(asset)) return false;
    struct zaq_asset value = *asset;
    uint32_t pos = lower_bound(cat, asset->id);
    if (pos == cat->count || cat->entries[pos].id != asset->id) {
        if (cat->count == cat->cap) return false;
        for (uint32_t i = cat->count; i > pos; --i)
            cat->entries[i] = cat->entries[i - 1];
        ++cat->count;
    }
    cat->entries[pos] = value;
    return true;
}

struct result {
    uint32_t *ids;
    uint32_t cap;
    uint32_t count;
};

static bool clear_result(struct result r, uint32_t *count)
{
    if (count) *count = 0;
    if ((uint64_t)r.cap * sizeof(*r.ids) > SIZE_MAX) return false;
    if (!r.ids && r.cap) return false;
    for (uint32_t i = 0; i < r.cap; ++i) r.ids[i] = 0;
    return count != NULL;
}

static bool matches(const struct zaq_asset *a, const struct zaq_filter *f)
{
    return (!f->kind_match || a->kind == f->kind_match)
        && (a->tag_mask & f->required_tags) == f->required_tags
        && !(a->tag_mask & f->forbidden_tags)
        && a->byte_size >= f->min_bytes
        && (!f->max_bytes || a->byte_size <= f->max_bytes);
}

static bool contains(const uint32_t *ids, uint32_t n, uint32_t id)
{
    for (uint32_t i = 0; i < n; ++i)
        if (ids[i] == id) return true;
    return false;
}

static bool select_ids(const struct zaq_catalog *cat, const struct zaq_filter *filter,
                       uint32_t target, struct result r, uint32_t *count)
{
    if (!clear_result(r, count) || !valid_catalog(cat) || (!filter && !target))
        return false;
    for (uint32_t i = 0; i < cat->count; ++i) {
        const struct zaq_asset *a = &cat->entries[i];
        if (filter ? !matches(a, filter) : !contains(a->refs, a->ref_count, target))
            continue;
        if (r.count == r.cap) {
            clear_result(r, count);
            return false;
        }
        r.ids[r.count++] = a->id;
    }
    *count = r.count;
    return true;
}

bool zaq_query(const struct zaq_catalog *cat, const struct zaq_filter *filter,
               uint32_t *out_ids, uint32_t out_cap, uint32_t *out_count)
{
    return select_ids(cat, filter, 0, (struct result){out_ids, out_cap, 0}, out_count);
}

bool zaq_reverse_refs(const struct zaq_catalog *cat, uint32_t target_id,
                      uint32_t *out_referrers, uint32_t out_cap, uint32_t *out_count)
{
    return select_ids(cat, NULL, target_id,
                      (struct result){out_referrers, out_cap, 0}, out_count);
}

static bool enqueue(struct result *q, const uint32_t *ids, uint32_t n)
{
    for (uint32_t i = 0; i < n; ++i) {
        if (contains(q->ids, q->count, ids[i])) continue;
        if (q->count == q->cap) return false;
        q->ids[q->count++] = ids[i];
    }
    return true;
}

static bool traverse(const struct zaq_catalog *cat, const uint32_t *roots,
                     uint32_t n, struct result *q, uint64_t *bytes)
{
    if (!valid_catalog(cat) || (n && !roots) || (uint64_t)n * sizeof(*roots) > SIZE_MAX)
        return false;
    if (!enqueue(q, roots, n)) return false;
    for (uint32_t head = 0; head < q->count; ++head) {
        uint32_t id = q->ids[head];
        uint32_t pos = lower_bound(cat, id);
        if (pos == cat->count || cat->entries[pos].id != id) return false;
        const struct zaq_asset *a = &cat->entries[pos];
        if (bytes) {
            if (a->byte_size > UINT64_MAX - *bytes) return false;
            *bytes += a->byte_size;
        }
        if (!enqueue(q, a->refs, a->ref_count)) return false;
    }
    return true;
}

static void sort_ids(struct result r)
{
    for (uint32_t i = 1; i < r.count; ++i) {
        uint32_t id = r.ids[i], j = i;
        while (j && r.ids[j - 1] > id) {
            r.ids[j] = r.ids[j - 1];
            --j;
        }
        r.ids[j] = id;
    }
}

bool zaq_closure_budget(const struct zaq_catalog *cat, const uint32_t *root_ids,
                        uint32_t root_count, uint32_t *out_ids, uint32_t out_cap,
                        uint32_t *out_count, uint64_t *out_total_bytes)
{
    struct result q = {out_ids, out_cap, 0};
    if (out_total_bytes) *out_total_bytes = 0;
    if (!clear_result(q, out_count) || !out_total_bytes) return false;
    uint64_t total = 0;
    if (!traverse(cat, root_ids, root_count, &q, &total)) {
        clear_result(q, out_count);
        return false;
    }
    sort_ids(q);
    *out_count = q.count;
    *out_total_bytes = total;
    return true;
}

bool zaq_find_orphans(const struct zaq_catalog *cat, const uint32_t *root_ids,
                      uint32_t root_count, uint32_t *out_orphans, uint32_t out_cap,
                      uint32_t *out_count)
{
    struct result q = {out_orphans, out_cap, 0};
    if (!clear_result(q, out_count) || !cat || out_cap < cat->count) return false;
    if (!traverse(cat, root_ids, root_count, &q, NULL)) {
        clear_result(q, out_count);
        return false;
    }
    sort_ids(q);
    /* Each sorted reachable ID moves right or stays put. Mark its catalog
     * slot from the back so no unread queue entry can be overwritten. */
    while (q.count) {
        uint32_t id = q.ids[--q.count];
        q.ids[q.count] = 0;
        q.ids[lower_bound(cat, id)] = id;
    }
    for (uint32_t i = 0; i < cat->count; ++i)
        if (!q.ids[i]) q.ids[q.count++] = cat->entries[i].id;
    *out_count = q.count;
    return true;
}
