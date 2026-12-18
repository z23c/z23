/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0
 *
 * Conservative invalidation. A change dirties every target that touches any
 * region recorded for the changed source, or the change's new box, after that
 * box grows by bounce_expand_m to cover indirect light. Whenever the records
 * cannot bound the effect, everything is dirty.
 */
#include "zbk_internal.h"

#include <math.h>
#include <string.h>

static bool box_ok(const struct zbk_aabb *b)
{
    for (int i = 0; i < 3; ++i)
        if (!isfinite(b->min[i]) || !isfinite(b->max[i]) ||
            b->min[i] > b->max[i])
            return false;
    return true;
}

static bool kind_ok(uint32_t kind)
{
    return kind >= ZBK_SRC_GEOMETRY && kind <= ZBK_SRC_SUN_SKY;
}

static bool tracker_ok(const struct zbk_tracker *t)
{
    if (!t->targets || t->target_count == 0 || (t->dep_count > 0 && !t->deps))
        return false;
    if (!isfinite(t->bounce_expand_m) || !(t->bounce_expand_m > 0.0f))
        return false;
    for (size_t i = 0; i < t->target_count; ++i)
        if (!box_ok(&t->targets[i]))
            return false;
    for (size_t i = 0; i < t->dep_count; ++i)
        if (!kind_ok(t->deps[i].kind) || !box_ok(&t->deps[i].region))
            return false;
    return true;
}

static bool changes_ok(const struct zbk_change *c, size_t n)
{
    for (size_t i = 0; i < n; ++i)
        if (!kind_ok(c[i].kind) || c[i].has_box > 1 ||
            (c[i].has_box && !box_ok(&c[i].box)))
            return false;
    return true;
}

static bool has_dep(const struct zbk_tracker *t, const struct zbk_change *c)
{
    for (size_t i = 0; i < t->dep_count; ++i)
        if (t->deps[i].kind == c->kind && t->deps[i].id == c->id)
            return true;
    return false;
}

static uint32_t full_reason(const struct zbk_tracker *t,
                            const struct zbk_change *c, size_t n)
{
    for (size_t i = 0; i < n; ++i)
        if (c[i].kind == ZBK_SRC_SUN_SKY)
            return ZBK_FULL_GLOBAL;
    if (t->coverage_complete != 1)
        return ZBK_FULL_INCOMPLETE;
    for (size_t i = 0; i < n; ++i)
        if (!has_dep(t, &c[i]))
            return ZBK_FULL_UNKNOWN_DEP;
    return ZBK_FULL_NONE;
}

/* Doubles keep the expansion from rounding inward or overflowing. Touching
 * boxes count as intersecting. */
static void mark(const struct zbk_tracker *t, const struct zbk_aabb *box,
                 uint8_t *dirty)
{
    double grow = (double)t->bounce_expand_m;
    for (size_t i = 0; i < t->target_count; ++i) {
        const struct zbk_aabb *x = &t->targets[i];
        bool hit = true;
        for (int a = 0; a < 3; ++a)
            hit = hit && (double)x->min[a] <= (double)box->max[a] + grow &&
                  (double)x->max[a] >= (double)box->min[a] - grow;
        if (hit)
            dirty[i] = 1;
    }
}

static void mark_change(const struct zbk_tracker *t, const struct zbk_change *c,
                        uint8_t *dirty)
{
    for (size_t i = 0; i < t->dep_count; ++i)
        if (t->deps[i].kind == c->kind && t->deps[i].id == c->id)
            mark(t, &t->deps[i].region, dirty);
    if (c->has_box)
        mark(t, &c->box, dirty);
}

static bool output_aliases(const struct zbk_tracker *t,
                           const struct zbk_change *c, size_t n,
                           const uint8_t *dirty, const struct zbk_inval *info)
{
    size_t dn = t->target_count;
    const void *in[] = {t, t->targets, t->deps, c};
    const size_t len[] = {sizeof *t, dn * sizeof *t->targets,
                          t->dep_count * sizeof *t->deps, n * sizeof *c};
    for (size_t i = 0; i < 4; ++i)
        if (zbk_overlap(in[i], len[i], dirty, dn) ||
            zbk_overlap(in[i], len[i], info, sizeof *info))
            return true;
    return zbk_overlap(dirty, dn, info, sizeof *info);
}

enum zbk_status zbk_invalidate(const struct zbk_tracker *tracker,
                               const struct zbk_change *changes, size_t n,
                               uint8_t *dirty, struct zbk_inval *info)
{
    if (!tracker || !dirty || !info || (n > 0 && !changes))
        return ZBK_ERR_ARG;
    if (!tracker_ok(tracker) || !changes_ok(changes, n))
        return ZBK_ERR_VALUE;
    if (output_aliases(tracker, changes, n, dirty, info))
        return ZBK_ERR_ALIAS;
    uint32_t reason = n ? full_reason(tracker, changes, n) : ZBK_FULL_NONE;
    memset(dirty, reason != ZBK_FULL_NONE, tracker->target_count);
    if (reason == ZBK_FULL_NONE)
        for (size_t i = 0; i < n; ++i)
            mark_change(tracker, &changes[i], dirty);
    size_t count = 0;
    for (size_t i = 0; i < tracker->target_count; ++i)
        count += dirty[i];
    info->dirty_count = count;
    info->full_reason = reason;
    return ZBK_OK;
}
