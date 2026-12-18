/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "zcl_internal.h"

#include <string.h>

void zcl_ledger_init(struct zcl_ledger *l, struct zcl_line_rec *storage,
                     uint32_t capacity)
{
    size_t bytes = 0;
    if (!l)
        return;
    if (!storage)
        capacity = 0;
    if (capacity && !zcl_mul_size(capacity, sizeof *storage, &bytes))
        capacity = 0;
    if (capacity && zcl_span_overlap(l, sizeof *l, storage, bytes)) {
        storage = NULL;
        capacity = 0;
    }
    l->recs = storage;
    l->capacity = capacity;
    l->count = 0;
}

static struct zcl_line_rec *zcl_find(struct zcl_ledger *l, uint64_t line_id)
{
    if (!l || !l->recs)
        return NULL;
    for (uint32_t i = 0; i < l->count; ++i)
        if (l->recs[i].line_id == line_id)
            return &l->recs[i];
    return NULL;
}

static void zcl_copy_rec(struct zcl_line_rec *dst, const struct zcl_line_rec *src)
{
    memset(dst, 0, sizeof *dst);
    dst->line_id = src->line_id;
    dst->birth_commit = src->birth_commit;
    dst->file_id = src->file_id;
    dst->chapter_id = src->chapter_id;
    dst->author_class = src->author_class;
    dst->flags = src->flags;
    dst->birth_tick = src->birth_tick;
    dst->death_tick = src->death_tick;
    dst->churn_count = src->churn_count;
    dst->fixup_count = src->fixup_count;
    dst->test_hits = src->test_hits;
    dst->complexity_weight = src->complexity_weight;
}

bool zcl_ledger_add_line(struct zcl_ledger *l, const struct zcl_line_rec *line)
{
    if (!l || !line || !l->recs || l->count >= l->capacity)
        return false;
    if (zcl_alias_ledger(l, line, sizeof *line))
        return false;
    if (!zcl_rec_ok(line) || zcl_find(l, line->line_id))
        return false;
    zcl_copy_rec(&l->recs[l->count], line);
    l->count++;
    return true;
}

static struct zcl_line_rec *zcl_live(struct zcl_ledger *l, uint64_t line_id)
{
    struct zcl_line_rec *line = zcl_find(l, line_id);
    if (!line || line->flags != ZCL_FLAG_ALIVE || !zcl_rec_ok(line))
        return NULL;
    return line;
}

bool zcl_ledger_mark_churn(struct zcl_ledger *l, uint64_t line_id, int is_fixup)
{
    struct zcl_line_rec *line;
    if (!l || (is_fixup != 0 && is_fixup != 1))
        return false;
    line = zcl_live(l, line_id);
    if (!line)
        return false;
    line->churn_count = zcl_sat_u32(line->churn_count, 1);
    if (is_fixup)
        line->fixup_count = zcl_sat_u32(line->fixup_count, 1);
    return true;
}

bool zcl_ledger_record_test_hit(struct zcl_ledger *l, uint64_t line_id,
                                uint32_t hits)
{
    struct zcl_line_rec *line;
    if (!l)
        return false;
    line = zcl_live(l, line_id);
    if (!line)
        return false;
    line->test_hits = zcl_sat_u32(line->test_hits, hits);
    return true;
}

bool zcl_ledger_retire_line(struct zcl_ledger *l, uint64_t line_id,
                            uint64_t death_tick)
{
    struct zcl_line_rec *line;
    if (!l)
        return false;
    line = zcl_live(l, line_id);
    if (!line || death_tick < line->birth_tick)
        return false;
    line->flags = ZCL_FLAG_DEAD;
    line->death_tick = death_tick;
    return true;
}
