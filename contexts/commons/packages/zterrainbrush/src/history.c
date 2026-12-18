/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

static double *cell(const ztb_editor *e, uint32_t key)
{
    return &ztb_layer(e->field, key % ZTB_LAYERS)[key / ZTB_LAYERS];
}

uint32_t ztb_find(const ztb_editor *e, uint32_t key)
{
    uint32_t p = e->storage.heads[key / ZTB_LAYERS];
    while (p != UINT32_MAX && e->storage.pending[p].delta.key != key)
        p = e->storage.pending[p].next;
    return p;
}

void ztb_record(ztb_editor *e, uint32_t key, const double *value, ztb_dirty *dirty)
{
    double *live = cell(e, key);
    uint32_t p = ztb_find(e, key);
    if (p == UINT32_MAX) {
        uint32_t *head = &e->storage.heads[key / ZTB_LAYERS];
        p = (uint32_t)e->pending_count++;
        e->storage.pending[p].next = *head;
        e->storage.pending[p].delta.key = key;
        memcpy(e->storage.pending[p].delta.before, live, sizeof *live);
        *head = p;
    }
    memcpy(e->storage.pending[p].delta.after, value, sizeof *value);
    memcpy(live, value, sizeof *value);
    ztb_mark(e, dirty, key);
}

enum zcontract_err ztb_stroke_begin(ztb_editor *e)
{
    if (!e || !e->ready) return ZCONTRACT_INVALID_ARG;
    if (e->active) return ZCONTRACT_DENIED;
    e->active = true;
    return ZCONTRACT_OK;
}

static void close_stroke(ztb_editor *e)
{
    for (size_t i = 0; i < e->pending_count; ++i)
        e->storage.heads[e->storage.pending[i].delta.key / ZTB_LAYERS] = UINT32_MAX;
    e->pending_count = 0;
    e->active = false;
}

static size_t ring(size_t base, size_t off, size_t cap)
{
    return off < cap - base ? base + off : off - (cap - base);
}

static ztb_entry *entry(const ztb_editor *e, size_t offset)
{
    return &e->storage.strokes[ring(e->first_stroke, offset, e->storage.stroke_capacity)];
}

static bool changed(const ztb_delta *delta)
{
    return memcmp(delta->before, delta->after, sizeof delta->before) != 0;
}

static void commit_pending(ztb_editor *e, size_t count)
{
    ztb_storage s = e->storage;
    while (e->stroke_count > e->cursor)
        e->delta_count -= entry(e, --e->stroke_count)->count;
    while (e->stroke_count == s.stroke_capacity || count > s.delta_capacity - e->delta_count) {
        e->delta_count -= entry(e, 0)->count;
        e->first_stroke = ring(e->first_stroke, 1, s.stroke_capacity);
        --e->stroke_count;
    }
    size_t first = 0;
    if (e->stroke_count) {
        ztb_entry last = *entry(e, e->stroke_count - 1);
        first = ring(last.first, last.count, s.delta_capacity);
    }
    size_t dst = first;
    for (size_t i = 0; i < e->pending_count; ++i) {
        const ztb_delta *delta = &s.pending[i].delta;
        if (!changed(delta)) continue;
        s.deltas[dst] = *delta;
        dst = ring(dst, 1, s.delta_capacity);
    }
    *entry(e, e->stroke_count++) = (ztb_entry){first, count};
    e->cursor = e->stroke_count;
    e->delta_count += count;
}

enum zcontract_err ztb_stroke_end(ztb_editor *e)
{
    if (!e || !e->ready) return ZCONTRACT_INVALID_ARG;
    if (!e->active) return ZCONTRACT_DENIED;

    size_t count = 0;
    for (size_t i = 0; i < e->pending_count; ++i)
        count += changed(&e->storage.pending[i].delta);
    if (count) commit_pending(e, count);
    close_stroke(e);
    return ZCONTRACT_OK;
}

static void replay(const ztb_editor *e, const ztb_delta *delta, bool redo, ztb_dirty *dirty)
{
    double *live = cell(e, delta->key);
    const unsigned char *value = redo ? delta->after : delta->before;
    if (memcmp(live, value, sizeof *live) == 0) return;
    memcpy(live, value, sizeof *live);
    ztb_mark(e, dirty, delta->key);
}

static enum zcontract_err publish(ztb_editor *e, ztb_dirty dirty, ztb_dirty *out)
{
    if (dirty.layers & ZTB_HEIGHT) ztb_update_bounds(e);
    *out = dirty;
    return ZCONTRACT_OK;
}

enum zcontract_err ztb_stroke_abort(ztb_editor *e, ztb_dirty *out)
{
    if (!e || !e->ready || !ztb_external(e, out, sizeof *out)) return ZCONTRACT_INVALID_ARG;
    if (!e->active) return ZCONTRACT_DENIED;

    ztb_dirty dirty = {0};
    for (size_t i = 0; i < e->pending_count; ++i)
        replay(e, &e->storage.pending[i].delta, false, &dirty);
    close_stroke(e);
    return publish(e, dirty, out);
}

static enum zcontract_err step(ztb_editor *e, ztb_dirty *out, bool redo)
{
    if (!e || !e->ready || !ztb_external(e, out, sizeof *out)) return ZCONTRACT_INVALID_ARG;
    if (e->active) return ZCONTRACT_DENIED;
    if (redo ? e->cursor == e->stroke_count : e->cursor == 0) return ZCONTRACT_NOT_FOUND;

    ztb_entry stroke = *entry(e, redo ? e->cursor++ : --e->cursor);
    ztb_dirty dirty = {0};
    for (size_t i = 0; i < stroke.count; ++i) {
        size_t index = ring(stroke.first, i, e->storage.delta_capacity);
        replay(e, &e->storage.deltas[index], redo, &dirty);
    }
    return publish(e, dirty, out);
}

enum zcontract_err ztb_undo(ztb_editor *e, ztb_dirty *out)
{
    return step(e, out, false);
}

enum zcontract_err ztb_redo(ztb_editor *e, ztb_dirty *out)
{
    return step(e, out, true);
}
