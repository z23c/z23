/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"
#include <string.h>

static uint32_t wrap(uint32_t base, uint32_t offset, uint32_t capacity)
{
    return (uint32_t)(((uint64_t)base + offset) % capacity);
}

static enum zcontract_err world_error(zwe_status status)
{
    switch (status) {
    case ZWE_OK: return ZCONTRACT_OK;
    case ZWE_CAPACITY: return ZCONTRACT_CAPACITY;
    case ZWE_OVERFLOW: return ZCONTRACT_OVERFLOW;
    case ZWE_STALE_HANDLE: return ZCONTRACT_STALE_HANDLE;
    case ZWE_NOT_ACTIVE:
    case ZWE_ACTIVE: return ZCONTRACT_DENIED;
    case ZWE_INVALID_STATE: return ZCONTRACT_CORRUPT;
    default: return ZCONTRACT_INVALID_ARG;
    }
}

static enum zcontract_err capture_journal(const zei_request *r, zei_delta *deltas)
{
    const zwe_world *w = r->world;
    bool undone = r->phase == ZEI_UNDONE;
    if (undone ? w->journal_pos == w->journal_len : w->journal_pos == 0)
        return ZCONTRACT_NOT_FOUND;
    uint32_t index = undone ? w->journal_pos : w->journal_pos - 1;
    zwe_journal_entry entry = w->journal[wrap(w->journal_head, index, w->journal_cap)];
    if (!entry.count || entry.count > w->change_count || entry.first >= w->journal_change_cap)
        return ZCONTRACT_CORRUPT;
    for (uint32_t i = 0; i < entry.count; ++i) {
        const zwe_change *c = &w->journal_changes[wrap(entry.first, i, w->journal_change_cap)];
        if (c->slot >= w->entity_cap) return ZCONTRACT_CORRUPT;
        zei_delta *d = &deltas[c->slot];
        if (!d->before) d->before = &c->before;
        d->after = &c->after;
    }
    return ZCONTRACT_OK;
}

enum zcontract_err zei_capture(const zei_request *r, const zei_buffers *b)
{
    const zwe_world *w = r->world;
    zwe_preview preview;
    /* The native probe checks the world layout even with no active stage. */
    zwe_status status = zwe_tx_preview(w, &preview);
    memset(b->deltas, 0, (size_t)w->entity_cap * sizeof *b->deltas);
    if (r->phase != ZEI_PREVIEW) {
        if (status != ZWE_NOT_ACTIVE) return w->tx_active ? ZCONTRACT_DENIED : world_error(status);
        return capture_journal(r, b->deltas);
    }
    if (status != ZWE_OK) return world_error(status);
    for (uint32_t i = 0; i < w->tx_count; ++i) {
        uint32_t slot = w->staged_changes[i].slot;
        if (slot >= w->entity_cap) return ZCONTRACT_CORRUPT;
        b->deltas[slot] = (zei_delta){&w->entities[slot], &w->staging[slot]};
    }
    return ZCONTRACT_OK;
}
