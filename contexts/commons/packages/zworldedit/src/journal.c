/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <string.h>

static zwe_journal_entry *entry_at(zwe_world *w, uint32_t index)
{
    return &w->journal[zwe_mod_add(w->journal_head, index, w->journal_cap)];
}

static const zwe_journal_entry *entry_const(const zwe_world *w, uint32_t index)
{
    return &w->journal[zwe_mod_add(w->journal_head, index, w->journal_cap)];
}

static zwe_change *change_at(zwe_world *w, uint32_t first, uint32_t offset)
{
    return &w->journal_changes[zwe_mod_add(first, offset,
                                          w->journal_change_cap)];
}

static bool journal_shape_ok(const zwe_world *w)
{
    uint64_t total = 0;
    for (uint32_t i = 0; i < w->journal_len; ++i) {
        const zwe_journal_entry *entry = entry_const(w, i);
        if (!entry->count || entry->first >= w->journal_change_cap ||
            entry->count > w->journal_change_cap)
            return false;
        total += entry->count;
    }
    return total == w->change_count;
}

static void discard_redo(zwe_world *w)
{
    while (w->journal_len > w->journal_pos) {
        zwe_journal_entry *entry = entry_at(w, w->journal_len - 1);
        w->change_count -= entry->count;
        memset(entry, 0, sizeof *entry);
        --w->journal_len;
    }
}

static void evict_oldest(zwe_world *w)
{
    zwe_journal_entry *entry = entry_at(w, 0);
    w->change_head = zwe_mod_add(w->change_head, entry->count,
                                 w->journal_change_cap);
    w->change_count -= entry->count;
    memset(entry, 0, sizeof *entry);
    w->journal_head = zwe_mod_add(w->journal_head, 1, w->journal_cap);
    --w->journal_len;
    --w->journal_pos;
}

zwe_status zwe_journal_append(zwe_world *w)
{
    if (!w->tx_count || w->tx_count > w->transaction_cap ||
        !journal_shape_ok(w))
        return ZWE_INVALID_STATE;
    for (uint32_t i = 0; i < w->tx_count; ++i) {
        if (w->staged_changes[i].slot >= w->entity_cap)
            return ZWE_INVALID_STATE;
    }
    discard_redo(w);
    while (w->journal_len == w->journal_cap ||
           w->tx_count > w->journal_change_cap - w->change_count)
        evict_oldest(w);
    uint32_t first = zwe_mod_add(w->change_head, w->change_count,
                                 w->journal_change_cap);
    for (uint32_t i = 0; i < w->tx_count; ++i)
        *change_at(w, first, i) = w->staged_changes[i];
    zwe_journal_entry *entry = entry_at(w, w->journal_len);
    *entry = (zwe_journal_entry){first, w->tx_count};
    ++w->journal_len;
    w->journal_pos = w->journal_len;
    w->change_count += w->tx_count;
    return ZWE_OK;
}

static bool changes_valid(const zwe_world *w, const zwe_journal_entry *entry)
{
    for (uint32_t i = 0; i < entry->count; ++i) {
        uint32_t at = zwe_mod_add(entry->first, i, w->journal_change_cap);
        if (w->journal_changes[at].slot >= w->entity_cap)
            return false;
    }
    return true;
}

zwe_status zwe_undo(zwe_world *w)
{
    if (!zwe_runtime_ok(w))
        return ZWE_INVALID_ARGUMENT;
    if (w->tx_active)
        return ZWE_ACTIVE;
    if (!w->journal_pos)
        return ZWE_NO_UNDO;
    if (!journal_shape_ok(w))
        return ZWE_INVALID_STATE;
    const zwe_journal_entry *entry = entry_const(w, w->journal_pos - 1);
    if (!changes_valid(w, entry))
        return ZWE_INVALID_STATE;
    for (uint32_t i = entry->count; i > 0; --i) {
        const zwe_change *change = change_at(w, entry->first, i - 1);
        w->entities[change->slot] = change->before;
    }
    --w->journal_pos;
    return ZWE_OK;
}

zwe_status zwe_redo(zwe_world *w)
{
    if (!zwe_runtime_ok(w))
        return ZWE_INVALID_ARGUMENT;
    if (w->tx_active)
        return ZWE_ACTIVE;
    if (w->journal_pos == w->journal_len)
        return ZWE_NO_REDO;
    if (!journal_shape_ok(w))
        return ZWE_INVALID_STATE;
    const zwe_journal_entry *entry = entry_const(w, w->journal_pos);
    if (!changes_valid(w, entry))
        return ZWE_INVALID_STATE;
    for (uint32_t i = 0; i < entry->count; ++i) {
        const zwe_change *change = change_at(w, entry->first, i);
        w->entities[change->slot] = change->after;
    }
    ++w->journal_pos;
    return ZWE_OK;
}
