/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <string.h>

const zpe_state *zpe_current(const zpe_editor *editor)
{
    return editor && editor->length ? &editor->history[editor->cursor] : nullptr;
}

zpe_state *zpe_draft(zpe_editor *editor)
{
    return zpe_current(editor) && editor->active ? editor->draft : nullptr;
}

zpe_handle zpe_new_handle(zpe_editor *editor, uint32_t index, uint8_t tag)
{
    if (editor->generation == ZCONTRACT_GENERATION_MAX)
        return 0;
    return zcontract_handle_pack(index, ++editor->generation, tag);
}

uint32_t zpe_prefab_index(const zpe_state *state, zpe_handle handle)
{
    uint32_t index = zcontract_handle_unpack(handle).index;
    if (handle && index < state->prefab_count && state->prefabs[index].handle == handle)
        return index;
    return ZPE_NONE;
}

uint32_t zpe_node_index(const zpe_state *state, zpe_handle handle)
{
    uint32_t index = zcontract_handle_unpack(handle).index;
    if (handle && index < ZPE_MAX_NODES && state->nodes[index].handle == handle)
        return index;
    return ZPE_NONE;
}

zpe_status zpe_init(zpe_editor *editor, zwe_world *world, zpe_state *draft,
                    zpe_state *history, uint32_t history_cap)
{
    if (!editor || !world || !draft || !history || history_cap < 2)
        return ZCONTRACT_INVALID_ARG;
    if (!world->transaction_cap || world->tx_active)
        return ZCONTRACT_INVALID_ARG;
    if (history_cap - 1 > world->journal_cap ||
        history_cap - 1 > world->journal_change_cap / world->transaction_cap)
        return ZCONTRACT_CAPACITY;
    *editor = (zpe_editor){.world = world, .draft = draft, .history = history,
                          .history_cap = history_cap, .length = 1};
    memset(history, 0, sizeof *history);
    return ZCONTRACT_OK;
}

zpe_status zpe_begin(zpe_editor *editor)
{
    const zpe_state *state = zpe_current(editor);
    if (!state)
        return ZCONTRACT_INVALID_ARG;
    if (editor->active)
        return ZCONTRACT_DENIED;
    *editor->draft = *state;
    editor->draft->world_step = false;
    editor->active = true;
    return ZCONTRACT_OK;
}

zpe_status zpe_abort(zpe_editor *editor)
{
    if (!zpe_draft(editor))
        return ZCONTRACT_INVALID_ARG;
    editor->active = false;
    return ZCONTRACT_OK;
}

zpe_status zpe_commit(zpe_editor *editor)
{
    zpe_state *draft = zpe_draft(editor);
    if (!draft)
        return ZCONTRACT_INVALID_ARG;
    zpe_status status = zpe_graph(draft, true);
    if (status == ZCONTRACT_OK)
        status = zpe_live_commit(editor);
    editor->active = false;
    if (status != ZCONTRACT_OK)
        return status;
    if (editor->cursor + 1 == editor->history_cap) {
        memmove(editor->history, editor->history + 1,
                (size_t)editor->cursor * sizeof *editor->history);
        --editor->cursor;
    }
    editor->history[++editor->cursor] = *draft;
    editor->length = editor->cursor + 1;
    return ZCONTRACT_OK;
}

zpe_status zpe_undo(zpe_editor *editor)
{
    const zpe_state *state = zpe_current(editor);
    if (!state || editor->active)
        return ZCONTRACT_INVALID_ARG;
    if (!editor->cursor)
        return ZCONTRACT_NOT_FOUND;
    if (state->world_step) {
        zpe_status status = zpe_world_status(zwe_undo(editor->world));
        if (status != ZCONTRACT_OK)
            return status;
    }
    --editor->cursor;
    return ZCONTRACT_OK;
}

zpe_status zpe_redo(zpe_editor *editor)
{
    if (!zpe_current(editor) || editor->active)
        return ZCONTRACT_INVALID_ARG;
    if (editor->cursor + 1 == editor->length)
        return ZCONTRACT_NOT_FOUND;
    if (editor->history[editor->cursor + 1].world_step) {
        zpe_status status = zpe_world_status(zwe_redo(editor->world));
        if (status != ZCONTRACT_OK)
            return status;
    }
    ++editor->cursor;
    return ZCONTRACT_OK;
}
