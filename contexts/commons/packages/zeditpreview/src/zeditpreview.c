/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include <string.h>

bool zep_range_make(const void *ptr, size_t bytes, zep_range *out)
{
    if (!ptr || !out || !bytes)
        return false;
    uintptr_t first = (uintptr_t)ptr;
    if (first > UINTPTR_MAX - bytes)
        return false;
    out->first = first;
    out->last = first + bytes;
    return true;
}

bool zep_ranges_overlap(zep_range a, zep_range b)
{
    return a.first < b.last && b.first < a.last;
}

static bool world_storage_valid(const zwe_world *w)
{
    return w && w->entities && w->staging && w->staged_changes &&
        w->journal_changes && w->journal;
}

static bool world_capacity_valid(const zwe_world *w)
{
    return w->entity_cap && w->transaction_cap && w->journal_change_cap &&
        w->journal_cap && w->transaction_cap <= w->journal_change_cap;
}

bool zep_world_valid(const zwe_world *w)
{
    if (!world_storage_valid(w) || !world_capacity_valid(w))
        return false;
    return w->journal_head < w->journal_cap && w->journal_len <= w->journal_cap &&
        w->journal_pos <= w->journal_len && w->change_head < w->journal_change_cap &&
        w->change_count <= w->journal_change_cap && zwe_world_digest(w) != 0;
}

bool zep_scene_valid(const struct zscene *s)
{
    return s && s->storage && s->max_nodes && s->storage_bytes >=
        zscene_bytes_needed(s->max_nodes, s->max_props, s->max_undo) &&
        zscene_bytes_needed(s->max_nodes, s->max_props, s->max_undo) != 0;
}

bool zep_view_valid(zep_view view)
{
    return view == ZEP_VIEW_BASELINE || view == ZEP_VIEW_PREVIEW;
}

bool zep_active(const zep_session *s)
{
    return s && s->active && s->magic == ZEP_MAGIC &&
        zep_world_valid(s->world) && zep_scene_valid(s->scene) &&
        s->slots && s->steps && s->scene_nodes && s->scene_backup &&
        s->slot_cap == s->world->entity_cap && s->step_cap &&
        s->step_count <= s->step_cap;
}

static bool storage_ranges(const zep_session *s, zep_range *ranges, size_t *count)
{
    size_t n = 0;
    const zwe_world *w = s->world;
    const struct zscene *scene = s->scene;
    struct { const void *ptr; size_t bytes; } items[] = {
        {s, sizeof *s}, {w, sizeof *w},
        {w->entities, (size_t)w->entity_cap * sizeof *w->entities},
        {w->staging, (size_t)w->entity_cap * sizeof *w->staging},
        {w->staged_changes, (size_t)w->transaction_cap * sizeof *w->staged_changes},
        {w->journal_changes, (size_t)w->journal_change_cap * sizeof *w->journal_changes},
        {w->journal, (size_t)w->journal_cap * sizeof *w->journal},
        {scene, sizeof *scene}, {scene->storage, scene->storage_bytes},
        {s->slots, (size_t)s->slot_cap * sizeof *s->slots},
        {s->steps, (size_t)s->step_cap * sizeof *s->steps},
        {s->scene_nodes, (size_t)s->slot_cap * sizeof *s->scene_nodes},
        {s->scene_backup, s->scene_backup_bytes}
    };
    for (size_t i = 0; i < sizeof items / sizeof items[0]; ++i) {
        if (!zep_range_make(items[i].ptr, items[i].bytes, &ranges[n]))
            return false;
        ++n;
    }
    *count = n;
    return true;
}

bool zep_session_range(const zep_session *s, const void *ptr, size_t bytes)
{
    zep_range ranges[13], out;
    size_t count = 0;
    if (!s || !zep_range_make(ptr, bytes, &out) ||
        !storage_ranges(s, ranges, &count))
        return true;
    for (size_t i = 0; i < count; ++i) {
        if (zep_ranges_overlap(out, ranges[i]))
            return true;
    }
    return false;
}

bool zep_output_ok(const zep_session *s, const void *ptr, size_t bytes)
{
    return zep_active(s) && !zep_session_range(s, ptr, bytes);
}

static bool ranges_disjoint(const zep_range *ranges, size_t count)
{
    for (size_t i = 0; i < count; ++i) {
        for (size_t j = i + 1; j < count; ++j) {
            if (zep_ranges_overlap(ranges[i], ranges[j]))
                return false;
        }
    }
    return true;
}

static bool name_valid(const char *name, size_t *length)
{
    if (!name)
        return false;
    size_t n = 0;
    while (n <= ZEP_NAME_MAX && name[n]) {
        unsigned char c = (unsigned char)name[n];
        if (c < 32u || c > 126u)
            return false;
        ++n;
    }
    if (!n || n > ZEP_NAME_MAX)
        return false;
    *length = n;
    return true;
}

static bool root_valid(const struct zscene *scene, zscene_node_t root)
{
    return root != ZSCENE_NODE_NULL && zscene_node_exists(scene, root) &&
        zscene_node_parent(scene, root) == ZSCENE_NODE_NULL &&
        scene->root_first == (uint32_t)root && scene->root_last == (uint32_t)root;
}

static bool nodes_valid(const zwe_world *w, const struct zscene *scene,
                        const zscene_node_t *nodes, zscene_node_t root)
{
    if (!root_valid(scene, root))
        return false;
    for (uint32_t i = 0; i < w->entity_cap; ++i) {
        if (!w->entities[i].live) {
            if (nodes[i] != ZSCENE_NODE_NULL)
                return false;
            continue;
        }
        if (!zscene_node_exists(scene, nodes[i]))
            return false;
        for (uint32_t j = i + 1; j < w->entity_cap; ++j) {
            if (w->entities[j].live && nodes[i] == nodes[j])
                return false;
        }
        zwe_handle parent = w->entities[i].parent;
        uint32_t slot = (uint32_t)parent;
        if (parent && (slot >= w->entity_cap || !w->entities[slot].live ||
                       ((uint32_t)(parent >> 32)) != w->entities[slot].generation))
            return false;
        zscene_node_t expected = parent ? nodes[slot] : root;
        if (zscene_node_parent(scene, nodes[i]) != expected)
            return false;
    }
    return true;
}

static enum zcontract_err config_valid(const zep_config *config,
                                       const zwe_world *world,
                                       const struct zscene *scene)
{
    if (!config->slots || !config->steps || !config->scene_nodes ||
        !config->scene_backup)
        return ZCONTRACT_INVALID_ARG;
    if (!config->slot_cap || !config->step_cap ||
        config->slot_cap != world->entity_cap)
        return ZCONTRACT_CAPACITY;
    return config->scene_backup_bytes < scene->storage_bytes ?
        ZCONTRACT_CAPACITY : ZCONTRACT_OK;
}

static enum zcontract_err open_validate(zep_session *candidate,
                                        const zep_config *config,
                                        zwe_world *world, struct zscene *scene)
{
    if (!zep_world_valid(world) || !zep_scene_valid(scene) ||
        world->tx_active || scene->tx_active)
        return ZCONTRACT_INVALID_ARG;
    enum zcontract_err status = config_valid(config, world, scene);
    if (status != ZCONTRACT_OK)
        return status;
    *candidate = (zep_session){.world = world, .scene = scene,
        .slots = config->slots, .steps = config->steps,
        .scene_nodes = config->scene_nodes, .scene_root = config->scene_root,
        .scene_backup = config->scene_backup,
        .scene_backup_bytes = config->scene_backup_bytes,
        .slot_cap = config->slot_cap, .step_cap = config->step_cap};
    zep_range ranges[13];
    size_t count = 0;
    if (!storage_ranges(candidate, ranges, &count) ||
        !ranges_disjoint(ranges, count))
        return ZCONTRACT_INVALID_ARG;
    return nodes_valid(world, scene, config->scene_nodes, config->scene_root) ?
        ZCONTRACT_OK : ZCONTRACT_STALE_HANDLE;
}

enum zcontract_err zep_open(zep_session *session, const zep_config *config,
                            zwe_world *world, struct zscene *scene,
                            const char *name)
{
    if (!session || !config)
        return ZCONTRACT_INVALID_ARG;
    if (session->active && session->magic == ZEP_MAGIC)
        return ZCONTRACT_DENIED;
    size_t name_len = 0;
    if (!name_valid(name, &name_len))
        return ZCONTRACT_INVALID_ARG;
    char name_copy[ZEP_NAME_MAX + 1u];
    memcpy(name_copy, name, name_len + 1u);
    zep_config copy = *config;
    zep_session candidate = {0};
    enum zcontract_err status = open_validate(&candidate, &copy, world, scene);
    if (status != ZCONTRACT_OK)
        return status;
    for (uint32_t i = 0; i < candidate.slot_cap; ++i) {
        candidate.slots[i].base = world->entities[i];
        candidate.slots[i].current = world->entities[i];
        candidate.slots[i].base_scene = candidate.scene_nodes[i];
        candidate.slots[i].preview_scene = candidate.scene_nodes[i];
    }
    memset(candidate.steps, 0, (size_t)candidate.step_cap * sizeof *candidate.steps);
    memcpy(candidate.scene_backup, scene->storage, scene->storage_bytes);
    memcpy(candidate.name, name_copy, name_len + 1u);
    candidate.base_epoch = zep_epoch(world);
    candidate.magic = ZEP_MAGIC;
    candidate.active = true;
    *session = candidate;
    memcpy(&session->scene_snapshot, scene, sizeof *scene);
    return ZCONTRACT_OK;
}

void zep_close(zep_session *session)
{
    memset(session->slots, 0, (size_t)session->slot_cap * sizeof *session->slots);
    memset(session->steps, 0, (size_t)session->step_cap * sizeof *session->steps);
    if (session->scene_backup && session->scene_backup_bytes)
        memset(session->scene_backup, 0, session->scene_backup_bytes);
    memset(session, 0, sizeof *session);
}

enum zcontract_err zep_discard(zep_session *session)
{
    if (!session)
        return ZCONTRACT_INVALID_ARG;
    if (!zep_active(session))
        return ZCONTRACT_DENIED;
    zep_close(session);
    return ZCONTRACT_OK;
}

bool zep_scene_changed(const zep_session *session)
{
    return memcmp(session->scene, &session->scene_snapshot,
                  sizeof session->scene_snapshot) != 0 ||
        memcmp(session->scene->storage, session->scene_backup,
               session->scene->storage_bytes) != 0;
}

bool zep_base_stale(const zep_session *session)
{
    if (!zep_active(session))
        return true;
    return zep_epoch(session->world) != session->base_epoch ||
        zep_scene_changed(session);
}

uint32_t zep_step_count(const zep_session *session)
{
    return zep_active(session) ? session->step_count : 0;
}

void zep_scene_restore(zep_session *session)
{
    struct zscene *scene = session->scene;
    memcpy(scene->storage, session->scene_backup, scene->storage_bytes);
    memcpy(scene, &session->scene_snapshot, sizeof *scene);
    for (uint32_t i = 0; i < session->slot_cap; ++i)
        session->slots[i].preview_scene = session->slots[i].base_scene;
}

enum zcontract_err zep_world_status(zwe_status status)
{
    switch (status) {
    case ZWE_OK: return ZCONTRACT_OK;
    case ZWE_INVALID_ARGUMENT: return ZCONTRACT_INVALID_ARG;
    case ZWE_STALE_HANDLE: return ZCONTRACT_STALE_HANDLE;
    case ZWE_CAPACITY: return ZCONTRACT_CAPACITY;
    case ZWE_INVALID_TRANSFORM: return ZCONTRACT_OUT_OF_RANGE;
    case ZWE_OVERFLOW: return ZCONTRACT_OVERFLOW;
    case ZWE_EMPTY: return ZCONTRACT_NOT_FOUND;
    default: return ZCONTRACT_DENIED;
    }
}
