/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
#include "internal.h"

#include "zdialogue/zdialogue.h"

static size_t physical(const zls_resident *resident, size_t index)
{
    return (resident->memory_head + index) % ZLS_MEMORY_CAP;
}

const zls_memory *zls_memory_at(const zls_resident *resident, size_t index)
{
    if (!resident || index >= resident->memory_count ||
        resident->memory_count > ZLS_MEMORY_CAP || resident->memory_head >= ZLS_MEMORY_CAP)
        return NULL;
    return &resident->memories[physical(resident, index)];
}

static void remove_memory(zls_resident *resident, size_t index)
{
    if (!index) {
        resident->memories[resident->memory_head] = (zls_memory){0};
        resident->memory_head = (uint8_t)physical(resident, 1);
        --resident->memory_count;
        return;
    }
    for (; index + 1 < resident->memory_count; ++index)
        resident->memories[physical(resident, index)] =
            resident->memories[physical(resident, index + 1)];
    resident->memories[physical(resident, index)] = (zls_memory){0};
    --resident->memory_count;
}

bool zls_record(zls_world *world, zls_resident *resident, zls_memory memory,
                bool retain)
{
    if (resident->memory_count == ZLS_MEMORY_CAP) {
        if (!retain)
            return false;
        size_t weakest = 0;
        for (size_t i = 1; i < resident->memory_count; ++i)
            if (zls_memory_at(resident, i)->importance <
                zls_memory_at(resident, weakest)->importance)
                weakest = i;
        if (memory.importance < zls_memory_at(resident, weakest)->importance)
            return false;
        remove_memory(resident, weakest);
    }
    memory.minute = world->minute;
    resident->memories[physical(resident, resident->memory_count)] = memory;
    ++resident->memory_count;
    return true;
}

static bool memory_target(const zls_world *world, uint32_t id, uint32_t other,
                          zls_memory_kind kind)
{
    return (!other && kind == ZLS_WITNESSED) || zls_known_other(world, id, other);
}

bool zls_remember(zls_world *world, uint32_t id, uint32_t other,
                  zls_memory_kind kind, uint32_t detail, uint8_t importance)
{
    if ((unsigned)kind > ZLS_FAVOR || !importance || importance > 100 ||
        !zls_world_valid(world, false) || !memory_target(world, id, other, kind))
        return false;
    zls_resident *resident = zls_find_mut(world, id);
    return resident && zls_record(world, resident,
        (zls_memory){.other = other, .detail = detail, .kind = kind,
                     .importance = importance}, false);
}

static size_t relation_index(const zls_resident *resident, uint32_t other)
{
    size_t i = 0;
    while (i < resident->relation_count && resident->relations[i].other != other)
        ++i;
    return i;
}

static int16_t affinity(int value)
{
    if (value < -100)
        return -100;
    if (value > 100)
        return 100;
    return (int16_t)value;
}

static bool conversed(const zls_resident *resident, zdg_state *state)
{
    static const zdg_node node = {
        .id = 1, .effect_count = 1, .effect = {{.kind = ZDG_EFF_SET_FLAG, .slot = 0}}
    };
    const zdg_graph graph = {&node, 1, 1};
    if (zdg_begin(state, &graph) != ZDG_OK)
        return false;
    state->flags |= resident->dialogue_flags;
    return zdg_advance(&graph, state) == ZDG_OK;
}

static bool talk(zls_world *world, zls_resident *resident, uint32_t other,
                 int delta, bool retain)
{
    size_t i = relation_index(resident, other);
    if (i == ZLS_RELATION_CAP)
        return false;
    zdg_state state;
    if (!conversed(resident, &state))
        return false;
    zls_memory memory = {.other = other, .kind = ZLS_CONVERSATION, .importance = 20};
    if (!zls_record(world, resident, memory, retain) && !retain)
        return false;
    if (i == resident->relation_count) {
        resident->relations[i] = (zls_relation){.other = other};
        ++resident->relation_count;
    }
    resident->relations[i].affinity = affinity(resident->relations[i].affinity + delta);
    resident->dialogue_flags = state.flags;
    return true;
}

bool zls_talk_pair(zls_world *world, zls_resident *first, zls_resident *second)
{
    uint32_t a = first->profile.id, b = second->profile.id;
    if (relation_index(first, b) == ZLS_RELATION_CAP ||
        relation_index(second, a) == ZLS_RELATION_CAP)
        return false;
    return talk(world, first, b, 5, true) && talk(world, second, a, 5, true);
}

bool zls_interact(zls_world *world, uint32_t id, uint32_t other, int affinity_delta)
{
    if (!affinity_delta || affinity_delta < -100 || affinity_delta > 100 ||
        !zls_world_valid(world, false) || !zls_known_other(world, id, other))
        return false;
    zls_resident *resident = zls_find_mut(world, id);
    if (!resident)
        return false;
    const zls_resident *peer = zls_find(world, other);
    if (peer && peer->location != resident->location)
        return false;
    return talk(world, resident, other, affinity_delta, false);
}

static void decay_relationships(zls_resident *resident)
{
    size_t kept = 0;
    for (size_t i = 0; i < resident->relation_count; ++i) {
        zls_relation relation = resident->relations[i];
        relation.affinity += (relation.affinity < 0) - (relation.affinity > 0);
        if (relation.affinity)
            resident->relations[kept++] = relation;
    }
    for (size_t i = kept; i < resident->relation_count; ++i)
        resident->relations[i] = (zls_relation){0};
    resident->relation_count = (uint8_t)kept;
}

void zls_decay(zls_resident *resident)
{
    decay_relationships(resident);
    for (size_t i = 0; i < resident->memory_count;) {
        zls_memory *memory = &resident->memories[physical(resident, i)];
        if (--memory->importance)
            ++i;
        else
            remove_memory(resident, i);
    }
}
