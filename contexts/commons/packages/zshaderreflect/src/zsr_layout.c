/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zsr_internal.h"

#include <string.h>

enum { ZSR_MAX_PUSH_BYTES = 128 };

enum stage_slot {
    VERTEX_SLOT, TASK_SLOT, MESH_SLOT, FRAGMENT_SLOT, COMPUTE_SLOT, STAGE_LIMIT
};

static const zsr_stage_flag stage_order[STAGE_LIMIT] = {
    [VERTEX_SLOT] = ZSR_VERTEX,
    [TASK_SLOT] = ZSR_TASK,
    [MESH_SLOT] = ZSR_MESH,
    [FRAGMENT_SLOT] = ZSR_FRAGMENT,
    [COMPUTE_SLOT] = ZSR_COMPUTE,
};

static bool same_type(zsr_type a, zsr_type b)
{
    return a.scalar == b.scalar && a.width == b.width &&
           a.components == b.components && a.columns == b.columns;
}

static bool same_location(const zsr_io *a, const zsr_io *b)
{
    return a->location == b->location && a->component == b->component &&
           a->index == b->index && a->per_primitive == b->per_primitive;
}

static bool same_block(const zsr_io *a, const zsr_io *b)
{
    return a->block_members == b->block_members && a->member_index == b->member_index &&
           a->block_location == b->block_location && a->block_component == b->block_component;
}

static bool output_matches(const zsr_stage *producer, const zsr_io *input)
{
    const zsr_io *match = nullptr;
    for (size_t i = 0; i < producer->output_count; ++i) {
        const zsr_io *output = &producer->outputs[i];
        if (same_location(output, input)) {
            if (match != nullptr)
                return false;
            match = output;
        }
    }
    return match != nullptr && same_type(match->type, input->type) && same_block(match, input);
}

static zsr_status match_fragment(const zsr_stage *producer, const zsr_stage *fragment)
{
    if (producer == nullptr || fragment == nullptr)
        return ZSR_OK;
    for (size_t i = 0; i < fragment->input_count; ++i)
        if (!output_matches(producer, &fragment->inputs[i]))
            return ZSR_INTERFACE_MISMATCH;
    return ZSR_OK;
}

static bool payload_matches(const zsr_stage *task, const zsr_stage *mesh)
{
    if (!mesh || !mesh->payload_count) return true;
    if (!task || task->payload_count != mesh->payload_count) return false;
    for (size_t i = 0; i < mesh->payload_count; ++i)
        if (task->payload[i] != mesh->payload[i]) return false;
    return true;
}

static bool valid_chain(uint32_t flags)
{
    switch (flags) {
    case ZSR_VERTEX:
    case ZSR_FRAGMENT:
    case ZSR_COMPUTE:
    case ZSR_TASK:
    case ZSR_MESH:
    case ZSR_VERTEX | ZSR_FRAGMENT:
    case ZSR_TASK | ZSR_MESH:
    case ZSR_MESH | ZSR_FRAGMENT:
    case ZSR_TASK | ZSR_MESH | ZSR_FRAGMENT:
        return true;
    default:
        return false;
    }
}

static bool valid_stage_arrays(const zsr_stage *stage)
{
    return stage->binding_count <= stage->binding_capacity &&
           stage->input_count <= stage->input_capacity &&
           stage->output_count <= stage->output_capacity &&
           (stage->binding_count == 0 || stage->bindings != nullptr) &&
           (stage->input_count == 0 || stage->inputs != nullptr) &&
           (stage->output_count == 0 || stage->outputs != nullptr) &&
           stage->payload_count <= stage->payload_capacity &&
           (stage->payload_count == 0 || stage->payload != nullptr);
}

static size_t stage_slot(zsr_stage_flag stage)
{
    size_t slot = 0;
    while (slot < STAGE_LIMIT && stage_order[slot] != stage)
        ++slot;
    return slot;
}

static bool order_stages(const zsr_stage *stages, size_t count,
                         const zsr_stage *ordered[STAGE_LIMIT], uint32_t *flags)
{
    for (size_t i = 0; i < count; ++i) {
        const zsr_stage *stage = &stages[i];
        size_t slot = stage_slot(stage->stage);
        if (slot == STAGE_LIMIT || ordered[slot] != nullptr || !valid_stage_arrays(stage))
            return false;
        ordered[slot] = stage;
        *flags |= stage->stage;
    }
    return valid_chain(*flags);
}

static int compare_bindings(const zsr_binding *a, const zsr_binding *b)
{
    if (a->set != b->set)
        return a->set < b->set ? -1 : 1;
    return (a->binding > b->binding) - (a->binding < b->binding);
}

static size_t binding_position(const zsr_pipeline_layout *layout, const zsr_binding *binding)
{
    size_t first = 0;
    size_t end = layout->binding_count;
    while (first < end) {
        size_t middle = first + (end - first) / 2;
        if (compare_bindings(&layout->bindings[middle], binding) < 0)
            first = middle + 1;
        else
            end = middle;
    }
    return first;
}

static zsr_status merge_binding(zsr_pipeline_layout *layout, const zsr_binding *binding,
                                zsr_stage_flag stage)
{
    size_t position = binding_position(layout, binding);
    if (position < layout->binding_count &&
        compare_bindings(&layout->bindings[position], binding) == 0) {
        zsr_binding *existing = &layout->bindings[position];
        if ((existing->stage_flags & stage) != 0 ||
            existing->descriptor_type != binding->descriptor_type ||
            existing->array_count != binding->array_count)
            return ZSR_BINDING_CONFLICT;
        existing->stage_flags |= stage;
        if (existing->name == nullptr ||
            (binding->name != nullptr && strcmp(binding->name, existing->name) < 0))
            existing->name = binding->name;
        return ZSR_OK;
    }
    if (layout->binding_count == layout->binding_capacity)
        return ZSR_CAPACITY;
    zsr_binding *added = &layout->bindings[position];
    size_t tail = layout->binding_count - position;
    if (tail != 0)
        memmove(added + 1, added, tail * sizeof(*added));
    *added = *binding;
    added->stage_flags = stage;
    ++layout->binding_count;
    return ZSR_OK;
}

static zsr_status merge_stage(zsr_pipeline_layout *layout, const zsr_stage *stage)
{
    if (stage->push_constant_size > ZSR_MAX_PUSH_BYTES)
        return ZSR_PUSH_LIMIT;
    if (stage->push_constant_size != 0) {
        if (stage->push_constant_size > layout->push_constant_size)
            layout->push_constant_size = (stage->push_constant_size + 3u) & ~UINT32_C(3);
        layout->push_constant_stage_flags |= stage->stage;
    }
    for (size_t i = 0; i < stage->binding_count; ++i) {
        zsr_status status = merge_binding(layout, &stage->bindings[i], stage->stage);
        if (status != ZSR_OK)
            return status;
    }
    return ZSR_OK;
}

zsr_status zsr_merge(const zsr_stage *stages, size_t count, zsr_pipeline_layout *layout)
{
    if (layout == nullptr)
        return ZSR_INVALID_ARGUMENT;
    *layout = (zsr_pipeline_layout){
        .bindings = layout->bindings,
        .binding_capacity = layout->binding_capacity,
    };
    if (stages == nullptr || count == 0 || count > STAGE_LIMIT ||
        (layout->binding_capacity != 0 && layout->bindings == nullptr))
        return ZSR_INVALID_ARGUMENT;

    zsr_pipeline_layout merged = *layout;
    const zsr_stage *ordered[STAGE_LIMIT] = {0};
    if (!order_stages(stages, count, ordered, &merged.stage_flags))
        return ZSR_INVALID_ARGUMENT;
    const zsr_stage *producer = ordered[VERTEX_SLOT] != nullptr ?
                                ordered[VERTEX_SLOT] : ordered[MESH_SLOT];
    if (!payload_matches(ordered[TASK_SLOT], ordered[MESH_SLOT]))
        return ZSR_INTERFACE_MISMATCH;
    zsr_status status = match_fragment(producer, ordered[FRAGMENT_SLOT]);
    if (status != ZSR_OK)
        return status;
    for (size_t slot = 0; slot < STAGE_LIMIT; ++slot) {
        if (ordered[slot] == nullptr)
            continue;
        status = merge_stage(&merged, ordered[slot]);
        if (status != ZSR_OK)
            return status;
    }
    merged.hash = zsr_layout_digest(&merged);
    *layout = merged;
    return ZSR_OK;
}
