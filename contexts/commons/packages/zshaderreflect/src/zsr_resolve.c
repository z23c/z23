/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zsr_internal.h"

#include <string.h>

static bool scalar(const zsr_module *m, uint32_t id, zsr_type *type)
{
    uint32_t at = zsr_at(m, id), op = zsr_op(m, at);
    type->components = type->columns = 1;
    if (op == OP_BOOL) {
        type->scalar = ZSR_BOOL;
        type->width = 1;
        return true;
    }
    if (op != OP_INT && op != OP_FLOAT) return false;
    type->width = zsr_word(m, at + 2);
    type->scalar = op == OP_FLOAT ? ZSR_FLOAT :
                   (zsr_word(m, at + 3) ? ZSR_SINT : ZSR_UINT);
    return type->width == 8 || type->width == 16 || type->width == 32 || type->width == 64;
}

bool zsr_shape(const zsr_module *m, uint32_t id, zsr_type *type)
{
    uint32_t at = zsr_at(m, id), op = zsr_op(m, at), columns = 1;
    if (op == OP_MATRIX) {
        columns = zsr_word(m, at + 3);
        id = zsr_word(m, at + 2);
        at = zsr_at(m, id);
        if (zsr_op(m, at) != OP_VECTOR) return false;
        op = OP_VECTOR;
    }
    if (op != OP_VECTOR) return scalar(m, id, type);
    if (!scalar(m, zsr_word(m, at + 2), type)) return false;
    type->components = zsr_word(m, at + 3);
    type->columns = columns;
    return columns == 1 || type->scalar == ZSR_FLOAT;
}

bool zsr_constant(const zsr_module *m, uint32_t at, zsr_spec *value)
{
    uint32_t op = zsr_op(m, at);
    if (op == OP_CONSTANT_TRUE || op == OP_CONSTANT_FALSE ||
        op == OP_SPEC_TRUE || op == OP_SPEC_FALSE) {
        if (zsr_op(m, zsr_at(m, zsr_word(m, at + 1))) != OP_BOOL) return false;
        value->default_value_bits = op == OP_CONSTANT_TRUE || op == OP_SPEC_TRUE;
        value->type = (zsr_type){ZSR_BOOL, 1, 1, 1};
        return true;
    }
    if (op != OP_CONSTANT && op != OP_SPEC) return false;
    if (!scalar(m, zsr_word(m, at + 1), &value->type) || value->type.scalar == ZSR_BOOL)
        return false;
    uint32_t width = value->type.width;
    if (zsr_count(m, at) != (width > 32 ? 5u : 4u)) return false;
    value->default_value_bits = zsr_word(m, at + 3);
    if (width > 32) value->default_value_bits |= (uint64_t)zsr_word(m, at + 4) << 32;
    if (width < 32) value->default_value_bits &= (UINT64_C(1) << width) - 1;
    return true;
}

bool zsr_array_length(const zsr_module *m, uint32_t at, uint32_t *length)
{
    zsr_spec value;
    uint32_t def = zsr_at(m, zsr_word(m, at + 3));
    if (zsr_op(m, def) != OP_CONSTANT || !zsr_constant(m, def, &value)) return false;
    if (value.type.scalar != ZSR_UINT && value.type.scalar != ZSR_SINT) return false;
    uint64_t bits = value.default_value_bits;
    if (value.type.scalar == ZSR_SINT && (bits >> (value.type.width - 1))) return false;
    if (bits == 0 || bits > UINT32_MAX) return false;
    *length = (uint32_t)bits;
    return true;
}

zsr_status zsr_member(zsr_module *m, uint32_t sid, uint32_t index, zsr_id *out)
{
    const zsr_id *id = &m->ids[sid];
    for (uint32_t at = id->members_first; at < id->members_end; at += zsr_count(m, at)) {
        if (!m->budget) return ZSR_CAPACITY;
        --m->budget;
        uint32_t op = zsr_op(m, at);
        if (op != OP_MEMBER_DECORATE && op != OP_MEMBER_NAME) continue;
        if (zsr_word(m, at + 1) != sid || zsr_word(m, at + 2) != index) continue;
        if (op == OP_MEMBER_NAME) {
            if (out->name) return ZSR_INVALID_SPIRV;
            out->name = at + 3;
        } else {
            zsr_status status = zsr_annotation(m, at, out);
            if (status != ZSR_OK) return status;
        }
    }
    return ZSR_OK;
}

static zsr_descriptor_type image_descriptor(const zsr_module *m, uint32_t at)
{
    uint32_t dim = zsr_word(m, at + 3), sampled = zsr_word(m, at + 7);
    if (dim == 6) return sampled == 2 ? ZSR_INPUT_ATTACHMENT : 0;
    if (dim > 6 || sampled < 1 || sampled > 2) return 0;
    if (dim == 5) return sampled == 1 ? ZSR_UNIFORM_TEXEL_BUFFER : ZSR_STORAGE_TEXEL_BUFFER;
    return sampled == 1 ? ZSR_SAMPLED_IMAGE : ZSR_STORAGE_IMAGE;
}

static zsr_descriptor_type descriptor(const zsr_module *m, uint32_t id, uint32_t sc)
{
    uint32_t at = zsr_at(m, id), op = zsr_op(m, at);
    if (op == OP_STRUCT) {
        const zsr_id *type = &m->ids[id];
        bool block = zsr_has(type, D_BLOCK), legacy = zsr_has(type, D_BUFFER_BLOCK);
        if (sc == SC_STORAGE_BUFFER && block && !legacy) return ZSR_STORAGE_BUFFER;
        if (sc == SC_UNIFORM && block != legacy) return block ? ZSR_UNIFORM_BUFFER : ZSR_STORAGE_BUFFER;
    }
    if (sc != SC_UNIFORM_CONSTANT) return 0;
    switch (op) {
    case OP_ACCELERATION: return ZSR_ACCELERATION_STRUCTURE;
    case OP_SAMPLER: return ZSR_SAMPLER;
    case OP_IMAGE: return image_descriptor(m, at);
    case OP_SAMPLED_IMAGE: {
        uint32_t image = zsr_at(m, zsr_word(m, at + 2));
        if (zsr_op(m, image) != OP_IMAGE) return 0;
        return image_descriptor(m, image) == ZSR_SAMPLED_IMAGE ? ZSR_COMBINED_IMAGE_SAMPLER : 0;
    }
    default: return 0;
    }
}

static zsr_status unwrap_descriptor(const zsr_module *m, uint32_t *id, uint32_t *count)
{
    *count = 1;
    for (unsigned depth = 0; depth < 32; ++depth) {
        uint32_t at = zsr_at(m, *id), op = zsr_op(m, at);
        if (op != OP_ARRAY && op != OP_RUNTIME_ARRAY) return ZSR_OK;
        if (op == OP_RUNTIME_ARRAY) {
            uint32_t inner = zsr_word(m, at + 2);
            uint32_t child = zsr_op(m, zsr_at(m, inner));
            if (depth || child == OP_RUNTIME_ARRAY || child == OP_ARRAY) return ZSR_UNSUPPORTED;
            *id = inner;
            *count = 0;
            return ZSR_OK;
        }
        uint32_t length;
        if (!zsr_array_length(m, at, &length)) return ZSR_UNSUPPORTED;
        if (*count > UINT32_MAX / length) return ZSR_INVALID_SPIRV;
        *count *= length;
        *id = zsr_word(m, at + 2);
    }
    return ZSR_UNSUPPORTED;
}

static zsr_status add_binding(zsr_module *m, const zsr_id *variable, uint32_t id, uint32_t sc)
{
    if (!zsr_has(variable, D_SET) || !zsr_has(variable, D_BINDING)) return ZSR_INVALID_SPIRV;
    uint32_t count;
    zsr_status status = unwrap_descriptor(m, &id, &count);
    if (status != ZSR_OK) return status;
    zsr_descriptor_type type = descriptor(m, id, sc);
    if (!type) return ZSR_UNSUPPORTED;
    zsr_stage *s = m->stage;
    uint32_t set = variable->decorations[D_SET], binding = variable->decorations[D_BINDING];
    for (size_t i = 0; i < s->binding_count; ++i) {
        if (!m->budget) return ZSR_CAPACITY;
        --m->budget;
        if (s->bindings[i].set == set && s->bindings[i].binding == binding)
            return ZSR_BINDING_CONFLICT;
    }
    if (s->binding_count == s->binding_capacity) return ZSR_CAPACITY;
    s->bindings[s->binding_count++] = (zsr_binding){
        set, binding, type, count, s->stage, zsr_name(m, variable->name)
    };
    return ZSR_OK;
}

static uint32_t footprint(zsr_type type)
{
    return type.components * (type.width == 64 ? 2u : 1u);
}

static bool locations_overlap(zsr_io a, zsr_io b)
{
    if (a.index != b.index || a.per_primitive != b.per_primitive) return false;
    uint32_t a_lanes = footprint(a.type), b_lanes = footprint(b.type);
    uint64_t a_start = (uint64_t)a.location * 4 + a.component;
    uint64_t b_start = (uint64_t)b.location * 4 + b.component;
    for (uint32_t x = 0; x < a.type.columns; ++x) {
        uint64_t base = b_start;
        for (uint32_t y = 0; y < b.type.columns; ++y) {
            if (a_start < base + b_lanes && base < a_start + a_lanes) return true;
            base += (b_lanes + 3) / 4 * 4;
        }
        a_start += (a_lanes + 3) / 4 * 4;
    }
    return false;
}

static bool location_valid(zsr_io item)
{
    uint32_t lanes = footprint(item.type);
    uint64_t start = (uint64_t)item.location * 4 + item.component;
    uint64_t end = start + ((lanes + 3) / 4 * 4) * (item.type.columns - 1) + lanes;
    if (item.component > 3 || item.index > 1) return false;
    if (item.component && (item.type.columns != 1 || item.component + lanes > 4)) return false;
    if (item.type.width == 64 && (item.component & 1)) return false;
    return end <= (uint64_t)UINT32_MAX * 4 + 4;
}

static zsr_status add_io(zsr_module *m, const zsr_id *dec, uint32_t id,
                         bool input, zsr_io item)
{
    if (zsr_has(dec, D_BUILTIN))
        return zsr_has(dec, D_LOCATION) ? ZSR_INVALID_SPIRV : ZSR_OK;
    if (!zsr_has(dec, D_LOCATION)) return ZSR_UNSUPPORTED;
    zsr_stage *s = m->stage;
    zsr_io *table = input ? s->inputs : s->outputs;
    size_t *count = input ? &s->input_count : &s->output_count;
    size_t capacity = input ? s->input_capacity : s->output_capacity;
    item.location = dec->decorations[D_LOCATION];
    item.component = dec->decorations[D_COMPONENT];
    item.index = dec->decorations[D_INDEX];
    item.name = zsr_name(m, dec->name);
    item.per_primitive |= zsr_has(dec, D_PER_PRIMITIVE);
    if (!zsr_shape(m, id, &item.type)) return ZSR_UNSUPPORTED;
    if (!location_valid(item)) return ZSR_INVALID_SPIRV;
    for (size_t i = 0; i < *count; ++i) {
        if (!m->budget) return ZSR_CAPACITY;
        --m->budget;
        if (locations_overlap(item, table[i])) return ZSR_INVALID_SPIRV;
    }
    if (*count == capacity) return ZSR_CAPACITY;
    table[(*count)++] = item;
    return ZSR_OK;
}

static zsr_status block_io(zsr_module *m, const zsr_id *dec, uint32_t id, bool input)
{
    uint32_t at = zsr_at(m, id);
    zsr_io block = {.block_members = zsr_count(m, at) - 2,
                    .per_primitive = zsr_has(dec, D_PER_PRIMITIVE)};
    if (!zsr_has(&m->ids[id], D_BLOCK)) return ZSR_UNSUPPORTED;
    bool builtin_block = false;
    for (uint32_t i = 0; i < block.block_members; ++i) {
        zsr_id member = {0};
        zsr_status status = zsr_member(m, id, i, &member);
        if (status != ZSR_OK) return status;
        if (i == 0) {
            builtin_block = zsr_has(&member, D_BUILTIN);
            block.block_location = member.decorations[D_LOCATION];
            block.block_component = member.decorations[D_COMPONENT];
        }
        if (builtin_block != zsr_has(&member, D_BUILTIN)) return ZSR_UNSUPPORTED;
        block.member_index = i;
        status = add_io(m, &member, zsr_word(m, at + i + 2), input, block);
        if (status != ZSR_OK) return status;
    }
    return ZSR_OK;
}

static zsr_status reflect_io(zsr_module *m, const zsr_id *dec, uint32_t id, bool input)
{
    if (zsr_has(dec, D_BUILTIN)) return add_io(m, dec, id, input, (zsr_io){0});
    uint32_t at = zsr_at(m, id);
    if (!input && m->stage->stage == ZSR_MESH && zsr_op(m, at) == OP_ARRAY) {
        id = zsr_word(m, at + 2);
        at = zsr_at(m, id);
    }
    if (zsr_op(m, at) != OP_STRUCT) return add_io(m, dec, id, input, (zsr_io){0});
    if (zsr_has(dec, D_LOCATION)) return ZSR_UNSUPPORTED;
    return block_io(m, dec, id, input);
}

static zsr_status variable_layout(zsr_module *m, const zsr_id *id, bool listed)
{
    uint32_t at = id->instruction, sc = zsr_word(m, at + 3);
    uint32_t pointer = zsr_at(m, zsr_word(m, at + 1)), type = zsr_word(m, pointer + 3);
    switch (sc) {
    case SC_INPUT: case SC_OUTPUT:
        return listed ? reflect_io(m, id, type, sc == SC_INPUT) : ZSR_OK;
    case SC_UNIFORM_CONSTANT: case SC_UNIFORM: case SC_STORAGE_BUFFER:
        return add_binding(m, id, type, sc);
    case SC_PUSH:
        return zsr_push(m, type);
    case SC_TASK_PAYLOAD:
        if (m->stage->payload_count) return ZSR_INVALID_SPIRV;
        if (m->stage->stage != ZSR_MESH && m->stage->stage != ZSR_TASK) return ZSR_INVALID_SPIRV;
        return zsr_payload(m, type, 0);
    default:
        return zsr_has(id, D_SET) || zsr_has(id, D_BINDING) ? ZSR_UNSUPPORTED : ZSR_OK;
    }
}

static zsr_status reflect_variable(zsr_module *m, const zsr_id *id)
{
    bool listed = id->interface_entry == m->entry_offset;
    if (!id->global || (!listed && m->version >= 0x00010400)) return ZSR_OK;
    return variable_layout(m, id, listed);
}

static zsr_status add_spec(zsr_module *m, const zsr_id *id)
{
    zsr_stage *s = m->stage;
    uint32_t op = zsr_op(m, id->instruction);
    if (op < OP_SPEC_TRUE || op > OP_SPEC) return ZSR_INVALID_SPIRV;
    zsr_spec value = {.spec_id = id->decorations[D_SPEC]};
    if (!zsr_constant(m, id->instruction, &value)) return ZSR_INVALID_SPIRV;
    for (size_t i = 0; i < s->spec_count; ++i) {
        if (!m->budget) return ZSR_CAPACITY;
        --m->budget;
        if (s->specs[i].spec_id == value.spec_id) return ZSR_INVALID_SPIRV;
    }
    if (s->spec_count == s->spec_capacity) return ZSR_CAPACITY;
    s->specs[s->spec_count++] = value;
    return ZSR_OK;
}

zsr_status zsr_resolve(zsr_module *m)
{
    uint32_t end = m->entry_offset + zsr_count(m, m->entry_offset);
    uint32_t first = m->entry_offset + 3;
    first += (uint32_t)(strlen(zsr_name(m, first)) / 4) + 1;
    for (uint32_t i = first; i < end; ++i)
        m->ids[zsr_word(m, i)].interface_entry = m->entry_offset;
    for (uint32_t i = 1; i < m->bound; ++i) {
        const zsr_id *id = &m->ids[i];
        zsr_status status = ZSR_OK;
        if (zsr_has(id, D_SPEC)) status = add_spec(m, id);
        else if (zsr_op(m, id->instruction) == OP_VARIABLE) status = reflect_variable(m, id);
        if (status != ZSR_OK) return status;
    }
    return ZSR_OK;
}
static bool annotation_flag(unsigned i)
{
    return i == D_BLOCK || i == D_BUFFER_BLOCK || i == D_ROW ||
           i == D_COL || i == D_PER_PRIMITIVE;
}

static bool annotation_position(unsigned i, bool member)
{
    if (!member) return i < D_OFFSET || i > D_COL;
    return i >= D_BUILTIN && i != D_BINDING && i != D_SET;
}

zsr_status zsr_annotation(const zsr_module *m, uint32_t at, zsr_id *target)
{
    bool member = zsr_op(m, at) == OP_MEMBER_DECORATE;
    uint32_t arg = member ? 3 : 2, dec = zsr_word(m, at + arg);
    static const uint16_t codes[D_COUNT] = {1, 2, 3, 6, 11, 30, 31, 32, 33,
                                                  34, 35, 7, 4, 5, 5271};
    for (unsigned i = 0; i < D_COUNT; ++i) {
        if (codes[i] != dec) continue;
        bool flag = annotation_flag(i);
        if (!annotation_position(i, member)) return ZSR_INVALID_SPIRV;
        if (zsr_count(m, at) != arg + (flag ? 1u : 2u) || zsr_has(target, i))
            return ZSR_INVALID_SPIRV;
        target->decoration_mask |= UINT32_C(1) << i;
        if (!flag) target->decorations[i] = zsr_word(m, at + arg + 1);
        return ZSR_OK;
    }
    if (dec == 5124 || dec == 5125) return ZSR_UNSUPPORTED;
    return ZSR_OK;
}
