/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zsr_internal.h"

#include <string.h>

static void reset_stage(zsr_stage *stage)
{
    *stage = (zsr_stage){
        .bindings = stage->bindings, .binding_capacity = stage->binding_capacity,
        .inputs = stage->inputs, .input_capacity = stage->input_capacity,
        .outputs = stage->outputs, .output_capacity = stage->output_capacity,
        .specs = stage->specs, .spec_capacity = stage->spec_capacity,
        .payload = stage->payload, .payload_capacity = stage->payload_capacity
    };
}

static bool valid_storage(const zsr_stage *stage)
{
    return (!stage->binding_capacity || stage->bindings) &&
           (!stage->input_capacity || stage->inputs) &&
           (!stage->output_capacity || stage->outputs) &&
           (!stage->spec_capacity || stage->specs) &&
           (!stage->payload_capacity || stage->payload);
}

static zsr_status reflect(zsr_module *m, size_t scratch_count, const char *entry)
{
    m->version = zsr_word(m, 1);
    m->bound = zsr_word(m, 3);
    if (zsr_word(m, 0) != 0x07230203 || zsr_word(m, 4) != 0 ||
        (m->version & 0xff0000ff) != 0 || m->version < 0x00010000 ||
        m->version > 0x00010600 || !m->bound || m->bound > 0x003fffff)
        return ZSR_INVALID_SPIRV;
    if (m->bound > scratch_count) return ZSR_CAPACITY;
    memset(m->ids, 0, (size_t)m->bound * sizeof(*m->ids));
    m->budget = (uint64_t)m->words * 64;
    zsr_status status = zsr_decode(m, entry);
    return status == ZSR_OK ? zsr_resolve(m) : status;
}

zsr_status zsr_reflect(const void *bytes, size_t byte_count, const char *entry,
                       zsr_id *scratch, size_t scratch_count, zsr_stage *stage)
{
    if (!stage) return ZSR_INVALID_ARGUMENT;
    reset_stage(stage);
    if (!bytes || !scratch || !valid_storage(stage)) return ZSR_INVALID_ARGUMENT;
    if (byte_count < 20 || byte_count % 4 || byte_count / 4 > UINT32_MAX)
        return ZSR_INVALID_SPIRV;
    zsr_module m = {.bytes = bytes, .words = (uint32_t)(byte_count / 4), .ids = scratch, .stage = stage};
    zsr_status status = reflect(&m, scratch_count, entry);
    if (status != ZSR_OK) reset_stage(stage);
    return status;
}

static uint64_t digest_word(uint64_t hash, uint32_t word)
{
    for (unsigned i = 0; i < 4; ++i) {
        hash = (hash ^ (word & 255)) * UINT64_C(1099511628211);
        word >>= 8;
    }
    return hash;
}

uint64_t zsr_layout_digest(const zsr_pipeline_layout *layout)
{
    uint64_t hash = digest_word(UINT64_C(14695981039346656037), 0x3152535a);
    hash = digest_word(hash, layout->stage_flags);
    hash = digest_word(hash, layout->push_constant_size);
    hash = digest_word(hash, layout->push_constant_stage_flags);
    for (size_t i = 0; i < layout->binding_count; ++i) {
        const zsr_binding *binding = &layout->bindings[i];
        hash = digest_word(hash, binding->set);
        hash = digest_word(hash, binding->binding);
        hash = digest_word(hash, binding->descriptor_type);
        hash = digest_word(hash, binding->array_count);
        hash = digest_word(hash, binding->stage_flags);
    }
    return hash;
}

const char *zsr_status_string(zsr_status status)
{
    static const char *const names[] = {
        "ok", "invalid argument", "invalid SPIR-V", "unsupported SPIR-V feature",
        "capacity exceeded", "entry point not found", "ambiguous entry point",
        "stage interface mismatch", "descriptor binding conflict", "push constant limit exceeded"
    };
    size_t index = (size_t)status;
    return index < sizeof names / sizeof *names ? names[index] : "unknown status";
}

static zsr_status type_extent(zsr_module *m, uint32_t id, const zsr_id *dec,
                              unsigned depth, uint32_t *size);

static zsr_status struct_extent(zsr_module *m, uint32_t id, unsigned depth, uint32_t *size)
{
    uint32_t at = zsr_at(m, id);
    *size = 0;
    for (uint32_t i = 2; i < zsr_count(m, at); ++i) {
        zsr_id member = {0};
        zsr_status status = zsr_member(m, id, i - 2, &member);
        if (status != ZSR_OK) return status;
        if (!zsr_has(&member, D_OFFSET)) return ZSR_INVALID_SPIRV;
        uint32_t offset = member.decorations[D_OFFSET], extent;
        status = type_extent(m, zsr_word(m, at + i), &member, depth + 1, &extent);
        if (status != ZSR_OK) return status;
        if (offset > UINT32_MAX - extent) return ZSR_PUSH_LIMIT;
        if (offset + extent > *size) *size = offset + extent;
    }
    return ZSR_OK;
}

static zsr_status strided_extent(uint32_t stride, uint32_t count, uint32_t element, uint32_t *size)
{
    if (!stride || stride < element) return ZSR_INVALID_SPIRV;
    uint64_t end = (uint64_t)stride * (count - 1) + element;
    if (end > UINT32_MAX) return ZSR_PUSH_LIMIT;
    *size = (uint32_t)end;
    return ZSR_OK;
}

static zsr_status array_extent(zsr_module *m, uint32_t id, const zsr_id *dec,
                               unsigned depth, uint32_t *size)
{
    uint32_t at = zsr_at(m, id), length, element;
    const zsr_id *array = &m->ids[id];
    if (!zsr_has(array, D_STRIDE)) return ZSR_INVALID_SPIRV;
    if (!zsr_array_length(m, at, &length)) return ZSR_UNSUPPORTED;
    zsr_status status = type_extent(m, zsr_word(m, at + 2), dec, depth + 1, &element);
    if (status != ZSR_OK) return status;
    return strided_extent(array->decorations[D_STRIDE], length, element, size);
}

static zsr_status type_extent(zsr_module *m, uint32_t id, const zsr_id *dec,
                              unsigned depth, uint32_t *size)
{
    if (depth == 32) return ZSR_UNSUPPORTED;
    if (!m->budget) return ZSR_CAPACITY;
    --m->budget;
    uint32_t op = zsr_op(m, zsr_at(m, id));
    if (op == OP_STRUCT) return struct_extent(m, id, depth, size);
    if (op == OP_ARRAY) return array_extent(m, id, dec, depth, size);
    zsr_type shape;
    if (!zsr_shape(m, id, &shape) || shape.scalar == ZSR_BOOL) return ZSR_UNSUPPORTED;
    uint32_t bytes = shape.width / 8;
    if (shape.columns == 1) {
        *size = bytes * shape.components;
        return ZSR_OK;
    }
    bool row = zsr_has(dec, D_ROW);
    if (!zsr_has(dec, D_MATRIX_STRIDE) || row == zsr_has(dec, D_COL)) return ZSR_INVALID_SPIRV;
    return strided_extent(dec->decorations[D_MATRIX_STRIDE],
                          row ? shape.components : shape.columns,
                          bytes * (row ? shape.columns : shape.components), size);
}

zsr_status zsr_push(zsr_module *m, uint32_t type)
{
    zsr_stage *s = m->stage;
    if (s->push_constant_stage_flags || zsr_op(m, zsr_at(m, type)) != OP_STRUCT ||
        !zsr_has(&m->ids[type], D_BLOCK))
        return ZSR_INVALID_SPIRV;
    zsr_status status = struct_extent(m, type, 0, &s->push_constant_size);
    if (status != ZSR_OK) return status;
    if (s->push_constant_size) s->push_constant_stage_flags = s->stage;
    return ZSR_OK;
}

/* Fixture ID assignments are shared across the three stages. */
enum {
    F_VOID = 1, F_FUNCTION, F_FLOAT, F_VEC4, F_IN_PTR, F_OUT_PTR, F_IN, F_OUT,
    F_POSITION, F_BUFFER, F_UBO_PTR, F_UBO, F_PUSH, F_PUSH_PTR, F_PC, F_UINT,
    F_SPEC, F_MAIN, F_LABEL, F_VALUE, F_BOUND
};

#define INS(count, op) (((uint32_t)(count) << 16) | (op))
#define WORDS(array) (sizeof(array) / sizeof((array)[0]))

static const uint32_t fixture_header[] = {
    0x07230203, 0x00010600, 0, F_BOUND, 0, INS(2, 17), 1, INS(3, OP_MEMORY_MODEL), 0, 1
};
static const uint32_t vertex_entry[] = {
    INS(10, OP_ENTRY), 0, F_MAIN, 0x6e69616d, 0, F_IN, F_OUT, F_POSITION, F_UBO, F_PC
};
static const uint32_t fragment_entry[] = {
    INS(9, OP_ENTRY), 4, F_MAIN, 0x6e69616d, 0, F_IN, F_OUT, F_UBO, F_PC,
    INS(3, OP_MODE), F_MAIN, 7
};
static const uint32_t compute_entry[] = {
    INS(7, OP_ENTRY), 5, F_MAIN, 0x6e69616d, 0, F_UBO, F_PC,
    INS(6, OP_MODE), F_MAIN, 17, 8, 8, 1
};
static const uint32_t common_annotations[] = {
    INS(3, OP_NAME), F_UBO, 0x006f6275,
    INS(3, OP_DECORATE), F_BUFFER, 2, INS(5, OP_MEMBER_DECORATE), F_BUFFER, 0, 35, 0,
    INS(4, OP_DECORATE), F_UBO, 34, 0, INS(4, OP_DECORATE), F_UBO, 33, 0,
    INS(3, OP_DECORATE), F_PUSH, 2, INS(5, OP_MEMBER_DECORATE), F_PUSH, 0, 35, 0
};
static const uint32_t graphics_annotations[] = {
    INS(4, OP_DECORATE), F_IN, 30, 0, INS(4, OP_DECORATE), F_OUT, 30, 0
};
static const uint32_t vertex_annotations[] = {INS(4, OP_DECORATE), F_POSITION, 11, 0};
static const uint32_t compute_annotations[] = {INS(4, OP_DECORATE), F_SPEC, 1, 7};

static const uint32_t common_types[] = {
    INS(2, OP_VOID), F_VOID, INS(3, OP_FUNCTION_TYPE), F_FUNCTION, F_VOID,
    INS(3, OP_FLOAT), F_FLOAT, 32, INS(4, OP_VECTOR), F_VEC4, F_FLOAT, 4,
    INS(3, OP_STRUCT), F_BUFFER, F_VEC4, INS(4, OP_POINTER), F_UBO_PTR, SC_UNIFORM, F_BUFFER,
    INS(4, OP_VARIABLE), F_UBO_PTR, F_UBO, SC_UNIFORM,
    INS(3, OP_STRUCT), F_PUSH, F_VEC4, INS(4, OP_POINTER), F_PUSH_PTR, SC_PUSH, F_PUSH,
    INS(4, OP_VARIABLE), F_PUSH_PTR, F_PC, SC_PUSH
};
static const uint32_t graphics_types[] = {
    INS(4, OP_POINTER), F_IN_PTR, SC_INPUT, F_VEC4, INS(4, OP_POINTER), F_OUT_PTR, SC_OUTPUT, F_VEC4,
    INS(4, OP_VARIABLE), F_IN_PTR, F_IN, SC_INPUT, INS(4, OP_VARIABLE), F_OUT_PTR, F_OUT, SC_OUTPUT
};
static const uint32_t vertex_types[] = {INS(4, OP_VARIABLE), F_OUT_PTR, F_POSITION, SC_OUTPUT};
static const uint32_t compute_types[] = {
    INS(4, OP_INT), F_UINT, 32, 0, INS(4, OP_SPEC), F_UINT, F_SPEC, 42
};
static const uint32_t function_start[] = {
    INS(5, OP_FUNCTION), F_VOID, F_MAIN, 0, F_FUNCTION, INS(2, 248), F_LABEL
};
static const uint32_t graphics_body[] = {
    INS(4, 61), F_VEC4, F_VALUE, F_IN, INS(3, 62), F_OUT, F_VALUE
};
static const uint32_t vertex_body[] = {INS(3, 62), F_POSITION, F_VALUE};
static const uint32_t function_end[] = {INS(1, 253), INS(1, OP_FUNCTION_END)};

typedef struct {
    const uint32_t *words;
    size_t count;
} fixture_part;

#define PART(array) {array, WORDS(array)}

static size_t emit_fixture(const fixture_part *parts, size_t count, void *bytes, size_t capacity)
{
    size_t size = 0;
    for (size_t i = 0; i < count; ++i) size += parts[i].count * 4;
    if (!bytes || size > capacity) return size;
    unsigned char *out = bytes;
    for (size_t i = 0; i < count; ++i)
        for (size_t j = 0; j < parts[i].count; ++j) {
            uint32_t word = parts[i].words[j];
            for (unsigned k = 0; k < 4; ++k)
                *out++ = (unsigned char)(word >> (k * 8));
        }
    return size;
}

size_t zsr_fixture(zsr_stage_flag stage, void *bytes, size_t capacity)
{
    static const fixture_part vertex[] = {
        PART(fixture_header), PART(vertex_entry), PART(common_annotations), PART(graphics_annotations),
        PART(vertex_annotations), PART(common_types), PART(graphics_types), PART(vertex_types),
        PART(function_start), PART(graphics_body), PART(vertex_body), PART(function_end)
    };
    static const fixture_part fragment[] = {
        PART(fixture_header), PART(fragment_entry), PART(common_annotations), PART(graphics_annotations),
        PART(common_types), PART(graphics_types), PART(function_start), PART(graphics_body), PART(function_end)
    };
    static const fixture_part compute[] = {
        PART(fixture_header), PART(compute_entry), PART(common_annotations), PART(compute_annotations),
        PART(common_types), PART(compute_types), PART(function_start), PART(function_end)
    };
    switch (stage) {
    case ZSR_VERTEX: return emit_fixture(vertex, WORDS(vertex), bytes, capacity);
    case ZSR_FRAGMENT: return emit_fixture(fragment, WORDS(fragment), bytes, capacity);
    case ZSR_COMPUTE: return emit_fixture(compute, WORDS(compute), bytes, capacity);
    default: return 0;
    }
}

/* Prefix encoding compares type trees exactly across independently assigned IDs. */
static zsr_status payload_words(zsr_stage *s, uint32_t tag, uint32_t value)
{
    if (s->payload_capacity - s->payload_count < 2) return ZSR_CAPACITY;
    s->payload[s->payload_count++] = tag;
    s->payload[s->payload_count++] = value;
    return ZSR_OK;
}

zsr_status zsr_payload(zsr_module *m, uint32_t id, unsigned depth)
{
    if (depth == 32) return ZSR_UNSUPPORTED;
    uint32_t at = zsr_at(m, id), op = zsr_op(m, at);
    if (op == OP_STRUCT) {
        uint32_t n = zsr_count(m, at) - 2;
        zsr_status status = payload_words(m->stage, OP_STRUCT, n);
        for (uint32_t i = 0; i < n && status == ZSR_OK; ++i)
            status = zsr_payload(m, zsr_word(m, at + 2 + i), depth + 1);
        return status;
    }
    if (op == OP_ARRAY) {
        uint32_t length;
        if (!zsr_array_length(m, at, &length)) return ZSR_UNSUPPORTED;
        zsr_status status = payload_words(m->stage, OP_ARRAY, length);
        if (status != ZSR_OK) return status;
        return zsr_payload(m, zsr_word(m, at + 2), depth + 1);
    }
    zsr_type type;
    if (!zsr_shape(m, id, &type)) return ZSR_UNSUPPORTED;
    return payload_words(m->stage, 0, (uint32_t)type.scalar << 24 | type.width << 16 |
                         type.components << 8 | type.columns);
}
zsr_status zsr_dimension(const zsr_module *m, uint32_t id, uint32_t *value)
{
    zsr_spec c;
    uint32_t def = zsr_at(m, id);
    if (!def) return ZSR_INVALID_SPIRV;
    if (!zsr_constant(m, def, &c) || c.type.width != 32 ||
        (c.type.scalar != ZSR_UINT && c.type.scalar != ZSR_SINT))
        return ZSR_UNSUPPORTED;
    if (c.type.scalar == ZSR_SINT && c.default_value_bits > INT32_MAX)
        return ZSR_INVALID_SPIRV;
    *value = (uint32_t)c.default_value_bits;
    return ZSR_OK;
}


static bool image_operands(const zsr_module *m, uint32_t at)
{
    uint32_t sampled = zsr_op(m, zsr_at(m, zsr_word(m, at + 2)));
    return (sampled == OP_INT || sampled == OP_FLOAT || sampled == OP_VOID) &&
           zsr_word(m, at + 4) <= 2 &&
           zsr_word(m, at + 5) <= 1 && zsr_word(m, at + 6) <= 1 && zsr_word(m, at + 7) <= 2;
}

static bool type_child(uint32_t child)
{
    return (child >= OP_BOOL && child <= 38) || child == OP_ACCELERATION;
}

bool zsr_type_components(const zsr_module *m, uint32_t at, uint32_t op)
{
    if (op < OP_VECTOR || op > OP_RUNTIME_ARRAY || op == OP_SAMPLER) return true;
    if (op == OP_IMAGE) return image_operands(m, at);
    uint32_t child = zsr_op(m, zsr_at(m, zsr_word(m, at + 2)));
    if (op == OP_SAMPLED_IMAGE) return child == OP_IMAGE;
    if (op == OP_VECTOR || op == OP_MATRIX) {
        uint32_t count = zsr_word(m, at + 3);
        if (count < 2 || count > 4) return false;
        return op == OP_VECTOR ? child >= OP_BOOL && child <= OP_FLOAT : child == OP_VECTOR;
    }
    return type_child(child) &&
           (op != OP_ARRAY || zsr_at(m, zsr_word(m, at + 3)));
}
