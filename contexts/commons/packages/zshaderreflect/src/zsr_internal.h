/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSR_INTERNAL_H
#define ZSR_INTERNAL_H
#include "zshaderreflect/zshaderreflect.h"

uint64_t zsr_layout_digest(const zsr_pipeline_layout *layout);


enum {
    OP_NAME = 5, OP_MEMBER_NAME = 6, OP_MEMORY_MODEL = 14, OP_ENTRY = 15,
    OP_MODE = 16, OP_VOID = 19, OP_BOOL = 20, OP_INT = 21, OP_FLOAT = 22,
    OP_VECTOR = 23, OP_MATRIX = 24, OP_IMAGE = 25, OP_SAMPLER = 26,
    OP_SAMPLED_IMAGE = 27, OP_ARRAY = 28, OP_RUNTIME_ARRAY = 29,
    OP_STRUCT = 30, OP_POINTER = 32, OP_FUNCTION_TYPE = 33, OP_FORWARD_POINTER = 39,
    OP_CONSTANT_TRUE = 41, OP_CONSTANT_FALSE = 42, OP_CONSTANT = 43, OP_CONSTANT_COMPOSITE = 44,
    OP_SPEC_TRUE = 48, OP_SPEC_FALSE = 49, OP_SPEC = 50, OP_SPEC_COMPOSITE = 51,
    OP_SPEC_OP = 52, OP_FUNCTION = 54, OP_FUNCTION_END = 56, OP_VARIABLE = 59,
    OP_DECORATE = 71, OP_MEMBER_DECORATE = 72, OP_GROUP = 73, OP_GROUP_DECORATE = 74,
    OP_GROUP_MEMBER = 75, OP_MODE_ID = 331, OP_DECORATE_ID = 332, OP_DECORATE_STRING = 5632, OP_MEMBER_STRING = 5633,
    OP_ACCELERATION = 5341
};

enum {
    D_SPEC, D_BLOCK, D_BUFFER_BLOCK, D_STRIDE, D_BUILTIN, D_LOCATION,
    D_COMPONENT, D_INDEX, D_BINDING, D_SET, D_OFFSET, D_MATRIX_STRIDE,
    D_ROW, D_COL, D_PER_PRIMITIVE, D_COUNT
};

enum {
    SC_UNIFORM_CONSTANT = 0, SC_INPUT = 1, SC_UNIFORM = 2, SC_OUTPUT = 3,
    SC_FUNCTION = 7, SC_PUSH = 9, SC_STORAGE_BUFFER = 12, SC_TASK_PAYLOAD = 5402
};

typedef struct {
    const unsigned char *bytes;
    uint32_t words, bound, version, entry_function, entry_offset, workgroup_id;
    zsr_id *ids;
    zsr_stage *stage;
    uint64_t budget;
} zsr_module;

static inline uint32_t zsr_word(const zsr_module *m, uint32_t index)
{
    const unsigned char *b = m->bytes + (size_t)index * 4;
    return (uint32_t)b[0] | (uint32_t)b[1] << 8 | (uint32_t)b[2] << 16 |
           (uint32_t)b[3] << 24;
}

static inline bool zsr_id_valid(const zsr_module *m, uint32_t id)
{
    return id != 0 && id < m->bound;
}

static inline uint32_t zsr_op(const zsr_module *m, uint32_t at)
{
    return at ? zsr_word(m, at) & UINT32_C(0xffff) : 0;
}

static inline uint32_t zsr_count(const zsr_module *m, uint32_t at)
{
    return zsr_word(m, at) >> 16;
}

static inline uint32_t zsr_at(const zsr_module *m, uint32_t id)
{
    return zsr_id_valid(m, id) ? m->ids[id].instruction : 0;
}

static inline const char *zsr_name(const zsr_module *m, uint32_t at)
{
    return at ? (const char *)m->bytes + (size_t)at * 4 : "";
}

static inline bool zsr_has(const zsr_id *id, unsigned decoration)
{
    return (id->decoration_mask & (UINT32_C(1) << decoration)) != 0;
}

zsr_status zsr_decode(zsr_module *m, const char *entry);
zsr_status zsr_resolve(zsr_module *m);
zsr_status zsr_annotation(const zsr_module *m, uint32_t at, zsr_id *target);
bool zsr_constant(const zsr_module *m, uint32_t at, zsr_spec *value);

bool zsr_shape(const zsr_module *m, uint32_t id, zsr_type *type);
bool zsr_array_length(const zsr_module *m, uint32_t at, uint32_t *length);
zsr_status zsr_member(zsr_module *m, uint32_t sid, uint32_t index, zsr_id *out);
zsr_status zsr_push(zsr_module *m, uint32_t type);
zsr_status zsr_payload(zsr_module *m, uint32_t type, unsigned depth);
zsr_status zsr_dimension(const zsr_module *m, uint32_t id, uint32_t *value);
bool zsr_type_components(const zsr_module *m, uint32_t at, uint32_t op);
#endif
