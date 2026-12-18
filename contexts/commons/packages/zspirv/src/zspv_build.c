/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "internal.h"

#include <float.h>
#include <string.h>

static bool valid_buffer(struct zspv_buffer buffer)
{
    return buffer.capacity <= SIZE_MAX / sizeof(uint32_t)
        && spv_range(buffer.words, buffer.capacity * sizeof(uint32_t));
}

bool zspv_builder_init(struct zspv_builder *builder, uint32_t version,
                       const struct zspv_buffer buffers[ZSPV_SECTION_COUNT])
{
    if (!builder || !buffers || !spv_version(version))
        return false;
    if (spv_overlap(builder, sizeof *builder, buffers,
                    ZSPV_SECTION_COUNT * sizeof *buffers))
        return false;
    struct zspv_builder candidate = {.version = version};
    for (size_t i = 0; i < ZSPV_SECTION_COUNT; ++i) {
        struct zspv_buffer buffer = buffers[i];
        if (!valid_buffer(buffer))
            return false;
        size_t bytes = buffer.capacity * sizeof(uint32_t);
        if (spv_overlap(buffer.words, bytes, builder, sizeof *builder)
            || spv_overlap(buffer.words, bytes, buffers, ZSPV_SECTION_COUNT * sizeof *buffers))
            return false;
        for (size_t j = 0; j < i; ++j)
            if (spv_overlap(buffer.words, bytes, buffers[j].words,
                            buffers[j].capacity * sizeof(uint32_t)))
                return false;
        candidate.buffers[i] = buffer;
    }
    *builder = candidate;
    return true;
}

uint32_t zspv_alloc_id(struct zspv_builder *builder)
{
    if (!builder || !spv_version(builder->version) || builder->last_id >= UINT32_MAX - 1)
        return 0;
    return ++builder->last_id;
}

bool spv_builder_disjoint(const struct zspv_builder *builder, const void *ptr, size_t bytes)
{
    if (spv_overlap(builder, sizeof *builder, ptr, bytes))
        return false;
    for (size_t i = 0; i < ZSPV_SECTION_COUNT; ++i) {
        struct zspv_buffer buffer = builder->buffers[i];
        if (!valid_buffer(buffer) || spv_overlap(buffer.words, buffer.capacity * sizeof(uint32_t),
                                                ptr, bytes))
            return false;
    }
    return true;
}

struct operands {
    const uint32_t *fixed, *tail;
    size_t fixed_count, tail_count;
    const char *name;
    size_t name_bytes;
};

static enum zspv_section section_of(unsigned opcode, uint8_t rank, const uint32_t *fixed)
{
    static const enum zspv_section sections[] = {
        ZSPV_HEADER, ZSPV_HEADER, ZSPV_ENTRY, ZSPV_ENTRY,
        ZSPV_DECORATIONS, ZSPV_TYPES_GLOBALS, ZSPV_FUNCTIONS
    };
    if (opcode == ZSPV_OP_VARIABLE && fixed[2] == ZSPV_STORAGE_FUNCTION)
        return ZSPV_FUNCTIONS;
    return sections[rank];
}

static bool input_ok(const struct zspv_builder *builder, const void *ptr, size_t bytes)
{
    return spv_range(ptr, bytes) && spv_builder_disjoint(builder, ptr, bytes);
}

static bool operands_ok(const struct zspv_builder *builder, const struct operands *ops)
{
    return ops->fixed_count < UINT16_MAX && ops->tail_count < UINT16_MAX
        && input_ok(builder, ops->fixed, ops->fixed_count * sizeof(uint32_t))
        && input_ok(builder, ops->tail, ops->tail_count * sizeof(uint32_t))
        && input_ok(builder, ops->name, ops->name_bytes);
}

static void copy_operands(uint32_t *dst, const struct operands *ops, size_t name_words)
{
    if (ops->fixed_count)
        memcpy(dst, ops->fixed, ops->fixed_count * sizeof *dst);
    dst += ops->fixed_count;
    for (size_t i = 0; i < name_words; ++i)
        dst[i] = 0;
    for (size_t i = 0; i < ops->name_bytes; ++i)
        dst[i / 4] |= (uint32_t)(unsigned char)ops->name[i] << (8 * (i % 4));
    if (ops->tail_count)
        memcpy(dst + name_words, ops->tail, ops->tail_count * sizeof *dst);
}

static bool append(struct zspv_builder *builder, enum zspv_opcode opcode, struct operands ops)
{
    if (!builder || !spv_version(builder->version) || !operands_ok(builder, &ops))
        return false;
    size_t name_words = (ops.name_bytes + 3) / 4;
    size_t count = ops.fixed_count + name_words + ops.tail_count;
    if (!spv_arity((unsigned)opcode, count))
        return false;
    const struct zspv_shape *shape = spv_shape((unsigned)opcode);
    enum zspv_section section = section_of((unsigned)opcode, shape->rank, ops.fixed);
    struct zspv_buffer buffer = builder->buffers[section];
    size_t used = builder->used[section];
    if (used > buffer.capacity || count + 1 > buffer.capacity - used)
        return false;
    uint32_t result = shape->result ? ops.fixed[shape->result - 1] : 0;
    if (shape->result && (!result || result == UINT32_MAX))
        return false;
    uint32_t *dst = buffer.words + used;
    dst[0] = ((uint32_t)(count + 1) << 16) | (uint32_t)opcode;
    copy_operands(dst + 1, &ops, name_words);
    builder->used[section] += count + 1;
    if (result > builder->max_result_id)
        builder->max_result_id = result;
    if (result > builder->last_id)
        builder->last_id = result;
    return true;
}

bool zspv_emit_op(struct zspv_builder *builder, enum zspv_opcode opcode,
                  const uint32_t *operands, size_t count)
{
    return append(builder, opcode, (struct operands){.fixed = operands, .fixed_count = count});
}

static bool emit_list(struct zspv_builder *builder, enum zspv_opcode opcode,
                      const uint32_t *fixed, size_t fixed_count,
                      const uint32_t *tail, size_t tail_count)
{
    return append(builder, opcode, (struct operands){fixed, tail, fixed_count, tail_count, NULL, 0});
}

bool zspv_emit_capability(struct zspv_builder *builder, uint32_t capability)
{
    return zspv_emit_op(builder, ZSPV_OP_CAPABILITY, &capability, 1);
}

bool zspv_emit_memory_model(struct zspv_builder *builder, uint32_t addressing, uint32_t memory)
{
    return zspv_emit_op(builder, ZSPV_OP_MEMORY_MODEL, (uint32_t[]){addressing, memory}, 2);
}

bool zspv_emit_entry_point(struct zspv_builder *builder, uint32_t model, uint32_t function,
                           const char *name, const uint32_t *interfaces, size_t count)
{
    if (!builder || !name || !spv_version(builder->version) || !input_ok(builder, name, 1))
        return false;
    size_t length = 0;
    const size_t limit = (size_t)(UINT16_MAX - 3) * 4;
    while (length < limit && name[length])
        ++length;
    if (length == limit)
        return false;
    uint32_t fixed[] = {model, function};
    return append(builder, ZSPV_OP_ENTRY_POINT,
                  (struct operands){fixed, interfaces, 2, count, name, length + 1});
}

bool zspv_emit_exec_mode(struct zspv_builder *builder, uint32_t function, uint32_t mode,
                          const uint32_t *literals, size_t count)
{
    return emit_list(builder, ZSPV_OP_EXECUTION_MODE, (uint32_t[]){function, mode}, 2,
                     literals, count);
}

bool zspv_emit_decorate(struct zspv_builder *builder, uint32_t target, uint32_t decoration,
                        const uint32_t *literals, size_t count)
{
    return emit_list(builder, ZSPV_OP_DECORATE, (uint32_t[]){target, decoration}, 2,
                     literals, count);
}

bool zspv_emit_member_decorate(struct zspv_builder *builder, uint32_t target, uint32_t member,
                               uint32_t decoration, const uint32_t *literals, size_t count)
{
    return emit_list(builder, ZSPV_OP_MEMBER_DECORATE, (uint32_t[]){target, member, decoration},
                     3, literals, count);
}

bool zspv_type_void(struct zspv_builder *builder, uint32_t id)
{
    return zspv_emit_op(builder, ZSPV_OP_TYPE_VOID, &id, 1);
}

bool zspv_type_bool(struct zspv_builder *builder, uint32_t id)
{
    return zspv_emit_op(builder, ZSPV_OP_TYPE_BOOL, &id, 1);
}

bool zspv_type_int(struct zspv_builder *builder, uint32_t id, uint32_t width, bool is_signed)
{
    return zspv_emit_op(builder, ZSPV_OP_TYPE_INT, (uint32_t[]){id, width, is_signed}, 3);
}

bool zspv_type_float(struct zspv_builder *builder, uint32_t id, uint32_t width)
{
    return zspv_emit_op(builder, ZSPV_OP_TYPE_FLOAT, (uint32_t[]){id, width}, 2);
}

bool zspv_type_vec(struct zspv_builder *builder, uint32_t id, uint32_t component, uint32_t count)
{
    return zspv_emit_op(builder, ZSPV_OP_TYPE_VECTOR, (uint32_t[]){id, component, count}, 3);
}

bool zspv_type_mat(struct zspv_builder *builder, uint32_t id, uint32_t column, uint32_t count)
{
    return zspv_emit_op(builder, ZSPV_OP_TYPE_MATRIX, (uint32_t[]){id, column, count}, 3);
}

bool zspv_type_struct(struct zspv_builder *builder, uint32_t id,
                      const uint32_t *members, size_t count)
{
    return emit_list(builder, ZSPV_OP_TYPE_STRUCT, &id, 1, members, count);
}

bool zspv_type_ptr(struct zspv_builder *builder, uint32_t id, uint32_t storage, uint32_t pointee)
{
    return zspv_emit_op(builder, ZSPV_OP_TYPE_POINTER, (uint32_t[]){id, storage, pointee}, 3);
}

bool zspv_type_fn(struct zspv_builder *builder, uint32_t id, uint32_t result,
                  const uint32_t *parameters, size_t count)
{
    return emit_list(builder, ZSPV_OP_TYPE_FUNCTION, (uint32_t[]){id, result}, 2,
                     parameters, count);
}

bool zspv_const_u32(struct zspv_builder *builder, uint32_t type, uint32_t id, uint32_t value)
{
    return zspv_emit_op(builder, ZSPV_OP_CONSTANT, (uint32_t[]){type, id, value}, 3);
}

bool zspv_const_f32(struct zspv_builder *builder, uint32_t type, uint32_t id, float value)
{
    float one = 1.0f;
    uint32_t bits;
    if (sizeof value != sizeof bits || FLT_RADIX != 2 || FLT_MANT_DIG != 24 || FLT_MAX_EXP != 128)
        return false;
    memcpy(&bits, &one, sizeof bits);
    if (bits != UINT32_C(0x3f800000))
        return false;
    memcpy(&bits, &value, sizeof bits);
    return zspv_const_u32(builder, type, id, bits);
}

bool zspv_var(struct zspv_builder *builder, uint32_t type, uint32_t id, uint32_t storage)
{
    return zspv_emit_op(builder, ZSPV_OP_VARIABLE, (uint32_t[]){type, id, storage}, 3);
}

bool zspv_fn_begin(struct zspv_builder *builder, uint32_t type, uint32_t id,
                   uint32_t control, uint32_t function_type)
{
    return zspv_emit_op(builder, ZSPV_OP_FUNCTION, (uint32_t[]){type, id, control, function_type}, 4);
}

bool zspv_fn_label(struct zspv_builder *builder, uint32_t id)
{
    return zspv_emit_op(builder, ZSPV_OP_LABEL, &id, 1);
}

bool zspv_fn_end(struct zspv_builder *builder)
{
    return zspv_emit_op(builder, ZSPV_OP_FUNCTION_END, NULL, 0);
}
