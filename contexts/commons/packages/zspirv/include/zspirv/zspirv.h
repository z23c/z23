/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZSPIRV_H
#define ZSPIRV_H

#include <stddef.h>
#include <stdint.h>

#define ZSPV_MAGIC 0x07230203u
#define ZSPV_VERSION_1_0 0x00010000u
#define ZSPV_VERSION_1_1 0x00010100u
#define ZSPV_VERSION_1_2 0x00010200u
#define ZSPV_VERSION_1_3 0x00010300u
#define ZSPV_VERSION_1_4 0x00010400u
#define ZSPV_VERSION_1_5 0x00010500u
#define ZSPV_VERSION_1_6 0x00010600u
#define ZSPV_VERSION ZSPV_VERSION_1_6
#define ZSPV_GENERATOR 0u
#define ZSPV_SCHEMA 0u
#define ZSPV_HEADER_WORDS 5u

enum zspv_opcode {
    ZSPV_OP_MEMORY_MODEL = 14, ZSPV_OP_ENTRY_POINT = 15,
    ZSPV_OP_EXECUTION_MODE = 16, ZSPV_OP_CAPABILITY = 17,
    ZSPV_OP_TYPE_VOID = 19, ZSPV_OP_TYPE_BOOL = 20, ZSPV_OP_TYPE_INT = 21,
    ZSPV_OP_TYPE_FLOAT = 22, ZSPV_OP_TYPE_VECTOR = 23, ZSPV_OP_TYPE_MATRIX = 24,
    ZSPV_OP_TYPE_ARRAY = 28, ZSPV_OP_TYPE_STRUCT = 30, ZSPV_OP_TYPE_POINTER = 32,
    ZSPV_OP_TYPE_FUNCTION = 33, ZSPV_OP_CONSTANT_TRUE = 41,
    ZSPV_OP_CONSTANT_FALSE = 42, ZSPV_OP_CONSTANT = 43,
    ZSPV_OP_CONSTANT_COMPOSITE = 44, ZSPV_OP_FUNCTION = 54,
    ZSPV_OP_FUNCTION_PARAMETER = 55, ZSPV_OP_FUNCTION_END = 56,
    ZSPV_OP_VARIABLE = 59, ZSPV_OP_LOAD = 61, ZSPV_OP_STORE = 62,
    ZSPV_OP_ACCESS_CHAIN = 65, ZSPV_OP_DECORATE = 71, ZSPV_OP_MEMBER_DECORATE = 72,
    ZSPV_OP_COMPOSITE_CONSTRUCT = 80, ZSPV_OP_COMPOSITE_EXTRACT = 81,
    ZSPV_OP_FADD = 129, ZSPV_OP_FSUB = 131, ZSPV_OP_FMUL = 133, ZSPV_OP_FDIV = 136,
    ZSPV_OP_VECTOR_TIMES_SCALAR = 142, ZSPV_OP_MATRIX_TIMES_VECTOR = 145,
    ZSPV_OP_DOT = 148, ZSPV_OP_LOOP_MERGE = 246, ZSPV_OP_SELECTION_MERGE = 247,
    ZSPV_OP_LABEL = 248, ZSPV_OP_BRANCH = 249, ZSPV_OP_BRANCH_CONDITIONAL = 250,
    ZSPV_OP_KILL = 252, ZSPV_OP_RETURN = 253, ZSPV_OP_RETURN_VALUE = 254,
    ZSPV_OP_UNREACHABLE = 255
};

enum zspv_execution_model {
    ZSPV_EXEC_VERTEX = 0, ZSPV_EXEC_FRAGMENT = 4, ZSPV_EXEC_GL_COMPUTE = 5
};

enum zspv_storage_class {
    ZSPV_STORAGE_UNIFORM_CONSTANT = 0, ZSPV_STORAGE_INPUT = 1,
    ZSPV_STORAGE_UNIFORM = 2, ZSPV_STORAGE_OUTPUT = 3,
    ZSPV_STORAGE_FUNCTION = 7, ZSPV_STORAGE_PUSH_CONSTANT = 9,
    ZSPV_STORAGE_STORAGE_BUFFER = 12
};

enum zspv_decoration {
    ZSPV_DEC_BLOCK = 2, ZSPV_DEC_ROW_MAJOR = 4, ZSPV_DEC_COL_MAJOR = 5,
    ZSPV_DEC_ARRAY_STRIDE = 6, ZSPV_DEC_MATRIX_STRIDE = 7, ZSPV_DEC_BUILT_IN = 11,
    ZSPV_DEC_LOCATION = 30, ZSPV_DEC_BINDING = 33, ZSPV_DEC_DESCRIPTOR_SET = 34,
    ZSPV_DEC_OFFSET = 35
};

enum {
    ZSPV_CAP_MATRIX = 0, ZSPV_CAP_SHADER = 1, ZSPV_ADDRESS_LOGICAL = 0,
    ZSPV_MEMORY_GLSL450 = 1, ZSPV_MODE_ORIGIN_UPPER_LEFT = 7,
    ZSPV_MODE_LOCAL_SIZE = 17, ZSPV_BUILT_IN_POSITION = 0
};

enum zspv_section {
    ZSPV_HEADER, ZSPV_ENTRY, ZSPV_DECORATIONS, ZSPV_TYPES_GLOBALS,
    ZSPV_FUNCTIONS, ZSPV_SECTION_COUNT
};

struct zspv_buffer { uint32_t *words; size_t capacity; };
struct zspv_builder {
    struct zspv_buffer buffers[ZSPV_SECTION_COUNT];
    size_t used[ZSPV_SECTION_COUNT];
    uint32_t version, last_id, max_result_id;
};

/* Buffers are disjoint, with capacities in words. Zero capacity permits NULL. */
bool zspv_builder_init(struct zspv_builder *builder, uint32_t version,
                       const struct zspv_buffer buffers[ZSPV_SECTION_COUNT]);
uint32_t zspv_alloc_id(struct zspv_builder *builder);

/* Operands and section buffers use native word values. Successful emitters
 * copy operands; rejected emitters leave the builder and its buffers intact. */
bool zspv_emit_op(struct zspv_builder *builder, enum zspv_opcode opcode,
                  const uint32_t *operands, size_t count);
bool zspv_emit_capability(struct zspv_builder *builder, uint32_t capability);
bool zspv_emit_memory_model(struct zspv_builder *builder, uint32_t addressing, uint32_t memory);
bool zspv_emit_entry_point(struct zspv_builder *builder, uint32_t model, uint32_t function,
                           const char *name, const uint32_t *interfaces, size_t count);
bool zspv_emit_exec_mode(struct zspv_builder *builder, uint32_t function, uint32_t mode,
                          const uint32_t *literals, size_t count);
bool zspv_emit_decorate(struct zspv_builder *builder, uint32_t target, uint32_t decoration,
                        const uint32_t *literals, size_t count);
bool zspv_emit_member_decorate(struct zspv_builder *builder, uint32_t target, uint32_t member,
                               uint32_t decoration, const uint32_t *literals, size_t count);
bool zspv_type_void(struct zspv_builder *builder, uint32_t id);
bool zspv_type_bool(struct zspv_builder *builder, uint32_t id);
bool zspv_type_int(struct zspv_builder *builder, uint32_t id, uint32_t width, bool is_signed);
bool zspv_type_float(struct zspv_builder *builder, uint32_t id, uint32_t width);
bool zspv_type_vec(struct zspv_builder *builder, uint32_t id, uint32_t component, uint32_t count);
bool zspv_type_mat(struct zspv_builder *builder, uint32_t id, uint32_t column, uint32_t count);
bool zspv_type_struct(struct zspv_builder *builder, uint32_t id,
                      const uint32_t *members, size_t count);
bool zspv_type_ptr(struct zspv_builder *builder, uint32_t id, uint32_t storage, uint32_t pointee);
bool zspv_type_fn(struct zspv_builder *builder, uint32_t id, uint32_t result,
                  const uint32_t *parameters, size_t count);
bool zspv_const_u32(struct zspv_builder *builder, uint32_t type, uint32_t id, uint32_t value);
bool zspv_const_f32(struct zspv_builder *builder, uint32_t type, uint32_t id, float value);
bool zspv_var(struct zspv_builder *builder, uint32_t type, uint32_t id, uint32_t storage);
bool zspv_fn_begin(struct zspv_builder *builder, uint32_t type, uint32_t id,
                   uint32_t control, uint32_t function_type);
bool zspv_fn_label(struct zspv_builder *builder, uint32_t id);
bool zspv_fn_end(struct zspv_builder *builder);

/* Finalized streams are little-endian bytes. All output ranges are disjoint
 * from the builder and its arena. A dependency error may modify out_words,
 * but leaves out_word_count unchanged. */
bool zspv_finalize(const struct zspv_builder *builder, uint32_t *out_words,
                   size_t capacity, size_t *out_word_count);

enum zspv_error {
    ZSPV_OK, ZSPV_ERR_ARGUMENT, ZSPV_ERR_ALIAS, ZSPV_ERR_HEADER,
    ZSPV_ERR_SCRATCH, ZSPV_ERR_WORD_COUNT, ZSPV_ERR_OPCODE, ZSPV_ERR_OPERAND,
    ZSPV_ERR_LAYOUT, ZSPV_ERR_ID_RANGE, ZSPV_ERR_DUPLICATE_ID, ZSPV_ERR_REFERENCE,
    ZSPV_ERR_FUNCTION, ZSPV_ERR_BLOCK, ZSPV_ERR_ENTRY_POINT, ZSPV_ERR_BRANCH
};

struct zspv_diag {
    bool ok;
    enum zspv_error error_code;
    size_t word_offset;
    uint32_t bad_id;
    size_t instruction_count, function_count, entry_count;
};

/* Supply at least header.bound bytes of disjoint scratch. */
struct zspv_diag zspv_validate(const uint32_t *words, size_t word_count,
                               uint8_t *id_table, size_t id_capacity);
/* Validates before rendering. len excludes NUL. On failure out and len
 * stay unchanged. Scratch may change after validation begins. */
bool zspv_disasm(const uint32_t *words, size_t word_count, uint8_t *id_table,
                 size_t id_capacity, char *out, size_t capacity, size_t *len);
uint64_t zspv_digest(const uint32_t *words, size_t word_count);

#endif
