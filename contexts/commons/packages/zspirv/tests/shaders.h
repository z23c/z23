/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZSPIRV_TEST_SHADERS_H
#define ZSPIRV_TEST_SHADERS_H

#include "zcontract/zcontract.h"
#include "zspirv/zspirv.h"

enum {
    FIXTURE_WORD_CAP = 256, FIXTURE_ID_CAP = 64, FIXTURE_TEXT_CAP = 8192,
    FIXTURE_SECTION_CAP = FIXTURE_WORD_CAP
};

struct shader_fixture {
    uint32_t words[FIXTURE_WORD_CAP];
    size_t word_count;
    char text[FIXTURE_TEXT_CAP];
    size_t text_length;
};

struct fixture_builder {
    struct zspv_builder builder;
    uint32_t words[ZSPV_SECTION_COUNT][FIXTURE_SECTION_CAP];
};

static bool fixture_begin(struct fixture_builder *fixture, uint32_t bound)
{
    struct zspv_buffer sections[ZSPV_SECTION_COUNT];
    for (size_t i = 0; i < ZSPV_SECTION_COUNT; ++i)
        sections[i] = (struct zspv_buffer){fixture->words[i], FIXTURE_SECTION_CAP};
    if (!zspv_builder_init(&fixture->builder, ZSPV_VERSION_1_6, sections))
        return false;
    for (uint32_t id = 1; id < bound; ++id) {
        if (zspv_alloc_id(&fixture->builder) != id)
            return false;
    }
    return true;
}

#define FIX_EMIT(opcode, ...) \
    zspv_emit_op(builder, ZSPV_OP_##opcode, (const uint32_t[]){__VA_ARGS__}, \
                 sizeof((const uint32_t[]){__VA_ARGS__}) / sizeof(uint32_t))

/* IDs follow declaration order, then the function and its local results. */
enum fixture_vertex_id {
    V_VOID = 1, V_FLOAT, V_VEC4, V_MAT4, V_UINT, V_PUSH_BLOCK,
    V_IN_PTR, V_OUT_PTR, V_PUSH_PTR, V_MAT_PTR, V_FN, V_ZERO,
    V_IN, V_OUT, V_PUSH, V_MAIN, V_LABEL, V_MVP_PTR, V_MVP,
    V_POSITION, V_TRANSFORMED, V_BOUND
};

static bool fixture_vertex_preamble(struct zspv_builder *builder)
{
    const uint32_t interfaces[] = {V_IN, V_OUT, V_PUSH};
    const uint32_t zero = 0, stride = 16, position = ZSPV_BUILT_IN_POSITION;
    return zspv_emit_capability(builder, ZSPV_CAP_SHADER) &&
           zspv_emit_memory_model(builder, ZSPV_ADDRESS_LOGICAL, ZSPV_MEMORY_GLSL450) &&
           zspv_emit_entry_point(builder, ZSPV_EXEC_VERTEX, V_MAIN, "main", interfaces, 3) &&
           zspv_emit_decorate(builder, V_IN, ZSPV_DEC_LOCATION, &zero, 1) &&
           zspv_emit_decorate(builder, V_OUT, ZSPV_DEC_BUILT_IN, &position, 1) &&
           zspv_emit_decorate(builder, V_PUSH_BLOCK, ZSPV_DEC_BLOCK, nullptr, 0) &&
           zspv_emit_member_decorate(builder, V_PUSH_BLOCK, 0, ZSPV_DEC_COL_MAJOR, nullptr, 0) &&
           zspv_emit_member_decorate(builder, V_PUSH_BLOCK, 0, ZSPV_DEC_MATRIX_STRIDE, &stride, 1) &&
           zspv_emit_member_decorate(builder, V_PUSH_BLOCK, 0, ZSPV_DEC_OFFSET, &zero, 1);
}

static bool fixture_vertex_types(struct zspv_builder *builder)
{
    const uint32_t member = V_MAT4;
    /* Emit the vector before its scalar so finalization must order the dependency. */
    return zspv_type_void(builder, V_VOID) &&
           zspv_type_vec(builder, V_VEC4, V_FLOAT, 4) &&
           zspv_type_float(builder, V_FLOAT, 32) &&
           zspv_type_mat(builder, V_MAT4, V_VEC4, 4) &&
           zspv_type_int(builder, V_UINT, 32, false) &&
           zspv_type_struct(builder, V_PUSH_BLOCK, &member, 1) &&
           zspv_type_ptr(builder, V_IN_PTR, ZSPV_STORAGE_INPUT, V_VEC4) &&
           zspv_type_ptr(builder, V_OUT_PTR, ZSPV_STORAGE_OUTPUT, V_VEC4) &&
           zspv_type_ptr(builder, V_PUSH_PTR, ZSPV_STORAGE_PUSH_CONSTANT, V_PUSH_BLOCK) &&
           zspv_type_ptr(builder, V_MAT_PTR, ZSPV_STORAGE_PUSH_CONSTANT, V_MAT4) &&
           zspv_type_fn(builder, V_FN, V_VOID, nullptr, 0) &&
           zspv_const_u32(builder, V_UINT, V_ZERO, 0);
}

static bool fixture_vertex_main(struct zspv_builder *builder)
{
    return zspv_var(builder, V_IN_PTR, V_IN, ZSPV_STORAGE_INPUT) &&
           zspv_var(builder, V_OUT_PTR, V_OUT, ZSPV_STORAGE_OUTPUT) &&
           zspv_var(builder, V_PUSH_PTR, V_PUSH, ZSPV_STORAGE_PUSH_CONSTANT) &&
           zspv_fn_begin(builder, V_VOID, V_MAIN, 0, V_FN) &&
           zspv_fn_label(builder, V_LABEL) &&
           FIX_EMIT(ACCESS_CHAIN, V_MAT_PTR, V_MVP_PTR, V_PUSH, V_ZERO) &&
           FIX_EMIT(LOAD, V_MAT4, V_MVP, V_MVP_PTR) &&
           FIX_EMIT(LOAD, V_VEC4, V_POSITION, V_IN) &&
           FIX_EMIT(MATRIX_TIMES_VECTOR, V_VEC4, V_TRANSFORMED, V_MVP, V_POSITION) &&
           FIX_EMIT(STORE, V_OUT, V_TRANSFORMED) &&
           zspv_emit_op(builder, ZSPV_OP_RETURN, nullptr, 0) &&
           zspv_fn_end(builder);
}

static bool fixture_vertex(struct shader_fixture *shader)
{
    struct fixture_builder fixture = {0};
    return fixture_begin(&fixture, V_BOUND) &&
           fixture_vertex_preamble(&fixture.builder) &&
           fixture_vertex_types(&fixture.builder) &&
           fixture_vertex_main(&fixture.builder) &&
           zspv_finalize(&fixture.builder, shader->words, FIXTURE_WORD_CAP, &shader->word_count);
}

enum fixture_fragment_id {
    F_VOID = 1, F_FLOAT, F_VEC4, F_IN_PTR, F_OUT_PTR, F_FN, F_TINT_R,
    F_TINT_G, F_TINT_B, F_TINT_A, F_TINT, F_IN, F_OUT, F_MAIN,
    F_LABEL, F_COLOR, F_SHADED, F_BOUND
};

static bool fixture_fragment_preamble(struct zspv_builder *builder)
{
    const uint32_t interfaces[] = {F_IN, F_OUT};
    const uint32_t location = 0;
    return zspv_emit_capability(builder, ZSPV_CAP_SHADER) &&
           zspv_emit_memory_model(builder, ZSPV_ADDRESS_LOGICAL, ZSPV_MEMORY_GLSL450) &&
           zspv_emit_entry_point(builder, ZSPV_EXEC_FRAGMENT, F_MAIN, "main", interfaces, 2) &&
           zspv_emit_exec_mode(builder, F_MAIN, ZSPV_MODE_ORIGIN_UPPER_LEFT, nullptr, 0) &&
           zspv_emit_decorate(builder, F_IN, ZSPV_DEC_LOCATION, &location, 1) &&
           zspv_emit_decorate(builder, F_OUT, ZSPV_DEC_LOCATION, &location, 1);
}

static bool fixture_fragment_types(struct zspv_builder *builder)
{
    return zspv_type_void(builder, F_VOID) &&
           zspv_type_float(builder, F_FLOAT, 32) &&
           zspv_type_vec(builder, F_VEC4, F_FLOAT, 4) &&
           zspv_type_ptr(builder, F_IN_PTR, ZSPV_STORAGE_INPUT, F_VEC4) &&
           zspv_type_ptr(builder, F_OUT_PTR, ZSPV_STORAGE_OUTPUT, F_VEC4) &&
           zspv_type_fn(builder, F_FN, F_VOID, nullptr, 0) &&
           zspv_const_f32(builder, F_FLOAT, F_TINT_R, 0.125f) &&
           zspv_const_f32(builder, F_FLOAT, F_TINT_G, 0.25f) &&
           zspv_const_f32(builder, F_FLOAT, F_TINT_B, 0.5f) &&
           zspv_const_f32(builder, F_FLOAT, F_TINT_A, 0.0f) &&
           FIX_EMIT(CONSTANT_COMPOSITE, F_VEC4, F_TINT, F_TINT_R, F_TINT_G, F_TINT_B, F_TINT_A);
}

static bool fixture_fragment_main(struct zspv_builder *builder)
{
    return zspv_var(builder, F_IN_PTR, F_IN, ZSPV_STORAGE_INPUT) &&
           zspv_var(builder, F_OUT_PTR, F_OUT, ZSPV_STORAGE_OUTPUT) &&
           zspv_fn_begin(builder, F_VOID, F_MAIN, 0, F_FN) &&
           zspv_fn_label(builder, F_LABEL) &&
           FIX_EMIT(LOAD, F_VEC4, F_COLOR, F_IN) &&
           FIX_EMIT(FADD, F_VEC4, F_SHADED, F_COLOR, F_TINT) &&
           FIX_EMIT(STORE, F_OUT, F_SHADED) &&
           zspv_emit_op(builder, ZSPV_OP_RETURN, nullptr, 0) &&
           zspv_fn_end(builder);
}

static bool fixture_fragment(struct shader_fixture *shader)
{
    struct fixture_builder fixture = {0};
    return fixture_begin(&fixture, F_BOUND) &&
           fixture_fragment_preamble(&fixture.builder) &&
           fixture_fragment_types(&fixture.builder) &&
           fixture_fragment_main(&fixture.builder) &&
           zspv_finalize(&fixture.builder, shader->words, FIXTURE_WORD_CAP, &shader->word_count);
}

#undef FIX_EMIT

static bool fixture_read(struct shader_fixture *shader)
{
    uint8_t ids[FIXTURE_ID_CAP];
    return zspv_validate(shader->words, shader->word_count, ids, sizeof ids).ok &&
           zspv_disasm(shader->words, shader->word_count, ids, sizeof ids,
                       shader->text, sizeof shader->text, &shader->text_length);
}

static uint64_t fixture_digest(const struct shader_fixture *vertex,
                               const struct shader_fixture *fragment)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    if (zcontract_digest_update(&digest, vertex->words,
                                vertex->word_count * sizeof(uint32_t)) != ZCONTRACT_OK ||
        zcontract_digest_update(&digest, fragment->words,
                                fragment->word_count * sizeof(uint32_t)) != ZCONTRACT_OK ||
        zcontract_digest_update(&digest, vertex->text, vertex->text_length) != ZCONTRACT_OK ||
        zcontract_digest_update(&digest, fragment->text, fragment->text_length) != ZCONTRACT_OK)
        return 0;
    return zcontract_digest_finish(&digest);
}

#endif
