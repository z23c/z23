/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#undef NDEBUG
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include "shaders.h"

/* Wire words have a little-endian representation even on a big-endian host. */
static uint32_t read_word(const uint32_t *word)
{
    const unsigned char *p = (const unsigned char *)word;
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

static void write_word(uint32_t *word, uint32_t value)
{
    unsigned char *p = (unsigned char *)word;
    for (unsigned i = 0; i < 4; ++i)
        p[i] = (unsigned char)(value >> (8 * i));
}

static size_t find_instruction(const struct shader_fixture *shader, enum zspv_opcode opcode)
{
    for (size_t off = ZSPV_HEADER_WORDS; off < shader->word_count;) {
        uint32_t first = read_word(shader->words + off);
        if ((uint16_t)first == (uint16_t)opcode)
            return off;
        assert(first >> 16);
        off += first >> 16;
    }
    assert(false);
    return 0;
}

struct corruption {
    size_t word;
    uint32_t value;
    enum zspv_error error;
};

static struct zspv_diag require_rejection(const uint32_t *words, size_t count,
                                          enum zspv_error error)
{
    uint8_t ids[FIXTURE_ID_CAP];
    struct zspv_diag diag = zspv_validate(words, count, ids, sizeof ids);
    if (diag.ok || diag.error_code != error)
        fprintf(stderr, "Error %d at word %zu, expected %d\n",
                (int)diag.error_code, diag.word_offset, (int)error);
    assert(!diag.ok && diag.error_code == error);
    return diag;
}

static void reject_corruption(const struct shader_fixture *shader, struct corruption corrupt)
{
    uint32_t words[FIXTURE_WORD_CAP];
    memcpy(words, shader->words, shader->word_count * sizeof *words);
    write_word(words + corrupt.word, corrupt.value);
    require_rejection(words, shader->word_count, corrupt.error);
}

static void test_corruptions(const struct shader_fixture *vertex)
{
    size_t cap = find_instruction(vertex, ZSPV_OP_CAPABILITY);
    size_t type_float = find_instruction(vertex, ZSPV_OP_TYPE_FLOAT);
    size_t access = find_instruction(vertex, ZSPV_OP_ACCESS_CHAIN);
    size_t entry = find_instruction(vertex, ZSPV_OP_ENTRY_POINT);
    const struct corruption cases[] = {
        {0, 0, ZSPV_ERR_HEADER},
        {1, 0x00010700u, ZSPV_ERR_HEADER},
        {3, 0, ZSPV_ERR_HEADER},
        {4, 1, ZSPV_ERR_HEADER},
        {cap, ZSPV_OP_CAPABILITY, ZSPV_ERR_WORD_COUNT},
        {cap, 0xffff0000u | ZSPV_OP_CAPABILITY, ZSPV_ERR_WORD_COUNT},
        {cap, 0x0002ffffu, ZSPV_ERR_OPCODE},
        {cap + 1, UINT32_MAX, ZSPV_ERR_OPERAND},
        {entry + 1, UINT32_MAX, ZSPV_ERR_OPERAND},
        {type_float + 1, V_BOUND, ZSPV_ERR_ID_RANGE},
        {type_float + 1, V_VOID, ZSPV_ERR_DUPLICATE_ID},
        {access + 3, 0, ZSPV_ERR_ID_RANGE},
        {entry + 4, 0x00000100u, ZSPV_ERR_OPERAND},
        {entry + 2, V_VOID, ZSPV_ERR_ENTRY_POINT}
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; ++i)
        reject_corruption(vertex, cases[i]);
}

static void test_structural_corruptions(const struct shader_fixture *vertex)
{
    uint32_t words[FIXTURE_WORD_CAP];
    size_t count = vertex->word_count;
    size_t ret = find_instruction(vertex, ZSPV_OP_RETURN);
    size_t end = find_instruction(vertex, ZSPV_OP_FUNCTION_END);
    assert(ret + 1 == end && end + 1 == count && count + 2 <= FIXTURE_WORD_CAP);

    memcpy(words, vertex->words, count * sizeof *words);
    assert(require_rejection(words, end, ZSPV_ERR_FUNCTION).word_offset == end);

    write_word(words + count, 0x00020000u | ZSPV_OP_CAPABILITY);
    write_word(words + count + 1, ZSPV_CAP_SHADER);
    assert(require_rejection(words, count + 2, ZSPV_ERR_LAYOUT).word_offset == count);

    words[ret] = words[end];
    assert(require_rejection(words, count - 1, ZSPV_ERR_BLOCK).word_offset == ret);

    words[end + 1] = words[end];
    write_word(words + ret, 0x00020000u | ZSPV_OP_BRANCH);
    write_word(words + end, V_VOID);
    struct zspv_diag branch = require_rejection(words, count + 1, ZSPV_ERR_BRANCH);
    assert(branch.word_offset == ret && branch.bad_id == V_VOID);
}

enum cfg_id {
    CFG_VOID = 1, CFG_BOOL, CFG_SIGNATURE, CFG_TRUE, CFG_ENTRY, CFG_FIRST,
    CFG_THEN, CFG_JOIN, CFG_HELPER, CFG_HELPER_BLOCK, CFG_BOUND
};

static void emit_cfg_functions(struct zspv_builder *builder)
{
    uint32_t selection[] = {CFG_JOIN, 0};
    uint32_t conditional[] = {CFG_TRUE, CFG_THEN, CFG_JOIN};
    uint32_t join = CFG_JOIN;
    assert(zspv_fn_begin(builder, CFG_VOID, CFG_ENTRY, 0, CFG_SIGNATURE));
    assert(zspv_fn_label(builder, CFG_FIRST));
    assert(zspv_emit_op(builder, ZSPV_OP_SELECTION_MERGE, selection, 2));
    assert(zspv_emit_op(builder, ZSPV_OP_BRANCH_CONDITIONAL, conditional, 3));
    assert(zspv_fn_label(builder, CFG_THEN));
    assert(zspv_emit_op(builder, ZSPV_OP_BRANCH, &join, 1));
    assert(zspv_fn_label(builder, CFG_JOIN));
    assert(zspv_emit_op(builder, ZSPV_OP_RETURN, NULL, 0) && zspv_fn_end(builder));
    assert(zspv_fn_begin(builder, CFG_VOID, CFG_HELPER, 0, CFG_SIGNATURE));
    assert(zspv_fn_label(builder, CFG_HELPER_BLOCK));
    assert(zspv_emit_op(builder, ZSPV_OP_RETURN, NULL, 0) && zspv_fn_end(builder));
}

static void test_cfg(void)
{
    struct fixture_builder fixture = {0};
    struct shader_fixture shader = {0};
    assert(fixture_begin(&fixture, CFG_BOUND));
    struct zspv_builder *builder = &fixture.builder;
    uint32_t local_size[] = {1, 1, 1};
    uint32_t condition[] = {CFG_BOOL, CFG_TRUE};
    assert(zspv_emit_exec_mode(builder, CFG_ENTRY, ZSPV_MODE_LOCAL_SIZE, local_size, 3));
    assert(zspv_emit_entry_point(builder, ZSPV_EXEC_GL_COMPUTE, CFG_ENTRY, "main", NULL, 0));
    assert(zspv_emit_memory_model(builder, ZSPV_ADDRESS_LOGICAL, ZSPV_MEMORY_GLSL450));
    assert(zspv_emit_capability(builder, ZSPV_CAP_SHADER));
    assert(zspv_type_void(builder, CFG_VOID) && zspv_type_bool(builder, CFG_BOOL));
    assert(zspv_type_fn(builder, CFG_SIGNATURE, CFG_VOID, NULL, 0));
    assert(zspv_emit_op(builder, ZSPV_OP_CONSTANT_TRUE, condition, 2));
    emit_cfg_functions(builder);
    assert(zspv_finalize(builder, shader.words, FIXTURE_WORD_CAP, &shader.word_count));
    assert(fixture_read(&shader));
    size_t branch = find_instruction(&shader, ZSPV_OP_BRANCH_CONDITIONAL);
    reject_corruption(&shader, (struct corruption){branch + 3, CFG_THEN, ZSPV_ERR_OPERAND});
    reject_corruption(&shader, (struct corruption){branch + 3, CFG_HELPER_BLOCK, ZSPV_ERR_BRANCH});
    size_t mode = find_instruction(&shader, ZSPV_OP_EXECUTION_MODE);
    reject_corruption(&shader, (struct corruption){mode + 1, CFG_HELPER, ZSPV_ERR_ENTRY_POINT});
}

static void test_diagnostics(const struct shader_fixture *vertex)
{
    uint8_t ids[FIXTURE_ID_CAP];
    uint32_t words[FIXTURE_WORD_CAP];
    memcpy(words, vertex->words, vertex->word_count * sizeof *words);
    size_t type_float = find_instruction(vertex, ZSPV_OP_TYPE_FLOAT);
    write_word(words + type_float + 1, V_VOID);
    struct zspv_diag dup = zspv_validate(words, vertex->word_count, ids, sizeof ids);
    assert(!dup.ok && dup.error_code == ZSPV_ERR_DUPLICATE_ID);
    assert(dup.word_offset == type_float && dup.bad_id == V_VOID);

    struct zspv_diag scratch =
        zspv_validate(vertex->words, vertex->word_count, ids, V_BOUND - 1);
    assert(!scratch.ok && scratch.error_code == ZSPV_ERR_SCRATCH);

    struct zspv_diag valid = zspv_validate(vertex->words, vertex->word_count, ids, sizeof ids);
    assert(valid.ok && valid.error_code == ZSPV_OK);
    assert(valid.function_count == 1 && valid.entry_count == 1 && valid.instruction_count > 25);
}

static void test_builder_alias(void)
{
    struct fixture_builder fixture = {0};
    assert(fixture_begin(&fixture, 2));
    assert(zspv_emit_capability(&fixture.builder, ZSPV_CAP_SHADER));
    uint32_t *overlap = fixture.words[ZSPV_HEADER] + fixture.builder.used[ZSPV_HEADER] + 1;
    *overlap = ZSPV_CAP_SHADER;

    unsigned char before[sizeof fixture];
    memcpy(before, &fixture, sizeof fixture);
    struct zspv_buffer buffers[ZSPV_SECTION_COUNT];
    memcpy(buffers, fixture.builder.buffers, sizeof buffers);

    buffers[ZSPV_ENTRY].words = fixture.words[ZSPV_HEADER] + 1;
    --buffers[ZSPV_ENTRY].capacity;
    assert(!zspv_builder_init(&fixture.builder, ZSPV_VERSION_1_6, buffers));
    assert(memcmp(before, &fixture, sizeof fixture) == 0);

    assert(!zspv_emit_op(&fixture.builder, ZSPV_OP_CAPABILITY, overlap, 1));
    assert(memcmp(before, &fixture, sizeof fixture) == 0);
}

static void test_finalize_alias(void)
{
    struct fixture_builder fixture = {0};
    assert(fixture_begin(&fixture, V_BOUND));
    assert(fixture_vertex_preamble(&fixture.builder));
    assert(fixture_vertex_types(&fixture.builder));
    assert(fixture_vertex_main(&fixture.builder));
    unsigned char before[sizeof fixture];
    memcpy(before, &fixture, sizeof fixture);

    size_t word_count = 123;
    assert(!zspv_finalize(&fixture.builder, fixture.words[ZSPV_ENTRY] + 1,
                         FIXTURE_SECTION_CAP - 1, &word_count));
    assert(word_count == 123 && memcmp(before, &fixture, sizeof fixture) == 0);
}

static void test_read_alias(const struct shader_fixture *vertex)
{
    uint32_t words[FIXTURE_TEXT_CAP / sizeof(uint32_t)] = {0};
    memcpy(words, vertex->words, sizeof vertex->words);
    unsigned char original[sizeof words];
    memcpy(original, words, sizeof words);
    struct zspv_diag alias =
        zspv_validate(words, vertex->word_count, (uint8_t *)(words + 1), FIXTURE_ID_CAP);
    assert(!alias.ok && alias.error_code == ZSPV_ERR_ALIAS);
    assert(memcmp(words, original, sizeof words) == 0);

    uint8_t ids[FIXTURE_ID_CAP];
    memset(ids, 0xab, sizeof ids);
    uint8_t before[sizeof ids];
    memcpy(before, ids, sizeof ids);
    size_t length = 19;
    assert(!zspv_disasm(words, vertex->word_count, ids, sizeof ids,
                       (char *)(words + 1), sizeof words - sizeof *words, &length));
    assert(length == 19 && memcmp(words, original, sizeof words) == 0);
    assert(memcmp(ids, before, sizeof ids) == 0);
}

static void test_disasm_unchanged(const struct shader_fixture *shader)
{
    char out[FIXTURE_TEXT_CAP], before[FIXTURE_TEXT_CAP];
    memset(out, '!', sizeof out);
    memcpy(before, out, sizeof out);
    uint8_t ids[FIXTURE_ID_CAP];
    size_t length = 31;
    assert(!zspv_disasm(shader->words, shader->word_count, ids, sizeof ids,
                       out, shader->text_length, &length));
    assert(length == 31 && memcmp(out, before, sizeof out) == 0);

    uint32_t words[FIXTURE_WORD_CAP];
    memcpy(words, shader->words, shader->word_count * sizeof *words);
    write_word(words, 0);
    assert(!zspv_disasm(words, shader->word_count, ids, sizeof ids, out, sizeof out, &length));
    assert(length == 31 && memcmp(out, before, sizeof out) == 0);
}

static void test_shader_text(const struct shader_fixture *vertex,
                             const struct shader_fixture *fragment)
{
    assert(vertex->text_length == strlen(vertex->text));
    assert(fragment->text_length == strlen(fragment->text));
    assert(strstr(vertex->text, "OpEntryPoint"));
    assert(strstr(vertex->text, "OpMemberDecorate"));
    assert(strstr(vertex->text, "OpMatrixTimesVector"));
    assert(strstr(fragment->text, "OpExecutionMode"));
    assert(strstr(fragment->text, "OpConstantComposite"));
    assert(strstr(fragment->text, "OpFAdd"));
}

static void test_wire_digest(const struct shader_fixture *shader)
{
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    assert(zcontract_digest_update(&digest, shader->words,
                                   shader->word_count * sizeof *shader->words) == ZCONTRACT_OK);
    assert(zspv_digest(shader->words, shader->word_count) == zcontract_digest_finish(&digest));
}

static void test_versions_and_bound(void)
{
    const uint32_t versions[] = {
        ZSPV_VERSION_1_0, ZSPV_VERSION_1_1, ZSPV_VERSION_1_2, ZSPV_VERSION_1_3,
        ZSPV_VERSION_1_4, ZSPV_VERSION_1_5, ZSPV_VERSION_1_6
    };
    struct fixture_builder fixture = {0};
    struct zspv_buffer buffers[ZSPV_SECTION_COUNT];
    for (size_t i = 0; i < ZSPV_SECTION_COUNT; ++i)
        buffers[i] = (struct zspv_buffer){fixture.words[i], FIXTURE_SECTION_CAP};

    for (size_t i = 0; i < sizeof versions / sizeof versions[0]; ++i) {
        struct shader_fixture shader = {0};
        assert(zspv_builder_init(&fixture.builder, versions[i], buffers));
        for (uint32_t id = 1; id < F_BOUND; ++id)
            assert(zspv_alloc_id(&fixture.builder) == id);
        assert(fixture_fragment_preamble(&fixture.builder));
        assert(fixture_fragment_types(&fixture.builder));
        assert(fixture_fragment_main(&fixture.builder));
        assert(zspv_alloc_id(&fixture.builder) == F_BOUND);
        assert(zspv_finalize(&fixture.builder, shader.words, FIXTURE_WORD_CAP, &shader.word_count));
        assert(read_word(shader.words + 1) == versions[i]);
        assert(read_word(shader.words + 3) == F_BOUND);
        assert(fixture_read(&shader));
    }
}

int main(void)
{
    struct shader_fixture vertex = {0}, fragment = {0};
    assert(fixture_vertex(&vertex) && fixture_fragment(&fragment));
    assert(read_word(vertex.words + 1) == ZSPV_VERSION_1_6);
    assert(read_word(fragment.words + 1) == ZSPV_VERSION_1_6);
    assert(fixture_read(&vertex) && fixture_read(&fragment));
    assert(find_instruction(&vertex, ZSPV_OP_TYPE_FLOAT) <
           find_instruction(&vertex, ZSPV_OP_TYPE_VECTOR));
    test_shader_text(&vertex, &fragment);
    test_corruptions(&vertex);
    test_structural_corruptions(&vertex);
    test_cfg();
    test_diagnostics(&vertex);
    test_builder_alias();
    test_finalize_alias();
    test_read_alias(&vertex);
    test_disasm_unchanged(&fragment);
    test_wire_digest(&vertex);
    test_wire_digest(&fragment);
    test_versions_and_bound();

    uint64_t digest = fixture_digest(&vertex, &fragment);
    assert(printf("%016" PRIx64 "\n", digest) > 0);
    assert(fflush(stdout) == 0);
    assert(digest == UINT64_C(0xe60d4f314059273f));
    return 0;
}
