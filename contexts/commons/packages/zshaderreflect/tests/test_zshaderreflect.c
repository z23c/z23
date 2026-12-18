/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#include "zshaderreflect/zshaderreflect.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition); \
        exit(EXIT_FAILURE); \
    } \
} while (0)

enum { FIXTURE_CAPACITY = 4096, SCRATCH_COUNT = 128 };

static uint32_t get_word(const unsigned char *bytes, size_t index)
{
    const unsigned char *word = bytes + 4 * index;
    return (uint32_t)word[0] | (uint32_t)word[1] << 8
        | (uint32_t)word[2] << 16 | (uint32_t)word[3] << 24;
}

static void set_word(unsigned char *bytes, size_t index, uint32_t value)
{
    unsigned char *word = bytes + 4 * index;
    for (size_t i = 0; i < 4; ++i)
        word[i] = (unsigned char)(value >> (8 * i));
}

static size_t find_instruction(const unsigned char *bytes, size_t length, uint32_t opcode)
{
    for (size_t i = 5; i < length / 4;) {
        uint32_t word = get_word(bytes, i);
        size_t count = word >> 16;
        CHECK(count > 0 && count <= length / 4 - i);
        if ((word & UINT32_C(0xffff)) == opcode)
            return i;
        i += count;
    }
    CHECK(false);
    return 0;
}

typedef struct {
    unsigned char bytes[FIXTURE_CAPACITY];
    zsr_binding bindings[4];
    zsr_io inputs[4], outputs[4];
    zsr_spec specs[4];
    zsr_stage stage;
    size_t length;
} fixture;

static void prepare(fixture *f, zsr_stage_flag flag)
{
    f->length = zsr_fixture(flag, NULL, 0);
    CHECK(f->length > 0 && f->length <= sizeof(f->bytes));
    CHECK(zsr_fixture(flag, f->bytes, sizeof(f->bytes)) == f->length);
    f->stage = (zsr_stage){
        .bindings = f->bindings, .binding_capacity = 4,
        .inputs = f->inputs, .input_capacity = 4,
        .outputs = f->outputs, .output_capacity = 4,
        .specs = f->specs, .spec_capacity = 4,
    };
}

static zsr_status reflect(fixture *f, size_t length, const char *entry, size_t capacity)
{
    zsr_id scratch[SCRATCH_COUNT];
    return zsr_reflect(f->bytes, length, entry, scratch, capacity, &f->stage);
}

static void load(fixture *f, zsr_stage_flag flag)
{
    prepare(f, flag);
    CHECK(reflect(f, f->length, NULL, SCRATCH_COUNT) == ZSR_OK);
    CHECK(f->stage.stage == flag);
    CHECK(strcmp(f->stage.entry_point, "main") == 0);
    CHECK(f->stage.binding_count == 1);
    CHECK(f->bindings[0].set == 0 && f->bindings[0].binding == 0);
    CHECK(f->bindings[0].descriptor_type == ZSR_UNIFORM_BUFFER);
    CHECK(f->bindings[0].array_count == 1 && f->bindings[0].stage_flags == flag);
    CHECK(f->stage.push_constant_size == 16 && f->stage.push_constant_stage_flags == flag);
}

static void check_vec4(zsr_io io)
{
    CHECK(io.location == 0 && io.component == 0 && io.index == 0);
    CHECK(io.type.scalar == ZSR_FLOAT && io.type.width == 32);
    CHECK(io.type.components == 4 && io.type.columns == 1);
}

static void test_fixture_capacity(void)
{
    unsigned char bytes[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    const unsigned char sentinel[] = {1, 2, 3, 4, 5, 6, 7, 8};
    size_t needed = zsr_fixture(ZSR_VERTEX, NULL, 0);
    CHECK(needed > sizeof(bytes));
    CHECK(zsr_fixture(ZSR_VERTEX, bytes, sizeof(bytes)) == needed);
    CHECK(memcmp(bytes, sentinel, sizeof(bytes)) == 0);
}

static void test_reflected_fixtures(void)
{
    fixture vertex, fragment, compute;
    load(&vertex, ZSR_VERTEX);
    load(&fragment, ZSR_FRAGMENT);
    load(&compute, ZSR_COMPUTE);
    CHECK(vertex.stage.input_count == 1 && vertex.stage.output_count == 1);
    CHECK(fragment.stage.input_count == 1 && fragment.stage.output_count == 1);
    check_vec4(vertex.inputs[0]);
    check_vec4(vertex.outputs[0]);
    check_vec4(fragment.inputs[0]);
    check_vec4(fragment.outputs[0]);
    CHECK(compute.stage.local_size[0] == 8);
    CHECK(compute.stage.local_size[1] == 8);
    CHECK(compute.stage.local_size[2] == 1);
    CHECK(compute.stage.spec_count == 1);
    CHECK(compute.specs[0].spec_id == 7 && compute.specs[0].default_value_bits == 42);
    CHECK(compute.specs[0].type.scalar == ZSR_UINT && compute.specs[0].type.width == 32);
    CHECK(reflect(&compute, compute.length, "main", SCRATCH_COUNT) == ZSR_OK);
}

static void reject(fixture *f, size_t length, zsr_status expected)
{
    CHECK(reflect(f, length, NULL, SCRATCH_COUNT) == expected);
    CHECK(f->stage.binding_count == 0 && f->stage.spec_count == 0);
    CHECK(f->stage.input_count == 0 && f->stage.output_count == 0);
    CHECK(f->stage.entry_point == NULL && f->stage.push_constant_size == 0);
}

static void test_bad_header(void)
{
    fixture f;
    load(&f, ZSR_VERTEX);
    reject(&f, 16, ZSR_INVALID_SPIRV);
    reject(&f, f.length - 1, ZSR_INVALID_SPIRV);
    CHECK(reflect(&f, f.length, "missing", SCRATCH_COUNT) == ZSR_ENTRY_NOT_FOUND);
    CHECK(reflect(&f, f.length, NULL, 1) == ZSR_CAPACITY);
    f.stage.binding_capacity = 0;
    CHECK(reflect(&f, f.length, NULL, SCRATCH_COUNT) == ZSR_CAPACITY);
    set_word(f.bytes, 0, 0);
    reject(&f, f.length, ZSR_INVALID_SPIRV);
}

static void test_bad_instructions(void)
{
    enum { OP_ENTRY_POINT = 15, OP_TYPE_FLOAT = 22 };
    fixture f;
    load(&f, ZSR_VERTEX);
    size_t entry = find_instruction(f.bytes, f.length, OP_ENTRY_POINT);
    size_t float_type = find_instruction(f.bytes, f.length, OP_TYPE_FLOAT);
    uint32_t instruction = get_word(f.bytes, entry);
    set_word(f.bytes, entry, OP_ENTRY_POINT);
    reject(&f, f.length, ZSR_INVALID_SPIRV);
    set_word(f.bytes, entry, UINT32_C(0xffff0000) | OP_ENTRY_POINT);
    reject(&f, f.length, ZSR_INVALID_SPIRV);
    set_word(f.bytes, entry, instruction);

    uint32_t first_name_word = get_word(f.bytes, entry + 3);
    set_word(f.bytes, entry + 3, (first_name_word & UINT32_C(0xffffff00)) | UINT32_C(0xff));
    reject(&f, f.length, ZSR_INVALID_SPIRV);
    set_word(f.bytes, entry + 3, first_name_word);

    set_word(f.bytes, float_type + 1, get_word(f.bytes, 3));
    reject(&f, f.length, ZSR_INVALID_SPIRV);
}

static void test_decoration_form(void)
{
    fixture f;
    load(&f, ZSR_VERTEX);
    size_t at = find_instruction(f.bytes, f.length, 71);
    while (get_word(f.bytes, at + 2) != 33) at += get_word(f.bytes, at) >> 16;
    set_word(f.bytes, at, (4u << 16) | 332);
    reject(&f, f.length, ZSR_INVALID_SPIRV);
    set_word(f.bytes, at, (4u << 16) | 5632);
    reject(&f, f.length, ZSR_INVALID_SPIRV);
}

static void test_merges(void)
{
    fixture vertex, fragment;
    load(&vertex, ZSR_VERTEX);
    load(&fragment, ZSR_FRAGMENT);
    zsr_stage stages[] = {vertex.stage, fragment.stage};
    zsr_stage reverse[] = {fragment.stage, vertex.stage};
    zsr_binding bindings[4], reverse_bindings[4];
    zsr_pipeline_layout layout = {.bindings = bindings, .binding_capacity = 4};
    zsr_pipeline_layout reversed = {.bindings = reverse_bindings, .binding_capacity = 4};
    const uint32_t flags = ZSR_VERTEX | ZSR_FRAGMENT;
    CHECK(zsr_merge(stages, 2, &layout) == ZSR_OK);
    CHECK(layout.stage_flags == flags && layout.push_constant_stage_flags == flags);
    CHECK(layout.push_constant_size == 16 && layout.binding_count == 1);
    CHECK(bindings[0].stage_flags == flags && bindings[0].descriptor_type == ZSR_UNIFORM_BUFFER);
    CHECK(zsr_merge(reverse, 2, &reversed) == ZSR_OK);
    CHECK(reversed.hash == layout.hash && reversed.binding_count == layout.binding_count);
    CHECK(reverse_bindings[0].stage_flags == flags);

    fragment.bindings[0].binding = 1;
    CHECK(zsr_merge(stages, 2, &layout) == ZSR_OK);
    CHECK(zsr_merge(reverse, 2, &reversed) == ZSR_OK);
    CHECK(reversed.hash == layout.hash && layout.binding_count == 2);
    CHECK(bindings[0].binding == 0 && bindings[1].binding == 1);
    CHECK(reverse_bindings[0].binding == 0 && reverse_bindings[1].binding == 1);
    layout.binding_capacity = 1;
    CHECK(zsr_merge(stages, 2, &layout) == ZSR_CAPACITY);
    CHECK(layout.binding_count == 0 && layout.stage_flags == 0);
}

static void test_merge_conflicts(void)
{
    fixture vertex, fragment;
    load(&vertex, ZSR_VERTEX);
    load(&fragment, ZSR_FRAGMENT);
    zsr_stage stages[] = {vertex.stage, fragment.stage};
    zsr_binding bindings[4];
    zsr_pipeline_layout layout = {.bindings = bindings, .binding_capacity = 4};
    fragment.bindings[0].descriptor_type = ZSR_STORAGE_BUFFER;
    CHECK(zsr_merge(stages, 2, &layout) == ZSR_BINDING_CONFLICT);
    fragment.bindings[0].descriptor_type = ZSR_UNIFORM_BUFFER;
    fragment.bindings[0].array_count = 2;
    CHECK(zsr_merge(stages, 2, &layout) == ZSR_BINDING_CONFLICT);
    fragment.bindings[0].array_count = 1;
    fragment.inputs[0].type.components = 3;
    CHECK(zsr_merge(stages, 2, &layout) == ZSR_INTERFACE_MISMATCH);
    fragment.inputs[0].type.components = 4;
    fragment.inputs[0].location = 1;
    CHECK(zsr_merge(stages, 2, &layout) == ZSR_INTERFACE_MISMATCH);
    fragment.inputs[0].location = 0;
    stages[0].push_constant_size = UINT32_MAX;
    CHECK(zsr_merge(stages, 2, &layout) == ZSR_PUSH_LIMIT);
}

static void insert_words(fixture *f, size_t at, const uint32_t *words, size_t count)
{
    CHECK(f->length + count * 4 <= sizeof f->bytes);
    memmove(f->bytes + (at + count) * 4, f->bytes + at * 4, f->length - at * 4);
    for (size_t i = 0; i < count; ++i) set_word(f->bytes, at + i, words[i]);
    f->length += count * 4;
}

static void test_workgroup_modes(void)
{
    fixture f;
    load(&f, ZSR_COMPUTE);
    size_t mode = find_instruction(f.bytes, f.length, 16);
    set_word(f.bytes, mode + 2, 7);
    reject(&f, f.length, ZSR_INVALID_SPIRV);
    set_word(f.bytes, mode + 2, 17);
    set_word(f.bytes, mode + 3, 0);
    reject(&f, f.length, ZSR_INVALID_SPIRV);
    set_word(f.bytes, mode + 3, 1);
    set_word(f.bytes, mode + 4, 1);
    set_word(f.bytes, 1, 0x00010500);
    set_word(f.bytes, 3, 32);
    size_t type_uint = find_instruction(f.bytes, f.length, 21);
    uint32_t u32 = get_word(f.bytes, type_uint + 1);
    uint32_t declarations[] = {
        0x40017, 25, u32, 3,
        0x4002b, u32, 26, 8,
        0x4002b, u32, 27, 1,
        0x6002c, 25, 28, 26, 27, 27
    };
    size_t function = find_instruction(f.bytes, f.length, 54);
    insert_words(&f, function, declarations, sizeof declarations / sizeof declarations[0]);
    uint32_t decoration[] = {0x40047, 28, 11, 25};
    size_t first_type = find_instruction(f.bytes, f.length, 19);
    insert_words(&f, first_type, decoration, sizeof decoration / sizeof decoration[0]);
    CHECK(reflect(&f, f.length, NULL, SCRATCH_COUNT) == ZSR_OK);
    CHECK(f.stage.local_size[0] == 8 && f.stage.local_size[1] == 1 && f.stage.local_size[2] == 1);
    type_uint = find_instruction(f.bytes, f.length, 21);
    set_word(f.bytes, type_uint + 3, 1);
    CHECK(reflect(&f, f.length, NULL, SCRATCH_COUNT) == ZSR_OK);
    CHECK(f.stage.local_size[0] == 8);
}

static void test_mesh_link(void)
{
    uint32_t task_payload[] = {30, 1, 0, 0x02200101};
    uint32_t mesh_payload[] = {30, 1, 0, 0x02200101};
    zsr_io primitive = {.location = 2, .per_primitive = true, .type = {ZSR_FLOAT, 32, 4, 1}};
    zsr_io input = primitive;
    zsr_stage stages[] = {
        {.stage = ZSR_FRAGMENT, .inputs = &input, .input_count = 1, .input_capacity = 1},
        {.stage = ZSR_MESH, .outputs = &primitive, .output_count = 1, .output_capacity = 1,
         .payload = mesh_payload, .payload_count = 4, .payload_capacity = 4},
        {.stage = ZSR_TASK, .push_constant_size = 127,
         .payload = task_payload, .payload_count = 4, .payload_capacity = 4}
    };
    zsr_pipeline_layout layout = {0};
    CHECK(zsr_merge(stages, 3, &layout) == ZSR_OK);
    CHECK(layout.push_constant_size == 128 && layout.push_constant_stage_flags == ZSR_TASK);
    mesh_payload[3] ^= 1;
    CHECK(zsr_merge(stages, 3, &layout) == ZSR_INTERFACE_MISMATCH);
    mesh_payload[3] ^= 1;
    input.block_members = 1;
    CHECK(zsr_merge(stages, 3, &layout) == ZSR_INTERFACE_MISMATCH);
}

static void test_corruption_safety(void)
{
    fixture f;
    prepare(&f, ZSR_VERTEX);
    for (size_t end = 0; end < f.length; ++end)
        CHECK(reflect(&f, end, NULL, SCRATCH_COUNT) != ZSR_OK);
    for (size_t i = 0; i < f.length; ++i) {
        f.bytes[i] ^= 0xff;
        zsr_status status = reflect(&f, f.length, NULL, SCRATCH_COUNT);
        if (status != ZSR_OK) CHECK(f.stage.entry_point == NULL && f.stage.binding_count == 0);
        f.bytes[i] ^= 0xff;
    }
}

int main(void)
{
    test_fixture_capacity();
    test_reflected_fixtures();
    test_bad_header();
    test_bad_instructions();
    test_decoration_form();
    test_merges();
    test_merge_conflicts();
    test_workgroup_modes();
    test_mesh_link();
    test_corruption_safety();
    puts("zshaderreflect tests passed");
    return EXIT_SUCCESS;
}
