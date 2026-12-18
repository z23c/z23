/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "internal.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

struct text {
    char *data;
    size_t length, limit;
    bool ok;
};

static void put(struct text *out, const char *data, size_t size)
{
    if (size > out->limit - out->length) {
        out->ok = false;
        return;
    }
    if (out->data)
        memcpy(out->data + out->length, data, size);
    out->length += size;
}

static void string(struct text *out, const char *value)
{
    put(out, value, strlen(value));
}

static void number(struct text *out, uint32_t value, bool hex)
{
    char buffer[16];
    int length = snprintf(buffer, sizeof buffer, hex ? "0x%08" PRIx32 : "%" PRIu32, value);
    if (length < 0 || (size_t)length >= sizeof buffer)
        out->ok = false;
    else
        put(out, buffer, (size_t)length);
}

struct enumerant { char role; uint32_t value; const char *name; };

static const struct enumerant names[] = {
    {'C', 0, "Matrix"}, {'C', 1, "Shader"},
    {'A', 0, "Logical"}, {'A', 1, "Physical32"}, {'A', 2, "Physical64"},
    {'M', 0, "Simple"}, {'M', 1, "GLSL450"}, {'M', 2, "OpenCL"}, {'M', 3, "Vulkan"},
    {'E', 0, "Vertex"}, {'E', 4, "Fragment"}, {'E', 5, "GLCompute"},
    {'X', 6, "PixelCenterInteger"}, {'X', 7, "OriginUpperLeft"}, {'X', 8, "OriginLowerLeft"},
    {'X', 9, "EarlyFragmentTests"}, {'X', 12, "DepthReplacing"}, {'X', 14, "DepthGreater"},
    {'X', 15, "DepthLess"}, {'X', 16, "DepthUnchanged"}, {'X', 17, "LocalSize"},
    {'D', 2, "Block"}, {'D', 4, "RowMajor"}, {'D', 5, "ColMajor"}, {'D', 6, "ArrayStride"},
    {'D', 7, "MatrixStride"}, {'D', 11, "BuiltIn"}, {'D', 30, "Location"}, {'D', 33, "Binding"},
    {'D', 34, "DescriptorSet"}, {'D', 35, "Offset"}, {'B', 0, "Position"},
    {'S', 0, "UniformConstant"}, {'S', 1, "Input"}, {'S', 2, "Uniform"}, {'S', 3, "Output"},
    {'S', 7, "Function"}, {'S', 9, "PushConstant"}, {'S', 12, "StorageBuffer"},
    {'F', 0, "None"}, {'F', 1, "Inline"}, {'F', 2, "DontInline"},
    {'F', 4, "Pure"}, {'F', 8, "Const"}, {'L', 0, "None"}, {'L', 1, "Unroll"},
    {'L', 2, "DontUnroll"}, {'Q', 0, "None"}, {'Q', 1, "Flatten"}, {'Q', 2, "DontFlatten"},
    {'P', 0, "None"}, {'P', 1, "Volatile"}, {'P', 2, "Aligned"}, {'P', 4, "Nontemporal"}
};

static const char *enumerant_name(char role, uint32_t value)
{
    for (size_t i = 0; i < sizeof names / sizeof names[0]; ++i)
        if (names[i].role == role && names[i].value == value)
            return names[i].name;
    return NULL;
}

static void quoted_byte(struct text *out, unsigned byte)
{
    static const char hex[] = "0123456789abcdef";
    char ch = (char)byte;
    if (byte < 32 || byte == 127) {
        char escaped[] = {'\\', 'x', hex[byte >> 4], hex[byte & 15u]};
        put(out, escaped, sizeof escaped);
        return;
    }
    if (ch == '"' || ch == '\\')
        string(out, "\\");
    put(out, &ch, 1);
}

static void entry_name(struct text *out, const uint32_t *start, const uint32_t *end)
{
    string(out, "\"");
    for (; start < end; ++start) {
        uint32_t word = spv_read(start);
        for (unsigned j = 0; j < 4; ++j) {
            unsigned byte = spv_byte(word, j);
            if (!byte)
                break;
            quoted_byte(out, byte);
        }
    }
    string(out, "\"");
}

static char literal_role(const struct zspv_inst *inst, size_t i, char role)
{
    if ((inst->opcode == ZSPV_OP_DECORATE || inst->opcode == ZSPV_OP_MEMBER_DECORATE)
        && i + 1 == inst->size && i > 1 && spv_role(inst, i - 1, 0) == 'D'
        && spv_read(inst->words + i - 1) == ZSPV_DEC_BUILT_IN)
        return 'B';
    return role;
}

static void render_operand(struct text *out, char role, uint32_t value, bool hex)
{
    if (spv_is_reference(role) || role == 'r')
        string(out, "%");
    const char *name = enumerant_name(role, value);
    if (name)
        string(out, name);
    else
        number(out, value, hex);
}

static void render_instruction(struct text *out, const struct zspv_inst *inst)
{
    size_t name_end = inst->opcode == ZSPV_OP_ENTRY_POINT ? spv_name_end(inst) : 0;
    if (inst->shape->result) {
        render_operand(out, 'r', spv_read(inst->words + inst->shape->result), false);
        string(out, " = ");
    }
    string(out, inst->shape->name);
    for (size_t i = 1; i < inst->size; ++i) {
        if (i == inst->shape->result)
            continue;
        string(out, " ");
        char role = spv_role(inst, i, name_end);
        if (role == 's') {
            entry_name(out, inst->words + i, inst->words + name_end);
            i = name_end - 1;
        } else {
            render_operand(out, literal_role(inst, i, role), spv_read(inst->words + i),
                           inst->opcode == ZSPV_OP_CONSTANT && i >= 3);
        }
    }
    string(out, "\n");
}

static void render(struct text *out, const uint32_t *words, size_t count)
{
    string(out, "; SPIR-V 1.");
    number(out, (spv_read(words + 1) >> 8) & 0xffu, false);
    string(out, "\n; Generator: ");
    number(out, spv_read(words + 2), false);
    string(out, "\n; Bound: ");
    number(out, spv_read(words + 3), false);
    string(out, "\n");
    for (size_t off = ZSPV_HEADER_WORDS; out->ok && off < count;) {
        struct zspv_inst inst = spv_inst(words + off);
        render_instruction(out, &inst);
        off += inst.size;
    }
}

static bool output_disjoint(const uint32_t *words, size_t word_count, const uint8_t *ids,
                            size_t id_capacity, char *out, size_t capacity, size_t *len)
{
    if (!out || !capacity || !len || word_count > SIZE_MAX / sizeof *words)
        return false;
    size_t bytes = word_count * sizeof *words;
    return spv_range(out, capacity) && spv_range(len, sizeof *len)
        && !spv_overlap(out, capacity, len, sizeof *len)
        && !spv_overlap(words, bytes, out, capacity)
        && !spv_overlap(words, bytes, len, sizeof *len)
        && !spv_overlap(ids, id_capacity, out, capacity)
        && !spv_overlap(ids, id_capacity, len, sizeof *len);
}

bool zspv_disasm(const uint32_t *words, size_t word_count, uint8_t *id_table,
                 size_t id_capacity, char *out, size_t capacity, size_t *len)
{
    if (!output_disjoint(words, word_count, id_table, id_capacity, out, capacity, len))
        return false;
    if (!zspv_validate(words, word_count, id_table, id_capacity).ok)
        return false;
    struct text probe = {.limit = capacity - 1, .ok = true};
    render(&probe, words, word_count);
    if (!probe.ok)
        return false;
    struct text output = {.data = out, .limit = probe.length, .ok = true};
    render(&output, words, word_count);
    out[output.length] = '\0';
    *len = output.length;
    return true;
}
