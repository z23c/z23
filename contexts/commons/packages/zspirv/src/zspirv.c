/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "internal.h"

#include <limits.h>
#include <string.h>
#include <zcontract/zcontract.h>

static_assert(CHAR_BIT == 8 && sizeof(uint32_t) == 4);

#define MANY (UINT16_MAX - 1)
#define OP(code, name, rank, result, min, max, roles) \
    [ZSPV_OP_##code] = {"Op" #name, roles, min, max, SPV_##rank, result}

/* Lowercase roles identify IDs or strings. Uppercase roles identify
 * enumerants. A variable operand list repeats its last role. */
static const struct zspv_shape shapes[] = {
    OP(CAPABILITY, Capability, CAP, 0, 1, 1, "C"),
    OP(MEMORY_MODEL, MemoryModel, MEMORY, 0, 2, 2, "AM"),
    OP(ENTRY_POINT, EntryPoint, ENTRY, 0, 3, MANY, "Efs"),
    OP(EXECUTION_MODE, ExecutionMode, MODE, 0, 2, MANY, "eXn"),
    OP(DECORATE, Decorate, DEC, 0, 2, MANY, "aDn"),
    OP(MEMBER_DECORATE, MemberDecorate, DEC, 0, 3, MANY, "anDn"),
    OP(TYPE_VOID, TypeVoid, GLOBAL, 1, 1, 1, "r"),
    OP(TYPE_BOOL, TypeBool, GLOBAL, 1, 1, 1, "r"),
    OP(TYPE_INT, TypeInt, GLOBAL, 1, 3, 3, "rnn"),
    OP(TYPE_FLOAT, TypeFloat, GLOBAL, 1, 2, 2, "rn"),
    OP(TYPE_VECTOR, TypeVector, GLOBAL, 1, 3, 3, "rtn"),
    OP(TYPE_MATRIX, TypeMatrix, GLOBAL, 1, 3, 3, "rtn"),
    OP(TYPE_ARRAY, TypeArray, GLOBAL, 1, 3, 3, "rtv"),
    OP(TYPE_STRUCT, TypeStruct, GLOBAL, 1, 1, MANY, "rt"),
    OP(TYPE_POINTER, TypePointer, GLOBAL, 1, 3, 3, "rSt"),
    OP(TYPE_FUNCTION, TypeFunction, GLOBAL, 1, 2, MANY, "rt"),
    OP(CONSTANT_TRUE, ConstantTrue, GLOBAL, 2, 2, 2, "tr"),
    OP(CONSTANT_FALSE, ConstantFalse, GLOBAL, 2, 2, 2, "tr"),
    OP(CONSTANT, Constant, GLOBAL, 2, 3, 4, "trn"),
    OP(CONSTANT_COMPOSITE, ConstantComposite, GLOBAL, 2, 2, MANY, "trv"),
    OP(VARIABLE, Variable, GLOBAL, 2, 3, 4, "trSv"),
    OP(FUNCTION, Function, CODE, 2, 4, 4, "trFt"),
    OP(FUNCTION_PARAMETER, FunctionParameter, CODE, 2, 2, 2, "tr"),
    OP(FUNCTION_END, FunctionEnd, CODE, 0, 0, 0, ""),
    OP(LABEL, Label, CODE, 1, 1, 1, "r"),
    OP(LOAD, Load, CODE, 2, 3, 5, "trvPn"),
    OP(STORE, Store, CODE, 0, 2, 4, "vvPn"),
    OP(ACCESS_CHAIN, AccessChain, CODE, 2, 3, MANY, "trv"),
    OP(FADD, FAdd, CODE, 2, 4, 4, "trvv"),
    OP(FSUB, FSub, CODE, 2, 4, 4, "trvv"),
    OP(FMUL, FMul, CODE, 2, 4, 4, "trvv"),
    OP(FDIV, FDiv, CODE, 2, 4, 4, "trvv"),
    OP(DOT, Dot, CODE, 2, 4, 4, "trvv"),
    OP(VECTOR_TIMES_SCALAR, VectorTimesScalar, CODE, 2, 4, 4, "trvv"),
    OP(MATRIX_TIMES_VECTOR, MatrixTimesVector, CODE, 2, 4, 4, "trvv"),
    OP(COMPOSITE_CONSTRUCT, CompositeConstruct, CODE, 2, 2, MANY, "trv"),
    OP(COMPOSITE_EXTRACT, CompositeExtract, CODE, 2, 4, MANY, "trvn"),
    OP(LOOP_MERGE, LoopMerge, CODE, 0, 3, 3, "bbL"),
    OP(SELECTION_MERGE, SelectionMerge, CODE, 0, 2, 2, "bQ"),
    OP(BRANCH, Branch, CODE, 0, 1, 1, "b"),
    OP(BRANCH_CONDITIONAL, BranchConditional, CODE, 0, 3, 5, "vbbn"),
    OP(KILL, Kill, CODE, 0, 0, 0, ""),
    OP(RETURN, Return, CODE, 0, 0, 0, ""),
    OP(RETURN_VALUE, ReturnValue, CODE, 0, 1, 1, "v"),
    OP(UNREACHABLE, Unreachable, CODE, 0, 0, 0, "")
};

const struct zspv_shape *spv_shape(unsigned opcode)
{
    if (opcode >= sizeof shapes / sizeof shapes[0] || !shapes[opcode].name)
        return NULL;
    return &shapes[opcode];
}

bool spv_version(uint32_t version)
{
    return version >= ZSPV_VERSION_1_0 && version <= ZSPV_VERSION_1_6
        && !(version & 0xffu);
}

bool spv_range(const void *ptr, size_t bytes)
{
    return !bytes || (ptr && bytes - 1 <= UINTPTR_MAX - (uintptr_t)ptr);
}

bool spv_overlap(const void *a, size_t a_bytes, const void *b, size_t b_bytes)
{
    uintptr_t first = (uintptr_t)a, second = (uintptr_t)b;
    if (!a_bytes || !b_bytes)
        return false;
    return first <= second ? second - first < a_bytes : first - second < b_bytes;
}

unsigned spv_byte(uint32_t word, unsigned index)
{
    return (word >> (8 * index)) & 0xffu;
}

uint32_t spv_read(const uint32_t *word)
{
    const unsigned char *p = (const unsigned char *)word;
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

void spv_write(uint32_t *dst, uint32_t value)
{
    unsigned char *p = (unsigned char *)dst;
    for (unsigned i = 0; i < 4; ++i)
        p[i] = (unsigned char)spv_byte(value, i);
}

struct zspv_inst spv_inst(const uint32_t *words)
{
    uint32_t first = spv_read(words);
    uint16_t opcode = (uint16_t)first;
    return (struct zspv_inst){words, spv_shape(opcode), opcode, (uint16_t)(first >> 16)};
}

bool spv_arity(unsigned opcode, size_t count)
{
    const struct zspv_shape *shape = spv_shape(opcode);
    if (!shape || count < shape->min || count > shape->max)
        return false;
    return opcode != ZSPV_OP_BRANCH_CONDITIONAL || count != 4;
}

static bool name_padding(uint32_t word, unsigned nul)
{
    for (unsigned byte = nul + 1; byte < 4; ++byte)
        if (spv_byte(word, byte))
            return false;
    return true;
}

size_t spv_name_end(const struct zspv_inst *inst)
{
    for (size_t i = 3; i < inst->size; ++i) {
        uint32_t word = spv_read(inst->words + i);
        for (unsigned byte = 0; byte < 4; ++byte)
            if (!spv_byte(word, byte))
                return name_padding(word, byte) ? i + 1 : 0;
    }
    return 0;
}

char spv_role(const struct zspv_inst *inst, size_t index, size_t name_end)
{
    if (inst->opcode == ZSPV_OP_ENTRY_POINT && index >= 3)
        return index < name_end ? 's' : 'g';
    size_t length = strlen(inst->shape->roles);
    return inst->shape->roles[index <= length ? index - 1 : length - 1];
}

bool spv_is_reference(char role)
{
    return role == 't' || role == 'v' || role == 'a' || role == 'f'
        || role == 'g' || role == 'b' || role == 'e';
}

uint64_t zspv_digest(const uint32_t *words, size_t word_count)
{
    if (word_count > SIZE_MAX / sizeof *words || !words
        || !spv_range(words, word_count * sizeof *words))
        return 0;
    struct zcontract_digest digest;
    zcontract_digest_init(&digest);
    if (zcontract_digest_update(&digest, words, word_count * sizeof *words) != ZCONTRACT_OK)
        return 0;
    return zcontract_digest_finish(&digest);
}
