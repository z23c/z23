/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "internal.h"

#include <string.h>

enum id_tag {
    ID_NONE, ID_TYPE, ID_GLOBAL, ID_INTERFACE, ID_DATA, ID_FUNCTION,
    ID_LOCAL, ID_LABEL, ID_FIRST_LABEL, ID_RETIRED, ID_ENTRY_FUNCTION
};

enum block_state { NO_FUNCTION, PARAMETERS, LOCALS, BODY, TERMINATED };

struct validation {
    const uint32_t *words;
    uint8_t *ids;
    uint32_t bound, version;
    size_t offset, function_start;
    struct zspv_diag diag;
    unsigned rank, pending_merge;
    enum block_state block;
    bool memory_model;
};

static bool fail(struct validation *v, enum zspv_error error, uint32_t id)
{
    v->diag.error_code = error;
    v->diag.word_offset = v->offset;
    v->diag.bad_id = id;
    return false;
}

static bool valid_float_width(uint32_t width)
{
    return width == 16 || width == 32 || width == 64;
}

static bool static_operand_shape(const struct zspv_inst *inst, uint32_t version)
{
    const uint32_t *w = inst->words;
    switch (inst->opcode) {
    case ZSPV_OP_DECORATE:
    case ZSPV_OP_MEMBER_DECORATE:
        return spv_decoration_shape(inst);
    case ZSPV_OP_EXECUTION_MODE:
        return spv_execution_shape(inst);
    case ZSPV_OP_LOAD:
    case ZSPV_OP_STORE:
        return spv_memory_shape(inst);
    case ZSPV_OP_TYPE_INT:
        return spv_read(w + 2) != 0 && spv_read(w + 3) <= 1;
    case ZSPV_OP_TYPE_FLOAT:
        return valid_float_width(spv_read(w + 2));
    case ZSPV_OP_LOOP_MERGE:
        return spv_read(w + 3) <= 2 && spv_read(w + 1) != spv_read(w + 2);
    case ZSPV_OP_SELECTION_MERGE:
        return spv_read(w + 2) <= 2;
    case ZSPV_OP_BRANCH_CONDITIONAL:
        return version < ZSPV_VERSION_1_6 || spv_read(w + 2) != spv_read(w + 3);
    default:
        return true;
    }
}

static bool storage_is_io(uint32_t storage)
{
    return storage == ZSPV_STORAGE_INPUT || storage == ZSPV_STORAGE_OUTPUT;
}

static unsigned rank_of(const struct zspv_inst *inst)
{
    if (inst->opcode == ZSPV_OP_VARIABLE && spv_read(inst->words + 3) == ZSPV_STORAGE_FUNCTION)
        return SPV_CODE;
    return inst->shape->rank;
}

static bool check_layout(struct validation *v, unsigned rank)
{
    if (rank < v->rank || (rank > SPV_MEMORY && !v->memory_model))
        return fail(v, ZSPV_ERR_LAYOUT, 0);
    if (rank == SPV_MEMORY) {
        if (v->memory_model)
            return fail(v, ZSPV_ERR_LAYOUT, 0);
        v->memory_model = true;
    }
    v->rank = rank;
    return true;
}

static bool terminator(unsigned opcode)
{
    switch (opcode) {
    case ZSPV_OP_BRANCH:
    case ZSPV_OP_BRANCH_CONDITIONAL:
    case ZSPV_OP_KILL:
    case ZSPV_OP_RETURN:
    case ZSPV_OP_RETURN_VALUE:
    case ZSPV_OP_UNREACHABLE:
        return true;
    default:
        return false;
    }
}

static bool code_position(struct validation *v, unsigned opcode)
{
    switch (opcode) {
    case ZSPV_OP_FUNCTION:
        if (v->block != NO_FUNCTION)
            return fail(v, ZSPV_ERR_FUNCTION, 0);
        v->block = PARAMETERS;
        v->function_start = v->offset;
        ++v->diag.function_count;
        return true;
    case ZSPV_OP_FUNCTION_PARAMETER:
        return v->block == PARAMETERS || fail(v, ZSPV_ERR_FUNCTION, 0);
    case ZSPV_OP_LABEL:
        if (v->block != PARAMETERS && v->block != TERMINATED)
            return fail(v, ZSPV_ERR_BLOCK, 0);
        return true;
    case ZSPV_OP_FUNCTION_END:
        if (v->block == NO_FUNCTION)
            return fail(v, ZSPV_ERR_FUNCTION, 0);
        return v->block == TERMINATED || fail(v, ZSPV_ERR_BLOCK, 0);
    default:
        if (v->block != BODY && v->block != LOCALS)
            return fail(v, ZSPV_ERR_BLOCK, 0);
        return opcode != ZSPV_OP_VARIABLE || v->block == LOCALS || fail(v, ZSPV_ERR_BLOCK, 0);
    }
}

static bool check_merge(struct validation *v, unsigned opcode)
{
    if (v->pending_merge == ZSPV_OP_SELECTION_MERGE && opcode != ZSPV_OP_BRANCH_CONDITIONAL)
        return fail(v, ZSPV_ERR_BLOCK, 0);
    if (v->pending_merge == ZSPV_OP_LOOP_MERGE && opcode != ZSPV_OP_BRANCH
        && opcode != ZSPV_OP_BRANCH_CONDITIONAL)
        return fail(v, ZSPV_ERR_BLOCK, 0);
    v->pending_merge = 0;
    if (opcode == ZSPV_OP_LOOP_MERGE || opcode == ZSPV_OP_SELECTION_MERGE)
        v->pending_merge = opcode;
    return true;
}

static enum id_tag result_tag(const struct validation *v, const struct zspv_inst *inst)
{
    switch (inst->opcode) {
    case ZSPV_OP_FUNCTION:
        return ID_FUNCTION;
    case ZSPV_OP_LABEL:
        return v->block == PARAMETERS ? ID_FIRST_LABEL : ID_LABEL;
    case ZSPV_OP_VARIABLE:
        if (v->rank == SPV_CODE)
            return ID_LOCAL;
        return storage_is_io(spv_read(inst->words + 3)) ? ID_INTERFACE : ID_GLOBAL;
    default:
        if (inst->shape->result == 1)
            return ID_TYPE;
        return v->rank == SPV_CODE ? ID_LOCAL : ID_DATA;
    }
}

static bool check_id(struct validation *v, uint32_t id, char role)
{
    if (!id || id >= v->bound)
        return fail(v, ZSPV_ERR_ID_RANGE, id);
    enum id_tag tag = v->ids[id];
    if (role == 'r' && tag != ID_NONE)
        return fail(v, ZSPV_ERR_DUPLICATE_ID, id);
    if (role == 't' && tag != ID_TYPE)
        return fail(v, ZSPV_ERR_REFERENCE, id);
    if (role == 'v' && tag != ID_DATA && tag != ID_GLOBAL && tag != ID_INTERFACE
        && tag != ID_LOCAL)
        return fail(v, ZSPV_ERR_REFERENCE, id);
    return true;
}

static bool check_operands(struct validation *v, const struct zspv_inst *inst)
{
    size_t name_end = 0;
    if (inst->opcode == ZSPV_OP_ENTRY_POINT) {
        name_end = spv_name_end(inst);
        if (!name_end || !spv_name_utf8(inst, name_end))
            return fail(v, ZSPV_ERR_OPERAND, 0);
        ++v->diag.entry_count;
    }
    if (!static_operand_shape(inst, v->version))
        return fail(v, ZSPV_ERR_OPERAND, 0);
    for (size_t i = 1; i < inst->size; ++i) {
        char role = spv_role(inst, i, name_end);
        uint32_t value = spv_read(inst->words + i);
        if (!spv_enum_supported(role, value, v->version))
            return fail(v, ZSPV_ERR_OPERAND, 0);
        if ((role == 'r' || spv_is_reference(role)) && !check_id(v, value, role))
            return false;
    }
    if (inst->shape->result) {
        uint32_t id = spv_read(inst->words + inst->shape->result);
        v->ids[id] = result_tag(v, inst);
    }
    return true;
}

static bool finish_function(struct validation *v)
{
    size_t end = v->offset;
    for (v->offset = v->function_start; v->offset < end;) {
        struct zspv_inst inst = spv_inst(v->words + v->offset);
        for (size_t i = 1; i < inst.size; ++i) {
            if (spv_role(&inst, i, 0) != 'b')
                continue;
            uint32_t id = spv_read(inst.words + i);
            if (v->ids[id] != ID_LABEL)
                return fail(v, ZSPV_ERR_BRANCH, id);
        }
        v->offset += inst.size;
    }
    for (size_t off = v->function_start; off < end;) {
        struct zspv_inst inst = spv_inst(v->words + off);
        if (inst.shape->result && inst.opcode != ZSPV_OP_FUNCTION)
            v->ids[spv_read(inst.words + inst.shape->result)] = ID_RETIRED;
        off += inst.size;
    }
    v->block = NO_FUNCTION;
    return true;
}

static bool update_block(struct validation *v, unsigned opcode)
{
    if (opcode == ZSPV_OP_FUNCTION_END)
        return finish_function(v);
    if (opcode == ZSPV_OP_LABEL)
        v->block = v->block == PARAMETERS ? LOCALS : BODY;
    else if (terminator(opcode))
        v->block = TERMINATED;
    else if (v->block == LOCALS && opcode != ZSPV_OP_VARIABLE)
        v->block = BODY;
    return true;
}

static bool check_instruction(struct validation *v, const struct zspv_inst *inst, size_t remaining)
{
    if (!inst->size || inst->size > remaining)
        return fail(v, ZSPV_ERR_WORD_COUNT, 0);
    if (!inst->shape)
        return fail(v, ZSPV_ERR_OPCODE, 0);
    if (!spv_arity(inst->opcode, inst->size - 1))
        return fail(v, ZSPV_ERR_WORD_COUNT, 0);
    unsigned rank = rank_of(inst);
    if (!check_layout(v, rank))
        return false;
    if (rank == SPV_CODE && (!code_position(v, inst->opcode) || !check_merge(v, inst->opcode)))
        return false;
    if (!check_operands(v, inst))
        return false;
    return rank != SPV_CODE || update_block(v, inst->opcode);
}

static bool check_future_id(struct validation *v, char role, uint32_t id)
{
    enum id_tag tag = v->ids[id];
    if (role == 'f') {
        if (tag != ID_FUNCTION && tag != ID_ENTRY_FUNCTION)
            return fail(v, ZSPV_ERR_ENTRY_POINT, id);
        v->ids[id] = ID_ENTRY_FUNCTION;
    }
    if (role == 'e' && tag != ID_ENTRY_FUNCTION)
        return fail(v, ZSPV_ERR_ENTRY_POINT, id);
    if (role == 'a' && tag == ID_NONE)
        return fail(v, ZSPV_ERR_REFERENCE, id);
    if (role == 'g' && tag != ID_INTERFACE
        && (tag != ID_GLOBAL || v->version < ZSPV_VERSION_1_4))
        return fail(v, ZSPV_ERR_ENTRY_POINT, id);
    return true;
}

static bool check_forward_references(struct validation *v, size_t limit)
{
    for (v->offset = ZSPV_HEADER_WORDS; v->offset < limit;) {
        struct zspv_inst inst = spv_inst(v->words + v->offset);
        if (inst.shape->rank >= SPV_GLOBAL)
            break;
        size_t name_end = inst.opcode == ZSPV_OP_ENTRY_POINT ? spv_name_end(&inst) : 0;
        for (size_t i = 1; i < inst.size; ++i) {
            char role = spv_role(&inst, i, name_end);
            if ((role == 'f' || role == 'e' || role == 'a' || role == 'g')
                && !check_future_id(v, role, spv_read(inst.words + i)))
                return false;
        }
        v->offset += inst.size;
    }
    return true;
}

static bool check_header(struct validation *v, size_t count)
{
    if (count < ZSPV_HEADER_WORDS)
        return fail(v, ZSPV_ERR_HEADER, 0);
    const uint32_t *w = v->words;
    v->version = spv_read(w + 1);
    v->bound = spv_read(w + 3);
    if (spv_read(w) != ZSPV_MAGIC)
        return fail(v, ZSPV_ERR_HEADER, 0);
    if (!spv_version(v->version))
        v->offset = 1;
    else if (!v->bound)
        v->offset = 3;
    else if (spv_read(w + 4) != ZSPV_SCHEMA)
        v->offset = 4;
    return !v->offset || fail(v, ZSPV_ERR_HEADER, 0);
}

static bool check_ranges(struct validation *v, size_t count, size_t id_capacity)
{
    if (!v->words || !v->ids || count > SIZE_MAX / sizeof(uint32_t))
        return fail(v, ZSPV_ERR_ARGUMENT, 0);
    size_t bytes = count * sizeof(uint32_t);
    if (!spv_range(v->words, bytes) || !spv_range(v->ids, id_capacity))
        return fail(v, ZSPV_ERR_ARGUMENT, 0);
    if (spv_overlap(v->words, bytes, v->ids, id_capacity))
        return fail(v, ZSPV_ERR_ALIAS, 0);
    return true;
}

struct zspv_diag zspv_validate(const uint32_t *words, size_t word_count,
                               uint8_t *id_table, size_t id_capacity)
{
    struct validation v = {.words = words, .ids = id_table};
    if (!check_ranges(&v, word_count, id_capacity) || !check_header(&v, word_count))
        return v.diag;
    if (id_capacity < v.bound)
        return (struct zspv_diag){.error_code = ZSPV_ERR_SCRATCH, .word_offset = 3};
    memset(id_table, ID_NONE, v.bound);
    for (v.offset = ZSPV_HEADER_WORDS; v.offset < word_count;) {
        struct zspv_inst inst = spv_inst(words + v.offset);
        if (!check_instruction(&v, &inst, word_count - v.offset))
            return v.diag;
        ++v.diag.instruction_count;
        v.offset += inst.size;
    }
    if (v.block != NO_FUNCTION)
        fail(&v, ZSPV_ERR_FUNCTION, 0);
    else if (!v.memory_model)
        fail(&v, ZSPV_ERR_LAYOUT, 0);
    else if (check_forward_references(&v, word_count))
        v.diag.ok = true;
    return v.diag;
}
