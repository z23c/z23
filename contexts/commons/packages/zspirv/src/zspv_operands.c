/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#include "internal.h"

bool spv_decoration_shape(const struct zspv_inst *inst)
{
    size_t prefix = inst->opcode == ZSPV_OP_MEMBER_DECORATE ? 3 : 2;
    uint32_t decoration = spv_read(inst->words + prefix);
    size_t extra = inst->size - prefix - 1;
    switch (decoration) {
    case ZSPV_DEC_BLOCK:
    case ZSPV_DEC_ROW_MAJOR:
    case ZSPV_DEC_COL_MAJOR:
        return extra == 0;
    case ZSPV_DEC_ARRAY_STRIDE:
    case ZSPV_DEC_MATRIX_STRIDE:
    case ZSPV_DEC_BUILT_IN:
    case ZSPV_DEC_LOCATION:
    case ZSPV_DEC_BINDING:
    case ZSPV_DEC_DESCRIPTOR_SET:
    case ZSPV_DEC_OFFSET:
        return extra == 1;
    default:
        return false;
    }
}

bool spv_execution_shape(const struct zspv_inst *inst)
{
    switch (spv_read(inst->words + 2)) {
    case 6: /* PixelCenterInteger */
    case ZSPV_MODE_ORIGIN_UPPER_LEFT:
    case 8: /* OriginLowerLeft */
    case 9: /* EarlyFragmentTests */
    case 12: /* DepthReplacing */
    case 14: /* DepthGreater */
    case 15: /* DepthLess */
    case 16: /* DepthUnchanged */
        return inst->size == 3;
    case ZSPV_MODE_LOCAL_SIZE:
        return inst->size == 6;
    default:
        return false;
    }
}

bool spv_memory_shape(const struct zspv_inst *inst)
{
    size_t mask_index = inst->opcode == ZSPV_OP_LOAD ? 4 : 3;
    if (inst->size == mask_index)
        return true;
    uint32_t mask = spv_read(inst->words + mask_index);
    if (mask & ~7u)
        return false;
    if (!(mask & 2u))
        return inst->size == mask_index + 1;
    if (inst->size != mask_index + 2)
        return false;
    uint32_t alignment = spv_read(inst->words + mask_index + 1);
    return alignment && !(alignment & (alignment - 1));
}

static unsigned utf8_continuations(unsigned byte)
{
    if (byte < 0x80)
        return 0;
    if (byte >= 0xc2 && byte <= 0xdf)
        return 1;
    if (byte >= 0xe0 && byte <= 0xef)
        return 2;
    if (byte >= 0xf0 && byte <= 0xf4)
        return 3;
    return 4;
}

static bool utf8_next(unsigned byte, unsigned first, unsigned remaining)
{
    if (byte < 0x80 || byte > 0xbf)
        return false;
    if (remaining == 2 && first == 0xe0)
        return byte >= 0xa0;
    if (remaining == 2 && first == 0xed)
        return byte <= 0x9f;
    if (remaining == 3 && first == 0xf0)
        return byte >= 0x90;
    if (remaining == 3 && first == 0xf4)
        return byte <= 0x8f;
    return true;
}

bool spv_name_utf8(const struct zspv_inst *inst, size_t name_end)
{
    unsigned remaining = 0, first = 0;
    for (size_t i = 3; i < name_end; ++i) {
        uint32_t word = spv_read(inst->words + i);
        for (unsigned j = 0; j < 4; ++j) {
            unsigned byte = spv_byte(word, j);
            if (!byte)
                return remaining == 0;
            if (remaining) {
                if (!utf8_next(byte, first, remaining))
                    return false;
                --remaining;
            } else {
                first = byte;
                remaining = utf8_continuations(byte);
                if (remaining > 3)
                    return false;
            }
        }
    }
    return false;
}

static bool storage_supported(uint32_t value, uint32_t version)
{
    switch (value) {
    case ZSPV_STORAGE_UNIFORM_CONSTANT:
    case ZSPV_STORAGE_INPUT:
    case ZSPV_STORAGE_UNIFORM:
    case ZSPV_STORAGE_OUTPUT:
    case ZSPV_STORAGE_FUNCTION:
    case ZSPV_STORAGE_PUSH_CONSTANT:
        return true;
    case ZSPV_STORAGE_STORAGE_BUFFER:
        return version >= ZSPV_VERSION_1_3;
    default:
        return false;
    }
}

static bool capability_supported(uint32_t value)
{
    switch (value) {
    case ZSPV_CAP_MATRIX:
    case ZSPV_CAP_SHADER:
    case 9:  /* Float16 */
    case 10: /* Float64 */
    case 11: /* Int64 */
    case 22: /* Int16 */
    case 39: /* Int8 */
        return true;
    default:
        return false;
    }
}

bool spv_enum_supported(char role, uint32_t value, uint32_t version)
{
    switch (role) {
    case 'C':
        return capability_supported(value);
    case 'A':
        return value <= 2;
    case 'M':
        return value <= 2 || (value == 3 && version >= ZSPV_VERSION_1_5);
    case 'E':
        return value == ZSPV_EXEC_VERTEX || value == ZSPV_EXEC_FRAGMENT
            || value == ZSPV_EXEC_GL_COMPUTE;
    case 'S':
        return storage_supported(value, version);
    case 'F':
        return value <= 15 && (value & 3u) != 3;
    default:
        return true;
    }
}
