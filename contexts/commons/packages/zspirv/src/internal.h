/* Copyright 2026 Rhett Creighton. Licensed under Apache-2.0. */
#ifndef ZSPV_INTERNAL_H
#define ZSPV_INTERNAL_H

#include <zspirv/zspirv.h>

enum zspv_rank {
    SPV_CAP, SPV_MEMORY, SPV_ENTRY, SPV_MODE, SPV_DEC, SPV_GLOBAL, SPV_CODE
};

struct zspv_shape {
    const char *name, *roles;
    uint16_t min, max;
    uint8_t rank, result; /* Result word index, or zero. */
};

struct zspv_inst {
    const uint32_t *words;
    const struct zspv_shape *shape;
    uint16_t opcode, size;
};

const struct zspv_shape *spv_shape(unsigned opcode);
bool spv_version(uint32_t version);
bool spv_range(const void *ptr, size_t bytes);
bool spv_overlap(const void *a, size_t a_bytes, const void *b, size_t b_bytes);
uint32_t spv_read(const uint32_t *word);
void spv_write(uint32_t *dst, uint32_t value);
struct zspv_inst spv_inst(const uint32_t *words);
bool spv_arity(unsigned opcode, size_t count);
size_t spv_name_end(const struct zspv_inst *inst);
char spv_role(const struct zspv_inst *inst, size_t index, size_t name_end);
unsigned spv_byte(uint32_t word, unsigned index);
bool spv_is_reference(char role);
bool spv_decoration_shape(const struct zspv_inst *inst);
bool spv_execution_shape(const struct zspv_inst *inst);
bool spv_memory_shape(const struct zspv_inst *inst);
bool spv_enum_supported(char role, uint32_t value, uint32_t version);
bool spv_name_utf8(const struct zspv_inst *inst, size_t name_end);
bool spv_builder_disjoint(const struct zspv_builder *builder, const void *ptr, size_t bytes);

#endif
