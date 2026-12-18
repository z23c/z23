/* Copyright 2026 Rhett Creighton. SPDX-License-Identifier: Apache-2.0 */
#ifndef ZSHADERREFLECT_H
#define ZSHADERREFLECT_H

#include <stddef.h>
#include <stdint.h>

typedef enum {
    ZSR_OK, ZSR_INVALID_ARGUMENT, ZSR_INVALID_SPIRV, ZSR_UNSUPPORTED,
    ZSR_CAPACITY, ZSR_ENTRY_NOT_FOUND, ZSR_AMBIGUOUS_ENTRY, ZSR_INTERFACE_MISMATCH,
    ZSR_BINDING_CONFLICT, ZSR_PUSH_LIMIT
} zsr_status;

typedef enum {
    ZSR_VERTEX = 1, ZSR_FRAGMENT = 2, ZSR_COMPUTE = 4,
    ZSR_TASK = 8, ZSR_MESH = 16
} zsr_stage_flag;

typedef enum {
    ZSR_SAMPLER = 1, ZSR_COMBINED_IMAGE_SAMPLER, ZSR_SAMPLED_IMAGE,
    ZSR_STORAGE_IMAGE, ZSR_UNIFORM_TEXEL_BUFFER, ZSR_STORAGE_TEXEL_BUFFER,
    ZSR_UNIFORM_BUFFER, ZSR_STORAGE_BUFFER, ZSR_INPUT_ATTACHMENT,
    ZSR_ACCELERATION_STRUCTURE
} zsr_descriptor_type;

typedef enum { ZSR_BOOL = 1, ZSR_UINT, ZSR_SINT, ZSR_FLOAT } zsr_scalar;

typedef struct {
    zsr_scalar scalar;
    uint32_t width, components, columns;
} zsr_type;

typedef struct {
    uint32_t set, binding;
    zsr_descriptor_type descriptor_type;
    uint32_t array_count, stage_flags;
    const char *name;
} zsr_binding;

typedef struct {
    uint32_t location, component, index;
    bool per_primitive;
    uint32_t block_location, block_component, block_members, member_index;
    zsr_type type;
    const char *name;
} zsr_io;

typedef struct {
    uint32_t spec_id;
    uint64_t default_value_bits;
    zsr_type type;
} zsr_spec;

typedef struct {
    zsr_stage_flag stage;
    const char *entry_point;
    uint32_t local_size[3], push_constant_size, push_constant_stage_flags;
    zsr_binding *bindings;
    size_t binding_capacity, binding_count;
    zsr_io *inputs, *outputs;
    size_t input_capacity, input_count, output_capacity, output_count;
    zsr_spec *specs;
    size_t spec_capacity, spec_count;
    uint32_t *payload;
    size_t payload_capacity, payload_count;
} zsr_stage;

typedef struct {
    zsr_binding *bindings;
    size_t binding_capacity, binding_count;
    uint32_t stage_flags, push_constant_size, push_constant_stage_flags;
    uint64_t hash;
} zsr_pipeline_layout;

/* Allocate at least one record for each ID in the header bound. */
typedef struct {
    uint32_t instruction, name, members_first, members_end, interface_entry;
    uint32_t decoration_mask, decorations[15];
    bool entry, global, local_mode;
} zsr_id;

/* Names borrow the input byte stream. Buffers must be disjoint.
 * A null entry name selects the unique supported entry. Zero capacity permits
 * a null array. A failed reflection clears counts and reflected metadata. */
zsr_status zsr_reflect(const void *bytes, size_t byte_count, const char *entry_point,
                       zsr_id *scratch, size_t scratch_count, zsr_stage *stage);

/* The merge order is immaterial. A failed merge clears the layout metadata. */
zsr_status zsr_merge(const zsr_stage *stages, size_t count, zsr_pipeline_layout *layout);

/* Returns the required byte count. Writes only when capacity is sufficient.
 * Fixtures are provided for vertex, fragment and compute. */
size_t zsr_fixture(zsr_stage_flag stage, void *bytes, size_t capacity);

const char *zsr_status_string(zsr_status status);

#endif
