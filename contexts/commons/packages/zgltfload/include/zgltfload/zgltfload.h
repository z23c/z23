/* Copyright 2026 Rhett Creighton; SPDX-License-Identifier: Apache-2.0 */
/*
 * Bounded binary glTF 2.0 (.glb) reader for one skinned, morphable mesh.
 * No heap: results borrow the caller's file bytes and fill caller storage.
 * Failures zero all supplied outputs with valid capacities.
 */
#ifndef ZGLTFLOAD_H
#define ZGLTFLOAD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ZGLB_MAX_VIEWS 256
#define ZGLB_MAX_ACCESSORS 256
#define ZGLB_MAX_TARGETS 52
#define ZGLB_MAX_DEPTH 32
#define ZGLB_NONE (-1)

typedef struct {
    const uint8_t *json;
    size_t json_len;
    const uint8_t *bin; /* NULL when the file has no BIN chunk */
    size_t bin_len;
} zglb_container;

typedef struct {
    uint32_t offset, length, stride; /* stride 0 means tightly packed */
} zglb_view;

typedef struct {
    uint32_t view, offset, count, component_type;
    uint8_t components; /* 1..4; 0 for matrix types */
    bool normalized;
} zglb_accessor;

/* First primitive of the first mesh. Roles are accessor indices or ZGLB_NONE. */
typedef struct {
    zglb_view views[ZGLB_MAX_VIEWS];
    zglb_accessor accessors[ZGLB_MAX_ACCESSORS];
    uint32_t view_count, accessor_count, vertex_count, index_count;
    uint32_t target_count;
    int32_t position, normal, texcoord, joints, weights, indices;
    int32_t targets[ZGLB_MAX_TARGETS]; /* morph POSITION deltas */
} zglb_layout;

bool zglb_parse_container(const uint8_t *buf, size_t len, zglb_container *out);

/* Triangle primitives only. Sparse, external and required-extension data
 * are not supported. */
bool zglb_parse_mesh_layout(const zglb_container *file, zglb_layout *out);

/*
 * Readers return the number of elements written, or 0 on failure. `cap`
 * counts elements, not scalars: out holds cap*3 (vec3), cap*2 (vec2) or
 * cap*4 (joints, weights) scalars. Each supplied buffer must have that
 * capacity in representable storage. Impossible sizes fail before writes.
 */
size_t zglb_read_vec3(const zglb_container *file, const zglb_layout *layout,
                      int32_t accessor, float *out, size_t cap);
size_t zglb_read_vec2(const zglb_container *file, const zglb_layout *layout,
                      int32_t accessor, float *out, size_t cap);
size_t zglb_read_indices(const zglb_container *file, const zglb_layout *layout,
                         uint32_t *out, size_t cap);
/* Joint numbers are not checked against a skeleton; the caller bounds them. */
size_t zglb_read_skin_weights(const zglb_container *file,
                              const zglb_layout *layout, uint16_t *joints,
                              float *weights, size_t cap);

/* Reject any joint >= joint_count, including lanes with zero weight.
 * Both readers check individual weights in [0,1] without renormalizing. */
size_t zglb_read_skin_weights_bounded(const zglb_container *file,
                                      const zglb_layout *layout, uint32_t joint_count,
                                      uint16_t *joints, float *weights, size_t cap);

#endif
